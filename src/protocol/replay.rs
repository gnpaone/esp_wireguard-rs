//! Sliding replay window for authenticated WireGuard transport counters.

/// WireGuard's replay window tracks up to 8192 counters per receiving keypair.
const WINDOW_BITS: usize = 8192;

const WORD_COUNT: usize = WINDOW_BITS / u64::BITS as usize;

#[derive(Clone)]
pub struct ReplayWindow {
    highest: Option<u64>,
    bitmap: [u64; WORD_COUNT],
}

impl ReplayWindow {
    pub const fn new() -> Self {
        Self {
            highest: None,
            bitmap: [0; WORD_COUNT],
        }
    }

    /// Accept and record a counter. Call only after the packet's AEAD tag verifies.
    /// Returns false for duplicates and packets older than the replay window.
    pub fn check_and_mark(&mut self, counter: u64) -> bool {
        let Some(highest) = self.highest else {
            self.highest = Some(counter);
            self.bitmap[0] = 1;
            return true;
        };

        if counter > highest {
            let advance = counter - highest;
            if advance >= WINDOW_BITS as u64 {
                self.bitmap.fill(0);
            } else {
                self.shift(advance as usize);
            }
            self.highest = Some(counter);
            self.bitmap[0] |= 1;
            return true;
        }

        let age = highest - counter;
        if age >= WINDOW_BITS as u64 {
            return false;
        }
        let word = age as usize / u64::BITS as usize;
        let bit = age as usize % u64::BITS as usize;
        let mask = 1u64 << bit;
        if self.bitmap[word] & mask != 0 {
            return false;
        }
        self.bitmap[word] |= mask;
        true
    }

    pub const fn highest(&self) -> Option<u64> {
        self.highest
    }

    fn shift(&mut self, amount: usize) {
        let word_shift = amount / u64::BITS as usize;
        let bit_shift = amount % u64::BITS as usize;
        for destination in (0..WORD_COUNT).rev() {
            let source = destination.checked_sub(word_shift);
            self.bitmap[destination] = match source {
                None => 0,
                Some(source) if bit_shift == 0 => self.bitmap[source],
                Some(source) => {
                    let lower = self.bitmap[source] << bit_shift;
                    let upper = source.checked_sub(1).map_or(0, |previous| {
                        self.bitmap[previous] >> (u64::BITS as usize - bit_shift)
                    });
                    lower | upper
                }
            };
        }
    }
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_initial_and_out_of_order_counters_once() {
        let mut replay = ReplayWindow::new();
        assert!(replay.check_and_mark(0));
        assert!(!replay.check_and_mark(0));
        assert!(replay.check_and_mark(4));
        assert!(replay.check_and_mark(2));
        assert!(!replay.check_and_mark(2));
        assert_eq!(replay.highest(), Some(4));
    }

    #[test]
    fn shifts_across_word_boundaries_and_rejects_too_old_counters() {
        let mut replay = ReplayWindow::new();
        assert!(replay.check_and_mark(1));
        assert!(replay.check_and_mark(65));
        assert!(!replay.check_and_mark(1));
        assert!(replay.check_and_mark(2));
        assert!(!replay.check_and_mark(2));
        assert!(replay.check_and_mark(8193));
        assert!(!replay.check_and_mark(65));
    }

    #[test]
    fn large_counter_jump_clears_the_window() {
        let mut replay = ReplayWindow::new();
        assert!(replay.check_and_mark(10));
        assert!(replay.check_and_mark(20_000));
        assert!(!replay.check_and_mark(10));
        assert!(replay.check_and_mark(19_999));
    }
}
