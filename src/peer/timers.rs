//! Timer policy for a single WireGuard peer.
//!
//! The owner polls this policy with a monotonic timestamp and performs the
//! returned actions. Keeping time and I/O outside this type makes it usable by
//! both an async host transport and an ESP-IDF task.

/// WireGuard protocol timer thresholds.
pub const REKEY_AFTER_TIME_SECS: u64 = 120;
pub const REJECT_AFTER_TIME_SECS: u64 = 180;
pub const REKEY_TIMEOUT_SECS: u64 = 5;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimerAction {
    InitiateHandshake,
    RetransmitHandshake,
    SendKeepalive,
    ExpireSession,
}

/// Per-peer timer bookkeeping. All timestamps use the caller's monotonic clock.
#[derive(Clone, Debug)]
pub struct PeerTimers {
    persistent_keepalive_micros: Option<u64>,

    last_tx: Option<u64>,
    session_started: Option<u64>,
    handshake_started: Option<u64>,
    handshake_attempts: u8,
}

impl PeerTimers {
    pub const fn new(persistent_keepalive_secs: Option<u16>) -> Self {
        Self {
            persistent_keepalive_micros: match persistent_keepalive_secs {
                Some(0) | None => None,
                Some(seconds) => Some(seconds as u64 * 1_000_000),
            },

            last_tx: None,
            session_started: None,
            handshake_started: None,
            handshake_attempts: 0,
        }
    }

    /// Record outbound transport activity.
    pub fn transmitted(&mut self, now_micros: u64) {
        self.last_tx = Some(now_micros);
    }

    /// Mark a handshake attempt. Retries are emitted at five-second intervals.
    pub fn handshake_started(&mut self, now_micros: u64) {
        self.handshake_started = Some(now_micros);
        self.handshake_attempts = self.handshake_attempts.saturating_add(1);
    }

    /// Cancel a pending attempt without disturbing the established session age.
    pub fn handshake_aborted(&mut self) {
        self.handshake_started = None;
        self.handshake_attempts = 0;
    }

    /// Accept a completed handshake and reset the retry counter/session age.
    pub fn handshake_completed(&mut self, now_micros: u64) {
        self.session_started = Some(now_micros);
        self.last_tx = Some(now_micros);

        self.handshake_started = None;
        self.handshake_attempts = 0;
    }

    /// Return the next timer action, if any. An expired session is reported once;
    /// its owner should discard the keypair before polling again.
    pub fn poll(&mut self, now_micros: u64) -> Option<TimerAction> {
        if let Some(started) = self.session_started {
            if elapsed(now_micros, started) >= REJECT_AFTER_TIME_SECS * 1_000_000 {
                self.session_started = None;
                self.handshake_started = None;
                return Some(TimerAction::ExpireSession);
            }
            if elapsed(now_micros, started) >= REKEY_AFTER_TIME_SECS * 1_000_000
                && self.handshake_started.is_none()
            {
                self.handshake_started(now_micros);
                return Some(TimerAction::InitiateHandshake);
            }
        }

        if let Some(started) = self.handshake_started {
            if elapsed(now_micros, started) >= REKEY_TIMEOUT_SECS * 1_000_000 {
                self.handshake_started = Some(now_micros);
                return Some(TimerAction::RetransmitHandshake);
            }
        }

        if let Some(interval) = self.persistent_keepalive_micros {
            if self.session_started.is_some()
                && self.handshake_started.is_none()
                && self
                    .last_tx
                    .is_none_or(|last| elapsed(now_micros, last) >= interval)
            {
                self.last_tx = Some(now_micros);
                return Some(TimerAction::SendKeepalive);
            }
        }
        None
    }

    pub fn handshake_attempts(&self) -> u8 {
        self.handshake_attempts
    }
}

fn elapsed(now: u64, then: u64) -> u64 {
    now.saturating_sub(then)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: u64 = 1_000_000;

    #[test]
    fn retries_handshake_after_timeout() {
        let mut timers = PeerTimers::new(None);
        timers.handshake_started(10 * SECOND);
        assert_eq!(timers.poll(14 * SECOND), None);
        assert_eq!(
            timers.poll(15 * SECOND),
            Some(TimerAction::RetransmitHandshake)
        );
        assert_eq!(timers.handshake_attempts(), 1);
        timers.handshake_aborted();
        assert_eq!(timers.handshake_attempts(), 0);
        assert_eq!(timers.poll(20 * SECOND), None);
    }

    #[test]
    fn rekeys_then_expires_session_at_protocol_thresholds() {
        let mut timers = PeerTimers::new(None);
        timers.handshake_completed(0);
        assert_eq!(timers.poll(119 * SECOND), None);
        assert_eq!(
            timers.poll(120 * SECOND),
            Some(TimerAction::InitiateHandshake)
        );
        assert_eq!(timers.poll(180 * SECOND), Some(TimerAction::ExpireSession));
        assert_eq!(timers.poll(181 * SECOND), None);
    }

    #[test]
    fn persistent_keepalive_only_when_idle() {
        let mut timers = PeerTimers::new(Some(25));
        timers.handshake_completed(0);
        assert_eq!(timers.poll(24 * SECOND), None);
        assert_eq!(timers.poll(25 * SECOND), Some(TimerAction::SendKeepalive));
        assert_eq!(timers.poll(49 * SECOND), None);
        assert_eq!(timers.poll(50 * SECOND), Some(TimerAction::SendKeepalive));

        assert_eq!(timers.poll(75 * SECOND), Some(TimerAction::SendKeepalive));
        assert_eq!(timers.poll(99 * SECOND), None);
        assert_eq!(timers.poll(100 * SECOND), Some(TimerAction::SendKeepalive));
    }
}
