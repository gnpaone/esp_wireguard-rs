//! Small ESP-IDF-specific adapters. Unsafe FFI calls are isolated in this module.

use crate::{RandomSource, Result};

pub mod netif;
pub mod pump;
pub mod service;
pub mod udp;

/// ESP-IDF's hardware-backed random source.
///
/// Ensure ESP-IDF's entropy source is available before generating long-term or
/// ephemeral WireGuard keys. In particular, follow ESP-IDF's documented RNG
/// requirements when using early boot or custom entropy configurations.
pub struct EspIdfRandom;

impl RandomSource for EspIdfRandom {
    fn fill_bytes(&mut self, output: &mut [u8]) -> Result<()> {
        if output.is_empty() {
            return Ok(());
        }
        // SAFETY: ESP-IDF fills exactly `len` bytes at the valid mutable buffer.
        unsafe {
            esp_idf_sys::esp_fill_random(output.as_mut_ptr().cast(), output.len());
        }
        Ok(())
    }
}

/// Monotonic clock backed by ESP-IDF's high-resolution timer.
#[derive(Clone, Copy, Debug, Default)]
pub struct EspIdfClock;

impl crate::MonotonicClock for EspIdfClock {
    fn now_micros(&self) -> u64 {
        // SAFETY: `esp_timer_get_time` has no preconditions and returns uptime in microseconds.
        let micros = unsafe { esp_idf_sys::esp_timer_get_time() };
        u64::try_from(micros).unwrap_or(0)
    }
}
