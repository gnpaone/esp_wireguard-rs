#![cfg_attr(not(feature = "std"), no_std)]
#![deny(unsafe_code)]

extern crate alloc;

mod config;
pub mod crypto;
pub mod device;
mod error;
#[cfg(feature = "esp-idf")]
#[allow(unsafe_code)]
pub mod esp_idf;
mod key;
pub mod peer;
pub mod protocol;
#[cfg(feature = "std")]
pub mod transport_queue;

pub use config::{PeerConfig, WireGuardConfig, WireGuardConfigBuilder};
pub use crypto::RandomSource;
pub use device::WireGuardDevice;
pub use error::{Error, Result};
pub use key::{Key, PrivateKey, PublicKey};

/// Provides monotonic time for handshake and session deadlines.
pub trait MonotonicClock {
    fn now_micros(&self) -> u64;
}
