use core::fmt;

/// Errors produced while validating configuration or processing WireGuard state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidKey,
    CryptoFailure,
    AuthenticationFailed,
    InvalidHandshake,
    ReplayRejected,
    RateLimited,
    SessionNotReady,
    CounterExhausted,
    RandomnessUnavailable,
    InvalidEndpoint,
    NoRoute,
    MissingPrivateKey,
    MissingPeer,
    InvalidConfiguration(&'static str),
    MalformedPacket,
}

/// Result type used by this crate.
pub type Result<T> = core::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKey => f.write_str("invalid WireGuard key"),
            Self::CryptoFailure => f.write_str("WireGuard cryptographic operation failed"),
            Self::AuthenticationFailed => f.write_str("WireGuard authentication failed"),
            Self::InvalidHandshake => f.write_str("invalid WireGuard handshake state or message"),
            Self::ReplayRejected => f.write_str("replayed or stale WireGuard transport packet"),
            Self::RateLimited => f.write_str("WireGuard handshake rate limited"),
            Self::SessionNotReady => f.write_str("WireGuard session is not confirmed yet"),
            Self::CounterExhausted => f.write_str("WireGuard transport counter exhausted"),
            Self::RandomnessUnavailable => f.write_str("secure random source unavailable"),
            Self::InvalidEndpoint => f.write_str("invalid peer endpoint"),
            Self::NoRoute => f.write_str("no peer is configured for this destination"),
            Self::MissingPrivateKey => f.write_str("device private key is required"),
            Self::MissingPeer => f.write_str("at least one peer is required"),
            Self::InvalidConfiguration(message) => f.write_str(message),
            Self::MalformedPacket => f.write_str("malformed WireGuard packet"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for Error {}
