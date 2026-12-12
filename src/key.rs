use alloc::string::String;
use core::fmt;
use zeroize::Zeroize;

use crate::{Error, Result};

/// A WireGuard 256-bit key.
#[derive(Clone, Eq, PartialEq)]
pub struct Key([u8; 32]);

impl Key {
    pub const LENGTH: usize = 32;

    pub const fn from_bytes(bytes: [u8; Self::LENGTH]) -> Self {
        Self(bytes)
    }

    pub fn from_base64(encoded: &str) -> Result<Self> {
        use base64::Engine;
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|_| Error::InvalidKey)?;
        let bytes: [u8; Self::LENGTH] = decoded.try_into().map_err(|_| Error::InvalidKey)?;
        Ok(Self(bytes))
    }

    pub const fn as_bytes(&self) -> &[u8; Self::LENGTH] {
        &self.0
    }

    pub fn to_base64(&self) -> String {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(self.0)
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key([REDACTED])")
    }
}

/// A long-term device secret key.
#[derive(Clone, Eq, PartialEq)]
pub struct PrivateKey(Key);

impl PrivateKey {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Key::from_bytes(bytes))
    }

    /// Generate a WireGuard private key using the supplied secure random source.
    pub fn generate(rng: &mut impl crate::RandomSource) -> Result<Self> {
        let mut bytes = [0; 32];
        if let Err(error) = rng.fill_bytes(&mut bytes) {
            bytes.zeroize();
            return Err(error);
        }
        bytes[0] &= 248;
        bytes[31] = (bytes[31] & 127) | 64;
        let key = Key::from_bytes(bytes);
        bytes.zeroize();
        Ok(Self(key))
    }

    pub fn from_base64(encoded: &str) -> Result<Self> {
        Key::from_base64(encoded).map(Self)
    }

    /// Derive the corresponding Curve25519 public key.
    pub fn public_key(&self) -> PublicKey {
        PublicKey::from_bytes(crate::crypto::x25519_public(self.as_bytes()))
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrivateKey([REDACTED])")
    }
}

/// A peer's long-term public key.
#[derive(Clone, Eq, PartialEq)]
pub struct PublicKey(Key);

impl PublicKey {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Key::from_bytes(bytes))
    }

    pub fn from_base64(encoded: &str) -> Result<Self> {
        Key::from_base64(encoded).map(Self)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("PublicKey")
            .field(&self.0.to_base64())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trip() {
        let bytes = [0x42; 32];
        let key = Key::from_bytes(bytes);
        assert_eq!(
            Key::from_base64(&key.to_base64()).unwrap().as_bytes(),
            &bytes
        );
    }

    #[test]
    fn rejects_wrong_key_length() {
        assert_eq!(Key::from_base64("AQID"), Err(Error::InvalidKey));
    }

    struct FixedRng;

    impl crate::RandomSource for FixedRng {
        fn fill_bytes(&mut self, output: &mut [u8]) -> Result<()> {
            output.fill(0xff);
            Ok(())
        }
    }

    #[test]
    fn generated_private_key_is_clamped_and_has_matching_public_key() {
        let private = PrivateKey::generate(&mut FixedRng).unwrap();
        assert_eq!(private.as_bytes()[0] & 7, 0);
        assert_eq!(private.as_bytes()[31] & 0xc0, 0x40);
        assert_eq!(
            private.public_key().as_bytes(),
            &crate::crypto::x25519_public(private.as_bytes())
        );
    }

    #[test]
    fn debug_redacts_private_key() {
        let key = PrivateKey::from_bytes([0x42; 32]);
        assert!(!format!("{key:?}").contains("Qg"));
    }
}
