//! WireGuard cookie reply encryption, endpoint MACs, and short-lived cookie cache.
//!
//! The transport provides a canonical encoding of the remote source endpoint;
//! the protocol core deliberately does not assume a particular socket API.

use blake2::{digest::consts::U16, digest::Mac, Blake2sMac};
use chacha20poly1305::{aead::AeadInPlace, KeyInit, Tag, XChaCha20Poly1305, XNonce};
use core::net::SocketAddr;
use zeroize::Zeroize;

use crate::{crypto::blake2s, Error, RandomSource, Result};

use super::message::{CookieReply, HandshakeInitiation, HandshakeResponse};

const COOKIE_LABEL: &[u8; 8] = b"cookie--";

pub const COOKIE_LIFETIME_MICROS: u64 = 120_000_000;

/// Cached endpoint cookie. It is valid for two minutes from receipt.
#[derive(Clone)]
pub struct CookieCache {
    cookie: [u8; 16],
    received_at_micros: u64,
}

impl CookieCache {
    pub fn from_reply(
        reply: &CookieReply,
        expected_receiver: u32,
        recipient_public_key: &[u8; 32],
        mac1: &[u8; 16],
        now_micros: u64,
    ) -> Result<Self> {
        if reply.receiver != expected_receiver || expected_receiver == 0 {
            return Err(Error::InvalidHandshake);
        }
        let mut key_input = [0u8; 40];
        key_input[..8].copy_from_slice(COOKIE_LABEL);
        key_input[8..].copy_from_slice(recipient_public_key);
        let key = blake2s(&key_input);
        key_input.zeroize();

        let cipher = XChaCha20Poly1305::new((&key).into());
        let mut plaintext = reply.encrypted_cookie[..16].to_vec();
        let tag = Tag::from_slice(&reply.encrypted_cookie[16..]);
        cipher
            .decrypt_in_place_detached(XNonce::from_slice(&reply.nonce), mac1, &mut plaintext, tag)
            .map_err(|_| Error::AuthenticationFailed)?;
        let cookie = plaintext
            .as_slice()
            .try_into()
            .map_err(|_| Error::AuthenticationFailed)?;
        plaintext.zeroize();
        Ok(Self {
            cookie,
            received_at_micros: now_micros,
        })
    }

    pub fn is_valid_at(&self, now_micros: u64) -> bool {
        now_micros.saturating_sub(self.received_at_micros) < COOKIE_LIFETIME_MICROS
    }

    pub fn apply_mac2(&self, message_prefix: &[u8], now_micros: u64) -> Option<[u8; 16]> {
        self.is_valid_at(now_micros)
            .then(|| keyed_mac16(&self.cookie, message_prefix))
    }

    pub fn apply_to_initiation(
        &self,
        initiation: &mut HandshakeInitiation,
        now_micros: u64,
    ) -> bool {
        let mac2 = initiation_mac2(&self.cookie, initiation);
        if !self.is_valid_at(now_micros) {
            return false;
        }
        initiation.mac2 = mac2;
        true
    }

    pub fn apply_to_response(&self, response: &mut HandshakeResponse, now_micros: u64) -> bool {
        let mac2 = response_mac2(&self.cookie, response);
        if !self.is_valid_at(now_micros) {
            return false;
        }
        response.mac2 = mac2;
        true
    }
}

impl Drop for CookieCache {
    fn drop(&mut self) {
        self.cookie.zeroize();
    }
}

/// Rotating server cookie secret used to challenge unauthenticated endpoints.
pub struct CookieJar {
    secret: [u8; 32],
    created_at_micros: u64,
}

impl CookieJar {
    pub fn new(now_micros: u64, rng: &mut impl RandomSource) -> Result<Self> {
        let mut secret = [0u8; 32];
        rng.fill_bytes(&mut secret)?;
        Ok(Self {
            secret,
            created_at_micros: now_micros,
        })
    }

    /// Return a source-bound cookie, rotating the secret when its lifetime ends.
    pub fn cookie_for_source(
        &mut self,
        canonical_source: &[u8],
        now_micros: u64,
        rng: &mut impl RandomSource,
    ) -> Result<[u8; 16]> {
        self.rotate_if_expired(now_micros, rng)?;
        Ok(endpoint_cookie(&self.secret, canonical_source))
    }

    /// Create a cookie reply for an initiation's authenticated MAC1 and source.
    pub fn reply_for_source(
        &mut self,
        receiver_index: u32,
        receiver_public_key: &[u8; 32],
        mac1: &[u8; 16],
        canonical_source: &[u8],
        now_micros: u64,
        rng: &mut impl RandomSource,
    ) -> Result<CookieReply> {
        self.rotate_if_expired(now_micros, rng)?;
        let cookie = endpoint_cookie(&self.secret, canonical_source);
        let mut nonce = [0u8; 24];
        rng.fill_bytes(&mut nonce)?;
        create_cookie_reply(receiver_index, receiver_public_key, mac1, &cookie, nonce)
    }

    fn rotate_if_expired(&mut self, now_micros: u64, rng: &mut impl RandomSource) -> Result<()> {
        if now_micros.saturating_sub(self.created_at_micros) >= COOKIE_LIFETIME_MICROS {
            rng.fill_bytes(&mut self.secret)?;
            self.created_at_micros = now_micros;
        }
        Ok(())
    }
}

impl Drop for CookieJar {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

/// Compute MAC2 for the initiation body preceding its MAC2 field.
pub fn initiation_mac2(cookie: &[u8; 16], initiation: &HandshakeInitiation) -> [u8; 16] {
    let mut prefix = [0u8; 132];
    prefix[..4].copy_from_slice(&1u32.to_le_bytes());
    prefix[4..8].copy_from_slice(&initiation.sender.to_le_bytes());
    prefix[8..40].copy_from_slice(&initiation.ephemeral);
    prefix[40..88].copy_from_slice(&initiation.encrypted_static);
    prefix[88..116].copy_from_slice(&initiation.encrypted_timestamp);
    prefix[116..132].copy_from_slice(&initiation.mac1);
    keyed_mac16(cookie, &prefix)
}

/// Compute MAC2 for the response body preceding its MAC2 field.
pub fn response_mac2(cookie: &[u8; 16], response: &HandshakeResponse) -> [u8; 16] {
    let mut prefix = [0u8; 76];
    prefix[..4].copy_from_slice(&2u32.to_le_bytes());
    prefix[4..8].copy_from_slice(&response.sender.to_le_bytes());
    prefix[8..12].copy_from_slice(&response.receiver.to_le_bytes());
    prefix[12..44].copy_from_slice(&response.ephemeral);
    prefix[44..60].copy_from_slice(&response.encrypted_nothing);
    prefix[60..76].copy_from_slice(&response.mac1);
    keyed_mac16(cookie, &prefix)
}

/// Verify an initiation's MAC2 using the cookie derived for its source endpoint.
pub fn verify_initiation_mac2(cookie: &[u8; 16], initiation: &HandshakeInitiation) -> bool {
    verify_mac2(&initiation_mac2(cookie, initiation), &initiation.mac2)
}

/// Verify a response's MAC2 using the cookie derived for its source endpoint.
pub fn verify_response_mac2(cookie: &[u8; 16], response: &HandshakeResponse) -> bool {
    verify_mac2(&response_mac2(cookie, response), &response.mac2)
}

/// Encode a UDP source exactly as the reference WireGuard transport helpers do:
/// raw IPv4/IPv6 octets followed by the network-byte-order port (no family tag).
pub fn canonical_source_endpoint(source: SocketAddr) -> ([u8; 18], usize) {
    let mut bytes = [0u8; 18];
    let length = match source.ip() {
        core::net::IpAddr::V4(address) => {
            bytes[..4].copy_from_slice(&address.octets());
            bytes[4..6].copy_from_slice(&source.port().to_be_bytes());
            6
        }
        core::net::IpAddr::V6(address) => {
            bytes[..16].copy_from_slice(&address.octets());
            bytes[16..18].copy_from_slice(&source.port().to_be_bytes());
            18
        }
    };
    (bytes, length)
}

/// Derive the endpoint cookie as keyed BLAKE2s-128 over canonical source bytes.
pub fn endpoint_cookie(secret: &[u8; 32], canonical_source: &[u8]) -> [u8; 16] {
    keyed_mac16(secret, canonical_source)
}

/// Encrypt an endpoint cookie into a WireGuard cookie reply.
pub fn create_cookie_reply(
    recipient_index: u32,
    recipient_public_key: &[u8; 32],
    mac1: &[u8; 16],
    cookie: &[u8; 16],
    nonce: [u8; 24],
) -> Result<CookieReply> {
    let mut key_input = [0u8; 40];
    key_input[..8].copy_from_slice(COOKIE_LABEL);
    key_input[8..].copy_from_slice(recipient_public_key);
    let key = blake2s(&key_input);
    key_input.zeroize();

    let cipher = XChaCha20Poly1305::new((&key).into());
    let mut encrypted = cookie.to_vec();
    let tag = cipher
        .encrypt_in_place_detached(XNonce::from_slice(&nonce), mac1, &mut encrypted)
        .map_err(|_| Error::CryptoFailure)?;
    let mut encrypted_cookie = [0u8; 32];
    encrypted_cookie[..16].copy_from_slice(&encrypted);
    encrypted_cookie[16..].copy_from_slice(&tag);
    encrypted.zeroize();
    Ok(CookieReply {
        receiver: recipient_index,
        nonce,
        encrypted_cookie,
    })
}

/// Check whether a supplied MAC2 matches, without data-dependent early exit.
pub fn verify_mac2(expected: &[u8; 16], supplied: &[u8; 16]) -> bool {
    expected
        .iter()
        .zip(supplied)
        .fold(0u8, |difference, (left, right)| difference | (left ^ right))
        == 0
}

fn keyed_mac16(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut mac =
        <Blake2sMac<U16> as Mac>::new_from_slice(key).expect("BLAKE2s accepts keys up to 32 bytes");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_reply_round_trip_and_rejects_bad_authentication() {
        let recipient_key = [0x42; 32];
        let mac1 = [0x24; 16];
        let cookie = [0x55; 16];
        let reply = create_cookie_reply(7, &recipient_key, &mac1, &cookie, [0x81; 24]).unwrap();
        let cache = CookieCache::from_reply(&reply, 7, &recipient_key, &mac1, 100).unwrap();
        assert_eq!(
            cache.apply_mac2(b"prefix", 101),
            Some(keyed_mac16(&cookie, b"prefix"))
        );
        assert_eq!(
            cache.apply_mac2(b"prefix", 100 + COOKIE_LIFETIME_MICROS),
            None
        );
        assert!(verify_mac2(
            &keyed_mac16(&cookie, b"data"),
            &keyed_mac16(&cookie, b"data")
        ));
        assert!(!verify_mac2(
            &keyed_mac16(&cookie, b"data"),
            &keyed_mac16(&cookie, b"other")
        ));

        assert_eq!(
            CookieCache::from_reply(&reply, 8, &recipient_key, &mac1, 100).err(),
            Some(Error::InvalidHandshake)
        );
        let mut corrupt = reply;
        corrupt.encrypted_cookie[0] ^= 1;
        assert_eq!(
            CookieCache::from_reply(&corrupt, 7, &recipient_key, &mac1, 100).err(),
            Some(Error::AuthenticationFailed)
        );
    }

    struct TestRng(u8);

    impl RandomSource for TestRng {
        fn fill_bytes(&mut self, output: &mut [u8]) -> Result<()> {
            for byte in output {
                *byte = self.0;
                self.0 = self.0.wrapping_add(1);
            }
            Ok(())
        }
    }

    #[test]
    fn rotating_cookie_jar_issues_a_decryptable_source_cookie_reply() {
        let mut rng = TestRng(1);
        let mut jar = CookieJar::new(0, &mut rng).unwrap();
        let public_key = [0x42; 32];
        let mac1 = [0x24; 16];
        let source = b"ipv4:192.0.2.1:51820";
        let reply = jar
            .reply_for_source(17, &public_key, &mac1, source, 1, &mut rng)
            .unwrap();
        let cache = CookieCache::from_reply(&reply, 17, &public_key, &mac1, 2).unwrap();
        let expected_cookie = jar.cookie_for_source(source, 3, &mut rng).unwrap();
        assert_eq!(
            cache.apply_mac2(b"handshake prefix", 3),
            Some(keyed_mac16(&expected_cookie, b"handshake prefix"))
        );

        let before_rotation = jar.cookie_for_source(source, 4, &mut rng).unwrap();
        let after_rotation = jar
            .cookie_for_source(source, COOKIE_LIFETIME_MICROS, &mut rng)
            .unwrap();
        assert_ne!(before_rotation, after_rotation);
    }

    #[test]
    fn source_endpoint_matches_reference_raw_ip_then_network_port_encoding() {
        let (v4, v4_len) = canonical_source_endpoint("192.0.2.1:51820".parse().unwrap());
        assert_eq!(v4_len, 6);
        assert_eq!(&v4[..v4_len], &[192, 0, 2, 1, 0xca, 0x6c]);

        let (v6, v6_len) = canonical_source_endpoint("[2001:db8::1]:51820".parse().unwrap());
        assert_eq!(v6_len, 18);
        assert_eq!(
            &v6[..16],
            &"2001:db8::1"
                .parse::<core::net::Ipv6Addr>()
                .unwrap()
                .octets()
        );
        assert_eq!(&v6[16..18], &[0xca, 0x6c]);
    }

    #[test]
    fn endpoint_cookies_are_source_specific() {
        let secret = [0xa3; 32];
        assert_ne!(
            endpoint_cookie(&secret, b"192.0.2.1:51820"),
            endpoint_cookie(&secret, b"192.0.2.2:51820")
        );
    }
}
