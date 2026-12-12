//! Cryptographic operations used by WireGuard. These helpers implement the exact
//! primitives and constructions required by WireGuard's Noise_IKpsk2 protocol.

use alloc::vec::Vec;
use blake2::{Blake2s256, Digest};
use chacha20poly1305::{aead::AeadInPlace, ChaCha20Poly1305, KeyInit, Nonce, Tag};

use x25519_dalek::{PublicKey as CurvePublicKey, StaticSecret};
use zeroize::Zeroize;

use crate::{Error, Result};

/// Supplies cryptographically secure random bytes to the protocol core.
///
/// Implementations must be backed by a cryptographically secure source such as
/// the ESP-IDF hardware RNG. Insecure RNGs invalidate WireGuard security.
pub trait RandomSource {
    fn fill_bytes(&mut self, output: &mut [u8]) -> Result<()>;
}

/// BLAKE2s-256 hash used by WireGuard.
pub fn blake2s(data: &[u8]) -> [u8; 32] {
    Blake2s256::digest(data).into()
}

/// HMAC-BLAKE2s-256 as used by the WireGuard KDF.
pub fn hmac_blake2s(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut normalized_key = [0u8; 64];
    if key.len() > normalized_key.len() {
        normalized_key[..32].copy_from_slice(&blake2s(key));
    } else {
        normalized_key[..key.len()].copy_from_slice(key);
    }

    let mut inner_pad = normalized_key;
    let mut outer_pad = normalized_key;
    for byte in &mut inner_pad {
        *byte ^= 0x36;
    }
    for byte in &mut outer_pad {
        *byte ^= 0x5c;
    }

    let mut inner = Blake2s256::new();
    inner.update(inner_pad);
    inner.update(data);
    let mut inner_hash: [u8; 32] = inner.finalize().into();

    let mut outer = Blake2s256::new();
    outer.update(outer_pad);
    outer.update(inner_hash);
    let output = outer.finalize().into();

    normalized_key.zeroize();
    inner_pad.zeroize();
    outer_pad.zeroize();
    inner_hash.zeroize();
    output
}

/// WireGuard KDF1.
pub fn kdf1(chaining_key: &mut [u8; 32], input: &[u8]) {
    let mut tau0 = hmac_blake2s(chaining_key, input);
    let mut output = [1];
    *chaining_key = hmac_blake2s(&tau0, &output);
    tau0.zeroize();
    output.zeroize();
}

/// WireGuard KDF2. Returns the two 32-byte outputs.
pub fn kdf2(chaining_key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut tau0 = hmac_blake2s(chaining_key, input);
    let mut first_input = [1];
    let first = hmac_blake2s(&tau0, &first_input);
    let mut second_input = [0; 33];
    second_input[..32].copy_from_slice(&first);
    second_input[32] = 2;
    let second = hmac_blake2s(&tau0, &second_input);
    tau0.zeroize();
    first_input.zeroize();
    second_input.zeroize();
    (first, second)
}

/// WireGuard KDF3. Returns the three 32-byte outputs.
pub fn kdf3(chaining_key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let mut tau0 = hmac_blake2s(chaining_key, input);
    let mut first_input = [1];
    let first = hmac_blake2s(&tau0, &first_input);
    let mut next_input = [0; 33];
    next_input[..32].copy_from_slice(&first);
    next_input[32] = 2;
    let second = hmac_blake2s(&tau0, &next_input);
    next_input[..32].copy_from_slice(&second);
    next_input[32] = 3;
    let third = hmac_blake2s(&tau0, &next_input);
    tau0.zeroize();
    first_input.zeroize();
    next_input.zeroize();
    (first, second, third)
}

/// Mixes bytes into a Noise transcript hash.
pub fn mix_hash(hash: &mut [u8; 32], data: &[u8]) {
    let mut hasher = Blake2s256::new();
    hasher.update(hash.as_slice());
    hasher.update(data);
    *hash = hasher.finalize().into();
}

/// X25519 Diffie-Hellman, rejecting non-contributory (all-zero) results.
pub fn x25519(secret: &[u8; 32], public: &[u8; 32]) -> Result<[u8; 32]> {
    let secret = StaticSecret::from(*secret);
    let public = CurvePublicKey::from(*public);
    let shared = secret.diffie_hellman(&public);
    if !shared.was_contributory() {
        return Err(Error::InvalidKey);
    }
    Ok(shared.to_bytes())
}

/// Derives the X25519 public key corresponding to the supplied private key.
pub fn x25519_public(secret: &[u8; 32]) -> [u8; 32] {
    CurvePublicKey::from(&StaticSecret::from(*secret)).to_bytes()
}

/// Encrypts a message using WireGuard's ChaCha20-Poly1305 nonce construction.
pub fn aead_encrypt(
    key: &[u8; 32],
    counter: u64,
    associated_data: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce = nonce(counter);
    let mut ciphertext = Vec::with_capacity(plaintext.len() + 16);
    ciphertext.extend_from_slice(plaintext);
    let tag = cipher
        .encrypt_in_place_detached(&nonce, associated_data, &mut ciphertext)
        .map_err(|_| Error::CryptoFailure)?;
    ciphertext.extend_from_slice(&tag);
    Ok(ciphertext)
}

/// Authenticates and decrypts a WireGuard ChaCha20-Poly1305 message.
pub fn aead_decrypt(
    key: &[u8; 32],
    counter: u64,
    associated_data: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Vec<u8>> {
    if ciphertext_and_tag.len() < 16 {
        return Err(Error::AuthenticationFailed);
    }
    let split = ciphertext_and_tag.len() - 16;
    let (ciphertext, tag) = ciphertext_and_tag.split_at(split);
    let tag = Tag::from_slice(tag);
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce = nonce(counter);
    let mut plaintext = ciphertext.to_vec();
    cipher
        .decrypt_in_place_detached(&nonce, associated_data, &mut plaintext, tag)
        .map_err(|_| Error::AuthenticationFailed)?;
    Ok(plaintext)
}

fn nonce(counter: u64) -> Nonce {
    let mut bytes = [0u8; 12];
    bytes[4..].copy_from_slice(&counter.to_le_bytes());
    *Nonce::from_slice(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex<const N: usize>(input: &str) -> [u8; N] {
        let mut output = [0; N];
        for (index, byte) in output.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&input[index * 2..index * 2 + 2], 16).unwrap();
        }
        output
    }

    #[test]
    fn hmac_blake2s_known_vector() {
        assert_eq!(
            hmac_blake2s(b"key", b"data"),
            decode_hex("84f646acda0776ee848b7f9dc5771c7d8cf023999c0c3dd84dc78636a146e805")
        );
    }

    #[test]
    fn blake2s_known_vector_empty() {
        assert_eq!(
            blake2s(b""),
            decode_hex("69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9")
        );
    }

    #[test]
    fn x25519_rfc7748_public_key_vector() {
        let secret = decode_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        assert_eq!(
            x25519_public(&secret),
            decode_hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        );
    }

    #[test]
    fn aead_round_trip_and_rejects_bad_tag() {
        let key = [0x31; 32];
        let ciphertext = aead_encrypt(&key, 7, b"header", b"inner IP packet").unwrap();
        assert_eq!(
            aead_decrypt(&key, 7, b"header", &ciphertext).unwrap(),
            b"inner IP packet"
        );
        let mut corrupt = ciphertext;
        *corrupt.last_mut().unwrap() ^= 1;
        assert_eq!(
            aead_decrypt(&key, 7, b"header", &corrupt),
            Err(Error::AuthenticationFailed)
        );
    }

    #[test]
    fn kdf_outputs_are_chained_and_distinct() {
        let key = [0x5a; 32];
        let (one, two) = kdf2(&key, b"input");
        let (one3, two3, three3) = kdf3(&key, b"input");
        assert_eq!(one, one3);
        assert_eq!(two, two3);
        assert_ne!(two, three3);
        assert_ne!(one, two);
    }
}
