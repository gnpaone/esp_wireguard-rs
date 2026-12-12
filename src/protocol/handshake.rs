//! Initiator-side Noise_IKpsk2 handshake operations.

use blake2::{digest::consts::U16, digest::Mac, Blake2sMac};
use zeroize::Zeroize;

use crate::{
    crypto::{
        aead_decrypt, aead_encrypt, blake2s, kdf1, kdf2, kdf3, mix_hash, x25519, x25519_public,
        RandomSource,
    },
    Error, Key, PrivateKey, PublicKey, Result,
};

use super::{
    cookie::{initiation_mac2, CookieCache},
    message::{
        HandshakeInitiation, HandshakeResponse, Message, HANDSHAKE_INITIATION_LEN,
        HANDSHAKE_RESPONSE_LEN,
    },
};

const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const LABEL_MAC1: &[u8; 8] = b"mac1----";
const HANDSHAKE_RATE_LIMIT_MS: u64 = 5_000;

/// Output transport keys established by a completed initiator handshake.
pub struct SessionKeys {
    pub(crate) sending: [u8; 32],
    pub(crate) receiving: [u8; 32],
    pub(crate) send_enabled: bool,
    pub local_index: u32,
    pub remote_index: u32,
}

impl SessionKeys {
    pub const fn sending_key(&self) -> &[u8; 32] {
        &self.sending
    }

    pub const fn receiving_key(&self) -> &[u8; 32] {
        &self.receiving
    }
}

impl Drop for SessionKeys {
    fn drop(&mut self) {
        self.sending.zeroize();
        self.receiving.zeroize();
    }
}

/// Settings for applying a cached cookie while creating a handshake initiation.
pub struct CookieUse<'a> {
    pub cache: Option<&'a CookieCache>,
    pub now_micros: u64,
}

/// Create an initiation and apply a fresh cached endpoint cookie when available.
pub fn create_initiation_with_cookie(
    static_private: &PrivateKey,
    peer_public: &PublicKey,
    preshared_key: Option<&Key>,
    sender_index: u32,
    timestamp: &[u8; 12],
    cookie_use: CookieUse<'_>,
    rng: &mut impl RandomSource,
) -> Result<(HandshakeInitiation, InitiatorHandshake)> {
    let (mut initiation, state) = create_initiation(
        static_private,
        peer_public,
        preshared_key,
        sender_index,
        timestamp,
        rng,
    )?;
    if let Some(cookie) = cookie_use.cache {
        cookie.apply_to_initiation(&mut initiation, cookie_use.now_micros);
    }
    Ok((initiation, state))
}

/// Pending initiator state. It is consumed when a response is accepted.
pub struct InitiatorHandshake {
    static_private: PrivateKey,
    preshared_key: Option<Key>,
    ephemeral_private: PrivateKey,
    chaining_key: [u8; 32],
    hash: [u8; 32],
    local_index: u32,
}

impl Drop for InitiatorHandshake {
    fn drop(&mut self) {
        self.chaining_key.zeroize();
        self.hash.zeroize();
    }
}

/// Construct a WireGuard handshake initiation and retain state for its response.
/// `timestamp` must be a fresh, monotonically increasing TAI64N timestamp in
/// network byte order. `sender_index` must be unique among active local sessions.
pub fn create_initiation(
    static_private: &PrivateKey,
    peer_public: &PublicKey,
    preshared_key: Option<&Key>,
    sender_index: u32,
    timestamp: &[u8; 12],
    rng: &mut impl RandomSource,
) -> Result<(HandshakeInitiation, InitiatorHandshake)> {
    if sender_index == 0 || sender_index == u32::MAX {
        return Err(Error::InvalidHandshake);
    }

    let ephemeral_private = PrivateKey::generate(rng)?;
    let ephemeral_public = x25519_public(ephemeral_private.as_bytes());
    let mut chaining_key = blake2s(CONSTRUCTION);
    let mut hash = initial_hash(&chaining_key);
    mix_hash(&mut hash, peer_public.as_bytes());
    kdf1(&mut chaining_key, &ephemeral_public);
    mix_hash(&mut hash, &ephemeral_public);

    let dh_es = x25519(ephemeral_private.as_bytes(), peer_public.as_bytes())?;
    let (next_ck, key) = kdf2(&chaining_key, &dh_es);
    chaining_key = next_ck;
    let encrypted_static = aead_encrypt(&key, 0, &hash, static_private.public_key().as_bytes())?;
    if encrypted_static.len() != 48 {
        return Err(Error::CryptoFailure);
    }
    mix_hash(&mut hash, &encrypted_static);

    let dh_ss = x25519(static_private.as_bytes(), peer_public.as_bytes())?;
    let (next_ck, key) = kdf2(&chaining_key, &dh_ss);
    chaining_key = next_ck;
    let encrypted_timestamp = aead_encrypt(&key, 0, &hash, timestamp)?;
    if encrypted_timestamp.len() != 28 {
        return Err(Error::CryptoFailure);
    }
    mix_hash(&mut hash, &encrypted_timestamp);

    let mut message = HandshakeInitiation {
        sender: sender_index,
        ephemeral: ephemeral_public,
        encrypted_static: encrypted_static
            .try_into()
            .map_err(|_| Error::CryptoFailure)?,
        encrypted_timestamp: encrypted_timestamp
            .try_into()
            .map_err(|_| Error::CryptoFailure)?,
        mac1: [0; 16],
        mac2: [0; 16],
    };

    let mut bytes = [0; HANDSHAKE_INITIATION_LEN];
    Message::HandshakeInitiation(message).encode(&mut bytes)?;
    message.mac1 = mac1(peer_public.as_bytes(), &bytes[..116]);

    Ok((
        message,
        InitiatorHandshake {
            static_private: static_private.clone(),
            preshared_key: preshared_key.cloned(),
            ephemeral_private,
            chaining_key,
            hash,
            local_index: sender_index,
        },
    ))
}

impl InitiatorHandshake {
    /// Authenticate and process a peer response, deriving directional data keys.
    pub fn process_response(&self, response: &HandshakeResponse) -> Result<SessionKeys> {
        if response.receiver != self.local_index {
            return Err(Error::InvalidHandshake);
        }

        let mut response_bytes = [0; HANDSHAKE_RESPONSE_LEN];
        Message::HandshakeResponse(*response).encode(&mut response_bytes)?;
        let local_public = self.static_private.public_key();
        let expected_mac = mac1(local_public.as_bytes(), &response_bytes[..60]);
        if !constant_time_eq(&expected_mac, &response.mac1) {
            return Err(Error::AuthenticationFailed);
        }

        let mut chaining_key = self.chaining_key;
        let mut hash = self.hash;
        kdf1(&mut chaining_key, &response.ephemeral);
        mix_hash(&mut hash, &response.ephemeral);

        let dh_ee = x25519(self.ephemeral_private.as_bytes(), &response.ephemeral)?;
        kdf1(&mut chaining_key, &dh_ee);
        let dh_se = x25519(self.static_private.as_bytes(), &response.ephemeral)?;
        kdf1(&mut chaining_key, &dh_se);

        let psk = self
            .preshared_key
            .as_ref()
            .map_or([0; 32], |key| *key.as_bytes());
        let (next_ck, tau, key) = kdf3(&chaining_key, &psk);
        chaining_key = next_ck;
        mix_hash(&mut hash, &tau);
        let plaintext = aead_decrypt(&key, 0, &hash, &response.encrypted_nothing)?;
        if !plaintext.is_empty() {
            return Err(Error::InvalidHandshake);
        }

        let (sending, receiving) = kdf2(&chaining_key, &[]);
        chaining_key.zeroize();
        hash.zeroize();
        Ok(SessionKeys {
            sending,
            receiving,
            send_enabled: true,
            local_index: self.local_index,
            remote_index: response.sender,
        })
    }
}

/// Pending responder state after an authenticated initiation.
/// Per-peer persistent anti-replay and handshake rate-limit state. Persist
/// `latest_timestamp` across reboot if the caller needs replay protection to
/// survive device restarts.
#[derive(Clone, Debug)]
pub struct PeerReplayState {
    latest_timestamp: [u8; 12],
    last_initiation_ms: Option<u64>,
}

impl PeerReplayState {
    pub const fn new() -> Self {
        Self {
            latest_timestamp: [0; 12],
            last_initiation_ms: None,
        }
    }

    pub const fn with_latest_timestamp(latest_timestamp: [u8; 12]) -> Self {
        Self {
            latest_timestamp,
            last_initiation_ms: None,
        }
    }

    pub const fn latest_timestamp(&self) -> &[u8; 12] {
        &self.latest_timestamp
    }

    fn accept(&mut self, timestamp: [u8; 12], now_ms: u64) -> Result<()> {
        if timestamp <= self.latest_timestamp {
            return Err(Error::ReplayRejected);
        }
        if self
            .last_initiation_ms
            .is_some_and(|last| now_ms.saturating_sub(last) < HANDSHAKE_RATE_LIMIT_MS)
        {
            return Err(Error::RateLimited);
        }
        self.latest_timestamp = timestamp;
        self.last_initiation_ms = Some(now_ms);
        Ok(())
    }
}

impl Default for PeerReplayState {
    fn default() -> Self {
        Self::new()
    }
}

pub struct ResponderHandshake {
    preshared_key: Option<Key>,
    peer_public: PublicKey,
    remote_ephemeral: [u8; 32],
    chaining_key: [u8; 32],
    hash: [u8; 32],
    local_index: u32,
    remote_index: u32,
}

impl Drop for ResponderHandshake {
    fn drop(&mut self) {
        self.remote_ephemeral.zeroize();
        self.chaining_key.zeroize();
        self.hash.zeroize();
    }
}

/// Authenticate and process an initiation for a configured peer. The returned
/// timestamp must be checked against that peer's persisted replay timestamp.
pub fn process_initiation(
    static_private: &PrivateKey,
    peer_public: &PublicKey,
    preshared_key: Option<&Key>,
    local_index: u32,
    initiation: &HandshakeInitiation,
    replay_state: &mut PeerReplayState,
    now_ms: u64,
) -> Result<(ResponderHandshake, [u8; 12])> {
    process_initiation_with_cookie_policy(
        static_private,
        peer_public,
        preshared_key,
        initiation,
        replay_state,
        InitiationContext {
            local_index,
            now_ms,
            cookie_policy: InitiationCookiePolicy {
                endpoint_cookie: None,
                require_mac2: false,
            },
        },
    )
}

/// Load policy for an incoming handshake initiation.
#[derive(Clone, Copy)]
pub struct InitiationCookiePolicy<'a> {
    pub endpoint_cookie: Option<&'a [u8; 16]>,
    pub require_mac2: bool,
}

/// Context supplied by the owning peer for processing an incoming initiation.
#[derive(Clone, Copy)]
pub struct InitiationContext<'a> {
    pub local_index: u32,
    pub now_ms: u64,
    pub cookie_policy: InitiationCookiePolicy<'a>,
}

/// Process an initiation with an optional load-triggered MAC2 requirement.
/// `endpoint_cookie` must be derived from the datagram's canonical source endpoint.
/// When `require_mac2` is true, MAC2 is checked after MAC1 and before any DH work.
pub fn process_initiation_with_cookie_policy(
    static_private: &PrivateKey,
    peer_public: &PublicKey,
    preshared_key: Option<&Key>,
    initiation: &HandshakeInitiation,
    replay_state: &mut PeerReplayState,
    context: InitiationContext<'_>,
) -> Result<(ResponderHandshake, [u8; 12])> {
    let local_index = context.local_index;
    let now_ms = context.now_ms;
    let policy = context.cookie_policy;
    if local_index == 0
        || local_index == u32::MAX
        || initiation.sender == 0
        || initiation.sender == u32::MAX
    {
        return Err(Error::InvalidHandshake);
    }

    let mut bytes = [0; HANDSHAKE_INITIATION_LEN];
    Message::HandshakeInitiation(*initiation).encode(&mut bytes)?;
    let local_public = static_private.public_key();
    let expected_mac = mac1(local_public.as_bytes(), &bytes[..116]);
    if !constant_time_eq(&expected_mac, &initiation.mac1) {
        return Err(Error::AuthenticationFailed);
    }
    if policy.require_mac2
        && !policy.endpoint_cookie.is_some_and(|cookie| {
            let expected = initiation_mac2(cookie, initiation);
            constant_time_eq(&expected, &initiation.mac2)
        })
    {
        return Err(Error::RateLimited);
    }

    let mut chaining_key = blake2s(CONSTRUCTION);
    let mut hash = initial_hash(&chaining_key);
    mix_hash(&mut hash, local_public.as_bytes());
    kdf1(&mut chaining_key, &initiation.ephemeral);
    mix_hash(&mut hash, &initiation.ephemeral);

    let dh_es = x25519(static_private.as_bytes(), &initiation.ephemeral)?;
    let (next_ck, key) = kdf2(&chaining_key, &dh_es);
    chaining_key = next_ck;
    let remote_static: [u8; 32] = aead_decrypt(&key, 0, &hash, &initiation.encrypted_static)?
        .try_into()
        .map_err(|_| Error::AuthenticationFailed)?;
    if !constant_time_eq(&remote_static, peer_public.as_bytes()) {
        return Err(Error::AuthenticationFailed);
    }
    mix_hash(&mut hash, &initiation.encrypted_static);

    let dh_ss = x25519(static_private.as_bytes(), peer_public.as_bytes())?;
    let (next_ck, key) = kdf2(&chaining_key, &dh_ss);
    chaining_key = next_ck;
    let timestamp = aead_decrypt(&key, 0, &hash, &initiation.encrypted_timestamp)?;
    let timestamp: [u8; 12] = timestamp.try_into().map_err(|_| Error::InvalidHandshake)?;
    replay_state.accept(timestamp, now_ms)?;
    mix_hash(&mut hash, &initiation.encrypted_timestamp);

    Ok((
        ResponderHandshake {
            preshared_key: preshared_key.cloned(),
            peer_public: peer_public.clone(),
            remote_ephemeral: initiation.ephemeral,
            chaining_key,
            hash,
            local_index,
            remote_index: initiation.sender,
        },
        timestamp,
    ))
}

impl ResponderHandshake {
    /// Create a response and derive the responder's directional transport keys.
    pub fn create_response(
        mut self,
        sender_index: u32,
        rng: &mut impl RandomSource,
    ) -> Result<(HandshakeResponse, SessionKeys)> {
        if sender_index != self.local_index {
            return Err(Error::InvalidHandshake);
        }

        let ephemeral_private = PrivateKey::generate(rng)?;
        let ephemeral_public = x25519_public(ephemeral_private.as_bytes());
        kdf1(&mut self.chaining_key, &ephemeral_public);
        mix_hash(&mut self.hash, &ephemeral_public);

        let dh_ee = x25519(ephemeral_private.as_bytes(), &self.remote_ephemeral)?;
        kdf1(&mut self.chaining_key, &dh_ee);
        let dh_se = x25519(ephemeral_private.as_bytes(), self.peer_public.as_bytes())?;
        kdf1(&mut self.chaining_key, &dh_se);

        let psk = self
            .preshared_key
            .as_ref()
            .map_or([0; 32], |key| *key.as_bytes());
        let (next_ck, tau, key) = kdf3(&self.chaining_key, &psk);
        self.chaining_key = next_ck;
        mix_hash(&mut self.hash, &tau);
        let encrypted_nothing = aead_encrypt(&key, 0, &self.hash, &[])?;
        if encrypted_nothing.len() != 16 {
            return Err(Error::CryptoFailure);
        }
        mix_hash(&mut self.hash, &encrypted_nothing);

        let mut response = HandshakeResponse {
            sender: self.local_index,
            receiver: self.remote_index,
            ephemeral: ephemeral_public,
            encrypted_nothing: encrypted_nothing
                .try_into()
                .map_err(|_| Error::CryptoFailure)?,
            mac1: [0; 16],
            mac2: [0; 16],
        };
        let mut bytes = [0; HANDSHAKE_RESPONSE_LEN];
        Message::HandshakeResponse(response).encode(&mut bytes)?;
        response.mac1 = mac1(self.peer_public.as_bytes(), &bytes[..60]);

        let (receiving, sending) = kdf2(&self.chaining_key, &[]);
        Ok((
            response,
            SessionKeys {
                sending,
                receiving,
                send_enabled: false,
                local_index: self.local_index,
                remote_index: self.remote_index,
            },
        ))
    }
}

fn initial_hash(chaining_key: &[u8; 32]) -> [u8; 32] {
    let mut initial = [0; 32 + IDENTIFIER.len()];
    initial[..32].copy_from_slice(chaining_key);
    initial[32..].copy_from_slice(IDENTIFIER);
    blake2s(&initial)
}

pub(crate) fn verify_initiation_mac1(
    public_key: &[u8; 32],
    initiation: &HandshakeInitiation,
) -> bool {
    let mut bytes = [0; HANDSHAKE_INITIATION_LEN];
    if Message::HandshakeInitiation(*initiation)
        .encode(&mut bytes)
        .is_err()
    {
        return false;
    }
    constant_time_eq(&mac1(public_key, &bytes[..116]), &initiation.mac1)
}

pub(crate) fn verify_response_mac1(public_key: &[u8; 32], response: &HandshakeResponse) -> bool {
    let mut bytes = [0; HANDSHAKE_RESPONSE_LEN];
    if Message::HandshakeResponse(*response)
        .encode(&mut bytes)
        .is_err()
    {
        return false;
    }
    constant_time_eq(&mac1(public_key, &bytes[..60]), &response.mac1)
}

fn mac1(public_key: &[u8; 32], message: &[u8]) -> [u8; 16] {
    let mut input = [0; 8 + 32];
    input[..8].copy_from_slice(LABEL_MAC1);
    input[8..].copy_from_slice(public_key);
    let key = blake2s(&input);
    let mut mac =
        <Blake2sMac<U16> as Mac>::new_from_slice(&key).expect("BLAKE2s accepts a 32-byte key");
    mac.update(message);
    mac.finalize().into_bytes().into()
}

fn constant_time_eq<const N: usize>(left: &[u8; N], right: &[u8; N]) -> bool {
    left.iter()
        .zip(right.iter())
        .fold(0u8, |difference, (a, b)| difference | (a ^ b))
        == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Error;

    struct DeterministicRng(u8);

    impl RandomSource for DeterministicRng {
        fn fill_bytes(&mut self, output: &mut [u8]) -> Result<()> {
            for byte in output {
                self.0 = self.0.wrapping_add(1);
                *byte = self.0;
            }
            Ok(())
        }
    }

    #[test]
    fn creates_initiation_with_valid_mac1_and_expected_wire_size() {
        let local = PrivateKey::from_bytes([1; 32]);
        let peer = PrivateKey::from_bytes([2; 32]).public_key();
        let timestamp = [0x11; 12];
        let (message, _) = create_initiation(
            &local,
            &peer,
            None,
            0x1234_5678,
            &timestamp,
            &mut DeterministicRng(0),
        )
        .unwrap();
        let mut encoded = [0; HANDSHAKE_INITIATION_LEN];
        Message::HandshakeInitiation(message)
            .encode(&mut encoded)
            .unwrap();
        assert_eq!(encoded.len(), 148);
        assert_ne!(message.mac1, [0; 16]);
        assert_eq!(message.mac2, [0; 16]);
    }

    #[test]
    fn load_policy_checks_mac2_before_changing_replay_state() {
        let local_private = PrivateKey::from_bytes([2; 32]);
        let peer_private = PrivateKey::from_bytes([1; 32]);
        let peer_public = peer_private.public_key();
        let (mut initiation, _) = create_initiation(
            &peer_private,
            &local_private.public_key(),
            None,
            11,
            &[1; 12],
            &mut DeterministicRng(0),
        )
        .unwrap();
        let cookie = [0x5a; 16];
        initiation.mac2 = initiation_mac2(&cookie, &initiation);

        let mut replay_state = PeerReplayState::new();
        assert_eq!(
            process_initiation_with_cookie_policy(
                &local_private,
                &peer_public,
                None,
                &initiation,
                &mut replay_state,
                InitiationContext {
                    local_index: 22,
                    now_ms: 10_000,
                    cookie_policy: InitiationCookiePolicy {
                        endpoint_cookie: Some(&[0xa5; 16]),
                        require_mac2: true,
                    },
                },
            )
            .err(),
            Some(Error::RateLimited)
        );
        assert_eq!(replay_state.latest_timestamp(), &[0; 12]);

        process_initiation_with_cookie_policy(
            &local_private,
            &peer_public,
            None,
            &initiation,
            &mut replay_state,
            InitiationContext {
                local_index: 22,
                now_ms: 10_000,
                cookie_policy: InitiationCookiePolicy {
                    endpoint_cookie: Some(&cookie),
                    require_mac2: true,
                },
            },
        )
        .unwrap();
        assert_eq!(replay_state.latest_timestamp(), &[1; 12]);
    }

    #[test]
    fn initiator_and_responder_derive_matching_directional_keys() {
        let initiator_private = PrivateKey::from_bytes([1; 32]);
        let responder_private = PrivateKey::from_bytes([2; 32]);
        let initiator_public = initiator_private.public_key();
        let responder_public = responder_private.public_key();
        let psk = Key::from_bytes([3; 32]);
        let timestamp = [0x11; 12];

        let (initiation, initiator_state) = create_initiation(
            &initiator_private,
            &responder_public,
            Some(&psk),
            11,
            &timestamp,
            &mut DeterministicRng(0),
        )
        .unwrap();
        let mut replay_state = PeerReplayState::new();
        let (responder_state, received_timestamp) = process_initiation(
            &responder_private,
            &initiator_public,
            Some(&psk),
            22,
            &initiation,
            &mut replay_state,
            10_000,
        )
        .unwrap();
        assert_eq!(received_timestamp, timestamp);
        assert_eq!(replay_state.latest_timestamp(), &timestamp);

        let (response, responder_keys) = responder_state
            .create_response(22, &mut DeterministicRng(32))
            .unwrap();
        assert!(verify_response_mac1(initiator_public.as_bytes(), &response));
        let mut tampered_response = response;
        tampered_response.mac1[0] ^= 1;
        assert!(!verify_response_mac1(
            initiator_public.as_bytes(),
            &tampered_response
        ));
        let initiator_keys = initiator_state.process_response(&response).unwrap();
        assert_eq!(initiator_keys.sending_key(), responder_keys.receiving_key());
        assert_eq!(initiator_keys.receiving_key(), responder_keys.sending_key());
        assert_eq!(initiator_keys.remote_index, 22);
        assert_eq!(responder_keys.remote_index, 11);
    }

    #[test]
    fn responder_timestamp_state_rejects_replays_and_rate_limits() {
        let mut replay = PeerReplayState::new();
        let timestamp = [1; 12];
        replay.accept(timestamp, 10_000).unwrap();
        assert_eq!(replay.accept(timestamp, 20_000), Err(Error::ReplayRejected));
        let mut newer = timestamp;
        newer[11] = 2;
        assert_eq!(replay.accept(newer, 12_000), Err(Error::RateLimited));
        replay.accept(newer, 15_000).unwrap();
        assert_eq!(replay.latest_timestamp(), &newer);
    }

    #[test]
    fn rejects_invalid_sender_indices_and_response_receivers() {
        let local = PrivateKey::from_bytes([1; 32]);
        let peer = PrivateKey::from_bytes([2; 32]).public_key();
        assert_eq!(
            create_initiation(&local, &peer, None, 0, &[0; 12], &mut DeterministicRng(0)).err(),
            Some(Error::InvalidHandshake)
        );
    }
}
