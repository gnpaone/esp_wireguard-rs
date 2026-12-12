//! Transport-independent orchestration for one configured WireGuard peer.
//!
//! The runtime owns protocol state and its last authenticated numeric endpoint,
//! but not sockets, clocks, or IP interfaces. The caller supplies time and
//! timestamps and sends returned UDP payloads through its selected transport.

use alloc::vec::Vec;
use core::net::{IpAddr, SocketAddr};

use crate::{
    config::PeerConfig,
    crypto::RandomSource,
    protocol::{
        cookie::CookieCache,
        handshake::{
            create_initiation_with_cookie, process_initiation_with_cookie_policy, CookieUse,
            InitiationContext, InitiationCookiePolicy, InitiatorHandshake, PeerReplayState,
        },
        message::{CookieReply, HandshakeInitiation, HandshakeResponse},
    },
    Error, PrivateKey, Result,
};

use super::{
    routing::AllowedIps,
    sessions::{PeerSessions, SessionEvent},
    timers::{PeerTimers, TimerAction},
};

/// State and protocol operations for one remote peer.
pub struct PeerRuntime {
    local_private_key: PrivateKey,
    config: PeerConfig,
    replay_state: PeerReplayState,
    sessions: PeerSessions,
    timers: PeerTimers,
    pending_initiator: Option<InitiatorHandshake>,
    pending_initiation: Option<HandshakeInitiation>,
    cookie: Option<CookieCache>,
    endpoint: Option<SocketAddr>,
}

impl PeerRuntime {
    pub fn new(local_private_key: PrivateKey, config: PeerConfig) -> Self {
        let endpoint = config
            .endpoint_host()
            .and_then(|host| host.parse::<IpAddr>().ok())
            .map(|ip| SocketAddr::new(ip, config.endpoint_port()));
        Self {
            local_private_key,
            timers: PeerTimers::new(config.persistent_keepalive_secs()),
            config,
            replay_state: PeerReplayState::new(),
            sessions: PeerSessions::new(),
            pending_initiator: None,
            pending_initiation: None,
            cookie: None,
            endpoint,
        }
    }

    /// Create and retain a handshake initiation. The caller owns the supplied
    /// TAI64N timestamp and must provide a unique local receiver index.
    pub fn begin_handshake(
        &mut self,
        sender_index: u32,
        timestamp: &[u8; 12],
        now_micros: u64,
        rng: &mut impl RandomSource,
    ) -> Result<HandshakeInitiation> {
        if self.pending_initiator.is_some() {
            return Err(Error::InvalidHandshake);
        }
        let (initiation, state) = create_initiation_with_cookie(
            &self.local_private_key,
            self.config.public_key(),
            self.config.preshared_key_ref(),
            sender_index,
            timestamp,
            CookieUse {
                cache: self.cookie.as_ref(),
                now_micros,
            },
            rng,
        )?;
        self.pending_initiation = Some(initiation);
        self.pending_initiator = Some(state);
        self.timers.handshake_started(now_micros);
        Ok(initiation)
    }

    /// Process a cookie reply for the currently outstanding initiation. A valid
    /// cookie discards that attempt; the caller should start a fresh initiation.
    pub fn handle_cookie_reply(&mut self, reply: &CookieReply, now_micros: u64) -> Result<()> {
        let initiation = self
            .pending_initiation
            .as_ref()
            .ok_or(Error::InvalidHandshake)?;
        let cache = CookieCache::from_reply(
            reply,
            initiation.sender,
            self.local_private_key.public_key().as_bytes(),
            &initiation.mac1,
            now_micros,
        )?;
        self.pending_initiation = None;
        self.pending_initiator = None;
        self.timers.handshake_aborted();
        self.cookie = Some(cache);
        Ok(())
    }

    /// Process a peer response and install its transport keypair.
    pub fn handle_response(&mut self, response: &HandshakeResponse, now_micros: u64) -> Result<()> {
        let state = self
            .pending_initiator
            .as_ref()
            .ok_or(Error::InvalidHandshake)?;
        let keys = state.process_response(response)?;
        self.sessions.install(keys, now_micros)?;
        self.pending_initiator = None;
        self.pending_initiation = None;
        self.timers.handshake_completed(now_micros);
        Ok(())
    }

    pub fn handle_response_from(
        &mut self,
        response: &HandshakeResponse,
        source: SocketAddr,
        now_micros: u64,
    ) -> Result<()> {
        self.handle_response(response, now_micros)?;
        self.endpoint = Some(source);
        Ok(())
    }

    /// Authenticate an initiation, create a response, and install responder keys.
    pub fn handle_initiation(
        &mut self,
        initiation: &HandshakeInitiation,
        local_index: u32,
        now_ms: u64,
        now_micros: u64,
        cookie_policy: InitiationCookiePolicy<'_>,
        rng: &mut impl RandomSource,
    ) -> Result<HandshakeResponse> {
        let (state, _) = process_initiation_with_cookie_policy(
            &self.local_private_key,
            self.config.public_key(),
            self.config.preshared_key_ref(),
            initiation,
            &mut self.replay_state,
            InitiationContext {
                local_index,
                now_ms,
                cookie_policy,
            },
        )?;
        let (response, keys) = state.create_response(local_index, rng)?;
        self.sessions.install(keys, now_micros)?;
        self.timers.handshake_completed(now_micros);
        Ok(response)
    }

    pub fn handle_initiation_from(
        &mut self,
        initiation: &HandshakeInitiation,
        context: InitiationContext<'_>,
        now_micros: u64,
        source: SocketAddr,
        rng: &mut impl RandomSource,
    ) -> Result<HandshakeResponse> {
        let response = self.handle_initiation(
            initiation,
            context.local_index,
            context.now_ms,
            now_micros,
            context.cookie_policy,
            rng,
        )?;
        self.endpoint = Some(source);
        Ok(response)
    }

    pub fn pending_receiver_index(&self) -> Option<u32> {
        self.pending_initiation
            .as_ref()
            .map(|message| message.sender)
    }

    pub fn has_transport_receiver_index(&self, index: u32) -> bool {
        self.sessions.contains_receiver_index(index)
    }

    pub fn uses_receiver_index(&self, index: u32) -> bool {
        self.pending_receiver_index() == Some(index) || self.has_transport_receiver_index(index)
    }

    /// Encrypt an inner IP packet or empty keepalive using the current session.
    pub fn seal(&mut self, inner_packet: &[u8], now_micros: u64) -> Result<Vec<u8>> {
        let datagram = self.sessions.seal(inner_packet, now_micros)?;
        self.timers.transmitted(now_micros);
        Ok(datagram)
    }

    /// Authenticate/decrypt a transport datagram and enforce AllowedIPs ownership.
    pub fn open(
        &mut self,
        datagram: &[u8],
        now_micros: u64,
        routes: &AllowedIps,
        peer_id: usize,
    ) -> Result<Option<Vec<u8>>> {
        self.sessions
            .open_routed(datagram, now_micros, routes, peer_id)
    }

    /// Authenticate/decrypt a datagram and roam to its source only after all
    /// transport and AllowedIPs checks succeed.
    pub fn open_from(
        &mut self,
        datagram: &[u8],
        source: SocketAddr,
        now_micros: u64,
        routes: &AllowedIps,
        peer_id: usize,
    ) -> Result<Option<Vec<u8>>> {
        let packet = self.open(datagram, now_micros, routes, peer_id)?;
        self.endpoint = Some(source);
        Ok(packet)
    }

    /// Set a resolved configured endpoint (for example after DNS resolution).
    pub fn set_endpoint(&mut self, endpoint: SocketAddr) {
        self.endpoint = Some(endpoint);
    }

    pub const fn endpoint(&self) -> Option<SocketAddr> {
        self.endpoint
    }

    /// Poll handshake/keepalive timers and keypair lifecycle. The returned action
    /// is advisory; the owner performs the corresponding network operation.
    pub fn poll(&mut self, now_micros: u64) -> Option<TimerAction> {
        match self.sessions.poll(now_micros) {
            Some(SessionEvent::RekeyDue) => {
                self.timers.handshake_started(now_micros);
                return Some(TimerAction::InitiateHandshake);
            }
            Some(SessionEvent::CurrentExpired) => {
                let _ = self.timers.poll(now_micros);
                return Some(TimerAction::ExpireSession);
            }
            None => {}
        }
        self.timers.poll(now_micros)
    }

    /// The exact initiation payload to resend after `RetransmitHandshake`.
    pub fn pending_initiation(&self) -> Option<&HandshakeInitiation> {
        self.pending_initiation.as_ref()
    }

    pub fn current_local_index(&self) -> Option<u32> {
        self.sessions.current_local_index()
    }

    pub const fn peer_config(&self) -> &PeerConfig {
        &self.config
    }

    pub fn allowed_ips(&self) -> &[ipnet::IpNet] {
        self.config.allowed_ips()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        peer::routing::AllowedIps, protocol::handshake::InitiationCookiePolicy, PeerConfig,
        PublicKey,
    };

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

    fn peer_config(key: PublicKey) -> PeerConfig {
        PeerConfig::new(key).allowed_ip("10.0.0.0/8".parse().unwrap())
    }

    #[test]
    fn initiator_responder_transport_round_trip_with_allowed_ips() {
        let initiator_key = PrivateKey::from_bytes([1; 32]);
        let responder_key = PrivateKey::from_bytes([2; 32]);
        let mut initiator = PeerRuntime::new(
            initiator_key.clone(),
            peer_config(responder_key.public_key()),
        );
        let mut responder =
            PeerRuntime::new(responder_key, peer_config(initiator_key.public_key()));

        let initiation = initiator
            .begin_handshake(11, &[1; 12], 0, &mut TestRng(0))
            .unwrap();
        let response = responder
            .handle_initiation(
                &initiation,
                22,
                10_000,
                1,
                InitiationCookiePolicy {
                    endpoint_cookie: None,
                    require_mac2: false,
                },
                &mut TestRng(32),
            )
            .unwrap();
        initiator.handle_response(&response, 2).unwrap();

        let mut inner = [0u8; 20];
        inner[0] = 0x45;
        inner[2..4].copy_from_slice(&20u16.to_be_bytes());
        inner[12..16].copy_from_slice(&[10, 1, 2, 3]);
        inner[16..20].copy_from_slice(&[10, 4, 5, 6]);
        let outbound = initiator.seal(&inner, 3).unwrap();
        let mut routes = AllowedIps::default();
        routes.insert("10.0.0.0/8".parse().unwrap(), 0).unwrap();
        let source = "203.0.113.9:51820".parse().unwrap();
        let mut corrupt = outbound.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        assert_eq!(
            responder.open_from(&corrupt, source, 4, &routes, 0),
            Err(Error::AuthenticationFailed)
        );
        assert_eq!(responder.endpoint(), None);
        assert_eq!(
            responder.open_from(&outbound, source, 5, &routes, 0),
            Ok(Some(inner.to_vec()))
        );
        assert_eq!(responder.endpoint(), Some(source));

        let keepalive = responder.seal(&[], 5).unwrap();
        assert_eq!(initiator.open(&keepalive, 6, &routes, 0), Ok(None));
    }
}
