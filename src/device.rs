//! Device-wide peer ownership, AllowedIPs routing, and timer aggregation.
//!
//! This layer does not bind sockets or create a virtual interface. Applications
//! supply datagram I/O and use the returned peer index to select an endpoint.

use alloc::vec::Vec;
use core::net::SocketAddr;

use crate::{
    config::{PeerConfig, WireGuardConfig},
    crypto::RandomSource,
    key::PublicKey,
    peer::{routing::AllowedIps, runtime::PeerRuntime, timers::TimerAction},
    protocol::message::{decode, CookieReply, HandshakeInitiation, HandshakeResponse, Message},
    Error, Result,
};

use crate::protocol::handshake::{InitiationContext, InitiationCookiePolicy};

/// Metadata supplied by the UDP receive loop for one datagram.
pub struct DatagramContext<'a> {
    pub source: SocketAddr,
    pub now_micros: u64,
    pub now_ms: u64,
    pub cookie_policy: InitiationCookiePolicy<'a>,
}

/// Protocol-level result of dispatching one incoming WireGuard datagram.
pub enum InboundEvent {
    InitiationResponse {
        peer: usize,
        response: HandshakeResponse,
    },
    HandshakeCompleted {
        peer: usize,
    },
    CookieAccepted {
        peer: usize,
    },
    Transport {
        peer: usize,
        inner_packet: Option<Vec<u8>>,
    },
    CookieRequired {
        receiver_index: u32,
        mac1: [u8; 16],
    },
}

/// Device protocol state for a configured collection of peers.
pub struct WireGuardDevice {
    peers: Vec<PeerRuntime>,
    routes: AllowedIps,
    listen_port: u16,
    public_key: PublicKey,
}

impl WireGuardDevice {
    pub fn new(config: WireGuardConfig) -> Result<Self> {
        let routes = AllowedIps::from_config(&config)?;
        let peers = config
            .peers()
            .iter()
            .cloned()
            .map(|peer| PeerRuntime::new(config.private_key().clone(), peer))
            .collect();
        let public_key = config.private_key().public_key();
        Ok(Self {
            peers,
            routes,
            listen_port: config.listen_port(),
            public_key,
        })
    }

    pub const fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    pub const fn listen_port(&self) -> u16 {
        self.listen_port
    }

    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    pub fn routes(&self) -> &AllowedIps {
        &self.routes
    }

    pub fn select_peer(&self, inner_packet: &[u8]) -> Result<usize> {
        self.routes.peer_for_packet(inner_packet)
    }

    pub fn begin_handshake(
        &mut self,
        peer: usize,
        sender_index: u32,
        timestamp: &[u8; 12],
        now_micros: u64,
        rng: &mut impl RandomSource,
    ) -> Result<HandshakeInitiation> {
        self.peers
            .get_mut(peer)
            .ok_or(Error::InvalidConfiguration("peer index is out of range"))?
            .begin_handshake(sender_index, timestamp, now_micros, rng)
    }

    /// Start a handshake with an automatically allocated, device-unique index.
    pub fn begin_handshake_auto(
        &mut self,
        peer: usize,
        timestamp: &[u8; 12],
        now_micros: u64,
        rng: &mut impl RandomSource,
    ) -> Result<HandshakeInitiation> {
        let sender_index = self.allocate_receiver_index(rng)?;
        self.begin_handshake(peer, sender_index, timestamp, now_micros, rng)
    }

    /// Allocate a nonzero index that is not used by any pending/current/previous
    /// session in this device.
    pub fn allocate_receiver_index(&self, rng: &mut impl RandomSource) -> Result<u32> {
        for _ in 0..32 {
            let mut bytes = [0u8; 4];
            rng.fill_bytes(&mut bytes)?;
            let index = u32::from_le_bytes(bytes);
            if index != 0
                && index != u32::MAX
                && !self
                    .peers
                    .iter()
                    .any(|peer| peer.uses_receiver_index(index))
            {
                return Ok(index);
            }
        }
        Err(Error::RandomnessUnavailable)
    }

    pub fn handle_response(
        &mut self,
        peer: usize,
        response: &HandshakeResponse,
        now_micros: u64,
    ) -> Result<()> {
        self.peers
            .get_mut(peer)
            .ok_or(Error::InvalidConfiguration("peer index is out of range"))?
            .handle_response(response, now_micros)
    }

    pub fn handle_cookie_reply(
        &mut self,
        peer: usize,
        reply: &CookieReply,
        now_micros: u64,
    ) -> Result<()> {
        self.peers
            .get_mut(peer)
            .ok_or(Error::InvalidConfiguration("peer index is out of range"))?
            .handle_cookie_reply(reply, now_micros)
    }

    pub fn handle_initiation(
        &mut self,
        peer: usize,
        initiation: &HandshakeInitiation,
        context: InitiationContext<'_>,
        now_micros: u64,
        rng: &mut impl RandomSource,
    ) -> Result<HandshakeResponse> {
        self.peers
            .get_mut(peer)
            .ok_or(Error::InvalidConfiguration("peer index is out of range"))?
            .handle_initiation(
                initiation,
                context.local_index,
                context.now_ms,
                now_micros,
                context.cookie_policy,
                rng,
            )
    }

    /// Route and encrypt an outbound inner packet. Returns its peer index and
    /// resulting WireGuard UDP payload for the caller's endpoint transport.
    pub fn send(&mut self, inner_packet: &[u8], now_micros: u64) -> Result<(usize, Vec<u8>)> {
        let peer = self.select_peer(inner_packet)?;
        let datagram = self.peers[peer].seal(inner_packet, now_micros)?;
        Ok((peer, datagram))
    }

    /// Process an inbound payload from a known configured peer and enforce that
    /// its authenticated inner source address maps back to that peer.
    pub fn receive(
        &mut self,
        peer: usize,
        datagram: &[u8],
        now_micros: u64,
    ) -> Result<Option<Vec<u8>>> {
        self.peers
            .get_mut(peer)
            .ok_or(Error::InvalidConfiguration("peer index is out of range"))?
            .open(datagram, now_micros, &self.routes, peer)
    }

    /// Process inbound data and update endpoint roaming only after
    /// authentication and AllowedIPs validation.
    pub fn receive_from(
        &mut self,
        peer: usize,
        source: SocketAddr,
        datagram: &[u8],
        now_micros: u64,
    ) -> Result<Option<Vec<u8>>> {
        self.peers
            .get_mut(peer)
            .ok_or(Error::InvalidConfiguration("peer index is out of range"))?
            .open_from(datagram, source, now_micros, &self.routes, peer)
    }

    pub fn peer_endpoint(&self, peer: usize) -> Option<SocketAddr> {
        self.peers.get(peer).and_then(PeerRuntime::endpoint)
    }

    pub fn set_peer_endpoint(&mut self, peer: usize, endpoint: SocketAddr) -> Result<()> {
        self.peers
            .get_mut(peer)
            .ok_or(Error::InvalidConfiguration("peer index is out of range"))?
            .set_endpoint(endpoint);
        Ok(())
    }

    pub fn peer_config(&self, peer: usize) -> Option<&PeerConfig> {
        self.peers.get(peer).map(PeerRuntime::peer_config)
    }

    pub fn pending_initiation(&self, peer: usize) -> Option<&HandshakeInitiation> {
        self.peers
            .get(peer)
            .and_then(PeerRuntime::pending_initiation)
    }

    pub fn send_to_peer(
        &mut self,
        peer: usize,
        inner_packet: &[u8],
        now_micros: u64,
    ) -> Result<Vec<u8>> {
        self.peers
            .get_mut(peer)
            .ok_or(Error::InvalidConfiguration("peer index is out of range"))?
            .seal(inner_packet, now_micros)
    }

    /// Dispatch an incoming datagram by receiver index or authenticated peer
    /// identity. Initiations are tried against configured peers; only the peer
    /// whose encrypted static key authenticates can advance its replay state.
    pub fn receive_datagram(
        &mut self,
        datagram: &[u8],
        context: DatagramContext<'_>,
        rng: &mut impl RandomSource,
    ) -> Result<InboundEvent> {
        match decode(datagram)? {
            Message::HandshakeInitiation(initiation) => {
                let local_index = self.allocate_receiver_index(rng)?;
                let mut final_error = Error::AuthenticationFailed;
                for (peer, runtime) in self.peers.iter_mut().enumerate() {
                    match runtime.handle_initiation_from(
                        &initiation,
                        InitiationContext {
                            local_index,
                            now_ms: context.now_ms,
                            cookie_policy: context.cookie_policy,
                        },
                        context.now_micros,
                        context.source,
                        rng,
                    ) {
                        Ok(response) => {
                            return Ok(InboundEvent::InitiationResponse { peer, response });
                        }
                        Err(Error::AuthenticationFailed | Error::InvalidKey) => {}
                        Err(error) => final_error = error,
                    }
                }
                if context.cookie_policy.require_mac2
                    && crate::protocol::handshake::verify_initiation_mac1(
                        self.public_key.as_bytes(),
                        &initiation,
                    )
                    && context.cookie_policy.endpoint_cookie.is_none_or(|cookie| {
                        !crate::protocol::cookie::verify_initiation_mac2(cookie, &initiation)
                    })
                    && matches!(
                        final_error,
                        Error::RateLimited | Error::AuthenticationFailed
                    )
                {
                    return Ok(InboundEvent::CookieRequired {
                        receiver_index: initiation.sender,
                        mac1: initiation.mac1,
                    });
                }
                Err(final_error)
            }
            Message::HandshakeResponse(response) => {
                let peer = self
                    .peers
                    .iter()
                    .position(|runtime| runtime.pending_receiver_index() == Some(response.receiver))
                    .ok_or(Error::InvalidHandshake)?;
                if context.cookie_policy.require_mac2 {
                    if !crate::protocol::handshake::verify_response_mac1(
                        self.public_key.as_bytes(),
                        &response,
                    ) {
                        return Err(Error::AuthenticationFailed);
                    }
                    if context.cookie_policy.endpoint_cookie.is_none_or(|cookie| {
                        !crate::protocol::cookie::verify_response_mac2(cookie, &response)
                    }) {
                        return Ok(InboundEvent::CookieRequired {
                            receiver_index: response.sender,
                            mac1: response.mac1,
                        });
                    }
                }
                self.peers[peer].handle_response_from(
                    &response,
                    context.source,
                    context.now_micros,
                )?;
                Ok(InboundEvent::HandshakeCompleted { peer })
            }
            Message::CookieReply(reply) => {
                let (peer, runtime) = self
                    .peers
                    .iter_mut()
                    .enumerate()
                    .find(|(_, runtime)| runtime.pending_receiver_index() == Some(reply.receiver))
                    .ok_or(Error::InvalidHandshake)?;
                runtime.handle_cookie_reply(&reply, context.now_micros)?;
                Ok(InboundEvent::CookieAccepted { peer })
            }
            Message::TransportData(packet) => {
                let peer = self
                    .peers
                    .iter()
                    .position(|runtime| runtime.has_transport_receiver_index(packet.receiver))
                    .ok_or(Error::InvalidHandshake)?;
                let inner_packet = self.peers[peer].open_from(
                    datagram,
                    context.source,
                    context.now_micros,
                    &self.routes,
                    peer,
                )?;
                Ok(InboundEvent::Transport { peer, inner_packet })
            }
        }
    }

    pub fn poll(&mut self, now_micros: u64) -> Vec<(usize, TimerAction)> {
        self.peers
            .iter_mut()
            .enumerate()
            .filter_map(|(index, peer)| peer.poll(now_micros).map(|action| (index, action)))
            .collect()
    }

    pub fn peer(&self, index: usize) -> Option<&PeerRuntime> {
        self.peers.get(index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        protocol::{
            cookie::{initiation_mac2, CookieJar},
            handshake::InitiationCookiePolicy,
            message::{
                Message, COOKIE_REPLY_LEN, HANDSHAKE_INITIATION_LEN, HANDSHAKE_RESPONSE_LEN,
            },
        },
        PeerConfig, PrivateKey,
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

    fn device_config(local: &PrivateKey, remote: &PrivateKey) -> WireGuardConfig {
        WireGuardConfig::builder()
            .private_key(local.clone())
            .peer(PeerConfig::new(remote.public_key()).allowed_ip("10.0.0.0/8".parse().unwrap()))
            .build()
            .unwrap()
    }

    fn context(source: SocketAddr, now_micros: u64) -> DatagramContext<'static> {
        DatagramContext {
            source,
            now_micros,
            now_ms: now_micros / 1_000,

            cookie_policy: InitiationCookiePolicy {
                endpoint_cookie: None,
                require_mac2: false,
            },
        }
    }

    #[test]
    fn dispatches_wire_messages_through_device_peer_state() {
        let first_key = PrivateKey::from_bytes([1; 32]);
        let second_key = PrivateKey::from_bytes([2; 32]);
        let mut first = WireGuardDevice::new(device_config(&first_key, &second_key)).unwrap();
        let mut second = WireGuardDevice::new(device_config(&second_key, &first_key)).unwrap();
        let source_first: SocketAddr = "192.0.2.1:51820".parse().unwrap();
        let source_second: SocketAddr = "192.0.2.2:51820".parse().unwrap();

        let initiation = first
            .begin_handshake(0, 11, &[1; 12], 1, &mut TestRng(0))
            .unwrap();
        let mut init_bytes = [0; HANDSHAKE_INITIATION_LEN];
        Message::HandshakeInitiation(initiation)
            .encode(&mut init_bytes)
            .unwrap();
        let InboundEvent::InitiationResponse { peer: 0, response } = second
            .receive_datagram(
                &init_bytes,
                context(source_first, 10_000_000),
                &mut TestRng(40),
            )
            .unwrap()
        else {
            panic!("expected handshake response event")
        };

        let mut response_bytes = [0; HANDSHAKE_RESPONSE_LEN];
        Message::HandshakeResponse(response)
            .encode(&mut response_bytes)
            .unwrap();
        assert!(matches!(
            first
                .receive_datagram(
                    &response_bytes,
                    DatagramContext {
                        source: source_second,
                        now_micros: 10_001_000,
                        now_ms: 10_001,
                        cookie_policy: InitiationCookiePolicy {
                            endpoint_cookie: None,
                            require_mac2: true,
                        },
                    },
                    &mut TestRng(0)
                )
                .unwrap(),
            InboundEvent::CookieRequired { .. }
        ));
        assert!(matches!(
            first
                .receive_datagram(
                    &response_bytes,
                    context(source_second, 10_001_000),
                    &mut TestRng(0)
                )
                .unwrap(),
            InboundEvent::HandshakeCompleted { peer: 0 }
        ));

        let mut inner = [0u8; 20];
        inner[0] = 0x45;
        inner[2..4].copy_from_slice(&20u16.to_be_bytes());
        inner[12..16].copy_from_slice(&[10, 1, 2, 3]);
        inner[16..20].copy_from_slice(&[10, 4, 5, 6]);
        let (_, transport) = first.send(&inner, 10_002_000).unwrap();
        assert!(matches!(
            second
                .receive_datagram(&transport, context(source_first, 10_003_000), &mut TestRng(0))
                .unwrap(),
            InboundEvent::Transport {
                peer: 0,
                inner_packet: Some(packet)
            } if packet == inner
        ));
    }

    #[test]
    fn cookie_challenge_retry_is_dispatched_and_mac2_is_accepted() {
        let initiator_key = PrivateKey::from_bytes([1; 32]);
        let responder_key = PrivateKey::from_bytes([2; 32]);
        let mut initiator =
            WireGuardDevice::new(device_config(&initiator_key, &responder_key)).unwrap();
        let mut responder =
            WireGuardDevice::new(device_config(&responder_key, &initiator_key)).unwrap();
        let client_source: SocketAddr = "192.0.2.10:41000".parse().unwrap();
        let server_source: SocketAddr = "192.0.2.20:51820".parse().unwrap();
        let source_bytes = b"client endpoint canonical encoding";
        let mut jar = CookieJar::new(0, &mut TestRng(80)).unwrap();

        let first_init = initiator
            .begin_handshake(0, 11, &[1; 12], 1, &mut TestRng(1))
            .unwrap();
        let cookie_reply = jar
            .reply_for_source(
                first_init.sender,
                initiator_key.public_key().as_bytes(),
                &first_init.mac1,
                source_bytes,
                2,
                &mut TestRng(20),
            )
            .unwrap();
        let mut cookie_bytes = [0; COOKIE_REPLY_LEN];
        Message::CookieReply(cookie_reply)
            .encode(&mut cookie_bytes)
            .unwrap();
        assert!(matches!(
            initiator
                .receive_datagram(&cookie_bytes, context(server_source, 3), &mut TestRng(0),)
                .unwrap(),
            InboundEvent::CookieAccepted { peer: 0 }
        ));

        let cookie = jar
            .cookie_for_source(source_bytes, 4, &mut TestRng(40))
            .unwrap();
        let retry = initiator
            .begin_handshake(0, 12, &[2; 12], 5, &mut TestRng(50))
            .unwrap();
        assert_eq!(retry.mac2, initiation_mac2(&cookie, &retry));
        let mut retry_bytes = [0; HANDSHAKE_INITIATION_LEN];
        Message::HandshakeInitiation(retry)
            .encode(&mut retry_bytes)
            .unwrap();
        assert!(matches!(
            responder
                .receive_datagram(
                    &retry_bytes,
                    DatagramContext {
                        source: client_source,
                        now_micros: 6,
                        now_ms: 10_000,

                        cookie_policy: InitiationCookiePolicy {
                            endpoint_cookie: Some(&cookie),
                            require_mac2: true,
                        },
                    },
                    &mut TestRng(60),
                )
                .unwrap(),
            InboundEvent::InitiationResponse { peer: 0, .. }
        ));
    }

    #[test]
    fn builds_device_routes_and_selects_peer_by_longest_prefix() {
        let private_key = PrivateKey::from_bytes([1; 32]);
        let broad_peer = PeerConfig::new(PrivateKey::from_bytes([2; 32]).public_key())
            .allowed_ip("10.0.0.0/8".parse().unwrap());
        let specific_peer = PeerConfig::new(PrivateKey::from_bytes([3; 32]).public_key())
            .allowed_ip("10.42.0.0/16".parse().unwrap());
        let config = WireGuardConfig::builder()
            .private_key(private_key)
            .peer(broad_peer)
            .peer(specific_peer)
            .build()
            .unwrap();
        let mut device = WireGuardDevice::new(config).unwrap();
        let mut packet = [0u8; 20];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&20u16.to_be_bytes());
        packet[16..20].copy_from_slice(&[10, 42, 1, 2]);
        assert_eq!(device.peer_count(), 2);
        assert_eq!(device.select_peer(&packet), Ok(1));
        assert_eq!(device.send(&packet, 0), Err(Error::SessionNotReady));
    }
}
