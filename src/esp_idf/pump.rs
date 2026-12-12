//! Single-owner UDP pump joining `WireGuardDevice` to an ESP-IDF UDP socket.
//!
//! Call `poll_once` from one application task. Its inner-packet callback should
//! inject packets into ESP-NETIF; outbound packets can be queued with
//! `send_inner`. This avoids sharing mutable protocol state across lwIP tasks.

use core::{fmt, net::SocketAddr};
use std::{io, net::ToSocketAddrs};

use crate::{
    crypto::RandomSource,
    device::{DatagramContext, InboundEvent, WireGuardDevice},
    esp_idf::udp::EspIdfUdpSocket,
    protocol::{
        cookie::{canonical_source_endpoint, CookieJar},
        handshake::InitiationCookiePolicy,
        message::{Message, COOKIE_REPLY_LEN, HANDSHAKE_INITIATION_LEN, HANDSHAKE_RESPONSE_LEN},
        stun::{build_stun_binding_response, is_stun_binding_request},
    },
    transport_queue::PacketQueueError,
    Error,
};

const RX_BUFFER_SIZE: usize = 2048;
const MAX_QUEUED_INNER_PACKET: usize = 1500;

#[derive(Debug)]
pub enum PumpError {
    Io(io::Error),
    Protocol(Error),
    InvalidPeerEndpoint,
    DatagramTooLarge,
    InnerPacketTooLarge,
    QueueFull,
    PacketQueue(PacketQueueError),
}

impl fmt::Display for PumpError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "UDP pump I/O error: {error}"),
            Self::Protocol(error) => write!(formatter, "WireGuard protocol error: {error}"),
            Self::InvalidPeerEndpoint => formatter.write_str("peer has no resolvable UDP endpoint"),
            Self::DatagramTooLarge => {
                formatter.write_str("received UDP datagram exceeds pump buffer")
            }
            Self::InnerPacketTooLarge => {
                formatter.write_str("inner packet exceeds pump queue limit")
            }
            Self::QueueFull => formatter.write_str("one-packet handshake queue is full"),
            Self::PacketQueue(error) => write!(formatter, "inner packet queue error: {error:?}"),
        }
    }
}

impl std::error::Error for PumpError {}

impl From<io::Error> for PumpError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<Error> for PumpError {
    fn from(error: Error) -> Self {
        Self::Protocol(error)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SendStatus {
    Sent { peer: usize },
    QueuedForHandshake { peer: usize },
}

/// Poll-driven outer transport and protocol coordinator.
pub struct EspIdfWireGuardPump {
    device: WireGuardDevice,
    socket: EspIdfUdpSocket,
    queued_packet: Option<(usize, alloc::vec::Vec<u8>)>,
    cookie_jar: Option<CookieJar>,
    stun_enabled: bool,
    stun_password: Option<alloc::vec::Vec<u8>>,
    rx_buffer: alloc::vec::Vec<u8>,
}

impl EspIdfWireGuardPump {
    pub fn new(device: WireGuardDevice, socket: EspIdfUdpSocket) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        Ok(Self {
            device,
            socket,
            queued_packet: None,
            cookie_jar: None,
            stun_enabled: false,
            stun_password: None,
            rx_buffer: alloc::vec![0u8; RX_BUFFER_SIZE],
        })
    }

    /// Answer incoming STUN Binding Requests on the WireGuard UDP socket.
    /// When `password` is provided, responses include `MESSAGE-INTEGRITY`.
    pub fn enable_stun(&mut self, password: Option<&[u8]>) {
        self.stun_enabled = true;
        self.stun_password = password.map(|p| p.to_vec());
    }

    /// Disable STUN Binding Request handling and drop any configured password.
    pub fn disable_stun(&mut self) {
        self.stun_enabled = false;
        self.stun_password = None;
    }

    pub fn device(&self) -> &WireGuardDevice {
        &self.device
    }

    /// Enable MAC2 cookie challenges while the application considers the device under load.
    /// Calling this again rotates the secret immediately; disabling restores normal operation.
    pub fn set_under_load(
        &mut self,
        under_load: bool,
        now_micros: u64,
        rng: &mut impl RandomSource,
    ) -> core::result::Result<(), PumpError> {
        self.cookie_jar = if under_load {
            Some(CookieJar::new(now_micros, rng)?)
        } else {
            None
        };
        Ok(())
    }

    pub fn has_pending_inner_packet(&self) -> bool {
        self.queued_packet.is_some()
    }

    /// Start an outbound handshake to one configured peer.
    pub fn start_peer(
        &mut self,
        peer: usize,
        tai64n_timestamp: &[u8; 12],
        now_micros: u64,
        rng: &mut impl RandomSource,
    ) -> core::result::Result<(), PumpError> {
        let endpoint = self.resolve_endpoint(peer)?;
        let initiation =
            self.device
                .begin_handshake_auto(peer, tai64n_timestamp, now_micros, rng)?;
        self.send_initiation(&initiation, endpoint)?;
        Ok(())
    }

    /// Update the endpoint for a configured peer.
    pub fn set_peer_endpoint(
        &mut self,
        peer: usize,
        endpoint: SocketAddr,
    ) -> core::result::Result<(), PumpError> {
        self.device.set_peer_endpoint(peer, endpoint)?;
        Ok(())
    }

    /// Route an inner packet and send it immediately, or queue one packet while
    /// a handshake is being established. The caller retries if `QueueFull`.
    pub fn send_inner(
        &mut self,
        inner_packet: &[u8],
        tai64n_timestamp: &[u8; 12],
        now_micros: u64,
        rng: &mut impl RandomSource,
    ) -> core::result::Result<SendStatus, PumpError> {
        if inner_packet.len() > MAX_QUEUED_INNER_PACKET {
            return Err(PumpError::InnerPacketTooLarge);
        }
        let peer = self.device.select_peer(inner_packet)?;
        let endpoint = self.resolve_endpoint(peer)?;
        match self.device.send_to_peer(peer, inner_packet, now_micros) {
            Ok(datagram) => {
                self.send_datagram(&datagram, endpoint)?;
                Ok(SendStatus::Sent { peer })
            }
            Err(Error::SessionNotReady) => {
                if self.queued_packet.is_some() {
                    return Err(PumpError::QueueFull);
                }
                if self.device.pending_initiation(peer).is_none() {
                    let initiation = self.device.begin_handshake_auto(
                        peer,
                        tai64n_timestamp,
                        now_micros,
                        rng,
                    )?;
                    self.send_initiation(&initiation, endpoint)?;
                }
                self.queued_packet = Some((peer, inner_packet.to_vec()));
                Ok(SendStatus::QueuedForHandshake { peer })
            }
            Err(error) => Err(PumpError::Protocol(error)),
        }
    }

    /// Handle at most one received datagram and one timer cycle. `deliver_inner`
    /// is called only for authenticated, AllowedIPs-valid inner packets.
    pub fn poll_once<F>(
        &mut self,
        tai64n_timestamp: &[u8; 12],
        now_micros: u64,
        rng: &mut impl RandomSource,
        mut deliver_inner: F,
    ) -> core::result::Result<bool, PumpError>
    where
        F: FnMut(usize, &[u8]) -> io::Result<()>,
    {
        self.handle_timers(tai64n_timestamp, now_micros, rng)?;

        let (length, source) = match self.socket.recv_from(&mut self.rx_buffer) {
            Ok(received) => received,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        if length == self.rx_buffer.len() {
            return Err(PumpError::DatagramTooLarge);
        }

        if self.stun_enabled && is_stun_binding_request(&self.rx_buffer[..length]) {
            if let Some(response) = build_stun_binding_response(
                &self.rx_buffer[..length],
                source,
                self.stun_password.as_deref(),
            ) {
                let _ = self.socket.send_to(&response, source);
            }
            return Ok(true);
        }

        let (endpoint_cookie, require_mac2) = if let Some(jar) = &mut self.cookie_jar {
            let (source_bytes, length) = canonical_source_endpoint(source);
            (
                Some(jar.cookie_for_source(&source_bytes[..length], now_micros, rng)?),
                true,
            )
        } else {
            (None, false)
        };
        let event = self.device.receive_datagram(
            &self.rx_buffer[..length],
            DatagramContext {
                source,
                now_micros,
                now_ms: now_micros / 1_000,
                cookie_policy: InitiationCookiePolicy {
                    endpoint_cookie: endpoint_cookie.as_ref(),
                    require_mac2,
                },
            },
            rng,
        )?;
        self.handle_event(
            event,
            source,
            tai64n_timestamp,
            now_micros,
            rng,
            &mut deliver_inner,
        )?;
        Ok(true)
    }

    fn handle_timers(
        &mut self,
        timestamp: &[u8; 12],
        now_micros: u64,
        rng: &mut impl RandomSource,
    ) -> core::result::Result<(), PumpError> {
        for (peer, action) in self.device.poll(now_micros) {
            match action {
                crate::peer::timers::TimerAction::InitiateHandshake => {
                    self.start_peer(peer, timestamp, now_micros, rng)?;
                }
                crate::peer::timers::TimerAction::RetransmitHandshake => {
                    let initiation = self
                        .device
                        .pending_initiation(peer)
                        .copied()
                        .ok_or(Error::InvalidHandshake)?;
                    let endpoint = self.resolve_endpoint(peer)?;
                    self.send_initiation(&initiation, endpoint)?;
                }
                crate::peer::timers::TimerAction::SendKeepalive => {
                    let datagram = self.device.send_to_peer(peer, &[], now_micros)?;
                    let endpoint = self.resolve_endpoint(peer)?;
                    self.send_datagram(&datagram, endpoint)?;
                }
                crate::peer::timers::TimerAction::ExpireSession => {}
            }
        }
        Ok(())
    }

    fn handle_event<F>(
        &mut self,
        event: InboundEvent,
        source: SocketAddr,
        timestamp: &[u8; 12],
        now_micros: u64,
        rng: &mut impl RandomSource,
        deliver_inner: &mut F,
    ) -> core::result::Result<(), PumpError>
    where
        F: FnMut(usize, &[u8]) -> io::Result<()>,
    {
        match event {
            InboundEvent::InitiationResponse { response, .. } => {
                let mut bytes = [0u8; HANDSHAKE_RESPONSE_LEN];
                Message::HandshakeResponse(response).encode(&mut bytes)?;
                self.send_datagram(&bytes, source)?;
            }
            InboundEvent::HandshakeCompleted { peer } => {
                if self
                    .queued_packet
                    .as_ref()
                    .is_some_and(|(queued_peer, _)| *queued_peer == peer)
                {
                    let queued = self.queued_packet.take().expect("checked above");
                    let result = (|| {
                        let datagram = self.device.send_to_peer(peer, &queued.1, now_micros)?;
                        let endpoint = self.resolve_endpoint(peer)?;
                        self.send_datagram(&datagram, endpoint)
                    })();
                    if let Err(error) = result {
                        self.queued_packet = Some(queued);
                        return Err(error);
                    }
                }
            }
            InboundEvent::CookieAccepted { peer } => {
                self.start_peer(peer, timestamp, now_micros, rng)?;
            }
            InboundEvent::CookieRequired {
                receiver_index,
                mac1,
            } => {
                let (source_bytes, length) = canonical_source_endpoint(source);
                let jar = self.cookie_jar.as_mut().ok_or(Error::InvalidHandshake)?;
                let reply = jar.reply_for_source(
                    receiver_index,
                    self.device.public_key().as_bytes(),
                    &mac1,
                    &source_bytes[..length],
                    now_micros,
                    rng,
                )?;
                let mut bytes = [0u8; COOKIE_REPLY_LEN];
                Message::CookieReply(reply).encode(&mut bytes)?;
                self.send_datagram(&bytes, source)?;
            }
            InboundEvent::Transport { peer, inner_packet } => {
                if let Some(packet) = inner_packet {
                    deliver_inner(peer, &packet)?;
                }
            }
        }
        Ok(())
    }

    fn resolve_endpoint(&mut self, peer: usize) -> core::result::Result<SocketAddr, PumpError> {
        if let Some(endpoint) = self.device.peer_endpoint(peer) {
            return Ok(endpoint);
        }
        let config = self
            .device
            .peer_config(peer)
            .ok_or(Error::InvalidConfiguration("peer index is out of range"))?;
        let host = config
            .endpoint_host()
            .ok_or(PumpError::InvalidPeerEndpoint)?;
        let endpoint = (host, config.endpoint_port())
            .to_socket_addrs()?
            .next()
            .ok_or(PumpError::InvalidPeerEndpoint)?;
        self.device.set_peer_endpoint(peer, endpoint)?;
        Ok(endpoint)
    }

    fn send_initiation(
        &self,
        initiation: &crate::protocol::message::HandshakeInitiation,
        endpoint: SocketAddr,
    ) -> core::result::Result<(), PumpError> {
        let mut bytes = [0u8; HANDSHAKE_INITIATION_LEN];
        Message::HandshakeInitiation(*initiation).encode(&mut bytes)?;
        self.send_datagram(&bytes, endpoint)
    }

    fn send_datagram(
        &self,
        datagram: &[u8],
        endpoint: SocketAddr,
    ) -> core::result::Result<(), PumpError> {
        let sent = self.socket.send_to(datagram, endpoint)?;
        if sent != datagram.len() {
            return Err(PumpError::Io(io::Error::new(
                io::ErrorKind::WriteZero,
                "UDP socket reported a partial datagram send",
            )));
        }
        Ok(())
    }
}
