//! Per-peer current/previous transport keypair lifecycle.

use alloc::vec::Vec;

use crate::{
    protocol::{
        handshake::SessionKeys,
        message::{decode, Message},
        transport::TransportSession,
    },
    Error, Result,
};

use super::{
    routing::AllowedIps,
    timers::{REJECT_AFTER_TIME_SECS, REKEY_AFTER_TIME_SECS},
};

const SECOND_MICROS: u64 = 1_000_000;

struct TimedSession {
    transport: TransportSession,
    created_at_micros: u64,
}

/// Lifecycle signal emitted by [`PeerSessions::poll`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionEvent {
    RekeyDue,
    CurrentExpired,
}

/// Owns the active transport keypair and the previous receive keypair.
/// All methods require exclusive mutable access, making this type naturally safe
/// to keep behind a single peer task or a synchronization primitive.
#[derive(Default)]
pub struct PeerSessions {
    current: Option<TimedSession>,
    previous: Option<TimedSession>,
    rekey_reported: bool,
}

impl PeerSessions {
    pub const fn new() -> Self {
        Self {
            current: None,
            previous: None,
            rekey_reported: false,
        }
    }

    /// Install a new session, retaining the formerly current session for inbound
    /// packets until its reject-after-time deadline.
    pub fn install(&mut self, keys: SessionKeys, now_micros: u64) -> Result<()> {
        let local_index = keys.local_index;
        if local_index == 0
            || local_index == u32::MAX
            || self
                .current
                .as_ref()
                .is_some_and(|session| session.transport.local_index() == local_index)
            || self
                .previous
                .as_ref()
                .is_some_and(|session| session.transport.local_index() == local_index)
        {
            return Err(Error::InvalidHandshake);
        }
        self.previous = self.current.take();
        self.current = Some(TimedSession {
            transport: TransportSession::new(keys),
            created_at_micros: now_micros,
        });
        self.rekey_reported = false;
        Ok(())
    }

    pub fn current_local_index(&self) -> Option<u32> {
        self.current
            .as_ref()
            .map(|session| session.transport.local_index())
    }

    pub fn contains_receiver_index(&self, index: u32) -> bool {
        self.current
            .as_ref()
            .is_some_and(|session| session.transport.local_index() == index)
            || self
                .previous
                .as_ref()
                .is_some_and(|session| session.transport.local_index() == index)
    }

    /// Encrypt with the current send keypair only.
    pub fn seal(&mut self, inner_packet: &[u8], now_micros: u64) -> Result<Vec<u8>> {
        if self.current.as_ref().is_some_and(|session| {
            now_micros.saturating_sub(session.created_at_micros)
                >= REJECT_AFTER_TIME_SECS * SECOND_MICROS
        }) {
            return Err(Error::SessionNotReady);
        }
        self.current
            .as_mut()
            .ok_or(Error::SessionNotReady)?
            .transport
            .seal(inner_packet)
    }

    /// Dispatch an authenticated transport packet to current or previous keys.
    pub fn open(&mut self, datagram: &[u8], now_micros: u64) -> Result<Option<Vec<u8>>> {
        self.expire_previous(now_micros);
        if self.current.as_ref().is_some_and(|session| {
            now_micros.saturating_sub(session.created_at_micros)
                >= REJECT_AFTER_TIME_SECS * SECOND_MICROS
        }) {
            return Err(Error::InvalidHandshake);
        }
        let Message::TransportData(packet) = decode(datagram)? else {
            return Err(Error::MalformedPacket);
        };
        if let Some(current) = self.current.as_mut() {
            if current.transport.local_index() == packet.receiver {
                return current.transport.open(datagram);
            }
        }
        if let Some(previous) = self.previous.as_mut() {
            if previous.transport.local_index() == packet.receiver {
                return previous.transport.open(datagram);
            }
        }
        Err(Error::InvalidHandshake)
    }

    /// Authenticate/decrypt and enforce this peer's AllowedIPs source ownership.
    pub fn open_routed(
        &mut self,
        datagram: &[u8],
        now_micros: u64,
        routes: &AllowedIps,
        peer: usize,
    ) -> Result<Option<Vec<u8>>> {
        let packet = self.open(datagram, now_micros)?;
        if let Some(inner_packet) = packet.as_deref() {
            routes.validate_packet_source(peer, inner_packet)?;
        }
        Ok(packet)
    }

    /// Expire stale keys and report rekey/expiry work to the peer owner.
    pub fn poll(&mut self, now_micros: u64) -> Option<SessionEvent> {
        self.expire_sessions(now_micros);
        let current = self.current.as_ref()?;
        let age = now_micros.saturating_sub(current.created_at_micros);
        if age >= REJECT_AFTER_TIME_SECS * SECOND_MICROS {
            self.current = None;
            self.rekey_reported = false;
            return Some(SessionEvent::CurrentExpired);
        }
        if !self.rekey_reported
            && (age >= REKEY_AFTER_TIME_SECS * SECOND_MICROS || current.transport.needs_rekey())
        {
            self.rekey_reported = true;
            return Some(SessionEvent::RekeyDue);
        }
        None
    }

    fn expire_sessions(&mut self, now_micros: u64) {
        self.expire_previous(now_micros);
    }

    fn expire_previous(&mut self, now_micros: u64) {
        let reject_after = REJECT_AFTER_TIME_SECS * SECOND_MICROS;
        if self.previous.as_ref().is_some_and(|session| {
            now_micros.saturating_sub(session.created_at_micros) >= reject_after
        }) {
            self.previous = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: u64 = SECOND_MICROS;

    fn session_keys(local: u32, remote: u32, send_enabled: bool) -> SessionKeys {
        SessionKeys {
            sending: [local as u8; 32],
            receiving: [remote as u8; 32],
            send_enabled,
            local_index: local,
            remote_index: remote,
        }
    }

    #[test]
    fn retains_previous_receiver_index_until_reject_after_time() {
        let mut sessions = PeerSessions::new();
        sessions.install(session_keys(1, 101, true), 0).unwrap();
        sessions
            .install(session_keys(2, 102, true), 10 * SECOND)
            .unwrap();

        let mut old_sender = TransportSession::new(session_keys(101, 1, true));
        let packet = old_sender.seal(&[]).unwrap();
        assert_eq!(sessions.open(&packet, 20 * SECOND), Ok(None));
        assert_eq!(
            sessions.open(&packet, 180 * SECOND),
            Err(Error::InvalidHandshake)
        );
    }

    #[test]
    fn authenticated_inner_source_must_belong_to_this_peer() {
        let mut receiver = PeerSessions::new();
        receiver.install(session_keys(1, 101, true), 0).unwrap();
        let mut sender = TransportSession::new(session_keys(101, 1, true));
        let mut inner = [0u8; 20];
        inner[0] = 0x45;
        inner[2..4].copy_from_slice(&20u16.to_be_bytes());
        inner[12..16].copy_from_slice(&[10, 1, 2, 3]);
        let datagram = sender.seal(&inner).unwrap();

        let mut routes = AllowedIps::default();
        routes.insert("10.0.0.0/8".parse().unwrap(), 7).unwrap();
        assert_eq!(
            receiver.open_routed(&datagram, 1, &routes, 0),
            Err(Error::AuthenticationFailed)
        );
    }

    #[test]
    fn signals_rekey_once_and_expires_current_session() {
        let mut sessions = PeerSessions::new();
        sessions.install(session_keys(1, 101, true), 0).unwrap();
        assert_eq!(sessions.poll(119 * SECOND), None);
        assert_eq!(sessions.poll(120 * SECOND), Some(SessionEvent::RekeyDue));
        assert_eq!(sessions.poll(121 * SECOND), None);
        assert_eq!(
            sessions.poll(180 * SECOND),
            Some(SessionEvent::CurrentExpired)
        );
        assert_eq!(sessions.current_local_index(), None);
    }

    #[test]
    fn refuses_reuse_of_active_receiver_indices() {
        let mut sessions = PeerSessions::new();
        sessions.install(session_keys(1, 101, true), 0).unwrap();
        assert_eq!(
            sessions.install(session_keys(1, 102, true), 1),
            Err(Error::InvalidHandshake)
        );
    }
}
