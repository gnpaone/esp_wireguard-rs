//! WireGuard transport-data encryption, padding, and replay enforcement.

use alloc::vec::Vec;
use zeroize::Zeroize;

use crate::{
    crypto::{aead_decrypt, aead_encrypt},
    Error, Result,
};

use super::{
    handshake::SessionKeys,
    message::{decode, Message, TransportData, TRANSPORT_HEADER_LEN},
    replay::ReplayWindow,
};

const PADDING_MULTIPLE: usize = 16;
const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13);
const REKEY_AFTER_MESSAGES: u64 = 1 << 60;

/// Established WireGuard transport keys and packet counters for one session.
pub struct TransportSession {
    sending_key: [u8; 32],
    receiving_key: [u8; 32],
    local_index: u32,
    remote_index: u32,
    sending_counter: u64,
    receiving_window: ReplayWindow,
    send_enabled: bool,
}

impl TransportSession {
    pub fn new(keys: SessionKeys) -> Self {
        Self {
            sending_key: *keys.sending_key(),
            receiving_key: *keys.receiving_key(),
            local_index: keys.local_index,
            remote_index: keys.remote_index,
            sending_counter: 0,
            receiving_window: ReplayWindow::new(),
            send_enabled: keys.send_enabled,
        }
    }

    pub const fn local_index(&self) -> u32 {
        self.local_index
    }

    pub const fn remote_index(&self) -> u32 {
        self.remote_index
    }

    pub const fn needs_rekey(&self) -> bool {
        self.sending_counter >= REKEY_AFTER_MESSAGES
    }

    /// Encrypt one complete inner IP packet into a WireGuard UDP payload.
    /// An empty packet produces an authenticated keepalive.
    pub fn seal(&mut self, inner_packet: &[u8]) -> Result<Vec<u8>> {
        if !self.send_enabled {
            return Err(Error::SessionNotReady);
        }
        if self.sending_counter >= REJECT_AFTER_MESSAGES {
            return Err(Error::CounterExhausted);
        }
        let counter = self.sending_counter;
        self.sending_counter += 1;

        let padded_len = if inner_packet.is_empty() {
            0
        } else {
            inner_packet.len().div_ceil(PADDING_MULTIPLE) * PADDING_MULTIPLE
        };
        let mut padded = Vec::with_capacity(padded_len);
        padded.extend_from_slice(inner_packet);
        padded.resize(padded_len, 0);
        let encrypted = aead_encrypt(&self.sending_key, counter, &[], &padded)?;
        padded.zeroize();

        let mut datagram = Vec::with_capacity(TRANSPORT_HEADER_LEN + encrypted.len());
        let message = Message::TransportData(TransportData {
            receiver: self.remote_index,
            counter,
            encrypted_packet: &encrypted,
        });
        datagram.resize(message.encoded_len(), 0);
        message.encode(&mut datagram)?;
        Ok(datagram)
    }

    /// Authenticate, replay-check, and return the inner IP packet from a datagram.
    /// Authenticated empty transport packets are keepalives and return `Ok(None)`.
    pub fn open(&mut self, datagram: &[u8]) -> Result<Option<Vec<u8>>> {
        let Message::TransportData(packet) = decode(datagram)? else {
            return Err(Error::MalformedPacket);
        };
        if packet.receiver != self.local_index {
            return Err(Error::InvalidHandshake);
        }
        if packet.counter >= REJECT_AFTER_MESSAGES {
            return Err(Error::CounterExhausted);
        }
        let plaintext = aead_decrypt(
            &self.receiving_key,
            packet.counter,
            &[],
            packet.encrypted_packet,
        )?;
        if !self.receiving_window.check_and_mark(packet.counter) {
            return Err(Error::ReplayRejected);
        }
        self.send_enabled = true;
        if plaintext.is_empty() {
            return Ok(None);
        }
        let packet_len = inner_ip_packet_len(&plaintext)?;
        if plaintext[packet_len..].iter().any(|byte| *byte != 0) {
            return Err(Error::MalformedPacket);
        }
        Ok(Some(plaintext[..packet_len].to_vec()))
    }
}

impl Drop for TransportSession {
    fn drop(&mut self) {
        self.sending_key.zeroize();
        self.receiving_key.zeroize();
    }
}

fn inner_ip_packet_len(packet: &[u8]) -> Result<usize> {
    let version = packet.first().ok_or(Error::MalformedPacket)? >> 4;
    match version {
        4 => {
            if packet.len() < 20 {
                return Err(Error::MalformedPacket);
            }
            let header_len = usize::from(packet[0] & 0x0f) * 4;
            let packet_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            if header_len < 20 || header_len > packet_len || packet_len > packet.len() {
                return Err(Error::MalformedPacket);
            }
            Ok(packet_len)
        }
        6 => {
            if packet.len() < 40 {
                return Err(Error::MalformedPacket);
            }
            let packet_len = 40 + usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            if packet_len > packet.len() {
                return Err(Error::MalformedPacket);
            }
            Ok(packet_len)
        }
        _ => Err(Error::MalformedPacket),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::message::AEAD_TAG_LEN;

    fn connected_sessions() -> (TransportSession, TransportSession) {
        let a_to_b = [0x11; 32];
        let b_to_a = [0x22; 32];
        let a_keys = SessionKeys {
            sending: a_to_b,
            receiving: b_to_a,
            send_enabled: true,
            local_index: 10,
            remote_index: 20,
        };
        let b_keys = SessionKeys {
            sending: b_to_a,
            receiving: a_to_b,
            send_enabled: true,
            local_index: 20,
            remote_index: 10,
        };
        (TransportSession::new(a_keys), TransportSession::new(b_keys))
    }

    fn ipv4_packet() -> [u8; 20] {
        let mut packet = [0u8; 20];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&20u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 1;
        packet
    }

    #[test]
    fn encrypts_and_decrypts_inner_packet_with_padding() {
        let (mut sender, mut receiver) = connected_sessions();
        let inner = ipv4_packet();
        let datagram = sender.seal(&inner).unwrap();
        assert_eq!(datagram.len(), TRANSPORT_HEADER_LEN + 32 + AEAD_TAG_LEN);
        assert_eq!(receiver.open(&datagram).unwrap(), Some(inner.to_vec()));
        assert_eq!(receiver.open(&datagram), Err(Error::ReplayRejected));
    }

    #[test]
    fn authenticates_before_advancing_replay_window() {
        let (mut sender, mut receiver) = connected_sessions();
        let inner = ipv4_packet();
        let datagram = sender.seal(&inner).unwrap();
        let mut corrupt = datagram.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        assert_eq!(receiver.open(&corrupt), Err(Error::AuthenticationFailed));
        assert_eq!(receiver.open(&datagram).unwrap(), Some(inner.to_vec()));
    }

    #[test]
    fn sends_and_accepts_authenticated_keepalive() {
        let (mut sender, mut receiver) = connected_sessions();
        let datagram = sender.seal(&[]).unwrap();
        assert_eq!(datagram.len(), TRANSPORT_HEADER_LEN + AEAD_TAG_LEN);
        assert_eq!(receiver.open(&datagram).unwrap(), None);
    }

    #[test]
    fn responder_cannot_send_until_authenticated_initiator_packet() {
        let sender_keys = SessionKeys {
            sending: [0x11; 32],
            receiving: [0x22; 32],
            send_enabled: true,
            local_index: 10,
            remote_index: 20,
        };
        let responder_keys = SessionKeys {
            sending: [0x22; 32],
            receiving: [0x11; 32],
            send_enabled: false,
            local_index: 20,
            remote_index: 10,
        };
        let mut sender = TransportSession::new(sender_keys);
        let mut responder = TransportSession::new(responder_keys);
        assert_eq!(responder.seal(&[]), Err(Error::SessionNotReady));
        let packet = sender.seal(&ipv4_packet()).unwrap();
        assert!(responder.open(&packet).unwrap().is_some());
        assert!(responder.seal(&[]).is_ok());
    }

    #[test]
    fn rejects_receive_counters_at_wireguard_limit() {
        let (mut sender, mut receiver) = connected_sessions();
        let inner = ipv4_packet();
        let mut datagram = sender.seal(&inner).unwrap();
        datagram[8..16].copy_from_slice(&REJECT_AFTER_MESSAGES.to_le_bytes());
        assert_eq!(receiver.open(&datagram), Err(Error::CounterExhausted));
    }

    #[test]
    fn rejects_unknown_inner_ip_version() {
        let mut packet = ipv4_packet();
        packet[0] = 0x75;
        assert_eq!(inner_ip_packet_len(&packet), Err(Error::MalformedPacket));
    }
}
