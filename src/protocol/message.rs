//! WireGuard message framing. Multi-byte fields use little-endian encoding as
//! specified by the WireGuard protocol; all packet parsing is bounds-checked.

use crate::{Error, Result};

pub const HANDSHAKE_INITIATION_LEN: usize = 148;
pub const HANDSHAKE_RESPONSE_LEN: usize = 92;
pub const COOKIE_REPLY_LEN: usize = 64;
pub const TRANSPORT_HEADER_LEN: usize = 16;
pub const AEAD_TAG_LEN: usize = 16;

const TYPE_INITIATION: u32 = 1;
const TYPE_RESPONSE: u32 = 2;
const TYPE_COOKIE_REPLY: u32 = 3;
const TYPE_TRANSPORT: u32 = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HandshakeInitiation {
    pub sender: u32,
    pub ephemeral: [u8; 32],
    pub encrypted_static: [u8; 48],
    pub encrypted_timestamp: [u8; 28],
    pub mac1: [u8; 16],
    pub mac2: [u8; 16],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HandshakeResponse {
    pub sender: u32,
    pub receiver: u32,
    pub ephemeral: [u8; 32],
    pub encrypted_nothing: [u8; 16],
    pub mac1: [u8; 16],
    pub mac2: [u8; 16],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CookieReply {
    pub receiver: u32,
    pub nonce: [u8; 24],
    pub encrypted_cookie: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransportData<'a> {
    pub receiver: u32,
    pub counter: u64,
    pub encrypted_packet: &'a [u8],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Message<'a> {
    HandshakeInitiation(HandshakeInitiation),
    HandshakeResponse(HandshakeResponse),
    CookieReply(CookieReply),
    TransportData(TransportData<'a>),
}

impl Message<'_> {
    pub fn encoded_len(&self) -> usize {
        match self {
            Self::HandshakeInitiation(_) => HANDSHAKE_INITIATION_LEN,
            Self::HandshakeResponse(_) => HANDSHAKE_RESPONSE_LEN,
            Self::CookieReply(_) => COOKIE_REPLY_LEN,
            Self::TransportData(packet) => TRANSPORT_HEADER_LEN + packet.encrypted_packet.len(),
        }
    }

    /// Encode this message into caller-owned storage.
    pub fn encode(&self, output: &mut [u8]) -> Result<usize> {
        let required = self.encoded_len();
        if output.len() < required {
            return Err(Error::MalformedPacket);
        }
        output[..required].fill(0);
        match self {
            Self::HandshakeInitiation(message) => {
                put_u32(output, 0, TYPE_INITIATION);
                put_u32(output, 4, message.sender);
                output[8..40].copy_from_slice(&message.ephemeral);
                output[40..88].copy_from_slice(&message.encrypted_static);
                output[88..116].copy_from_slice(&message.encrypted_timestamp);
                output[116..132].copy_from_slice(&message.mac1);
                output[132..148].copy_from_slice(&message.mac2);
            }
            Self::HandshakeResponse(message) => {
                put_u32(output, 0, TYPE_RESPONSE);
                put_u32(output, 4, message.sender);
                put_u32(output, 8, message.receiver);
                output[12..44].copy_from_slice(&message.ephemeral);
                output[44..60].copy_from_slice(&message.encrypted_nothing);
                output[60..76].copy_from_slice(&message.mac1);
                output[76..92].copy_from_slice(&message.mac2);
            }
            Self::CookieReply(message) => {
                put_u32(output, 0, TYPE_COOKIE_REPLY);
                put_u32(output, 4, message.receiver);
                output[8..32].copy_from_slice(&message.nonce);
                output[32..64].copy_from_slice(&message.encrypted_cookie);
            }
            Self::TransportData(message) => {
                if message.encrypted_packet.len() < AEAD_TAG_LEN {
                    return Err(Error::MalformedPacket);
                }
                put_u32(output, 0, TYPE_TRANSPORT);
                put_u32(output, 4, message.receiver);
                output[8..16].copy_from_slice(&message.counter.to_le_bytes());
                output[16..required].copy_from_slice(message.encrypted_packet);
            }
        }
        Ok(required)
    }
}

/// Parse one complete WireGuard UDP payload. The returned transport payload
/// borrows the input datagram and does not allocate.
pub fn decode(input: &[u8]) -> Result<Message<'_>> {
    if input.len() < 4 {
        return Err(Error::MalformedPacket);
    }
    let message_type = read_u32(input, 0)?;
    match message_type {
        TYPE_INITIATION if input.len() == HANDSHAKE_INITIATION_LEN => {
            Ok(Message::HandshakeInitiation(HandshakeInitiation {
                sender: read_u32(input, 4)?,
                ephemeral: copy_array(&input[8..40]),
                encrypted_static: copy_array(&input[40..88]),
                encrypted_timestamp: copy_array(&input[88..116]),
                mac1: copy_array(&input[116..132]),
                mac2: copy_array(&input[132..148]),
            }))
        }
        TYPE_RESPONSE if input.len() == HANDSHAKE_RESPONSE_LEN => {
            Ok(Message::HandshakeResponse(HandshakeResponse {
                sender: read_u32(input, 4)?,
                receiver: read_u32(input, 8)?,
                ephemeral: copy_array(&input[12..44]),
                encrypted_nothing: copy_array(&input[44..60]),
                mac1: copy_array(&input[60..76]),
                mac2: copy_array(&input[76..92]),
            }))
        }
        TYPE_COOKIE_REPLY if input.len() == COOKIE_REPLY_LEN => {
            Ok(Message::CookieReply(CookieReply {
                receiver: read_u32(input, 4)?,
                nonce: copy_array(&input[8..32]),
                encrypted_cookie: copy_array(&input[32..64]),
            }))
        }
        TYPE_TRANSPORT if input.len() >= TRANSPORT_HEADER_LEN + AEAD_TAG_LEN => {
            Ok(Message::TransportData(TransportData {
                receiver: read_u32(input, 4)?,
                counter: u64::from_le_bytes(copy_array(&input[8..16])),
                encrypted_packet: &input[TRANSPORT_HEADER_LEN..],
            }))
        }
        _ => Err(Error::MalformedPacket),
    }
}

fn put_u32(output: &mut [u8], offset: usize, value: u32) {
    output[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn read_u32(input: &[u8], offset: usize) -> Result<u32> {
    let bytes = input
        .get(offset..offset + 4)
        .ok_or(Error::MalformedPacket)?;
    Ok(u32::from_le_bytes(copy_array(bytes)))
}

fn copy_array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    let mut output = [0; N];
    output.copy_from_slice(bytes);
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initiation_encodes_little_endian_header_and_round_trips() {
        let message = Message::HandshakeInitiation(HandshakeInitiation {
            sender: 0x1234_5678,
            ephemeral: [1; 32],
            encrypted_static: [2; 48],
            encrypted_timestamp: [3; 28],
            mac1: [4; 16],
            mac2: [5; 16],
        });
        let mut encoded = [0u8; HANDSHAKE_INITIATION_LEN];
        assert_eq!(
            message.encode(&mut encoded).unwrap(),
            HANDSHAKE_INITIATION_LEN
        );
        assert_eq!(&encoded[..8], &[1, 0, 0, 0, 0x78, 0x56, 0x34, 0x12]);
        assert_eq!(decode(&encoded).unwrap(), message);
    }

    #[test]
    fn transport_round_trips_without_copying_payload() {
        let encrypted = [0xa5; 19];
        let message = Message::TransportData(TransportData {
            receiver: 0x0102_0304,
            counter: 0x0102_0304_0506_0708,
            encrypted_packet: &encrypted,
        });
        let mut output = [0; TRANSPORT_HEADER_LEN + 19];
        message.encode(&mut output).unwrap();
        assert_eq!(&output[8..16], &[8, 7, 6, 5, 4, 3, 2, 1]);
        assert_eq!(decode(&output).unwrap(), message);
    }

    #[test]
    fn rejects_reserved_bytes_bad_lengths_and_missing_tag() {
        assert_eq!(decode(&[1, 0, 0]), Err(Error::MalformedPacket));
        let mut initiation = [0; HANDSHAKE_INITIATION_LEN];
        initiation[0] = 1;
        initiation[2] = 1;
        assert_eq!(decode(&initiation), Err(Error::MalformedPacket));
        assert_eq!(
            decode(&[4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            Err(Error::MalformedPacket)
        );
    }

    #[test]
    fn rejects_output_buffer_that_is_too_small() {
        let message = Message::CookieReply(CookieReply {
            receiver: 1,
            nonce: [0; 24],
            encrypted_cookie: [0; 32],
        });
        assert_eq!(
            message.encode(&mut [0; COOKIE_REPLY_LEN - 1]),
            Err(Error::MalformedPacket)
        );
    }
}
