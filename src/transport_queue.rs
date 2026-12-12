//! Bounded packet handoff for separating interface callbacks from WireGuard work.

use alloc::vec::Vec;
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketQueueError {
    InvalidCapacity,
    PacketTooLarge,
    Full,
    Closed,
}

/// Cloneable, nonblocking producer suitable for an ESP-NETIF transmit callback.
#[derive(Clone)]
pub struct PacketSender {
    sender: SyncSender<Vec<u8>>,
    max_packet_size: usize,
}

/// Single-consumer packet queue endpoint, intended to be owned by the pump task.
pub struct PacketReceiver {
    receiver: Receiver<Vec<u8>>,
}

/// Create a bounded packet queue. `max_packet_size` is checked before copying.
pub fn bounded_packet_queue(
    capacity: usize,
    max_packet_size: usize,
) -> Result<(PacketSender, PacketReceiver), PacketQueueError> {
    if capacity == 0 || max_packet_size == 0 {
        return Err(PacketQueueError::InvalidCapacity);
    }
    let (sender, receiver) = mpsc::sync_channel(capacity);
    Ok((
        PacketSender {
            sender,
            max_packet_size,
        },
        PacketReceiver { receiver },
    ))
}

impl PacketSender {
    /// Copy one borrowed interface packet into the bounded queue without waiting.
    pub fn try_send(&self, packet: &[u8]) -> Result<(), PacketQueueError> {
        if packet.len() > self.max_packet_size {
            return Err(PacketQueueError::PacketTooLarge);
        }
        self.sender
            .try_send(packet.to_vec())
            .map_err(|error| match error {
                TrySendError::Full(_) => PacketQueueError::Full,
                TrySendError::Disconnected(_) => PacketQueueError::Closed,
            })
    }
}

impl PacketReceiver {
    /// Return the next packet, or `Ok(None)` if the queue is currently empty.
    pub fn try_recv(&self) -> Result<Option<Vec<u8>>, PacketQueueError> {
        match self.receiver.try_recv() {
            Ok(packet) => Ok(Some(packet)),
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => Err(PacketQueueError::Closed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_handoff_is_nonblocking_and_enforces_packet_capacity() {
        let (sender, receiver) = bounded_packet_queue(1, 4).unwrap();
        sender.try_send(&[1, 2, 3, 4]).unwrap();
        assert_eq!(sender.try_send(&[5]), Err(PacketQueueError::Full));
        assert_eq!(
            sender.try_send(&[0; 5]),
            Err(PacketQueueError::PacketTooLarge)
        );
        assert_eq!(receiver.try_recv().unwrap(), Some(vec![1, 2, 3, 4]));
        assert_eq!(receiver.try_recv().unwrap(), None);
    }

    #[test]
    fn reports_closed_receiver() {
        let (sender, receiver) = bounded_packet_queue(1, 8).unwrap();
        drop(receiver);
        assert_eq!(sender.try_send(&[1]), Err(PacketQueueError::Closed));
    }
}
