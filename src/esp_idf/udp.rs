//! Safe outer UDP transport built on ESP-IDF's BSD-socket-compatible std layer.
//!
//! This uses the active ESP-NETIF/lwIP routing configuration; it does not create
//! a virtual interface or alter the system route table.

use core::time::Duration;
use std::io;
use std::net::{SocketAddr, UdpSocket};

/// Owned UDP socket for exchanging WireGuard protocol datagrams.
pub struct EspIdfUdpSocket {
    socket: UdpSocket,
}

impl EspIdfUdpSocket {
    /// Bind the socket to a local IPv4 or IPv6 address and port.
    pub fn bind(local: SocketAddr) -> io::Result<Self> {
        Ok(Self {
            socket: UdpSocket::bind(local)?,
        })
    }

    /// Send one complete WireGuard UDP payload to a resolved peer endpoint.
    pub fn send_to(&self, datagram: &[u8], endpoint: SocketAddr) -> io::Result<usize> {
        self.socket.send_to(datagram, endpoint)
    }

    /// Receive one datagram into caller-owned storage. Returns its length and
    /// source endpoint; a too-small buffer truncates the datagram as usual for UDP.
    pub fn recv_from(&self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.socket.recv_from(buffer)
    }

    /// Configure nonblocking operation. In nonblocking mode `recv_from` returns
    /// `WouldBlock` when no packet is ready.
    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.socket.set_nonblocking(nonblocking)
    }

    /// Set a receive timeout, or clear it with `None`.
    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.socket.set_read_timeout(timeout)
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
}
