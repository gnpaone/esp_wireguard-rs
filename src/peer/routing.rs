//! AllowedIPs longest-prefix routing and authenticated source validation.

use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;

use crate::{Error, Result, WireGuardConfig};

#[derive(Clone, Debug)]
struct Route {
    network: IpNet,
    peer: usize,
}

/// Allocation-bounded route list built once from peer configuration.
/// Packet lookups perform no heap allocation.
#[derive(Clone, Debug, Default)]
pub struct AllowedIps {
    routes: Vec<Route>,
}

impl AllowedIps {
    pub fn from_config(config: &WireGuardConfig) -> Result<Self> {
        let mut table = Self::default();
        for (peer, config) in config.peers().iter().enumerate() {
            for network in config.allowed_ips() {
                table.insert(*network, peer)?;
            }
        }
        Ok(table)
    }

    /// Add a network for a peer. An exact prefix cannot belong to two peers.
    pub fn insert(&mut self, network: IpNet, peer: usize) -> Result<()> {
        if self
            .routes
            .iter()
            .any(|route| route.network == network && route.peer != peer)
        {
            return Err(Error::InvalidConfiguration(
                "an AllowedIP prefix cannot be assigned to multiple peers",
            ));
        }
        if let Some(route) = self
            .routes
            .iter_mut()
            .find(|route| route.network == network)
        {
            route.peer = peer;
        } else {
            self.routes.push(Route { network, peer });
        }
        Ok(())
    }

    pub fn peer_for_address(&self, address: IpAddr) -> Option<usize> {
        self.routes
            .iter()
            .filter(|route| route.network.contains(&address))
            .max_by_key(|route| route.network.prefix_len())
            .map(|route| route.peer)
    }

    /// Select the configured peer for an outbound inner IP packet destination.
    pub fn peer_for_packet(&self, packet: &[u8]) -> Result<usize> {
        let (_, destination) = packet_addresses(packet)?;
        self.peer_for_address(destination).ok_or(Error::NoRoute)
    }

    /// Check that an authenticated packet's source address belongs to its peer.
    pub fn validate_packet_source(&self, peer: usize, packet: &[u8]) -> Result<()> {
        let (source, _) = packet_addresses(packet)?;
        if self.peer_for_address(source) == Some(peer) {
            Ok(())
        } else {
            Err(Error::AuthenticationFailed)
        }
    }
}

fn packet_addresses(packet: &[u8]) -> Result<(IpAddr, IpAddr)> {
    let version = packet.first().ok_or(Error::MalformedPacket)? >> 4;
    match version {
        4 => {
            if packet.len() < 20 {
                return Err(Error::MalformedPacket);
            }
            let header_len = usize::from(packet[0] & 0x0f) * 4;
            let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            if header_len < 20 || header_len > total_len || total_len > packet.len() {
                return Err(Error::MalformedPacket);
            }
            let source = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
            let destination = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
            Ok((source.into(), destination.into()))
        }
        6 => {
            if packet.len() < 40 {
                return Err(Error::MalformedPacket);
            }
            let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            if 40 + payload_len > packet.len() {
                return Err(Error::MalformedPacket);
            }
            let source = Ipv6Addr::from(
                <[u8; 16]>::try_from(&packet[8..24]).map_err(|_| Error::MalformedPacket)?,
            );
            let destination = Ipv6Addr::from(
                <[u8; 16]>::try_from(&packet[24..40]).map_err(|_| Error::MalformedPacket)?,
            );
            Ok((source.into(), destination.into()))
        }
        _ => Err(Error::MalformedPacket),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_packet(source: [u8; 4], destination: [u8; 4]) -> [u8; 20] {
        let mut packet = [0u8; 20];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&20u16.to_be_bytes());
        packet[12..16].copy_from_slice(&source);
        packet[16..20].copy_from_slice(&destination);
        packet
    }

    #[test]
    fn chooses_longest_prefix_and_checks_source_ownership() {
        let mut routes = AllowedIps::default();
        routes.insert("10.0.0.0/8".parse().unwrap(), 0).unwrap();
        routes.insert("10.42.0.0/16".parse().unwrap(), 1).unwrap();
        let packet = ipv4_packet([10, 42, 7, 9], [10, 42, 8, 1]);
        assert_eq!(routes.peer_for_packet(&packet), Ok(1));
        assert_eq!(routes.validate_packet_source(1, &packet), Ok(()));
        assert_eq!(
            routes.validate_packet_source(0, &packet),
            Err(Error::AuthenticationFailed)
        );
    }

    #[test]
    fn rejects_duplicate_exact_prefixes_between_peers() {
        let mut routes = AllowedIps::default();
        routes.insert("192.0.2.0/24".parse().unwrap(), 1).unwrap();
        assert_eq!(
            routes.insert("192.0.2.0/24".parse().unwrap(), 2),
            Err(Error::InvalidConfiguration(
                "an AllowedIP prefix cannot be assigned to multiple peers"
            ))
        );
    }

    #[test]
    fn selects_ipv6_route_and_rejects_malformed_packets() {
        let mut routes = AllowedIps::default();
        routes.insert("2001:db8::/32".parse().unwrap(), 4).unwrap();
        let mut packet = [0u8; 40];
        packet[0] = 0x60;
        packet[24..40].copy_from_slice(&"2001:db8::1234".parse::<Ipv6Addr>().unwrap().octets());
        assert_eq!(routes.peer_for_packet(&packet), Ok(4));
        assert_eq!(routes.peer_for_packet(&[0; 3]), Err(Error::MalformedPacket));
    }
}
