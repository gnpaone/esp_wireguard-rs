use alloc::{string::String, vec::Vec};
use ipnet::IpNet;

use crate::{Error, Key, PrivateKey, PublicKey, Result};

/// Configuration for a remote WireGuard peer.
#[derive(Clone, Debug)]
pub struct PeerConfig {
    public_key: PublicKey,
    preshared_key: Option<Key>,
    endpoint: Option<String>,
    port: u16,
    allowed_ips: Vec<IpNet>,
    persistent_keepalive_secs: Option<u16>,
}

impl PeerConfig {
    pub fn new(public_key: PublicKey) -> Self {
        Self {
            public_key,
            preshared_key: None,
            endpoint: None,
            port: 51820,
            allowed_ips: Vec::new(),
            persistent_keepalive_secs: None,
        }
    }

    pub fn preshared_key(mut self, key: Key) -> Self {
        self.preshared_key = Some(key);
        self
    }

    /// Configure a numeric IP address or hostname. DNS resolution belongs to the transport.
    pub fn endpoint(mut self, host: impl Into<String>, port: u16) -> Self {
        self.endpoint = Some(host.into());
        self.port = port;
        self
    }

    pub fn allowed_ip(mut self, network: IpNet) -> Self {
        self.allowed_ips.push(network);
        self
    }

    pub fn persistent_keepalive(mut self, seconds: u16) -> Self {
        self.persistent_keepalive_secs = (seconds != 0).then_some(seconds);
        self
    }

    pub const fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    pub const fn preshared_key_ref(&self) -> Option<&Key> {
        self.preshared_key.as_ref()
    }

    pub fn endpoint_host(&self) -> Option<&str> {
        match &self.endpoint {
            Some(host) => Some(host.as_str()),
            None => None,
        }
    }

    pub const fn endpoint_port(&self) -> u16 {
        self.port
    }

    pub fn allowed_ips(&self) -> &[IpNet] {
        &self.allowed_ips
    }

    pub const fn persistent_keepalive_secs(&self) -> Option<u16> {
        self.persistent_keepalive_secs
    }
}

/// Validated device configuration.
#[derive(Clone, Debug)]
pub struct WireGuardConfig {
    private_key: PrivateKey,
    listen_port: u16,
    peers: Vec<PeerConfig>,
}

impl WireGuardConfig {
    pub fn builder() -> WireGuardConfigBuilder {
        WireGuardConfigBuilder::default()
    }

    pub const fn private_key(&self) -> &PrivateKey {
        &self.private_key
    }

    pub const fn listen_port(&self) -> u16 {
        self.listen_port
    }

    pub fn peers(&self) -> &[PeerConfig] {
        &self.peers
    }
}

/// Builder for [`WireGuardConfig`].
#[derive(Default)]
pub struct WireGuardConfigBuilder {
    private_key: Option<PrivateKey>,
    listen_port: u16,
    peers: Vec<PeerConfig>,
}

impl WireGuardConfigBuilder {
    pub fn private_key(mut self, key: PrivateKey) -> Self {
        self.private_key = Some(key);
        self
    }

    pub fn listen_port(mut self, port: u16) -> Self {
        self.listen_port = port;
        self
    }

    pub fn peer(mut self, peer: PeerConfig) -> Self {
        self.peers.push(peer);
        self
    }

    pub fn build(self) -> Result<WireGuardConfig> {
        let private_key = self.private_key.ok_or(Error::MissingPrivateKey)?;
        if self.peers.is_empty() {
            return Err(Error::MissingPeer);
        }
        if self.peers.iter().any(|peer| peer.port == 0) {
            return Err(Error::InvalidEndpoint);
        }
        for (index, peer) in self.peers.iter().enumerate() {
            if self.peers[..index]
                .iter()
                .any(|previous| previous.public_key == peer.public_key)
            {
                return Err(Error::InvalidConfiguration("duplicate peer public key"));
            }
        }
        Ok(WireGuardConfig {
            private_key,
            listen_port: self.listen_port,
            peers: self.peers,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer() -> PeerConfig {
        PeerConfig::new(PublicKey::from_bytes([7; 32]))
            .endpoint("vpn.example", 51820)
            .allowed_ip("0.0.0.0/0".parse().unwrap())
            .persistent_keepalive(25)
    }

    #[test]
    fn validates_required_device_and_peer_configuration() {
        assert_eq!(
            WireGuardConfig::builder().build().unwrap_err(),
            Error::MissingPrivateKey
        );
        assert_eq!(
            WireGuardConfig::builder()
                .private_key(PrivateKey::from_bytes([9; 32]))
                .build()
                .unwrap_err(),
            Error::MissingPeer
        );
    }

    #[test]
    fn builds_owned_peer_configuration() {
        let config = WireGuardConfig::builder()
            .private_key(PrivateKey::from_bytes([9; 32]))
            .peer(peer())
            .build()
            .unwrap();
        assert_eq!(config.peers()[0].endpoint_host(), Some("vpn.example"));
        assert_eq!(config.peers()[0].persistent_keepalive_secs(), Some(25));
    }
}
