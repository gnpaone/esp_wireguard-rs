# esp-wireguard

[![crates.io](https://img.shields.io/crates/v/esp-wireguard.svg)](https://crates.io/crates/esp-wireguard)
[![docs.rs](https://docs.rs/esp-wireguard/badge.svg)](https://docs.rs/esp-wireguard)
[![License](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](LICENSE-MIT)

WireGuard implementation in Rust for ESP-IDF and embedded targets.

The protocol core (`no_std` + `alloc`) implements Noise_IKpsk2 handshakes, X25519/ChaCha20-Poly1305/BLAKE2s crypto, cookie/MAC2 rate-limiting, 8192-packet sliding replay windows, AllowedIPs routing, and per-peer rekey/keepalive timers without tying itself to any socket or OS runtime. Enabling the `esp-idf` feature adds ESP-IDF hardware RNG, monotonic clock, nonblocking UDP pump, bounded packet queue, and `EspNetif` driver adapters.

## Installation

```toml
[dependencies]
# Protocol core (with std enabled by default)
esp-wireguard = "0.1"

# Core only (no_std + alloc)
# esp-wireguard = { version = "0.1", default-features = false }

# With ESP-IDF socket, pump, netif, RNG, and timer adapters
# esp-wireguard = { version = "0.1", features = ["esp-idf"] }
```

Features:

- `std` (default): enables `std::error::Error` for `Error` and `transport_queue::bounded_packet_queue`.
- `esp-idf`: pulls in `esp-idf-svc` and `esp-idf-sys` and exposes `esp_wireguard::esp_idf`.

## Usage

### Configuring a device

```rust
use esp_wireguard::{
    PeerConfig, PrivateKey, PublicKey, RandomSource, Result, WireGuardConfig, WireGuardDevice,
};

fn build_device(rng: &mut impl RandomSource, peer_b64: &str) -> Result<WireGuardDevice> {
    let local_key = PrivateKey::generate(rng)?;
    let peer_key = PublicKey::from_base64(peer_b64)?;

    let peer = PeerConfig::new(peer_key)
        .endpoint("198.51.100.1", 51820)
        .allowed_ip("10.0.0.0/24".parse().unwrap())
        .persistent_keepalive(25);

    let config = WireGuardConfig::builder()
        .private_key(local_key)
        .listen_port(51820)
        .peer(peer)
        .build()?;

    WireGuardDevice::new(config)
}
```

`WireGuardDevice` is transport-agnostic: feed incoming UDP datagrams to `receive_datagram`, call `send` for outbound inner IP packets, and call `poll` periodically to drive handshakes, keepalives, and key expiry.

### ESP-IDF runtime (`features = ["esp-idf"]`)

With `esp-idf` enabled, `EspIdfWireGuardPump` binds a `WireGuardDevice` to a nonblocking `EspIdfUdpSocket`, and `EspIdfWireGuardService` runs the poll loop on a dedicated thread alongside a `bounded_packet_queue` connected to `EspIdfNetifDriver`:

- `EspIdfRandom` / `EspIdfClock` implement `RandomSource` and `MonotonicClock` using `esp_fill_random` and `esp_timer_get_time`.
- `queued_transmitter` wraps a `PacketSender` for use as the `EspNetifDriver` TX callback so lwIP callbacks never block on crypto or UDP I/O.
- `EspIdfWireGuardPump::enable_stun` can optionally answer STUN Binding Requests on the WireGuard UDP port if ICE/NAT hole-punching runs on the same socket (disabled by default).

Applications still configure and attach the `EspNetif` IP/netmask/MTU and supply a `Tai64nClock` implementation for initiation timestamps.

## Testing

```sh
cargo test --lib
cargo check --no-default-features
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo doc --no-deps
```

## License

Dual-licensed under MIT ([LICENSE-MIT](LICENSE-MIT)) or Apache-2.0 ([LICENSE-APACHE](LICENSE-APACHE)), at your option.
