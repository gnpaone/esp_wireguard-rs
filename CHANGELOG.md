# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.1] - 2026-12-12

### Changed
- Widen `esp-idf-svc` (`>=0.53, <0.55`) and `esp-idf-sys` (`>=0.38, <0.40`) dependency ranges to support `esp-idf-svc` 0.54.x and `esp-idf-sys` 0.39.x.
- Remove redundant `package.homepage` field from `Cargo.toml`.

## [0.1.0] - 2026-12-12

### Added
- `no_std` + `alloc` WireGuard protocol core:
  - Key types (`Key`, `PrivateKey`, `PublicKey`) with base64 encoding and zeroization on drop.
  - Cryptographic primitives (BLAKE2s-256, HMAC-BLAKE2s, KDF1/2/3, X25519, ChaCha20-Poly1305).
  - Little-endian wire message encoding and bounds-checked decoding.
  - `Noise_IKpsk2` initiator and responder handshake state machines with anti-replay timestamp checks and rate limiting.
  - Rotating `CookieJar` / `CookieCache` and MAC2 challenge handling.
  - 8192-counter sliding replay window and padded transport session encryption/decryption.
  - Longest-prefix `AllowedIps` routing and source address verification.
  - Per-peer session lifecycle, rekey/expiry timers, and `WireGuardDevice` multi-peer dispatcher.
  - Opt-in STUN Binding Request/Response helpers (`protocol::stun`).
- `std` bounded packet handoff queue (`transport_queue::bounded_packet_queue`).
- `esp-idf` feature adapters:
  - `EspIdfRandom` and `EspIdfClock`.
  - `EspIdfUdpSocket`, `EspIdfNetifDriver`, and `queued_transmitter`.
  - `EspIdfWireGuardPump` (with opt-in STUN responder via `enable_stun`) and `EspIdfWireGuardService`.
