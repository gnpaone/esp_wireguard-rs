//! STUN message detection and binding response generator (RFC 5389 / ICE).

use core::net::SocketAddr;

/// Check if the incoming UDP datagram is a STUN Binding Request (RFC 5389 / ICE check).
pub fn is_stun_binding_request(data: &[u8]) -> bool {
    data.len() >= 20 && data[0] == 0x00 && data[1] == 0x01 && data[4..8] == [0x21, 0x12, 0xa4, 0x42]
}

/// Compute SHA-1 digest (RFC 3174).
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h0 = 0x67452301u32;
    let mut h1 = 0xEFCDAB89u32;
    let mut h2 = 0x98BADCFEu32;
    let mut h3 = 0x10325476u32;
    let mut h4 = 0xC3D2E1F0u32;

    let bit_len = (data.len() as u64) * 8;
    let mut padded = alloc::vec::Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (i, w_val) in w[..16].iter_mut().enumerate() {
            *w_val = u32::from_be_bytes(chunk[i * 4..(i + 1) * 4].try_into().unwrap());
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let mut a = h0;
        let mut b = h1;
        let mut c = h2;
        let mut d = h3;
        let mut e = h4;

        for (i, &w_i) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(w_i);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

/// Compute HMAC-SHA1 (RFC 2104 / RFC 2202).
pub fn hmac_sha1(key: &[u8], message: &[u8]) -> [u8; 20] {
    let mut k_pad = [0u8; 64];
    if key.len() > 64 {
        let hashed_key = sha1(key);
        k_pad[..20].copy_from_slice(&hashed_key);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }

    let mut i_key_pad = [0u8; 64];
    let mut o_key_pad = [0u8; 64];
    for i in 0..64 {
        i_key_pad[i] = k_pad[i] ^ 0x36;
        o_key_pad[i] = k_pad[i] ^ 0x5c;
    }

    let mut inner_data = alloc::vec::Vec::with_capacity(64 + message.len());
    inner_data.extend_from_slice(&i_key_pad);
    inner_data.extend_from_slice(message);
    let inner_hash = sha1(&inner_data);

    let mut outer_data = alloc::vec::Vec::with_capacity(64 + 20);
    outer_data.extend_from_slice(&o_key_pad);
    outer_data.extend_from_slice(&inner_hash);
    sha1(&outer_data)
}

/// Build a STUN Binding Success Response (RFC 5389 / RFC 8445) answering the given binding request.
/// Includes XOR-MAPPED-ADDRESS, MESSAGE-INTEGRITY (if password provided), and FINGERPRINT.
pub fn build_stun_binding_response(
    request: &[u8],
    source: SocketAddr,
    password: Option<&[u8]>,
) -> Option<alloc::vec::Vec<u8>> {
    if !is_stun_binding_request(request) {
        return None;
    }
    let ipv4 = match source {
        SocketAddr::V4(addr) => addr,
        SocketAddr::V6(_) => return None,
    };

    if let Some(pwd) = password {
        // 20 header + 12 (XOR-MAPPED-ADDRESS) + 24 (MESSAGE-INTEGRITY) + 8 (FINGERPRINT) = 64 bytes
        let mut resp = [0u8; 64];
        resp[0..2].copy_from_slice(&0x0101u16.to_be_bytes()); // Binding Success
        resp[2..4].copy_from_slice(&44u16.to_be_bytes()); // Total attr length = 12 + 24 + 8
        resp[4..8].copy_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
        resp[8..20].copy_from_slice(&request[8..20]); // Echo Transaction ID

        // Attr 1: XOR-MAPPED-ADDRESS (Type 0x0020, Len 8)
        resp[20..22].copy_from_slice(&0x0020u16.to_be_bytes());
        resp[22..24].copy_from_slice(&8u16.to_be_bytes());
        resp[24] = 0x00; // Reserved
        resp[25] = 0x01; // IPv4
        let xport = (ipv4.port() ^ 0x2112).to_be_bytes();
        resp[26..28].copy_from_slice(&xport);
        let ip_u32 = u32::from(*ipv4.ip());
        let xip = (ip_u32 ^ 0x2112_a442).to_be_bytes();
        resp[28..32].copy_from_slice(&xip);

        // Attr 2: MESSAGE-INTEGRITY (Type 0x0008, Len 20)
        // RFC 5389 Section 15.4: Length field in header must temporarily reflect length
        // including MESSAGE-INTEGRITY (12 + 24 = 36 bytes)
        resp[2..4].copy_from_slice(&36u16.to_be_bytes());
        let hmac = hmac_sha1(pwd, &resp[..32]);
        resp[2..4].copy_from_slice(&44u16.to_be_bytes()); // Restore full attr length

        resp[32..34].copy_from_slice(&0x0008u16.to_be_bytes());
        resp[34..36].copy_from_slice(&20u16.to_be_bytes());
        resp[36..56].copy_from_slice(&hmac);

        // Attr 3: FINGERPRINT (Type 0x8028, Len 4)
        resp[56..58].copy_from_slice(&0x8028u16.to_be_bytes());
        resp[58..60].copy_from_slice(&4u16.to_be_bytes());
        let crc = crc32_ieee(&resp[..56]) ^ 0x5354_554e;
        resp[60..64].copy_from_slice(&crc.to_be_bytes());

        Some(resp.to_vec())
    } else {
        // Without MESSAGE-INTEGRITY: 20 header + 12 (XOR-MAPPED-ADDRESS) + 8 (FINGERPRINT) = 40 bytes
        let mut resp = [0u8; 40];
        resp[0..2].copy_from_slice(&0x0101u16.to_be_bytes());
        resp[2..4].copy_from_slice(&20u16.to_be_bytes());
        resp[4..8].copy_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
        resp[8..20].copy_from_slice(&request[8..20]);

        resp[20..22].copy_from_slice(&0x0020u16.to_be_bytes());
        resp[22..24].copy_from_slice(&8u16.to_be_bytes());
        resp[24] = 0x00;
        resp[25] = 0x01;
        let xport = (ipv4.port() ^ 0x2112).to_be_bytes();
        resp[26..28].copy_from_slice(&xport);
        let ip_u32 = u32::from(*ipv4.ip());
        let xip = (ip_u32 ^ 0x2112_a442).to_be_bytes();
        resp[28..32].copy_from_slice(&xip);

        resp[32..34].copy_from_slice(&0x8028u16.to_be_bytes());
        resp[34..36].copy_from_slice(&4u16.to_be_bytes());
        let crc = crc32_ieee(&resp[..32]) ^ 0x5354_554e;
        resp[36..40].copy_from_slice(&crc.to_be_bytes());

        Some(resp.to_vec())
    }
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha1_and_hmac_rfc2202() {
        // RFC 2202 Test Case 1
        let key = [0x0bu8; 20];
        let data = b"Hi There";
        let digest = hmac_sha1(&key, data);
        assert_eq!(
            digest,
            [
                0xb6, 0x17, 0x31, 0x86, 0x55, 0x05, 0x72, 0x64, 0xe2, 0x8b, 0xc0, 0xb6, 0xfb, 0x37,
                0x8c, 0x8e, 0xf1, 0x46, 0xbe, 0x00
            ]
        );

        // RFC 2202 Test Case 2
        let key2 = b"Jefe";
        let data2 = b"what do ya want for nothing?";
        let digest2 = hmac_sha1(key2, data2);
        assert_eq!(
            digest2,
            [
                0xef, 0xfc, 0xdf, 0x6a, 0xe5, 0xeb, 0x2f, 0xa2, 0xd2, 0x74, 0x16, 0xd5, 0xf1, 0x84,
                0xdf, 0x9c, 0x25, 0x9a, 0x7c, 0x79
            ]
        );
    }

    #[test]
    fn test_stun_binding_request_and_response() {
        let mut req = [0u8; 20];
        req[0..2].copy_from_slice(&0x0001u16.to_be_bytes()); // Binding Request
        req[2..4].copy_from_slice(&0u16.to_be_bytes());
        req[4..8].copy_from_slice(&[0x21, 0x12, 0xa4, 0x42]); // Magic cookie
        req[8..20].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]); // Tx ID

        assert!(is_stun_binding_request(&req));

        let src = "192.168.1.100:51820".parse().unwrap();
        let pwd = b"test-stun-password";
        let resp = build_stun_binding_response(&req, src, Some(pwd)).unwrap();

        assert_eq!(resp.len(), 64);
        assert_eq!(&resp[0..2], &0x0101u16.to_be_bytes()); // Binding Success
        assert_eq!(&resp[2..4], &44u16.to_be_bytes()); // Length
        assert_eq!(&resp[4..8], &[0x21, 0x12, 0xa4, 0x42]);
        assert_eq!(&resp[8..20], &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]); // Tx ID echoed
        assert_eq!(&resp[20..22], &0x0020u16.to_be_bytes()); // XOR-MAPPED-ADDRESS
        assert_eq!(&resp[32..34], &0x0008u16.to_be_bytes()); // MESSAGE-INTEGRITY
        assert_eq!(&resp[56..58], &0x8028u16.to_be_bytes()); // FINGERPRINT
    }
}
