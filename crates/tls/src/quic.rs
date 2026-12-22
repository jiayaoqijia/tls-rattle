// QUIC's packet protection from TLS's secrets (RFC 9001, 5, and RFC 9369 for version 2):
// the initial secrets, the keys and IVs of packets, the keys of headers, and key updates.

use crate::handshake::{Level, Secrets};
use tls_crypto::{Aead, HeaderMask, Suite, hkdf_expand_label, hkdf_extract};

/// A version of QUIC, which chooses the salt and the labels.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Version {
    /// RFC 9000, 0x00000001
    V1,
    /// RFC 9369, 0x6b3343cf
    V2,
}

/// The salt of the Initial secrets of version 1 (RFC 9001, 5.2).
const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// The salt of version 2 (RFC 9369, 3.3.1).
const SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

/// The labels of a version's packet key, IV, header key and key update (RFC 9369, 3.3.2).
fn key_label(version: Version) -> &'static [u8] {
    match version {
        Version::V1 => b"quic key",
        Version::V2 => b"quicv2 key",
    }
}

fn iv_label(version: Version) -> &'static [u8] {
    match version {
        Version::V1 => b"quic iv",
        Version::V2 => b"quicv2 iv",
    }
}

fn hp_label(version: Version) -> &'static [u8] {
    match version {
        Version::V1 => b"quic hp",
        Version::V2 => b"quicv2 hp",
    }
}

fn ku_label(version: Version) -> &'static [u8] {
    match version {
        Version::V1 => b"quic ku",
        Version::V2 => b"quicv2 ku",
    }
}

/// HKDF-Expand-Label with an empty context, for labels and lengths that it always takes.
/// It would give an empty secret otherwise.
fn expand(suite: Suite, secret: &[u8], label: &[u8], length: usize) -> Vec<u8> {
    match hkdf_expand_label(suite, secret, label, &[], length) {
        Some(bytes) => bytes,
        None => Vec::new(),
    }
}

/// The Initial level's secrets, from the Destination Connection ID of the client's first
/// packet (RFC 9001, 5.2). Their suite is TLS_AES_128_GCM_SHA256.
pub fn initial_secrets(version: Version, connection_id: &[u8]) -> Secrets {
    let suite = Suite::Aes128Gcm;
    let salt: &[u8] = match version {
        Version::V1 => &SALT_V1,
        Version::V2 => &SALT_V2,
    };
    let initial = hkdf_extract(suite, salt, connection_id);
    Secrets {
        level: Level::Initial,
        suite,
        client: expand(suite, &initial, b"client in", 32),
        server: expand(suite, &initial, b"server in", 32),
    }
}

/// The secret of the next key phase (RFC 9001, 6.1), "quic ku".
pub fn next_secret(version: Version, suite: Suite, secret: &[u8]) -> Vec<u8> {
    expand(suite, secret, ku_label(version), suite.hash_len())
}

/// The key and IV that protect packets in one direction.
#[derive(Clone)]
pub struct PacketKey {
    aead: Aead,
    iv: [u8; 12],
}

impl PacketKey {
    /// From one direction's traffic secret: "quic key" and "quic iv".
    pub fn new(version: Version, suite: Suite, secret: &[u8]) -> Option<PacketKey> {
        let key = hkdf_expand_label(suite, secret, key_label(version), &[], suite.key_len())?;
        let bytes = hkdf_expand_label(suite, secret, iv_label(version), &[], 12)?;
        let mut iv = [0u8; 12];
        let mut i = 0;
        while i < 12 {
            match bytes.get(i) {
                Some(byte) => iv[i] = *byte,
                None => return None,
            }
            i += 1;
        }
        Some(PacketKey {
            aead: Aead::new(suite, &key)?,
            iv,
        })
    }

    /// The nonce of a packet number: the IV with the number in its last bytes, by XOR.
    pub fn nonce(&self, number: u64) -> [u8; 12] {
        let mut nonce = self.iv;
        let bytes = number.to_be_bytes();
        let mut i = 0;
        while i < 8 {
            nonce[i + 4] ^= bytes[i];
            i += 1;
        }
        nonce
    }

    /// Encrypts a payload in place and appends the tag. `header` is the packet's header,
    /// unprotected, which is the AEAD's additional data.
    pub fn seal(&self, number: u64, header: &[u8], payload: &mut Vec<u8>) -> bool {
        self.aead.seal(&self.nonce(number), header, payload)
    }

    /// Checks and takes off the tag, and decrypts in place. `false` if the packet isn't
    /// one of this key's.
    pub fn open(&self, number: u64, header: &[u8], payload: &mut Vec<u8>) -> bool {
        self.aead.open(&self.nonce(number), header, payload)
    }
}

/// The key that protects headers in one direction, "quic hp". It stays the same across
/// key updates.
#[derive(Clone)]
pub struct HeaderKey {
    mask: HeaderMask,
}

impl HeaderKey {
    pub fn new(version: Version, suite: Suite, secret: &[u8]) -> Option<HeaderKey> {
        let key = hkdf_expand_label(suite, secret, hp_label(version), &[], suite.key_len())?;
        Some(HeaderKey {
            mask: HeaderMask::new(suite, &key)?,
        })
    }

    /// The five bytes of the mask for a sample of 16 bytes of the protected payload.
    pub fn mask(&self, sample: &[u8; 16]) -> [u8; 5] {
        self.mask.mask(sample)
    }
}

#[cfg(test)]
#[path = "quic_tests.rs"]
mod quic_tests;
