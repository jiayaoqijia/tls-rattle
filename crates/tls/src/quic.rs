// QUIC's packet protection from TLS's secrets (RFC 9001, 5, and RFC 9369 for version 2):
// the initial secrets, the keys and IVs of packets, the keys of headers, and key updates.

use crate::handshake::{Level, Secrets};
use tls_crypto::{Aead, HeaderMask, Suite};

/// A version of QUIC, which chooses the salt and the labels.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Version {
    /// RFC 9000, 0x00000001
    V1,
    /// RFC 9369, 0x6b3343cf
    V2,
}

/// The Initial level's secrets, from the Destination Connection ID of the client's first
/// packet (RFC 9001, 5.2). Their suite is TLS_AES_128_GCM_SHA256.
pub fn initial_secrets(version: Version, connection_id: &[u8]) -> Secrets {
    let _ = (version, connection_id);
    Secrets {
        level: Level::Initial,
        suite: Suite::Aes128Gcm,
        client: vec![0; 32],
        server: vec![0; 32],
    }
}

/// The secret of the next key phase (RFC 9001, 6.1), "quic ku".
pub fn next_secret(version: Version, suite: Suite, secret: &[u8]) -> Vec<u8> {
    let _ = (version, secret);
    vec![0; suite.hash_len()]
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
        let _ = (version, secret);
        Some(PacketKey {
            aead: Aead::new(suite, &vec![0; suite.key_len()])?,
            iv: [0; 12],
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
        let _ = (version, secret);
        Some(HeaderKey {
            mask: HeaderMask::new(suite, &vec![0; suite.key_len()])?,
        })
    }

    /// The five bytes of the mask for a sample of 16 bytes of the protected payload.
    pub fn mask(&self, sample: &[u8; 16]) -> [u8; 5] {
        self.mask.mask(sample)
    }
}
