// The AEADs of the suites, and the masks for QUIC's headers.

use crate::suite::Suite;
use tls_aes_core::{AES_KEY, AES_encrypt, AES_set_encrypt_key};
use tls_aes_gcm::{AES_GCM_KEY, AES_GCM_open, AES_GCM_seal};
use tls_chacha::chacha20_block;
use tls_chacha20_poly1305::{ChaCha20_Poly1305_open, ChaCha20_Poly1305_seal};

/// The length of every tag here.
const TAG: usize = 16;

/// A key of 32 bytes, or `None` if `bytes` has another length.
fn key32(bytes: &[u8]) -> Option<[u8; 32]> {
    if bytes.len() != 32 {
        return None;
    }
    let mut key = [0u8; 32];
    for i in 0..32 {
        match bytes.get(i) {
            Some(byte) => key[i] = *byte,
            None => return None,
        }
    }
    Some(key)
}

/// The size in bits of the suite's AES key.
fn aes_bits(suite: Suite) -> usize {
    match suite {
        Suite::Aes128Gcm => 128,
        _ => 256,
    }
}

#[derive(Clone)]
enum Cipher {
    Gcm(AES_GCM_KEY),
    ChaCha([u8; 32]),
}

/// A key of a suite's AEAD, ready for use. The nonce is the caller's: TLS and QUIC make it
/// from an IV and a counter, and must never use one twice with the same key.
#[derive(Clone)]
pub struct Aead {
    suite: Suite,
    cipher: Cipher,
}

impl Aead {
    /// `None` if the key doesn't have the suite's length.
    pub fn new(suite: Suite, key: &[u8]) -> Option<Aead> {
        if key.len() != suite.key_len() {
            return None;
        }
        let cipher = match suite {
            Suite::ChaCha20Poly1305 => Cipher::ChaCha(key32(key)?),
            _ => Cipher::Gcm(AES_GCM_KEY::new(key)?),
        };
        Some(Aead { suite, cipher })
    }

    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// Encrypts `text` in place and appends its tag of 16 bytes. `false` if the text is
    /// too long for the AEAD, and then it is unchanged.
    pub fn seal(&self, nonce: &[u8; 12], aad: &[u8], text: &mut Vec<u8>) -> bool {
        let tag = match &self.cipher {
            Cipher::Gcm(key) => match AES_GCM_seal(key, nonce, aad, text.as_mut_slice()) {
                Ok(tag) => tag,
                Err(_) => return false,
            },
            Cipher::ChaCha(key) => {
                match ChaCha20_Poly1305_seal(key, nonce, aad, text.as_mut_slice()) {
                    Ok(tag) => tag,
                    Err(_) => return false,
                }
            }
        };
        text.extend_from_slice(&tag);
        true
    }

    /// Checks the tag at the end of `text`, takes it off and decrypts the rest in place.
    /// `false` if the tag is wrong or missing, and then `text` is unchanged.
    pub fn open(&self, nonce: &[u8; 12], aad: &[u8], text: &mut Vec<u8>) -> bool {
        if text.len() < TAG {
            return false;
        }
        let at = text.len() - TAG;
        let mut tag = [0u8; TAG];
        for i in 0..TAG {
            match text.get(at + i) {
                Some(byte) => tag[i] = *byte,
                None => return false,
            }
        }
        text.truncate(at);
        let opened = match &self.cipher {
            Cipher::Gcm(key) => match AES_GCM_open(key, nonce, aad, text.as_mut_slice(), &tag) {
                Ok(()) => true,
                Err(_) => false,
            },
            Cipher::ChaCha(key) => {
                match ChaCha20_Poly1305_open(key, nonce, aad, text.as_mut_slice(), &tag) {
                    Ok(()) => true,
                    Err(_) => false,
                }
            }
        };
        if !opened {
            // Both leave the text as it was when they refuse it.
            text.extend_from_slice(&tag);
        }
        opened
    }
}

#[derive(Clone)]
enum Mask {
    Aes(AES_KEY),
    ChaCha([u8; 32]),
}

/// The key that protects QUIC's headers (RFC 9001, 5.4).
#[derive(Clone)]
pub struct HeaderMask {
    mask: Mask,
}

impl HeaderMask {
    /// `None` if the key doesn't have the suite's length.
    pub fn new(suite: Suite, key: &[u8]) -> Option<HeaderMask> {
        if key.len() != suite.key_len() {
            return None;
        }
        let mask = match suite {
            Suite::ChaCha20Poly1305 => Mask::ChaCha(key32(key)?),
            _ => {
                let mut aes = AES_KEY::new();
                if AES_set_encrypt_key(key, aes_bits(suite), &mut aes) != 0 {
                    return None;
                }
                Mask::Aes(aes)
            }
        };
        Some(HeaderMask { mask })
    }

    /// The five bytes of the mask for a sample of the packet: with AES, the start of the
    /// sample's encryption (RFC 9001, 5.4.3), and with ChaCha20, the start of the key
    /// stream whose counter and nonce are the sample (5.4.4).
    pub fn mask(&self, sample: &[u8; 16]) -> [u8; 5] {
        let stream = match &self.mask {
            Mask::Aes(key) => AES_encrypt(sample, key),
            Mask::ChaCha(key) => {
                let counter = u32::from_le_bytes([sample[0], sample[1], sample[2], sample[3]]);
                let mut nonce = [0u8; 12];
                for i in 0..12 {
                    nonce[i] = sample[i + 4];
                }
                first_16(&chacha20_block(key, counter, &nonce))
            }
        };
        [stream[0], stream[1], stream[2], stream[3], stream[4]]
    }
}

fn first_16(block: &[u8; 64]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = block[i];
    }
    out
}
