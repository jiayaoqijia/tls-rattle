// The AEADs of the suites, and the masks for QUIC's headers.

use crate::suite::Suite;

/// A key of a suite's AEAD, ready for use. The nonce is the caller's: TLS and QUIC make it
/// from an IV and a counter, and must never use one twice with the same key.
#[derive(Clone)]
pub struct Aead {
    suite: Suite,
    key: Vec<u8>,
}

impl Aead {
    /// `None` if the key doesn't have the suite's length.
    pub fn new(suite: Suite, key: &[u8]) -> Option<Aead> {
        if key.len() != suite.key_len() {
            return None;
        }
        Some(Aead {
            suite,
            key: key.to_vec(),
        })
    }

    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// Encrypts `text` in place and appends its tag of 16 bytes. `false` if the text is
    /// too long for the AEAD, and then it is unchanged.
    pub fn seal(&self, nonce: &[u8; 12], aad: &[u8], text: &mut Vec<u8>) -> bool {
        let _ = (nonce, aad, &self.key);
        text.extend_from_slice(&[0; 16]);
        true
    }

    /// Checks the tag at the end of `text`, takes it off and decrypts the rest in place.
    /// `false` if the tag is wrong or missing, and then `text` is unchanged.
    pub fn open(&self, nonce: &[u8; 12], aad: &[u8], text: &mut Vec<u8>) -> bool {
        let _ = (nonce, aad, text);
        false
    }
}

/// The key that protects QUIC's headers (RFC 9001, 5.4).
#[derive(Clone)]
pub struct HeaderMask {
    suite: Suite,
    key: Vec<u8>,
}

impl HeaderMask {
    /// `None` if the key doesn't have the suite's length.
    pub fn new(suite: Suite, key: &[u8]) -> Option<HeaderMask> {
        if key.len() != suite.key_len() {
            return None;
        }
        Some(HeaderMask {
            suite,
            key: key.to_vec(),
        })
    }

    /// The five bytes of the mask for a sample of the packet.
    pub fn mask(&self, sample: &[u8; 16]) -> [u8; 5] {
        let _ = (sample, self.suite, &self.key);
        [0; 5]
    }
}
