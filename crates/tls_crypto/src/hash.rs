// The hash of a suite: of the transcript, in HMAC, and in HKDF with TLS's labels
// (RFC 8446, 7.1).

use crate::suite::Suite;
use tls_hkdf::{HKDF_SHA256_Expand, HKDF_SHA256_Extract, HKDF_SHA384_Expand, HKDF_SHA384_Extract};
use tls_hmac::{HMAC_SHA256, HMAC_SHA384};
use tls_sha256::{SHA256, SHA256_CTX, SHA256_Final, SHA256_Init, SHA256_Update};
use tls_sha512::{SHA384, SHA384_Init, SHA512_CTX, SHA512_Final, SHA512_Update};

/// Whether the suite's hash is SHA-384. The others have SHA-256.
fn is_sha384(suite: Suite) -> bool {
    matches!(suite, Suite::Aes256Gcm)
}

/// A hash that has taken some bytes and can take more.
#[derive(Clone)]
enum Running {
    Sha256(SHA256_CTX),
    Sha384(SHA512_CTX),
}

/// The running hash of the handshake's messages.
#[derive(Clone)]
pub struct Transcript {
    suite: Suite,
    running: Running,
}

impl Transcript {
    pub fn new(suite: Suite) -> Transcript {
        let running = if is_sha384(suite) {
            Running::Sha384(SHA384_Init())
        } else {
            Running::Sha256(SHA256_Init())
        };
        Transcript { suite, running }
    }

    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// Adds a message, with its header of four bytes.
    pub fn add(&mut self, message: &[u8]) {
        match &mut self.running {
            Running::Sha256(ctx) => SHA256_Update(ctx, message),
            Running::Sha384(ctx) => SHA512_Update(ctx, message),
        }
    }

    /// The hash of all that was added. The transcript can go on.
    pub fn hash(&self) -> Vec<u8> {
        match &self.running {
            Running::Sha256(ctx) => SHA256_Final(ctx).to_vec(),
            Running::Sha384(ctx) => first_48(&SHA512_Final(ctx)),
        }
    }
}

/// SHA-384 is the first 48 bytes of what SHA-512's last step gives with its start.
fn first_48(digest: &[u8; 64]) -> Vec<u8> {
    let mut out = Vec::new();
    for i in 0..48 {
        out.push(digest[i]);
    }
    out
}

/// The hash of some bytes, with the suite's hash function.
pub fn hash(suite: Suite, data: &[u8]) -> Vec<u8> {
    if is_sha384(suite) {
        SHA384(data).to_vec()
    } else {
        SHA256(data).to_vec()
    }
}

/// HMAC with the suite's hash.
pub fn hmac(suite: Suite, key: &[u8], data: &[u8]) -> Vec<u8> {
    if is_sha384(suite) {
        HMAC_SHA384(key, data).to_vec()
    } else {
        HMAC_SHA256(key, data).to_vec()
    }
}

/// HKDF-Extract (RFC 5869, 2.2). An empty salt stands for zeros of the hash's length.
pub fn hkdf_extract(suite: Suite, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    if is_sha384(suite) {
        HKDF_SHA384_Extract(salt, ikm).to_vec()
    } else {
        HKDF_SHA256_Extract(salt, ikm).to_vec()
    }
}

/// The prefix of every label in TLS 1.3.
const PREFIX: &[u8] = b"tls13 ";

/// HkdfLabel of RFC 8446, 7.1: the length as two bytes, then "tls13 " and the label, and
/// the context, each after a byte of its length.
fn hkdf_label(label: &[u8], context: &[u8], length: usize) -> Vec<u8> {
    let mut info = Vec::new();
    info.push((length >> 8) as u8);
    info.push(length as u8);
    // The caller has made sure that this is at most 255.
    info.push(PREFIX.len().wrapping_add(label.len()) as u8);
    info.extend_from_slice(PREFIX);
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    info
}

/// HKDF-Expand-Label of RFC 8446, 7.1: `length` bytes from a secret, a label without
/// its prefix "tls13 ", and a context. `None` for a length that HKDF can't give, or for a
/// label or context that is too long. The whole label has 7 to 255 bytes, so this one
/// has 1 to 249.
pub fn hkdf_expand_label(
    suite: Suite,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    length: usize,
) -> Option<Vec<u8>> {
    let most = if is_sha384(suite) { 255 * 48 } else { 255 * 32 };
    if length > most {
        return None;
    }
    if label.is_empty() || label.len() > 249 || context.len() > 255 {
        return None;
    }
    let info = hkdf_label(label, context, length);
    let mut okm = vec![0; length];
    let done = if is_sha384(suite) {
        HKDF_SHA384_Expand(secret, &info, &mut okm)
    } else {
        HKDF_SHA256_Expand(secret, &info, &mut okm)
    };
    if done != 1 {
        return None;
    }
    Some(okm)
}
