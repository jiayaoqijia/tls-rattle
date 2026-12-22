// The key schedule of RFC 8446, 7.1, without PSKs: from the shared secret of X25519 to the
// handshake's and the application's traffic secrets, the keys of Finished, and the next
// secrets of KeyUpdate.

use tls_crypto::{Suite, hash, hkdf_expand_label, hkdf_extract, hmac};

/// Derive-Secret: a secret from another, a label and the hash of the transcript.
pub fn derive(suite: Suite, secret: &[u8], label: &[u8], transcript_hash: &[u8]) -> Vec<u8> {
    match hkdf_expand_label(suite, secret, label, transcript_hash, suite.hash_len()) {
        Some(found) => found,
        None => Vec::new(),
    }
}

/// The secrets after the ServerHello.
pub struct HandshakeSecrets {
    /// The handshake secret, from which the master secret comes
    pub secret: Vec<u8>,
    pub client: Vec<u8>,
    pub server: Vec<u8>,
}

/// The handshake's secrets, from the shared secret and the hash of ClientHello to
/// ServerHello.
pub fn handshake_secrets(suite: Suite, shared: &[u8], transcript_hash: &[u8]) -> HandshakeSecrets {
    let zeros = vec![0u8; suite.hash_len()];
    let early = hkdf_extract(suite, &zeros, &zeros);
    let empty = hash(suite, &[]);
    let salt = derive(suite, &early, b"derived", &empty);
    let secret = hkdf_extract(suite, &salt, shared);
    let client = derive(suite, &secret, b"c hs traffic", transcript_hash);
    let server = derive(suite, &secret, b"s hs traffic", transcript_hash);
    HandshakeSecrets {
        secret,
        client,
        server,
    }
}

/// The application's first secrets, client's then server's, from the handshake secret and
/// the hash of ClientHello to the server's Finished.
pub fn application_secrets(
    suite: Suite,
    handshake_secret: &[u8],
    transcript_hash: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let zeros = vec![0u8; suite.hash_len()];
    let empty = hash(suite, &[]);
    let salt = derive(suite, handshake_secret, b"derived", &empty);
    let master = hkdf_extract(suite, &salt, &zeros);
    let client = derive(suite, &master, b"c ap traffic", transcript_hash);
    let server = derive(suite, &master, b"s ap traffic", transcript_hash);
    (client, server)
}

/// The verify_data of Finished, from the sender's traffic secret of the handshake and the
/// hash of the transcript before it (RFC 8446, 4.4.4).
pub fn finished(suite: Suite, traffic_secret: &[u8], transcript_hash: &[u8]) -> Vec<u8> {
    let key = match hkdf_expand_label(suite, traffic_secret, b"finished", &[], suite.hash_len()) {
        Some(key) => key,
        None => Vec::new(),
    };
    hmac(suite, &key, transcript_hash)
}

/// The next traffic secret, after a KeyUpdate (RFC 8446, 7.2).
pub fn next_traffic_secret(suite: Suite, secret: &[u8]) -> Vec<u8> {
    match hkdf_expand_label(suite, secret, b"traffic upd", &[], suite.hash_len()) {
        Some(found) => found,
        None => Vec::new(),
    }
}

/// The key and IV of TLS's records from a traffic secret (RFC 8446, 7.3).
pub fn record_key(suite: Suite, secret: &[u8]) -> (Vec<u8>, [u8; 12]) {
    let key = match hkdf_expand_label(suite, secret, b"key", &[], suite.key_len()) {
        Some(key) => key,
        None => Vec::new(),
    };
    let mut iv = [0u8; 12];
    if let Some(found) = hkdf_expand_label(suite, secret, b"iv", &[], 12) {
        for i in 0..12 {
            if let Some(byte) = found.get(i) {
                iv[i] = *byte;
            }
        }
    }
    (key, iv)
}
