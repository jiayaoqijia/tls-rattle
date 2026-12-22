// What TLS 1.3 and QUIC need of hashes, keys and ciphers, in the terms of RFC 8446: the
// three cipher suites, the transcript's hash, HKDF with labels, the AEADs and the masks of
// QUIC's headers (RFC 9001, 5.4). It only calls the crates below it, which do the work.

mod aead;
mod hash;
mod suite;

pub use aead::{Aead, HeaderMask};
pub use hash::{Transcript, hash, hkdf_expand_label, hkdf_extract, hmac};
pub use suite::Suite;

#[cfg(test)]
mod tests;
