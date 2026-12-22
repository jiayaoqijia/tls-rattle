// HKDF with SHA-224, SHA-256, SHA-384 and SHA-512 (RFC 5869), for Cargo's builds only.
//
// The builds with proofs take `lib.rt` instead, which stable rustc can't read. This has
// the same functions and passes the same vectors, but nothing is proved about it.

#![allow(non_snake_case)]

use tls_hmac::{HMAC_SHA224, HMAC_SHA256, HMAC_SHA384, HMAC_SHA512};

/// HMAC with one of the hashes, as bytes.
#[derive(Clone, Copy)]
enum Hash {
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    fn len(self) -> usize {
        match self {
            Hash::Sha224 => 28,
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
            Hash::Sha512 => 64,
        }
    }

    fn mac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        match self {
            Hash::Sha224 => HMAC_SHA224(key, data).to_vec(),
            Hash::Sha256 => HMAC_SHA256(key, data).to_vec(),
            Hash::Sha384 => HMAC_SHA384(key, data).to_vec(),
            Hash::Sha512 => HMAC_SHA512(key, data).to_vec(),
        }
    }
}

/// T(1) | T(2) | .., with T(i) = HMAC(prk, T(i - 1) | info | i), cut to the length of
/// `okm`. Returns 1, or 0 if `okm` is longer than 255 blocks, which leaves it as it was.
fn expand(hash: Hash, prk: &[u8], info: &[u8], okm: &mut [u8]) -> i32 {
    if okm.len() > 255 * hash.len() {
        return 0;
    }
    let mut previous: Vec<u8> = Vec::new();
    let mut done = 0;
    let mut counter = 1u8;
    while done < okm.len() {
        let mut text = previous.clone();
        text.extend_from_slice(info);
        text.push(counter);
        previous = hash.mac(prk, &text);
        let n = previous.len().min(okm.len() - done);
        okm[done..done + n].copy_from_slice(&previous[..n]);
        done += n;
        counter = counter.wrapping_add(1);
    }
    1
}

/// The pseudorandom key of `ikm`. An empty salt stands for 28 zeros.
pub fn HKDF_SHA224_Extract(salt: &[u8], ikm: &[u8]) -> [u8; 28] {
    HMAC_SHA224(salt, ikm)
}

/// Fills `okm` from a pseudorandom key. Returns 1, or 0 if `okm` is longer than 255
/// blocks, which leaves it as it was.
pub fn HKDF_SHA224_Expand(prk: &[u8], info: &[u8], okm: &mut [u8]) -> i32 {
    expand(Hash::Sha224, prk, info, okm)
}

/// Extract, and then expand to fill `okm`.
pub fn HKDF_SHA224(salt: &[u8], ikm: &[u8], info: &[u8], okm: &mut [u8]) -> i32 {
    HKDF_SHA224_Expand(&HKDF_SHA224_Extract(salt, ikm), info, okm)
}

/// The pseudorandom key of `ikm`. An empty salt stands for 32 zeros.
pub fn HKDF_SHA256_Extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    HMAC_SHA256(salt, ikm)
}

/// Fills `okm` from a pseudorandom key. Returns 1, or 0 if `okm` is longer than 255
/// blocks, which leaves it as it was.
pub fn HKDF_SHA256_Expand(prk: &[u8], info: &[u8], okm: &mut [u8]) -> i32 {
    expand(Hash::Sha256, prk, info, okm)
}

/// Extract, and then expand to fill `okm`.
pub fn HKDF_SHA256(salt: &[u8], ikm: &[u8], info: &[u8], okm: &mut [u8]) -> i32 {
    HKDF_SHA256_Expand(&HKDF_SHA256_Extract(salt, ikm), info, okm)
}

/// The pseudorandom key of `ikm`. An empty salt stands for 48 zeros.
pub fn HKDF_SHA384_Extract(salt: &[u8], ikm: &[u8]) -> [u8; 48] {
    HMAC_SHA384(salt, ikm)
}

/// Fills `okm` from a pseudorandom key. Returns 1, or 0 if `okm` is longer than 255
/// blocks, which leaves it as it was.
pub fn HKDF_SHA384_Expand(prk: &[u8], info: &[u8], okm: &mut [u8]) -> i32 {
    expand(Hash::Sha384, prk, info, okm)
}

/// Extract, and then expand to fill `okm`.
pub fn HKDF_SHA384(salt: &[u8], ikm: &[u8], info: &[u8], okm: &mut [u8]) -> i32 {
    HKDF_SHA384_Expand(&HKDF_SHA384_Extract(salt, ikm), info, okm)
}

/// The pseudorandom key of `ikm`. An empty salt stands for 64 zeros.
pub fn HKDF_SHA512_Extract(salt: &[u8], ikm: &[u8]) -> [u8; 64] {
    HMAC_SHA512(salt, ikm)
}

/// Fills `okm` from a pseudorandom key. Returns 1, or 0 if `okm` is longer than 255
/// blocks, which leaves it as it was.
pub fn HKDF_SHA512_Expand(prk: &[u8], info: &[u8], okm: &mut [u8]) -> i32 {
    expand(Hash::Sha512, prk, info, okm)
}

/// Extract, and then expand to fill `okm`.
pub fn HKDF_SHA512(salt: &[u8], ikm: &[u8], info: &[u8], okm: &mut [u8]) -> i32 {
    HKDF_SHA512_Expand(&HKDF_SHA512_Extract(salt, ikm), info, okm)
}

#[cfg(test)]
mod tests;
