// AES-GCM (NIST SP 800-38D) with tags of 16 bytes, for Cargo's builds only.
//
// The builds with proofs take `lib.rt` instead, which stable rustc can't read. This has
// the same functions and passes the same vectors, but nothing is proved about it. GHASH
// here goes bit by bit, and AES looks bytes up in a table, so the timing may depend on
// the key and the data. The fields of `AES_GCM_KEY` are not those of `lib.rt`.

#![allow(non_snake_case, non_camel_case_types)]

use tls_aes_core::{AES_KEY, AES_encrypt, AES_set_encrypt_key};

/// An AES key, ready for use.
#[derive(Clone, Copy)]
pub struct AES_GCM_KEY {
    pub aes: AES_KEY,
    /// H, the hash subkey, as a number whose first bit is the top one.
    pub ghash: u128,
}

/// Why a message was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AES_GCM_ERROR {
    /// The standard doesn't support such a length: the IV is empty or has 2^61 bytes or
    /// more, the additional data has 2^61 bytes or more, or the text has more than
    /// 2^36 - 32 bytes.
    Length,
    /// The tag is not the one of this message.
    Tag,
}

impl AES_GCM_KEY {
    /// Prepares `key`, or returns `None` if it doesn't have 16, 24 or 32 bytes.
    pub fn new(key: &[u8]) -> Option<AES_GCM_KEY> {
        if key.len() != 16 && key.len() != 24 && key.len() != 32 {
            return None;
        }
        let mut aes = AES_KEY::new();
        AES_set_encrypt_key(key, 8 * key.len(), &mut aes);
        let h = AES_encrypt(&[0; 16], &aes);
        Some(AES_GCM_KEY {
            aes,
            ghash: u128::from_be_bytes(h),
        })
    }
}

/// X times Y in GF(2^128), as section 6.3 of the standard has it.
fn times(x: u128, y: u128) -> u128 {
    let r = 0xe1u128 << 120;
    let mut z = 0;
    let mut v = y;
    for i in 0..128 {
        if (x >> (127 - i)) & 1 == 1 {
            z ^= v;
        }
        v = if v & 1 == 1 { (v >> 1) ^ r } else { v >> 1 };
    }
    z
}

/// GHASH of `data`, filled up with zeros to whole blocks, from the value `y`.
fn ghash(h: u128, mut y: u128, data: &[u8]) -> u128 {
    for piece in data.chunks(16) {
        let mut block = [0; 16];
        block[..piece.len()].copy_from_slice(piece);
        y = times(y ^ u128::from_be_bytes(block), h);
    }
    y
}

fn lengths(a: usize, b: usize) -> u128 {
    ((8 * a as u128) << 64) | (8 * b as u128)
}

/// J0, the first counter block.
fn pre_counter(key: &AES_GCM_KEY, iv: &[u8]) -> [u8; 16] {
    if iv.len() == 12 {
        let mut j0 = [0; 16];
        j0[..12].copy_from_slice(iv);
        j0[15] = 1;
        return j0;
    }
    let y = ghash(key.ghash, 0, iv);
    times(y ^ lengths(0, iv.len()), key.ghash).to_be_bytes()
}

/// The block with its last four bytes counted up by `n`, modulo 2^32.
fn plus(block: &[u8; 16], n: u32) -> [u8; 16] {
    let mut out = *block;
    let word = u32::from_be_bytes([block[12], block[13], block[14], block[15]]);
    out[12..].copy_from_slice(&word.wrapping_add(n).to_be_bytes());
    out
}

/// Encrypts or decrypts with the counter blocks after J0.
fn crypt(key: &AES_GCM_KEY, j0: &[u8; 16], text: &mut [u8]) {
    for (i, piece) in text.chunks_mut(16).enumerate() {
        let pad = AES_encrypt(&plus(j0, i as u32 + 1), &key.aes);
        for (byte, pad) in piece.iter_mut().zip(pad) {
            *byte ^= pad;
        }
    }
}

fn tag(key: &AES_GCM_KEY, j0: &[u8; 16], aad: &[u8], text: &[u8]) -> [u8; 16] {
    let y = ghash(key.ghash, 0, aad);
    let y = ghash(key.ghash, y, text);
    let s = times(y ^ lengths(aad.len(), text.len()), key.ghash);
    let first = u128::from_be_bytes(AES_encrypt(j0, &key.aes));
    (s ^ first).to_be_bytes()
}

fn supported(iv: &[u8], text: &[u8], aad: &[u8]) -> bool {
    !iv.is_empty()
        && (iv.len() as u64) < 1 << 61
        && text.len() as u64 <= 0xf_ffff_ffe0
        && (aad.len() as u64) < 1 << 61
}

/// Encrypts `text` in place, and returns the tag for it and for `aad`. On an error the
/// text stays as it was. Never use an `iv` twice with the same key.
pub fn AES_GCM_seal(
    key: &AES_GCM_KEY,
    iv: &[u8],
    aad: &[u8],
    text: &mut [u8],
) -> Result<[u8; 16], AES_GCM_ERROR> {
    if !supported(iv, text, aad) {
        return Err(AES_GCM_ERROR::Length);
    }
    let j0 = pre_counter(key, iv);
    crypt(key, &j0, text);
    Ok(tag(key, &j0, aad, text))
}

/// Checks `tag`, and then decrypts `text` in place. On an error the text stays as it was.
pub fn AES_GCM_open(
    key: &AES_GCM_KEY,
    iv: &[u8],
    aad: &[u8],
    text: &mut [u8],
    tag: &[u8; 16],
) -> Result<(), AES_GCM_ERROR> {
    if !supported(iv, text, aad) {
        return Err(AES_GCM_ERROR::Length);
    }
    let j0 = pre_counter(key, iv);
    let right = self::tag(key, &j0, aad, text);
    let mut differ = 0;
    for i in 0..16 {
        differ |= right[i] ^ tag[i];
    }
    if differ != 0 {
        return Err(AES_GCM_ERROR::Tag);
    }
    crypt(key, &j0, text);
    Ok(())
}

#[cfg(test)]
mod tests;
