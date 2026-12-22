// RSA signatures of RFC 8017, verification only: RSASSA-PKCS1-v1_5 (8.2.2, with the
// encoding of 9.2 built and compared whole) and RSASSA-PSS (8.1.2 and 9.1.2, with MGF1
// of the same hash and a salt as long as the hash, as TLS 1.3 asks).
//
// Moduli have 2048 to 8192 bits, and public exponents are odd, at least 3, and of at
// most 64 bits. Numbers are vectors of 64-bit limbs, least significant first, and
// s^e mod n is computed by Montgomery's products, as in `field.rs`.

use crate::hash::Hash;

const MIN_BITS: usize = 2048;
const MAX_BITS: usize = 8192;

/// Limb i, or 0 past the end.
fn at(v: &[u64], i: usize) -> u64 {
    match v.get(i) {
        Some(x) => *x,
        None => 0,
    }
}

fn put(v: &mut [u64], i: usize, x: u64) {
    if let Some(slot) = v.get_mut(i) {
        *slot = x;
    }
}

/// A big-endian number as `len` limbs, without the bytes that don't fit.
fn limbs_of(bytes: &[u8], len: usize) -> Vec<u64> {
    let mut out = vec![0u64; len];
    let n = bytes.len();
    let mut i = 0;
    while i < n {
        let byte = match bytes.get(n - 1 - i) {
            Some(b) => *b,
            None => 0,
        };
        if let Some(slot) = out.get_mut(i / 8) {
            *slot |= (byte as u64) << (8 * (i % 8));
        }
        i += 1;
    }
    out
}

/// The low `len` bytes of a number, big-endian.
fn bytes_of(limbs: &[u64], len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut i = 0;
    while i < len {
        let byte = (at(limbs, i / 8) >> (8 * (i % 8))) as u8;
        if let Some(slot) = out.get_mut(len - 1 - i) {
            *slot = byte;
        }
        i += 1;
    }
    out
}

/// Whether a < b, for numbers of as many limbs as b.
fn is_less(a: &[u64], b: &[u64]) -> bool {
    let mut borrow = false;
    let mut i = 0;
    while i < b.len() {
        let (_, c) = at(a, i).borrowing_sub(at(b, i), borrow);
        borrow = c;
        i += 1;
    }
    borrow
}

/// a -= b over the limbs of a.
fn sub_assign(a: &mut [u64], b: &[u64]) {
    let mut borrow = false;
    let mut i = 0;
    while i < a.len() {
        let (d, c) = at(a, i).borrowing_sub(at(b, i), borrow);
        put(a, i, d);
        borrow = c;
        i += 1;
    }
}

/// A modulus, with what Montgomery's products need.
struct Modulus {
    n: Vec<u64>,
    /// -1 / n, modulo 2^64
    inv: u64,
}

impl Modulus {
    fn len(&self) -> usize {
        self.n.len()
    }

    /// 2 a modulo n, for an `a` below n.
    fn double(&self, a: &[u64]) -> Vec<u64> {
        let len = self.len();
        let mut out = vec![0u64; len];
        let mut carry = 0u64;
        let mut i = 0;
        while i < len {
            let limb = at(a, i);
            put(&mut out, i, limb << 1 | carry);
            carry = limb >> 63;
            i += 1;
        }
        if carry != 0 || !is_less(&out, &self.n) {
            sub_assign(&mut out, &self.n);
        }
        out
    }

    /// a b / R modulo n, for a and b below n, with R = 2^(64 len). CIOS, as in
    /// `field.rs`.
    fn mul(&self, a: &[u64], b: &[u64]) -> Vec<u64> {
        let len = self.len();
        let mut t = vec![0u64; len];
        let mut top = 0u64;
        let mut i = 0;
        while i < len {
            let bi = at(b, i) as u128;
            let mut carry = 0u64;
            let mut j = 0;
            while j < len {
                let p = (at(a, j) as u128)
                    .wrapping_mul(bi)
                    .wrapping_add(at(&t, j) as u128)
                    .wrapping_add(carry as u128);
                put(&mut t, j, p as u64);
                carry = (p >> 64) as u64;
                j += 1;
            }
            let (high, over) = top.overflowing_add(carry);
            let q = at(&t, 0).wrapping_mul(self.inv) as u128;
            let p = q
                .wrapping_mul(at(&self.n, 0) as u128)
                .wrapping_add(at(&t, 0) as u128);
            let mut carry = (p >> 64) as u64;
            let mut j = 1;
            while j < len {
                let p = q
                    .wrapping_mul(at(&self.n, j) as u128)
                    .wrapping_add(at(&t, j) as u128)
                    .wrapping_add(carry as u128);
                put(&mut t, j - 1, p as u64);
                carry = (p >> 64) as u64;
                j += 1;
            }
            let (limb, over2) = high.overflowing_add(carry);
            put(&mut t, len.wrapping_sub(1), limb);
            top = (over as u64).wrapping_add(over2 as u64);
            i += 1;
        }
        if top != 0 || !is_less(&t, &self.n) {
            sub_assign(&mut t, &self.n);
        }
        t
    }
}

/// s^e mod n as `n.len()` bytes, if the key and the signature are acceptable: the
/// signature as long as the modulus and below it.
pub fn public_operation(
    modulus: &[u8],
    exponent: &[u8],
    signature: &[u8],
) -> Option<(Vec<u8>, usize)> {
    let modulus = strip_zeros(modulus);
    let exponent = strip_zeros(exponent);
    let k = modulus.len();
    let first = *modulus.first()?;
    let bits = k
        .checked_sub(1)?
        .checked_mul(8)?
        .checked_add(8usize.saturating_sub(first.leading_zeros() as usize))?;
    if bits < MIN_BITS || bits > MAX_BITS || modulus.last()? & 1 == 0 {
        return None;
    }
    if exponent.len() > 8 || signature.len() != k {
        return None;
    }
    let mut e = 0u64;
    for b in exponent {
        e = e << 8 | *b as u64;
    }
    if e < 3 || e & 1 == 0 {
        return None;
    }
    let len = k.div_ceil(8);
    let n = limbs_of(modulus, len);
    let s = limbs_of(signature, len);
    if !is_less(&s, &n) {
        return None;
    }
    // Newton's steps for 1 / n0, as in `field.rs`.
    let n0 = at(&n, 0);
    let mut x = n0;
    for _ in 0..5 {
        x = x.wrapping_mul(2u64.wrapping_sub(n0.wrapping_mul(x)));
    }
    let m = Modulus {
        n,
        inv: x.wrapping_neg(),
    };
    let r2 = r_squared(&m, bits);
    let base = m.mul(&s, &r2);
    let mut acc = base.clone();
    let mut i = 64u32.saturating_sub(e.leading_zeros());
    // The top bit is in `acc` already.
    while i > 1 {
        i -= 1;
        acc = m.mul(&acc, &acc);
        if (e >> (i - 1)) & 1 == 1 {
            acc = m.mul(&acc, &base);
        }
    }
    let mut one = vec![0u64; len];
    put(&mut one, 0, 1);
    let result = m.mul(&acc, &one);
    Some((bytes_of(&result, k), bits))
}

/// R^2 mod n, with R = 2^(64 len), for a modulus of `bits` bits.
fn r_squared(m: &Modulus, bits: usize) -> Vec<u64> {
    let len = m.len();
    let width = len.wrapping_mul(64);
    // 2^(bits - 1) is below n, and doubling it gives R and then 2 R mod n.
    let mut x = vec![0u64; len];
    let top = bits.saturating_sub(1);
    put(&mut x, top / 64, 1u64 << (top % 64));
    let mut i = top;
    while i < width {
        x = m.double(&x);
        i += 1;
    }
    let one = x.clone();
    let two = m.double(&x);
    // 2^width R, which is R^2: the power of 2 R by Montgomery's products.
    let mut acc = one;
    let mut bit = usize::BITS;
    while bit > 0 {
        bit -= 1;
        acc = m.mul(&acc, &acc);
        if (width >> bit) & 1 == 1 {
            acc = m.mul(&acc, &two);
        }
    }
    acc
}

fn strip_zeros(bytes: &[u8]) -> &[u8] {
    let mut skip = 0;
    while skip < bytes.len() && bytes.get(skip) == Some(&0) {
        skip += 1;
    }
    match bytes.get(skip..) {
        Some(rest) => rest,
        None => &[],
    }
}

/// The DER of DigestInfo for each hash, before the digest (RFC 8017, 9.2, note 1).
fn digest_info(hash: Hash) -> &'static [u8] {
    match hash {
        Hash::Sha256 => &[
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x01, 0x05, 0x00, 0x04, 0x20,
        ],
        Hash::Sha384 => &[
            0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x02, 0x05, 0x00, 0x04, 0x30,
        ],
        Hash::Sha512 => &[
            0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x03, 0x05, 0x00, 0x04, 0x40,
        ],
    }
}

/// RSASSA-PKCS1-v1_5: the encoding 0x00 0x01 0xff.. 0x00 DigestInfo, whole.
pub fn verify_pkcs1(
    modulus: &[u8],
    exponent: &[u8],
    hash: Hash,
    message: &[u8],
    signature: &[u8],
) -> bool {
    let (em, _) = match public_operation(modulus, exponent, signature) {
        Some(x) => x,
        None => return false,
    };
    let info = digest_info(hash);
    let digest = hash.digest(&[message]);
    let k = em.len();
    let tail = info.len().saturating_add(digest.len());
    // At least 8 bytes of 0xff; the moduli here leave far more.
    if k < tail.saturating_add(11) {
        return false;
    }
    let mut expected = vec![0xffu8; k];
    put_byte(&mut expected, 0, 0);
    put_byte(&mut expected, 1, 1);
    put_byte(&mut expected, k.saturating_sub(tail).saturating_sub(1), 0);
    copy_into(&mut expected, k.saturating_sub(tail), info);
    copy_into(&mut expected, k.saturating_sub(digest.len()), &digest);
    em == expected
}

fn put_byte(v: &mut [u8], i: usize, b: u8) {
    if let Some(slot) = v.get_mut(i) {
        *slot = b;
    }
}

fn copy_into(v: &mut [u8], at: usize, from: &[u8]) {
    let mut i = 0;
    while i < from.len() {
        if let (Some(slot), Some(b)) = (v.get_mut(at.saturating_add(i)), from.get(i)) {
            *slot = *b;
        }
        i += 1;
    }
}

/// MGF1 of RFC 8017, B.2.1: `len` bytes.
fn mgf1(hash: Hash, seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let size = hash.size();
    if size == 0 {
        // Never: each hash here has 32 bytes or more.
        return out;
    }
    let blocks = len.div_ceil(size);
    let mut counter = 0usize;
    while counter < blocks {
        let c = (counter as u32).to_be_bytes();
        out.extend_from_slice(&hash.digest(&[seed, &c]));
        counter += 1;
    }
    out.truncate(len);
    out
}

/// RSASSA-PSS with MGF1 of the same hash and a salt of the hash's length.
pub fn verify_pss(
    modulus: &[u8],
    exponent: &[u8],
    hash: Hash,
    message: &[u8],
    signature: &[u8],
) -> bool {
    let (em, bits) = match public_operation(modulus, exponent, signature) {
        Some(x) => x,
        None => return false,
    };
    // emBits = bits - 1. When that is a multiple of 8, EM is a byte shorter than the
    // modulus, and the first byte of the result has to be 0.
    let em_bits = bits.saturating_sub(1);
    let em_len = em_bits.div_ceil(8);
    let em = if em_len < em.len() {
        if em.first() != Some(&0) {
            return false;
        }
        match em.get(1..) {
            Some(rest) => rest,
            None => return false,
        }
    } else {
        em.as_slice()
    };
    let h_len = hash.size();
    let salt_len = h_len;
    if em.len() != em_len || em_len < h_len.saturating_add(salt_len).saturating_add(2) {
        return false;
    }
    if em.last() != Some(&0xbc) {
        return false;
    }
    let db_len = em_len.saturating_sub(h_len).saturating_sub(1);
    let (masked, h) = match (em.get(..db_len), em.get(db_len..em_len.saturating_sub(1))) {
        (Some(masked), Some(h)) => (masked, h),
        _ => return false,
    };
    // The bits above emBits are 0.
    let unused = (em_len.wrapping_mul(8).wrapping_sub(em_bits) & 7) as u32;
    let top_mask = (0xffu32 >> unused) as u8;
    match masked.first() {
        Some(b) if b & !top_mask == 0 => {}
        _ => return false,
    }
    let mask = mgf1(hash, h, db_len);
    let mut db = vec![0u8; db_len];
    let mut i = 0;
    while i < db_len {
        if let (Some(slot), Some(a), Some(b)) = (db.get_mut(i), masked.get(i), mask.get(i)) {
            *slot = a ^ b;
        }
        i += 1;
    }
    if let Some(first) = db.get_mut(0) {
        *first &= top_mask;
    }
    // DB = 0x00.. 0x01 salt
    let zeros = db_len.saturating_sub(salt_len).saturating_sub(1);
    let mut i = 0;
    while i < zeros {
        if db.get(i) != Some(&0) {
            return false;
        }
        i += 1;
    }
    if db.get(zeros) != Some(&1) {
        return false;
    }
    let salt = match db.get(zeros.saturating_add(1)..) {
        Some(salt) => salt,
        None => return false,
    };
    let digest = hash.digest(&[message]);
    let expected = hash.digest(&[&[0u8; 8], &digest, salt]);
    expected == h
}
