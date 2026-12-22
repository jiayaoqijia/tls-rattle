// ECDSA (FIPS 186-5, SEC 1 4.1) on P-256 and P-384, with signatures in DER, and the
// deterministic nonces of RFC 6979 with added randomness (its section 3.6).
//
// Signing is not constant time: the lengths in DER, the rare retries and the checks of a
// nonce's range branch on secret values. The scalar multiplication and the field's
// arithmetic have no such branch.

use crate::field::{Field, Limbs, ZERO, equal, from_be, is_less, is_zero, pick, sub_limbs, to_be};
use crate::hash::hmac_sha256;
use crate::weierstrass::Curve;

/// Reads a DER INTEGER at `at`: a positive number of at most `size` bytes, in its shortest
/// form. Gives it and where the next item starts.
fn read_integer(bytes: &[u8], at: usize, size: usize) -> Option<(Limbs, usize)> {
    if bytes.get(at) != Some(&2) {
        return None;
    }
    let length = *bytes.get(at.checked_add(1)?)? as usize;
    // Lengths of 128 and more have a long form, which no such number needs.
    if length == 0 || length >= 0x80 {
        return None;
    }
    let start = at.checked_add(2)?;
    let end = start.checked_add(length)?;
    let content = bytes.get(start..end)?;
    let first = *content.first()?;
    if first & 0x80 != 0 {
        return None;
    }
    let digits = if first == 0 && length > 1 {
        // A leading zero only where the next byte would read as negative.
        let second = *content.get(1)?;
        if second & 0x80 == 0 {
            return None;
        }
        content.get(1..)?
    } else {
        content
    };
    if digits.len() > size {
        return None;
    }
    Some((from_be(digits)?, end))
}

/// r and s from `SEQUENCE { INTEGER r, INTEGER s }` in DER, with nothing after it.
pub fn parse_signature(bytes: &[u8], size: usize) -> Option<(Limbs, Limbs)> {
    if bytes.first() != Some(&0x30) {
        return None;
    }
    let length = *bytes.get(1)? as usize;
    if length >= 0x80 || bytes.len() != 2 + length {
        return None;
    }
    let (r, next) = read_integer(bytes, 2, size)?;
    let (s, end) = read_integer(bytes, next, size)?;
    if end != bytes.len() {
        return None;
    }
    Some((r, s))
}

/// The DER INTEGER of a positive number of `size` bytes.
fn write_integer(out: &mut Vec<u8>, value: &Limbs, size: usize) {
    let mut bytes = vec![0u8; size];
    to_be(value, &mut bytes);
    let mut skip = 0;
    while skip < bytes.len().saturating_sub(1) && bytes.get(skip) == Some(&0) {
        skip += 1;
    }
    let digits = match bytes.get(skip..) {
        Some(d) => d,
        None => &[],
    };
    let negative = match digits.first() {
        Some(b) => b & 0x80 != 0,
        None => false,
    };
    out.push(2);
    out.push((digits.len() as u8).wrapping_add(negative as u8));
    if negative {
        out.push(0);
    }
    out.extend_from_slice(digits);
}

/// `SEQUENCE { INTEGER r, INTEGER s }` in DER.
pub fn encode_signature(r: &Limbs, s: &Limbs, size: usize) -> Vec<u8> {
    let mut body = Vec::new();
    write_integer(&mut body, r, size);
    write_integer(&mut body, s, size);
    let mut out = vec![0x30, body.len() as u8];
    out.extend_from_slice(&body);
    out
}

/// Whether 1 <= a < n.
fn in_range(a: &Limbs, n: &Field) -> bool {
    !is_zero(a) && is_less(a, &n.modulus)
}

/// a - n if that is at least zero, for an `a` below twice n.
fn reduce_once(a: &Limbs, n: &Field) -> Limbs {
    let (less, borrow) = sub_limbs(a, &n.modulus);
    pick(borrow, a, &less)
}

/// The leftmost bits of a digest, as many as the order has, as a number.
fn digest_number(curve: &Curve, digest: &[u8]) -> Option<Limbs> {
    // Both orders have a whole number of bytes, so no bits are left to shift.
    let size = curve.size;
    let taken = if digest.len() > size {
        digest.get(..size)?
    } else {
        digest
    };
    from_be(taken)
}

/// Whether `signature` (DER) is the key's on a message with this digest.
pub fn verify(curve: &Curve, key: &[u8], digest: &[u8], signature: &[u8]) -> bool {
    let q = match curve.decode(key) {
        Some(q) => q,
        None => return false,
    };
    let (r, s) = match parse_signature(signature, curve.size) {
        Some(rs) => rs,
        None => return false,
    };
    let n = &curve.n;
    if !in_range(&r, n) || !in_range(&s, n) {
        return false;
    }
    let e = match digest_number(curve, digest) {
        Some(e) => e,
        None => return false,
    };
    let w = n.invert(&n.element(&s));
    let u1 = n.value(&n.mul(&n.element(&e), &w));
    let u2 = n.value(&n.mul(&n.element(&r), &w));
    let mut u1_bytes = vec![0u8; curve.size];
    let mut u2_bytes = vec![0u8; curve.size];
    to_be(&u1, &mut u1_bytes);
    to_be(&u2, &mut u2_bytes);
    let point = curve.mul2(&u1_bytes, &u2_bytes, &q);
    match curve.to_affine(&point) {
        // x is below p, which is below 2 n for both curves.
        Some((x, _)) => equal(&reduce_once(&x, n), &r),
        None => false,
    }
}

/// The nonces of RFC 6979 for P-256 with HMAC-SHA256, section 3.2, with the additional
/// data of section 3.6.
pub struct Nonces {
    k: [u8; 32],
    v: [u8; 32],
    used: bool,
}

impl Nonces {
    /// For the secret `x` and a SHA-256 digest.
    pub fn new(curve: &Curve, x: &Limbs, digest: &[u8; 32], extra: &[u8]) -> Nonces {
        let mut secret = [0u8; 32];
        to_be(x, &mut secret);
        // bits2octets: the digest modulo the order, as 32 bytes.
        let h = match from_be(digest) {
            Some(h) => reduce_once(&h, &curve.n),
            None => ZERO,
        };
        let mut reduced = [0u8; 32];
        to_be(&h, &mut reduced);
        let v = [1u8; 32];
        let k = hmac_sha256(&[0u8; 32], &[&v, &[0], &secret, &reduced, extra]);
        let v = hmac_sha256(&k, &[&v]);
        let k = hmac_sha256(&k, &[&v, &[1], &secret, &reduced, extra]);
        let v = hmac_sha256(&k, &[&v]);
        Nonces { k, v, used: false }
    }

    /// The next candidate, if it is between 1 and the order.
    pub fn next(&mut self, curve: &Curve) -> Option<Limbs> {
        if self.used {
            self.k = hmac_sha256(&self.k, &[&self.v, &[0]]);
            self.v = hmac_sha256(&self.k, &[&self.v]);
        }
        self.used = true;
        self.v = hmac_sha256(&self.k, &[&self.v]);
        let candidate = from_be(&self.v)?;
        if in_range(&candidate, &curve.n) {
            Some(candidate)
        } else {
            None
        }
    }
}

/// Tries this many nonces at most. Each fails with a chance of about 2^-32 for P-256.
const ATTEMPTS: usize = 16;

/// r and s for a secret between 1 and the order, on P-256 with SHA-256.
pub fn sign(curve: &Curve, x: &Limbs, digest: &[u8; 32], extra: &[u8]) -> Option<(Limbs, Limbs)> {
    let n = &curve.n;
    if !in_range(x, n) {
        return None;
    }
    let e = n.element(&digest_number(curve, digest)?);
    let xm = n.element(x);
    let mut nonces = Nonces::new(curve, x, digest, extra);
    for _ in 0..ATTEMPTS {
        let k = match nonces.next(curve) {
            Some(k) => k,
            None => continue,
        };
        let mut k_bytes = vec![0u8; curve.size];
        to_be(&k, &mut k_bytes);
        let (px, _) = match curve.to_affine(&curve.mul_base(&k_bytes)) {
            Some(p) => p,
            None => continue,
        };
        let r = reduce_once(&px, n);
        if is_zero(&r) {
            continue;
        }
        let k_inverse = n.invert(&n.element(&k));
        let sum = n.add(&e, &n.mul(&n.element(&r), &xm));
        let s = n.value(&n.mul(&k_inverse, &sum));
        if is_zero(&s) {
            continue;
        }
        return Some((r, s));
    }
    None
}
