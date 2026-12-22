// Numbers modulo an odd number below 2^384, in Montgomery's form with R = 2^384.
//
// One code serves the coordinates of P-256, P-384 and edwards25519, and the orders of
// their groups. It learns from the 384-bit field of eth-cl-rattle's BLS crate. A
// product is CIOS (Koç, Acar and Kaliski, "Analyzing and comparing Montgomery
// multiplication algorithms"), with u128 products that never wrap.
//
// The arithmetic has no branch on the values: a choice between two results is a mask.

/// A number of 384 bits, the least significant limb first.
pub type Limbs = [u64; 6];

pub const ZERO: Limbs = [0; 6];

/// a + b, and the carry out of the top.
pub fn add_limbs(a: &Limbs, b: &Limbs) -> (Limbs, bool) {
    let mut out = [0u64; 6];
    let mut carry = false;
    for i in 0..6 {
        let (s, c) = a[i].carrying_add(b[i], carry);
        out[i] = s;
        carry = c;
    }
    (out, carry)
}

/// a - b, and whether it went below zero.
pub fn sub_limbs(a: &Limbs, b: &Limbs) -> (Limbs, bool) {
    let mut out = [0u64; 6];
    let mut borrow = false;
    for i in 0..6 {
        let (d, c) = a[i].borrowing_sub(b[i], borrow);
        out[i] = d;
        borrow = c;
    }
    (out, borrow)
}

/// `a` if `first`, else `b`, with a mask in place of a branch.
pub fn pick(first: bool, a: &Limbs, b: &Limbs) -> Limbs {
    let mask = 0u64.wrapping_sub(first as u64);
    let mut out = [0u64; 6];
    for i in 0..6 {
        out[i] = b[i] ^ (mask & (a[i] ^ b[i]));
    }
    out
}

pub fn is_less(a: &Limbs, b: &Limbs) -> bool {
    sub_limbs(a, b).1
}

pub fn is_zero(a: &Limbs) -> bool {
    let mut any = 0u64;
    for i in 0..6 {
        any |= a[i];
    }
    any == 0
}

pub fn equal(a: &Limbs, b: &Limbs) -> bool {
    let mut any = 0u64;
    for i in 0..6 {
        any |= a[i] ^ b[i];
    }
    any == 0
}

/// Reads a big-endian number of at most 48 bytes.
pub fn from_be(bytes: &[u8]) -> Option<Limbs> {
    let n = bytes.len();
    if n > 48 {
        return None;
    }
    let mut out = [0u64; 6];
    let mut i = 0;
    while i < n {
        // Byte i of the number, counted from the least significant one.
        let byte = match bytes.get(n - 1 - i) {
            Some(b) => *b,
            None => 0,
        };
        let limb = i / 8;
        if limb < 6 {
            out[limb] |= (byte as u64) << (8 * (i % 8));
        }
        i += 1;
    }
    Some(out)
}

/// Reads a little-endian number of at most 48 bytes.
pub fn from_le(bytes: &[u8]) -> Option<Limbs> {
    let n = bytes.len();
    if n > 48 {
        return None;
    }
    let mut out = [0u64; 6];
    let mut i = 0;
    while i < n {
        let byte = match bytes.get(i) {
            Some(b) => *b,
            None => 0,
        };
        let limb = i / 8;
        if limb < 6 {
            out[limb] |= (byte as u64) << (8 * (i % 8));
        }
        i += 1;
    }
    Some(out)
}

/// Byte i of the number, counted from the least significant one; 0 past the end.
fn byte_of(a: &Limbs, i: usize) -> u8 {
    let limb = i / 8;
    if limb < 6 {
        (a[limb] >> (8 * (i % 8))) as u8
    } else {
        0
    }
}

/// Writes the low `out.len()` bytes of the number, big-endian.
pub fn to_be(a: &Limbs, out: &mut [u8]) {
    let n = out.len();
    let mut i = 0;
    while i < n {
        if let Some(slot) = out.get_mut(n - 1 - i) {
            *slot = byte_of(a, i);
        }
        i += 1;
    }
}

/// Writes the low `out.len()` bytes of the number, little-endian.
pub fn to_le(a: &Limbs, out: &mut [u8]) {
    let n = out.len();
    let mut i = 0;
    while i < n {
        if let Some(slot) = out.get_mut(i) {
            *slot = byte_of(a, i);
        }
        i += 1;
    }
}

/// The numbers modulo an odd `modulus` above 1. Elements are the limbs of `a * R`
/// modulo it, always fully reduced.
#[derive(Clone, Copy)]
pub struct Field {
    pub modulus: Limbs,
    /// -1 / modulus, modulo 2^64
    inv: u64,
    /// R^2 modulo the modulus
    r2: Limbs,
    /// R modulo the modulus, which stands for 1
    one: Limbs,
}

impl Field {
    pub fn new(modulus: &Limbs) -> Field {
        // For an odd m, m * m is 1 modulo 8, so m is its own inverse to 3 bits. Each of
        // Newton's steps doubles the bits that are right: 6, 12, 24, 48, 96.
        let m0 = modulus[0];
        let mut x = m0;
        for _ in 0..5 {
            x = x.wrapping_mul(2u64.wrapping_sub(m0.wrapping_mul(x)));
        }
        let mut field = Field {
            modulus: *modulus,
            inv: x.wrapping_neg(),
            r2: ZERO,
            one: ZERO,
        };
        // R and then R^2, by doubling 1.
        let mut r = [1, 0, 0, 0, 0, 0];
        for _ in 0..384 {
            r = field.add(&r, &r);
        }
        field.one = r;
        for _ in 0..384 {
            r = field.add(&r, &r);
        }
        field.r2 = r;
        field
    }

    pub fn one(&self) -> Limbs {
        self.one
    }

    /// Takes the modulus off a number below twice it, given with its carry out.
    fn reduce(&self, t: &Limbs, carry: bool) -> Limbs {
        let (less, borrow) = sub_limbs(t, &self.modulus);
        pick(carry | !borrow, &less, t)
    }

    pub fn add(&self, a: &Limbs, b: &Limbs) -> Limbs {
        let (sum, carry) = add_limbs(a, b);
        self.reduce(&sum, carry)
    }

    pub fn sub(&self, a: &Limbs, b: &Limbs) -> Limbs {
        let (difference, borrow) = sub_limbs(a, b);
        let (back, _) = add_limbs(&difference, &self.modulus);
        pick(borrow, &back, &difference)
    }

    pub fn neg(&self, a: &Limbs) -> Limbs {
        self.sub(&ZERO, a)
    }

    /// a * b / R. Right whenever a * b is below the modulus times R, as it is for
    /// reduced elements, and for any `a` with `b` reduced.
    pub fn mul(&self, a: &Limbs, b: &Limbs) -> Limbs {
        let m = &self.modulus;
        let mut t = [0u64; 6];
        let mut top = 0u64;
        for i in 0..6 {
            // t += a * b[i]
            let mut carry = 0u64;
            for j in 0..6 {
                let p = (a[j] as u128)
                    .wrapping_mul(b[i] as u128)
                    .wrapping_add(t[j] as u128)
                    .wrapping_add(carry as u128);
                t[j] = p as u64;
                carry = (p >> 64) as u64;
            }
            let (high, over) = top.overflowing_add(carry);
            // t += q * m, which makes the low limb 0, and then t /= 2^64
            let q = t[0].wrapping_mul(self.inv);
            let p = (q as u128)
                .wrapping_mul(m[0] as u128)
                .wrapping_add(t[0] as u128);
            let mut carry = (p >> 64) as u64;
            for j in 1..6 {
                let p = (q as u128)
                    .wrapping_mul(m[j] as u128)
                    .wrapping_add(t[j] as u128)
                    .wrapping_add(carry as u128);
                t[j - 1] = p as u64;
                carry = (p >> 64) as u64;
            }
            let (limb, over2) = high.overflowing_add(carry);
            t[5] = limb;
            top = (over as u64).wrapping_add(over2 as u64);
        }
        self.reduce(&t, top != 0)
    }

    pub fn square(&self, a: &Limbs) -> Limbs {
        self.mul(a, a)
    }

    /// The element for a number below 2^384, which may be above the modulus.
    pub fn element(&self, a: &Limbs) -> Limbs {
        self.mul(a, &self.r2)
    }

    /// The number that an element stands for, below the modulus.
    pub fn value(&self, a: &Limbs) -> Limbs {
        self.mul(a, &[1, 0, 0, 0, 0, 0])
    }

    /// a^e. The exponent's bits decide the branches, so it should be public.
    pub fn pow(&self, a: &Limbs, e: &Limbs) -> Limbs {
        let mut result = self.one;
        let mut started = false;
        let mut i = 384usize;
        while i > 0 {
            i -= 1;
            let bit = (e[(i / 64) % 6] >> (i % 64)) & 1;
            if started {
                result = self.square(&result);
            }
            if bit == 1 {
                result = self.mul(&result, a);
                started = true;
            }
        }
        result
    }

    /// 1 / a for a prime modulus, as a^(m - 2). Gives 0 for 0.
    pub fn invert(&self, a: &Limbs) -> Limbs {
        let (e, _) = sub_limbs(&self.modulus, &[2, 0, 0, 0, 0, 0]);
        self.pow(a, &e)
    }
}
