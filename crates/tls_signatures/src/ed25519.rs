// Ed25519 of RFC 8032, section 5.1: keys, signing, and the cofactorless check of 5.1.7.
//
// Points are in the extended coordinates of Hisil, Wong, Carter and Dawson ("Twisted
// Edwards curves revisited", 2008): x = X / Z, y = Y / Z, x y = T / Z. Their addition
// for a = -1 is complete on this curve, so it doubles too. Signing has no branch on
// the secret: a window's multiple is read from its table with masks.

use crate::field::{Field, Limbs, equal, from_le, is_less, pick, to_le};
use crate::hash::Hash;

const P: Limbs = [
    0xffffffffffffffed,
    0xffffffffffffffff,
    0xffffffffffffffff,
    0x7fffffffffffffff,
    0,
    0,
];
/// The order of the base point, 2^252 + 27742317777372353535851937790883648493
const L: Limbs = [
    0x5812631a5cf5d3ed,
    0x14def9dea2f79cd6,
    0x0000000000000000,
    0x1000000000000000,
    0,
    0,
];
/// d = -121665 / 121666
const D: Limbs = [
    0x75eb4dca135978a3,
    0x00700a4d4141d8ab,
    0x8cc740797779e898,
    0x52036cee2b6ffe73,
    0,
    0,
];
/// 2^((p - 1) / 4), a square root of -1
const SQRT_M1: Limbs = [
    0xc4ee1b274a0ea0b0,
    0x2f431806ad2fe478,
    0x2b4d00993dfbd7a7,
    0x2b8324804fc1df0b,
    0,
    0,
];
/// (p - 5) / 8
const ROOT_EXPONENT: Limbs = [
    0xfffffffffffffffd,
    0xffffffffffffffff,
    0xffffffffffffffff,
    0x0fffffffffffffff,
    0,
    0,
];
const BASE_X: Limbs = [
    0xc9562d608f25d51a,
    0x692cc7609525a7b2,
    0xc0a4e231fdd6dc5c,
    0x216936d3cd6e53fe,
    0,
    0,
];
/// 4 / 5
const BASE_Y: Limbs = [
    0x6666666666666658,
    0x6666666666666666,
    0x6666666666666666,
    0x6666666666666666,
    0,
    0,
];

#[derive(Clone, Copy)]
pub struct Point {
    x: Limbs,
    y: Limbs,
    z: Limbs,
    t: Limbs,
}

type Table = [Point; 16];

pub struct Curve {
    pub p: Field,
    /// The scalars, modulo L
    pub l: Field,
    pub d: Limbs,
    d2: Limbs,
    pub sqrt_m1: Limbs,
    base: Point,
}

impl Curve {
    pub fn new() -> Curve {
        let p = Field::new(&P);
        let d = p.element(&D);
        let x = p.element(&BASE_X);
        let y = p.element(&BASE_Y);
        Curve {
            l: Field::new(&L),
            d,
            d2: p.add(&d, &d),
            sqrt_m1: p.element(&SQRT_M1),
            base: Point {
                x,
                y,
                z: p.one(),
                t: p.mul(&x, &y),
            },
            p,
        }
    }

    pub fn identity(&self) -> Point {
        Point {
            x: [0; 6],
            y: self.p.one(),
            z: self.p.one(),
            t: [0; 6],
        }
    }

    pub fn add(&self, a: &Point, b: &Point) -> Point {
        let f = &self.p;
        let pa = f.mul(&f.sub(&a.y, &a.x), &f.sub(&b.y, &b.x));
        let pb = f.mul(&f.add(&a.y, &a.x), &f.add(&b.y, &b.x));
        let pc = f.mul(&f.mul(&a.t, &self.d2), &b.t);
        let zz = f.mul(&a.z, &b.z);
        let pd = f.add(&zz, &zz);
        let e = f.sub(&pb, &pa);
        let ff = f.sub(&pd, &pc);
        let g = f.add(&pd, &pc);
        let h = f.add(&pb, &pa);
        Point {
            x: f.mul(&e, &ff),
            y: f.mul(&g, &h),
            z: f.mul(&ff, &g),
            t: f.mul(&e, &h),
        }
    }

    pub fn neg(&self, a: &Point) -> Point {
        Point {
            x: self.p.neg(&a.x),
            y: a.y,
            z: a.z,
            t: self.p.neg(&a.t),
        }
    }

    /// The point of an encoding, as RFC 8032, 5.1.3, says. A y of p or more fails, and
    /// so does x = 0 with its sign bit set.
    pub fn decode(&self, bytes: &[u8; 32]) -> Option<Point> {
        let f = &self.p;
        let sign = bytes[31] >> 7;
        let mut low = *bytes;
        low[31] &= 0x7f;
        let y = from_le(&low)?;
        if !is_less(&y, &P) {
            return None;
        }
        let y = f.element(&y);
        let one = f.one();
        let yy = f.square(&y);
        let u = f.sub(&yy, &one);
        let v = f.add(&f.mul(&self.d, &yy), &one);
        // x = u v^3 (u v^7)^((p - 5) / 8)
        let v3 = f.mul(&f.square(&v), &v);
        let v7 = f.mul(&f.square(&v3), &v);
        let mut x = f.mul(&f.mul(&u, &v3), &f.pow(&f.mul(&u, &v7), &ROOT_EXPONENT));
        let vxx = f.mul(&v, &f.square(&x));
        if !equal(&vxx, &u) {
            if !equal(&vxx, &f.neg(&u)) {
                return None;
            }
            x = f.mul(&x, &self.sqrt_m1);
        }
        let number = f.value(&x);
        let zero = crate::field::is_zero(&number);
        if zero && sign == 1 {
            return None;
        }
        if (number[0] & 1) as u8 != sign {
            x = f.neg(&x);
        }
        Some(Point {
            x,
            y,
            z: one,
            t: f.mul(&x, &y),
        })
    }

    pub fn encode(&self, point: &Point) -> [u8; 32] {
        let f = &self.p;
        let inverse = f.invert(&point.z);
        let x = f.value(&f.mul(&point.x, &inverse));
        let y = f.value(&f.mul(&point.y, &inverse));
        let mut out = [0u8; 32];
        to_le(&y, &mut out);
        out[31] |= ((x[0] & 1) as u8) << 7;
        out
    }

    fn table(&self, point: &Point) -> Table {
        let mut table = [self.identity(); 16];
        for i in 1..16 {
            table[i] = self.add(&table[i - 1], point);
        }
        table
    }

    fn lookup(table: &Table, index: u8) -> Point {
        let mut out = table[0];
        for i in 0..16 {
            let hit = i as u8 == index;
            out.x = pick(hit, &table[i].x, &out.x);
            out.y = pick(hit, &table[i].y, &out.y);
            out.z = pick(hit, &table[i].z, &out.z);
            out.t = pick(hit, &table[i].t, &out.t);
        }
        out
    }

    fn step(&self, acc: &Point, tables: &[Table], windows: &[u8]) -> Point {
        let mut acc = *acc;
        for _ in 0..4 {
            acc = self.add(&acc, &acc);
        }
        let mut i = 0;
        while i < tables.len() {
            if let (Some(table), Some(window)) = (tables.get(i), windows.get(i)) {
                acc = self.add(&acc, &Curve::lookup(table, *window));
            }
            i += 1;
        }
        acc
    }

    /// k times the base point, for a little-endian scalar of 32 bytes.
    pub fn mul_base(&self, k: &[u8; 32]) -> Point {
        let tables = [self.table(&self.base)];
        let mut acc = self.identity();
        let mut i = 32;
        while i > 0 {
            i -= 1;
            let byte = k[i];
            acc = self.step(&acc, &tables, &[byte >> 4]);
            acc = self.step(&acc, &tables, &[byte & 15]);
        }
        acc
    }

    /// u times the base point plus v times q, for little-endian scalars.
    pub fn mul2(&self, u: &[u8; 32], v: &[u8; 32], q: &Point) -> Point {
        let tables = [self.table(&self.base), self.table(q)];
        let mut acc = self.identity();
        let mut i = 32;
        while i > 0 {
            i -= 1;
            let (a, b) = (u[i], v[i]);
            acc = self.step(&acc, &tables, &[a >> 4, b >> 4]);
            acc = self.step(&acc, &tables, &[a & 15, b & 15]);
        }
        acc
    }

    /// A digest of 64 bytes, little-endian, modulo L, in Montgomery's form.
    fn wide_scalar(&self, digest: &[u8]) -> Limbs {
        let l = &self.l;
        let low = match digest.get(..48) {
            Some(bytes) => from_le(bytes),
            None => None,
        };
        let high = match digest.get(48..64) {
            Some(bytes) => from_le(bytes),
            None => None,
        };
        let (low, high) = match (low, high) {
            (Some(low), Some(high)) => (low, high),
            _ => ([0; 6], [0; 6]),
        };
        // low + high 2^384, times R
        l.add(&l.element(&low), &l.element(&l.element(&high)))
    }

    fn scalar_bytes(&self, scalar: &Limbs) -> [u8; 32] {
        let mut out = [0u8; 32];
        to_le(&self.l.value(scalar), &mut out);
        out
    }
}

/// The secret scalar, clamped, and the prefix of a seed (5.1.5).
fn expand(seed: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let h = Hash::Sha512.digest(&[seed]);
    let mut scalar = [0u8; 32];
    let mut prefix = [0u8; 32];
    for i in 0..32 {
        if let Some(b) = h.get(i) {
            scalar[i] = *b;
        }
        if let Some(b) = h.get(i + 32) {
            prefix[i] = *b;
        }
    }
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;
    (scalar, prefix)
}

pub fn public_key(curve: &Curve, seed: &[u8; 32]) -> [u8; 32] {
    let (scalar, _) = expand(seed);
    curve.encode(&curve.mul_base(&scalar))
}

pub fn sign(curve: &Curve, seed: &[u8; 32], message: &[u8]) -> [u8; 64] {
    let (scalar, prefix) = expand(seed);
    let public = curve.encode(&curve.mul_base(&scalar));
    let r = curve.wide_scalar(&Hash::Sha512.digest(&[&prefix, message]));
    let big_r = curve.encode(&curve.mul_base(&curve.scalar_bytes(&r)));
    let k = curve.wide_scalar(&Hash::Sha512.digest(&[&big_r, &public, message]));
    let l = &curve.l;
    // The clamped scalar is below 2^255, so below R.
    let s = match from_le(&scalar) {
        Some(n) => l.element(&n),
        None => [0; 6],
    };
    let big_s = l.add(&r, &l.mul(&k, &s));
    let mut out = [0u8; 64];
    let s_bytes = curve.scalar_bytes(&big_s);
    for i in 0..32 {
        out[i] = big_r[i];
        out[i + 32] = s_bytes[i];
    }
    out
}

/// The check of 5.1.7, without the cofactor: [S]B = R + [k]A.
pub fn verify(curve: &Curve, public: &[u8; 32], message: &[u8], signature: &[u8]) -> bool {
    if signature.len() != 64 {
        return false;
    }
    let mut big_r = [0u8; 32];
    let mut s_bytes = [0u8; 32];
    for i in 0..32 {
        if let Some(b) = signature.get(i) {
            big_r[i] = *b;
        }
        if let Some(b) = signature.get(i + 32) {
            s_bytes[i] = *b;
        }
    }
    let a = match curve.decode(public) {
        Some(a) => a,
        None => return false,
    };
    if curve.decode(&big_r).is_none() {
        return false;
    }
    match from_le(&s_bytes) {
        Some(s) if is_less(&s, &L) => {}
        _ => return false,
    }
    let k = curve.wide_scalar(&Hash::Sha512.digest(&[&big_r, public, message]));
    let k_bytes = curve.scalar_bytes(&k);
    // [S]B - [k]A has to be R. Encodings of points that decode are canonical, so
    // comparing them compares the points.
    let check = curve.mul2(&s_bytes, &k_bytes, &curve.neg(&a));
    curve.encode(&check) == big_r
}
