// The curves P-256 and P-384 (FIPS 186-5, SEC 2): y^2 = x^3 - 3 x + b.
//
// Points are projective, x = X / Z and y = Y / Z, and are added by the complete formulas
// of Renes, Costello and Batina ("Complete addition formulas for prime order elliptic
// curves", 2015, algorithm 4 for a = -3). They have no exception, so the same addition
// doubles, and adds infinity or a point's negation, with no branch. Scalars go in
// windows of 4 bits; a window's multiple is read from its table with masks.

use crate::field::{Field, Limbs, ZERO, from_be, is_less, is_zero, pick, to_be};

const P256_P: Limbs = [
    0xffffffffffffffff,
    0x00000000ffffffff,
    0x0000000000000000,
    0xffffffff00000001,
    0,
    0,
];
const P256_N: Limbs = [
    0xf3b9cac2fc632551,
    0xbce6faada7179e84,
    0xffffffffffffffff,
    0xffffffff00000000,
    0,
    0,
];
const P256_B: Limbs = [
    0x3bce3c3e27d2604b,
    0x651d06b0cc53b0f6,
    0xb3ebbd55769886bc,
    0x5ac635d8aa3a93e7,
    0,
    0,
];
const P256_GX: Limbs = [
    0xf4a13945d898c296,
    0x77037d812deb33a0,
    0xf8bce6e563a440f2,
    0x6b17d1f2e12c4247,
    0,
    0,
];
const P256_GY: Limbs = [
    0xcbb6406837bf51f5,
    0x2bce33576b315ece,
    0x8ee7eb4a7c0f9e16,
    0x4fe342e2fe1a7f9b,
    0,
    0,
];

const P384_P: Limbs = [
    0x00000000ffffffff,
    0xffffffff00000000,
    0xfffffffffffffffe,
    0xffffffffffffffff,
    0xffffffffffffffff,
    0xffffffffffffffff,
];
const P384_N: Limbs = [
    0xecec196accc52973,
    0x581a0db248b0a77a,
    0xc7634d81f4372ddf,
    0xffffffffffffffff,
    0xffffffffffffffff,
    0xffffffffffffffff,
];
const P384_B: Limbs = [
    0x2a85c8edd3ec2aef,
    0xc656398d8a2ed19d,
    0x0314088f5013875a,
    0x181d9c6efe814112,
    0x988e056be3f82d19,
    0xb3312fa7e23ee7e4,
];
const P384_GX: Limbs = [
    0x3a545e3872760ab7,
    0x5502f25dbf55296c,
    0x59f741e082542a38,
    0x6e1d3b628ba79b98,
    0x8eb1c71ef320ad74,
    0xaa87ca22be8b0537,
];
const P384_GY: Limbs = [
    0x7a431d7c90ea0e5f,
    0x0a60b1ce1d7e819d,
    0xe9da3113b5f0b8c0,
    0xf8f41dbd289a147c,
    0x5d9e98bf9292dc29,
    0x3617de4a96262c6f,
];

/// A point, projective, with its coordinates in Montgomery's form. Z = 0 is infinity.
#[derive(Clone, Copy)]
pub struct Point {
    pub x: Limbs,
    pub y: Limbs,
    pub z: Limbs,
}

/// Multiples 0 to 15 of a point.
type Table = [Point; 16];

pub struct Curve {
    /// The field of the coordinates
    pub p: Field,
    /// The order of the group, a prime
    pub n: Field,
    /// The bytes of a coordinate or a scalar: 32 or 48
    pub size: usize,
    /// b, in Montgomery's form
    b: Limbs,
    /// The generator
    g: Point,
}

impl Curve {
    fn new(p: &Limbs, n: &Limbs, b: &Limbs, gx: &Limbs, gy: &Limbs, size: usize) -> Curve {
        let p = Field::new(p);
        Curve {
            n: Field::new(n),
            size,
            b: p.element(b),
            g: Point {
                x: p.element(gx),
                y: p.element(gy),
                z: p.one(),
            },
            p,
        }
    }

    pub fn p256() -> Curve {
        Curve::new(&P256_P, &P256_N, &P256_B, &P256_GX, &P256_GY, 32)
    }

    pub fn p384() -> Curve {
        Curve::new(&P384_P, &P384_N, &P384_B, &P384_GX, &P384_GY, 48)
    }

    pub fn infinity(&self) -> Point {
        Point {
            x: ZERO,
            y: self.p.one(),
            z: ZERO,
        }
    }

    /// Whether x and y, in Montgomery's form, meet the curve's equation.
    fn contains(&self, x: &Limbs, y: &Limbs) -> bool {
        let f = &self.p;
        let x3 = f.mul(&f.square(x), x);
        let three_x = f.add(&f.add(x, x), x);
        let right = f.add(&f.sub(&x3, &three_x), &self.b);
        crate::field::equal(&f.square(y), &right)
    }

    /// A point from an uncompressed SEC 1 encoding: 0x04, x, y. Infinity and the
    /// compressed forms are refused, and so are coordinates of the modulus or more.
    pub fn decode(&self, bytes: &[u8]) -> Option<Point> {
        let size = self.size;
        let middle = size.saturating_add(1);
        if bytes.len() != size.saturating_add(size).saturating_add(1) || bytes.first() != Some(&4) {
            return None;
        }
        let x = from_be(bytes.get(1..middle)?)?;
        let y = from_be(bytes.get(middle..)?)?;
        if !is_less(&x, &self.p.modulus) || !is_less(&y, &self.p.modulus) {
            return None;
        }
        let x = self.p.element(&x);
        let y = self.p.element(&y);
        if !self.contains(&x, &y) {
            return None;
        }
        Some(Point {
            x,
            y,
            z: self.p.one(),
        })
    }

    /// The uncompressed encoding of a point other than infinity.
    pub fn encode(&self, point: &Point) -> Option<Vec<u8>> {
        let (x, y) = self.to_affine(point)?;
        let size = self.size;
        let middle = size.saturating_add(1);
        let mut out = vec![0u8; size.saturating_add(size).saturating_add(1)];
        if let Some(first) = out.get_mut(0) {
            *first = 4;
        }
        if let Some(slot) = out.get_mut(1..middle) {
            to_be(&x, slot);
        }
        if let Some(slot) = out.get_mut(middle..) {
            to_be(&y, slot);
        }
        Some(out)
    }

    /// The numbers x and y, unless the point is infinity.
    pub fn to_affine(&self, point: &Point) -> Option<(Limbs, Limbs)> {
        if is_zero(&point.z) {
            return None;
        }
        let f = &self.p;
        let inverse = f.invert(&point.z);
        let x = f.value(&f.mul(&point.x, &inverse));
        let y = f.value(&f.mul(&point.y, &inverse));
        Some((x, y))
    }

    /// The sum of any two points.
    pub fn add(&self, a: &Point, c: &Point) -> Point {
        let f = &self.p;
        let b = &self.b;
        let t0 = f.mul(&a.x, &c.x);
        let t1 = f.mul(&a.y, &c.y);
        let t2 = f.mul(&a.z, &c.z);
        let t3 = f.mul(&f.add(&a.x, &a.y), &f.add(&c.x, &c.y));
        let t3 = f.sub(&t3, &f.add(&t0, &t1));
        let t4 = f.mul(&f.add(&a.y, &a.z), &f.add(&c.y, &c.z));
        let t4 = f.sub(&t4, &f.add(&t1, &t2));
        let x3 = f.mul(&f.add(&a.x, &a.z), &f.add(&c.x, &c.z));
        let y3 = f.sub(&x3, &f.add(&t0, &t2));
        let z3 = f.mul(b, &t2);
        let x3 = f.sub(&y3, &z3);
        let z3 = f.add(&x3, &x3);
        let x3 = f.add(&x3, &z3);
        let z3 = f.sub(&t1, &x3);
        let x3 = f.add(&t1, &x3);
        let y3 = f.mul(b, &y3);
        let t1 = f.add(&t2, &t2);
        let t2 = f.add(&t1, &t2);
        let y3 = f.sub(&y3, &t2);
        let y3 = f.sub(&y3, &t0);
        let t1 = f.add(&y3, &y3);
        let y3 = f.add(&t1, &y3);
        let t1 = f.add(&t0, &t0);
        let t0 = f.add(&t1, &t0);
        let t0 = f.sub(&t0, &t2);
        let t1 = f.mul(&t4, &y3);
        let t2 = f.mul(&t0, &y3);
        let y3 = f.mul(&x3, &z3);
        let y3 = f.add(&y3, &t2);
        let x3 = f.mul(&t3, &x3);
        let x3 = f.sub(&x3, &t1);
        let z3 = f.mul(&t4, &z3);
        let t1 = f.mul(&t3, &t0);
        let z3 = f.add(&z3, &t1);
        Point {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    fn table(&self, point: &Point) -> Table {
        let mut table = [self.infinity(); 16];
        for i in 1..16 {
            table[i] = self.add(&table[i - 1], point);
        }
        table
    }

    /// The point in the table at `index`, read by masks from all of the entries.
    fn lookup(table: &Table, index: u8) -> Point {
        let mut out = table[0];
        for i in 0..16 {
            let hit = i as u8 == index;
            out.x = pick(hit, &table[i].x, &out.x);
            out.y = pick(hit, &table[i].y, &out.y);
            out.z = pick(hit, &table[i].z, &out.z);
        }
        out
    }

    /// Four doublings and then the window of each table.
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

    /// k times the generator, for a big-endian scalar. No branch depends on k.
    pub fn mul_base(&self, k: &[u8]) -> Point {
        let tables = [self.table(&self.g)];
        let mut acc = self.infinity();
        for byte in k {
            acc = self.step(&acc, &tables, &[byte >> 4]);
            acc = self.step(&acc, &tables, &[byte & 15]);
        }
        acc
    }

    /// u times the generator plus v times q, for big-endian scalars of one length.
    pub fn mul2(&self, u: &[u8], v: &[u8], q: &Point) -> Point {
        let tables = [self.table(&self.g), self.table(q)];
        let mut acc = self.infinity();
        let mut i = 0;
        while i < u.len() {
            let a = match u.get(i) {
                Some(b) => *b,
                None => 0,
            };
            let b = match v.get(i) {
                Some(b) => *b,
                None => 0,
            };
            acc = self.step(&acc, &tables, &[a >> 4, b >> 4]);
            acc = self.step(&acc, &tables, &[a & 15, b & 15]);
            i += 1;
        }
        acc
    }
}
