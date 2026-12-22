// The fields and the curves' constants, checked against their definitions.

use crate::ed25519;
use crate::field::{Field, Limbs, equal, from_be, is_zero, sub_limbs, to_be};
use crate::weierstrass::Curve;

fn moduli() -> Vec<Limbs> {
    let p256 = Curve::p256();
    let p384 = Curve::p384();
    let ed = ed25519::Curve::new();
    vec![
        p256.p.modulus,
        p256.n.modulus,
        p384.p.modulus,
        p384.n.modulus,
        ed.p.modulus,
        ed.l.modulus,
    ]
}

/// A few numbers below the modulus.
fn samples(f: &Field) -> Vec<Limbs> {
    let (m1, _) = sub_limbs(&f.modulus, &[1, 0, 0, 0, 0, 0]);
    let (half, _) = sub_limbs(&f.modulus, &[0, 0, 0, 1, 0, 0]);
    vec![
        [1, 0, 0, 0, 0, 0],
        [2, 0, 0, 0, 0, 0],
        [0x1234_5678_9abc_def0, 0x0fed_cba9_8765_4321, 7, 9, 0, 0],
        m1,
        half,
    ]
}

#[test]
fn fields() {
    for m in moduli() {
        let f = Field::new(&m);
        let one = f.one();
        assert!(equal(&f.value(&one), &[1, 0, 0, 0, 0, 0]));
        for a in samples(&f) {
            let am = f.element(&a);
            assert!(equal(&f.value(&am), &a));
            // a / a = 1, which tests the products, the powers and the Montgomery constants.
            assert!(equal(&f.mul(&am, &f.invert(&am)), &one));
            assert!(is_zero(&f.add(&am, &f.neg(&am))));
            let two = f.add(&am, &am);
            assert!(equal(&f.sub(&two, &am), &am));
            assert!(equal(&f.mul(&am, &f.element(&[2, 0, 0, 0, 0, 0])), &two));
        }
        // -1 squared is 1.
        let minus_one = f.neg(&one);
        assert!(equal(&f.square(&minus_one), &one));
    }
}

/// The order times the generator is infinity, and one less is the generator's negation.
#[test]
fn orders_of_generators() {
    for curve in [Curve::p256(), Curve::p384()] {
        let size = curve.size;
        let mut n = vec![0u8; size];
        to_be(&curve.n.modulus, &mut n);
        let point = curve.mul_base(&n);
        assert!(is_zero(&point.z));
        let (m1, _) = sub_limbs(&curve.n.modulus, &[1, 0, 0, 0, 0, 0]);
        to_be(&m1, &mut n);
        let (x, y) = curve.to_affine(&curve.mul_base(&n)).unwrap();
        let one = vec![1u8];
        let (gx, gy) = curve.to_affine(&curve.mul_base(&one)).unwrap();
        assert!(equal(&x, &gx));
        assert!(equal(
            &curve.p.add(&curve.p.element(&y), &curve.p.element(&gy)),
            &[0; 6]
        ));
        // The generator encodes and decodes.
        let encoded = curve.encode(&curve.mul_base(&one)).unwrap();
        assert!(curve.decode(&encoded).is_some());
        let mut bad = encoded.clone();
        bad[size] ^= 1;
        assert!(curve.decode(&bad).is_none());
    }
}

/// 2G on P-256, from the list of multiples that many libraries test against.
#[test]
fn p256_double() {
    let curve = Curve::p256();
    let (x, y) = curve.to_affine(&curve.mul_base(&[2])).unwrap();
    let ex = from_be(&super::hex(
        "7CF27B188D034F7E8A52380304B51AC3C08969E277F21B35A60B48FC47669978",
    ))
    .unwrap();
    let ey = from_be(&super::hex(
        "07775510DB8ED040293D9AC69F7430DBBA7DADE63CE982299E04B79D227873D1",
    ))
    .unwrap();
    assert!(equal(&x, &ex));
    assert!(equal(&y, &ey));
}

#[test]
fn edwards_constants() {
    let curve = ed25519::Curve::new();
    let f = &curve.p;
    let small = |n: u64| f.element(&[n, 0, 0, 0, 0, 0]);
    assert!(equal(
        &f.mul(&curve.d, &small(121666)),
        &f.neg(&small(121665))
    ));
    assert!(equal(&f.square(&curve.sqrt_m1), &f.neg(&f.one())));
    // The base point is the one of RFC 8032: y = 4/5 and an even x.
    let mut encoded = [0x66u8; 32];
    encoded[0] = 0x58;
    let base = curve.decode(&encoded).unwrap();
    assert_eq!(curve.encode(&base), encoded);
    assert_eq!(
        curve.encode(&curve.mul_base(&{
            let mut one = [0u8; 32];
            one[0] = 1;
            one
        })),
        encoded
    );
    let y = f.mul(&small(4), &f.invert(&small(5)));
    let mut four_fifths = [0u8; 32];
    crate::field::to_le(&f.value(&y), &mut four_fifths);
    assert_eq!(four_fifths, encoded);
    // L times the base point is the identity.
    let mut l = [0u8; 32];
    crate::field::to_le(&curve.l.modulus, &mut l);
    let identity = curve.mul_base(&l);
    let mut zero_point = [0u8; 32];
    zero_point[0] = 1;
    assert_eq!(curve.encode(&identity), zero_point);
}
