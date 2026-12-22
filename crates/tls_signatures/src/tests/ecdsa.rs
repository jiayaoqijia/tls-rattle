// ECDSA: RFC 6979's vectors, Wycheproof's, and round trips.

use super::{hex, hex32, run_file};
use crate::ecdsa::{Nonces, encode_signature, parse_signature, sign};
use crate::field::{Limbs, equal, from_be};
use crate::weierstrass::Curve;
use crate::{PublicKey, Scheme, SigningKey};
use tls_sha256::SHA256;

fn number(text: &str) -> Limbs {
    from_be(&hex(text)).unwrap()
}

// RFC 6979, A.2.5: P-256 with SHA-256.
const X: &str = "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721";
const UX: &str = "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6";
const UY: &str = "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299";
const CASES: [(&str, &str, &str, &str); 2] = [
    (
        "sample",
        "A6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60",
        "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716",
        "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8",
    ),
    (
        "test",
        "D16B6AE827F17175E040871A1C7EC3500192C4C92677336EC2537ACAEE0008E0",
        "F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367",
        "019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083",
    ),
];

#[test]
fn rfc6979_key() {
    let key = SigningKey::p256(&hex32(X)).unwrap();
    let mut expected = vec![4];
    expected.extend(hex(UX));
    expected.extend(hex(UY));
    assert_eq!(key.public_key(), PublicKey::P256(expected));
}

#[test]
fn rfc6979_signatures() {
    let curve = Curve::p256();
    let x = number(X);
    let key = SigningKey::p256(&hex32(X)).unwrap();
    for (message, k, r, s) in CASES {
        let digest = SHA256(message.as_bytes());
        let mut nonces = Nonces::new(&curve, &x, &digest, &[]);
        assert!(equal(&nonces.next(&curve).unwrap(), &number(k)));
        let (r2, s2) = sign(&curve, &x, &digest, &[]).unwrap();
        assert!(equal(&r2, &number(r)));
        assert!(equal(&s2, &number(s)));
        let der = encode_signature(&r2, &s2, 32);
        assert!(
            key.public_key()
                .verify(Scheme::EcdsaP256Sha256, message.as_bytes(), &der)
        );
        // Added entropy gives another nonce, and still a good signature.
        let other = key.sign(message.as_bytes(), &[7; 32]);
        assert_ne!(other, der);
        assert!(
            key.public_key()
                .verify(Scheme::EcdsaP256Sha256, message.as_bytes(), &other)
        );
    }
}

#[test]
fn signing_keys() {
    let n = "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551";
    let n_minus_1 = "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632550";
    assert!(SigningKey::p256(&[0; 32]).is_none());
    assert!(SigningKey::p256(&hex32(n)).is_none());
    assert!(SigningKey::p256(&[0xff; 32]).is_none());
    let mut one = [0u8; 32];
    one[31] = 1;
    for secret in [one, hex32(n_minus_1)] {
        let key = SigningKey::p256(&secret).unwrap();
        let signature = key.sign(b"edge", &[1; 32]);
        assert!(
            key.public_key()
                .verify(Scheme::EcdsaP256Sha256, b"edge", &signature)
        );
    }
    // A key made directly with a bad scalar signs nothing.
    assert!(SigningKey::P256([0; 32]).sign(b"x", &[0; 32]).is_empty());
    assert_eq!(
        SigningKey::P256([0; 32]).public_key(),
        PublicKey::P256(vec![0; 65])
    );
}

#[test]
fn round_trips_and_damage() {
    for i in 0..8u8 {
        let mut secret = [0u8; 32];
        for j in 0..32 {
            secret[j] = (j as u8).wrapping_mul(31).wrapping_add(i.wrapping_mul(97)) ^ 0x5a;
        }
        let key = SigningKey::p256(&secret).unwrap();
        assert_eq!(key.scheme(), Scheme::EcdsaP256Sha256);
        let public = key.public_key();
        let message = vec![i; i as usize * 13];
        let signature = key.sign(&message, &[i; 32]);
        assert!(parse_signature(&signature, 32).is_some());
        assert!(public.verify(Scheme::EcdsaP256Sha256, &message, &signature));
        assert!(!public.verify(Scheme::EcdsaP384Sha384, &message, &signature));
        assert!(!public.verify(Scheme::EcdsaP256Sha256, b"other", &signature));
        for at in 0..signature.len() {
            let mut bad = signature.clone();
            bad[at] ^= 0x01;
            assert!(
                !public.verify(Scheme::EcdsaP256Sha256, &message, &bad),
                "byte {at}"
            );
        }
        let mut longer = signature.clone();
        longer.push(0);
        assert!(!public.verify(Scheme::EcdsaP256Sha256, &message, &longer));
        assert!(!public.verify(
            Scheme::EcdsaP256Sha256,
            &message,
            &signature[..signature.len() - 1]
        ));
    }
}

#[test]
fn wycheproof_p256() {
    run_file(
        "ecdsa_secp256r1_sha256",
        include_str!("../../vectors/ecdsa_secp256r1_sha256.txt"),
        |key, message, signature| {
            PublicKey::P256(key[0].clone()).verify(Scheme::EcdsaP256Sha256, message, signature)
        },
    );
}

#[test]
fn wycheproof_p384() {
    run_file(
        "ecdsa_secp384r1_sha384",
        include_str!("../../vectors/ecdsa_secp384r1_sha384.txt"),
        |key, message, signature| {
            PublicKey::P384(key[0].clone()).verify(Scheme::EcdsaP384Sha384, message, signature)
        },
    );
}

#[test]
fn timing() {
    let key = SigningKey::p256(&hex32(X)).unwrap();
    let public = key.public_key();
    let signature = key.sign(b"sample", &[0; 32]);
    let start = std::time::Instant::now();
    let rounds = 50;
    for _ in 0..rounds {
        assert!(public.verify(Scheme::EcdsaP256Sha256, b"sample", &signature));
    }
    let verify = start.elapsed() / rounds;
    let start = std::time::Instant::now();
    for _ in 0..rounds {
        assert!(!key.sign(b"sample", &[0; 32]).is_empty());
    }
    let signing = start.elapsed() / rounds;
    eprintln!("P-256: verify {verify:?}, sign {signing:?}");
}

/// RFC 8448, section 6: the server's CertificateVerify, with its P-256 key, its
/// signed content (64 spaces, the context string, a 0 and the transcript hash) and its
/// DER signature. OpenSSL verifies it too.
#[test]
fn rfc8448_certificate_verify() {
    let key = hex(concat!(
        "0408d530161575f4cfe7f154ee3448180086001e88431a79ee62ee6e2f83ef38",
        "ba61e9fb37f34e007a7df4d2f5b56d1f04ece45d621f468406f5c3a15158948dd0"
    ));
    let content = hex(concat!(
        "2020202020202020202020202020202020202020202020202020202020202020",
        "2020202020202020202020202020202020202020202020202020202020202020",
        "544c5320312e332c207365727665722043657274696669636174655665726966",
        "7900859eaf14bd760766c74a398668367bc3a32687ce5a598b4383726ab82a911e26"
    ));
    let signature = hex(concat!(
        "3045022100d7a4d34bd54f55fee1a89625678c3dd5e5f60dac73ec940c5c7b9304a02084a9",
        "0220289f595ed488b9ac689a3d192b1a8bb38f34af7874c059c9806a1f38269353e8"
    ));
    let public = PublicKey::P256(key);
    assert!(public.verify(Scheme::EcdsaP256Sha256, &content, &signature));
    let mut bad = signature.clone();
    bad[10] ^= 1;
    assert!(!public.verify(Scheme::EcdsaP256Sha256, &content, &bad));
}
