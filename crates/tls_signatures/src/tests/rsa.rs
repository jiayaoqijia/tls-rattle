// RSA: Wycheproof's vectors, and the limits on keys and signatures.

use super::{hex, run_file};
use crate::rsa::public_operation;
use crate::{PublicKey, Scheme};

fn checker(scheme: Scheme) -> impl Fn(&[Vec<u8>], &[u8], &[u8]) -> bool {
    move |key, message, signature| {
        PublicKey::Rsa {
            modulus: key[0].clone(),
            exponent: key[1].clone(),
        }
        .verify(scheme, message, signature)
    }
}

#[test]
fn wycheproof_pkcs1_2048_sha256() {
    run_file(
        "rsa_signature_2048_sha256",
        include_str!("../../vectors/rsa_signature_2048_sha256.txt"),
        checker(Scheme::RsaPkcs1Sha256),
    );
}

#[test]
fn wycheproof_pkcs1_2048_sha384() {
    run_file(
        "rsa_signature_2048_sha384",
        include_str!("../../vectors/rsa_signature_2048_sha384.txt"),
        checker(Scheme::RsaPkcs1Sha384),
    );
}

#[test]
fn wycheproof_pkcs1_2048_sha512() {
    run_file(
        "rsa_signature_2048_sha512",
        include_str!("../../vectors/rsa_signature_2048_sha512.txt"),
        checker(Scheme::RsaPkcs1Sha512),
    );
}

#[test]
fn wycheproof_pss_2048_sha256() {
    run_file(
        "rsa_pss_2048_sha256_mgf1_32",
        include_str!("../../vectors/rsa_pss_2048_sha256_mgf1_32.txt"),
        checker(Scheme::RsaPssSha256),
    );
}

#[test]
fn wycheproof_pss_4096_sha384() {
    run_file(
        "rsa_pss_4096_sha384_mgf1_48",
        include_str!("../../vectors/rsa_pss_4096_sha384_mgf1_48.txt"),
        checker(Scheme::RsaPssSha384),
    );
}

/// The first key and valid signature of a file.
fn first_valid(text: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut key = Vec::new();
    for line in text.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        if words[0] == "k" {
            key = words[1..].to_vec();
        } else if words[0] == "t" && words[2] == "v" {
            return (hex(key[0]), hex(key[1]), hex(words[3]), hex(words[4]));
        }
    }
    panic!("no valid test");
}

#[test]
fn limits() {
    let (modulus, exponent, message, signature) =
        first_valid(include_str!("../../vectors/rsa_signature_2048_sha256.txt"));
    let key = |modulus: &[u8], exponent: &[u8]| PublicKey::Rsa {
        modulus: modulus.to_vec(),
        exponent: exponent.to_vec(),
    };
    assert!(key(&modulus, &exponent).verify(Scheme::RsaPkcs1Sha256, &message, &signature));
    // A scheme of another hash or padding, or not RSA, is a no.
    assert!(!key(&modulus, &exponent).verify(Scheme::RsaPkcs1Sha384, &message, &signature));
    assert!(!key(&modulus, &exponent).verify(Scheme::RsaPssSha256, &message, &signature));
    assert!(!key(&modulus, &exponent).verify(Scheme::EcdsaP256Sha256, &message, &signature));
    // Leading zeros of the modulus and of the exponent don't count.
    let mut padded = vec![0, 0];
    padded.extend(&modulus);
    assert!(key(&padded, &[0, 1, 0, 1]).verify(Scheme::RsaPkcs1Sha256, &message, &signature));
    // The signature has the modulus's length, with no zero added or taken away.
    let mut longer = vec![0];
    longer.extend(&signature);
    assert!(!key(&modulus, &exponent).verify(Scheme::RsaPkcs1Sha256, &message, &longer));
    assert!(public_operation(&modulus, &exponent, &signature[1..]).is_none());
    // A signature of the modulus or more.
    let stripped: Vec<u8> = modulus.iter().copied().skip_while(|b| *b == 0).collect();
    assert!(public_operation(&stripped, &exponent, &stripped).is_none());
    // Exponents: 1, even, and more than 64 bits are refused.
    for bad in [&[1u8][..], &[2], &[1, 0, 0], &[1, 0, 0, 0, 0, 0, 0, 0, 1]] {
        assert!(
            public_operation(&modulus, bad, &signature).is_none(),
            "{bad:?}"
        );
    }
    assert!(public_operation(&modulus, &[3], &signature).is_some());
    assert!(public_operation(&modulus, &[0xff; 8], &signature).is_some());
    // An even modulus, and moduli of fewer than 2048 bits or more than 8192.
    let mut even = stripped.clone();
    *even.last_mut().unwrap() ^= 1;
    assert!(public_operation(&even, &exponent, &signature).is_none());
    let short = &stripped[1..];
    assert!(public_operation(short, &exponent, &signature[1..]).is_none());
    let mut long = vec![0x80u8; 1025];
    *long.last_mut().unwrap() = 1;
    assert!(public_operation(&long, &exponent, &vec![1; 1025]).is_none());
    let mut largest = vec![0xffu8; 1024];
    largest[0] = 0x80;
    assert!(public_operation(&largest, &exponent, &vec![1; 1024]).is_some());
}

#[test]
fn timing() {
    let (modulus, exponent, message, signature) = first_valid(include_str!(
        "../../vectors/rsa_pss_4096_sha384_mgf1_48.txt"
    ));
    let key = PublicKey::Rsa { modulus, exponent };
    let rounds = 20;
    let start = std::time::Instant::now();
    for _ in 0..rounds {
        assert!(key.verify(Scheme::RsaPssSha384, &message, &signature));
    }
    eprintln!("RSA-4096 PSS: verify {:?}", start.elapsed() / rounds);
}
