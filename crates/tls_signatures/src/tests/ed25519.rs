// Ed25519: RFC 8032's vectors, Wycheproof's, and round trips.

use super::{hex, hex32, run_file};
use crate::{PublicKey, Scheme, SigningKey};

#[test]
fn rfc8032() {
    let text = include_str!("../../vectors/rfc8032.txt");
    let mut names = Vec::new();
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        let words: Vec<&str> = line.split_whitespace().collect();
        let (seed, public, message, signature) = (
            hex32(words[1]),
            hex32(words[2]),
            hex(words[3]),
            hex(words[4]),
        );
        let key = SigningKey::Ed25519(seed);
        assert_eq!(key.public_key(), PublicKey::Ed25519(public), "{}", words[0]);
        assert_eq!(key.sign(&message, &[0; 32]), signature, "{}", words[0]);
        assert!(PublicKey::Ed25519(public).verify(Scheme::Ed25519, &message, &signature));
        names.push(words[0]);
    }
    assert_eq!(names, ["1", "2", "3", "1024", "SHA(abc)"]);
}

#[test]
fn round_trips_and_damage() {
    for i in 0..6u8 {
        let key = SigningKey::Ed25519([i.wrapping_mul(41) ^ 0x33; 32]);
        assert_eq!(key.scheme(), Scheme::Ed25519);
        let public = key.public_key();
        let message = vec![i; i as usize * 29];
        let signature = key.sign(&message, &[0; 32]);
        assert_eq!(signature.len(), 64);
        assert!(public.verify(Scheme::Ed25519, &message, &signature));
        assert!(!public.verify(Scheme::EcdsaP256Sha256, &message, &signature));
        assert!(!public.verify(Scheme::Ed25519, b"other", &signature));
        for at in 0..64 {
            let mut bad = signature.clone();
            bad[at] ^= 0x10;
            assert!(!public.verify(Scheme::Ed25519, &message, &bad), "byte {at}");
        }
        assert!(!public.verify(Scheme::Ed25519, &message, &signature[..63]));
        let mut longer = signature.clone();
        longer.push(0);
        assert!(!public.verify(Scheme::Ed25519, &message, &longer));
    }
}

#[test]
fn wycheproof() {
    run_file(
        "ed25519",
        include_str!("../../vectors/ed25519.txt"),
        |key, message, signature| match <[u8; 32]>::try_from(key[0].as_slice()) {
            Ok(key) => PublicKey::Ed25519(key).verify(Scheme::Ed25519, message, signature),
            Err(_) => false,
        },
    );
}

#[test]
fn timing() {
    let key = SigningKey::Ed25519([9; 32]);
    let public = key.public_key();
    let signature = key.sign(b"sample", &[0; 32]);
    let rounds = 50;
    let start = std::time::Instant::now();
    for _ in 0..rounds {
        assert!(public.verify(Scheme::Ed25519, b"sample", &signature));
    }
    let verify = start.elapsed() / rounds;
    let start = std::time::Instant::now();
    for _ in 0..rounds {
        assert_eq!(key.sign(b"sample", &[0; 32]).len(), 64);
    }
    let signing = start.elapsed() / rounds;
    eprintln!("Ed25519: verify {verify:?}, sign {signing:?}");
}
