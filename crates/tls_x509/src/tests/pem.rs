use super::vector;
use crate::pem::base64;
use crate::{Error, pem_blocks, pem_certificates, pem_private_key};
use tls_signatures::SigningKey;

#[test]
fn base64_of_rfc_4648() {
    // RFC 4648, 10.
    let cases: [(&[u8], &[u8]); 7] = [
        (b"", b""),
        (b"Zg==", b"f"),
        (b"Zm8=", b"fo"),
        (b"Zm9v", b"foo"),
        (b"Zm9vYg==", b"foob"),
        (b"Zm9vYmE=", b"fooba"),
        (b"Zm9vYmFy", b"foobar"),
    ];
    for (text, bytes) in cases {
        assert_eq!(base64(text).unwrap(), bytes);
    }
    assert_eq!(base64(b"Zm9v\r\nYmFy\n").unwrap(), b"foobar");
    assert_eq!(base64(b" Zm 9v\tYg = =").unwrap(), b"foob");
    assert_eq!(base64(b"+/+/").unwrap(), [0xfb, 0xff, 0xbf]);
}

#[test]
fn base64_refused() {
    let bad: [&[u8]; 12] = [
        b"Zg",
        b"Zg=",
        b"Zm8",
        b"Z===",
        b"====",
        b"Zg==Zg==",
        b"Zm9v=",
        b"Zh==",
        b"Zm9=",
        b"Zm9v-A==",
        b"Zm9v_A==",
        b"Zm9vY",
    ];
    for text in bad {
        assert_eq!(base64(text), None, "{}", String::from_utf8_lossy(text));
    }
}

#[test]
fn blocks() {
    let text = b"text before\n-----BEGIN THING ONE-----\r\nZm9v\r\nYmFy\r\n-----END THING ONE-----\r\nbetween\n-----BEGIN X-----\n-----END X-----\nafter";
    let blocks = pem_blocks(text).unwrap();
    assert_eq!(blocks.len(), 2);
    assert_eq!(blocks[0].0, "THING ONE");
    assert_eq!(blocks[0].1, b"foobar");
    assert_eq!(blocks[1].0, "X");
    assert!(blocks[1].1.is_empty());
    assert_eq!(pem_blocks(b"no blocks").unwrap().len(), 0);
    assert_eq!(pem_certificates(text).unwrap().len(), 0);
}

#[test]
fn blocks_refused() {
    let bad: [&[u8]; 5] = [
        b"-----BEGIN A-----\nZm9v\n-----END B-----\n",
        b"-----BEGIN A-----\nZm9v\n",
        b"-----BEGIN A-----\n-----BEGIN A-----\nZm9v\n-----END A-----\n",
        b"-----BEGIN A-----\nZm9\n-----END A-----\n",
        b"-----BEGIN A-----\nZm9v\nHeader: after data\n-----END A-----\n",
    ];
    for text in bad {
        assert_eq!(
            pem_blocks(text),
            Err(Error::Malformed),
            "{}",
            String::from_utf8_lossy(text)
        );
    }
    // Not boundaries, so ignored.
    assert_eq!(pem_blocks(b"-----BEGIN -A-----\n").unwrap().len(), 0);
    assert_eq!(pem_blocks(b"----BEGIN A-----\n").unwrap().len(), 0);
}

#[test]
fn certificates_of_a_file() {
    let mut text = vector("leaf-p256.pem");
    text.extend_from_slice(&vector("key-p256-pkcs8.pem"));
    text.extend_from_slice(&vector("inter.pem"));
    let certificates = pem_certificates(&text).unwrap();
    assert_eq!(certificates.len(), 2);
    assert_eq!(certificates[0], super::cert("leaf-p256"));
    assert_eq!(certificates[1], super::cert("inter"));
}

fn p256_secret(key: &SigningKey) -> [u8; 32] {
    match key {
        SigningKey::P256(secret) => *secret,
        SigningKey::Ed25519(_) => panic!("not P-256"),
    }
}

#[test]
fn private_keys() {
    let pkcs8 = pem_private_key(&vector("key-p256-pkcs8.pem")).unwrap();
    let sec1 = pem_private_key(&vector("key-p256-sec1.pem")).unwrap();
    assert_eq!(p256_secret(&pkcs8), p256_secret(&sec1));
    assert_ne!(p256_secret(&pkcs8), [0; 32]);
    // "EC PARAMETERS" first, then "EC PRIVATE KEY".
    let with_parameters = pem_private_key(&vector("key-p256-with-params.pem")).unwrap();
    assert_ne!(p256_secret(&with_parameters), p256_secret(&pkcs8));
    match pem_private_key(&vector("key-ed25519-pkcs8.pem")).unwrap() {
        SigningKey::Ed25519(seed) => assert_ne!(seed, [0; 32]),
        SigningKey::P256(_) => panic!("not Ed25519"),
    }
    for name in [
        "key-p256-encrypted.pem",
        "key-p256-sec1-encrypted.pem",
        "key-rsa-pkcs8.pem",
        "key-p384-pkcs8.pem",
    ] {
        assert!(
            matches!(pem_private_key(&vector(name)), Err(Error::Unsupported)),
            "{name}"
        );
    }
    assert!(matches!(
        pem_private_key(&vector("leaf-p256.pem")),
        Err(Error::Malformed)
    ));
}

/// The public keys of the private keys are those of their certificates. This needs
/// `tls_signatures` to compute public keys.
#[test]
fn private_keys_fit_certificates() {
    use crate::Certificate;
    let leaf = Certificate::parse(&super::cert("leaf-p256")).unwrap();
    let key = pem_private_key(&vector("key-p256-pkcs8.pem")).unwrap();
    assert_eq!(key.public_key(), leaf.key);
    let leaf = Certificate::parse(&super::cert("leaf-ed25519")).unwrap();
    let key = pem_private_key(&vector("key-ed25519-pkcs8.pem")).unwrap();
    assert_eq!(key.public_key(), leaf.key);
}

#[test]
fn private_keys_by_hand() {
    use super::tlv;
    let ec_oid = tlv(0x06, &[&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]]);
    let p256 = tlv(0x06, &[&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]]);
    let ed_oid = tlv(0x06, &[&[0x2b, 0x65, 0x70]]);
    let one = tlv(0x02, &[&[1]]);
    let zero = tlv(0x02, &[&[0]]);
    let pem = |label: &str, der: &[u8]| -> Vec<u8> {
        let mut text = format!("-----BEGIN {label}-----\n");
        text.push_str(&encode(der));
        text.push_str(&format!("\n-----END {label}-----\n"));
        text.into_bytes()
    };
    // A short secret is padded.
    let short = tlv(0x30, &[&one, &tlv(0x04, &[&[7]]), &tlv(0xa0, &[&p256])]);
    let key = pem_private_key(&pem("EC PRIVATE KEY", &short)).unwrap();
    let mut expected = [0u8; 32];
    expected[31] = 7;
    assert_eq!(p256_secret(&key), expected);
    // On its own it must name its curve.
    let unnamed = tlv(0x30, &[&one, &tlv(0x04, &[&[7]])]);
    assert!(matches!(
        pem_private_key(&pem("EC PRIVATE KEY", &unnamed)),
        Err(Error::Malformed)
    ));
    // Inside PKCS #8 it needn't.
    let info = tlv(
        0x30,
        &[
            &zero,
            &tlv(0x30, &[&ec_oid, &p256]),
            &tlv(0x04, &[&unnamed]),
        ],
    );
    assert_eq!(
        p256_secret(&pem_private_key(&pem("PRIVATE KEY", &info)).unwrap()),
        expected
    );
    // Version 2 with a public key.
    let seed = tlv(0x04, &[&[9u8; 32]]);
    let v2 = tlv(
        0x30,
        &[
            &one,
            &tlv(0x30, &[&ed_oid]),
            &tlv(0x04, &[&seed]),
            &tlv(0x81, &[&[0u8; 33]]),
        ],
    );
    assert!(
        matches!(pem_private_key(&pem("PRIVATE KEY", &v2)), Ok(SigningKey::Ed25519(s)) if s == [9u8; 32])
    );
    // A seed of 31 bytes, version 3, trailing bytes, parameters for Ed25519.
    let short_seed = tlv(
        0x30,
        &[
            &zero,
            &tlv(0x30, &[&ed_oid]),
            &tlv(0x04, &[&tlv(0x04, &[&[9u8; 31]])]),
        ],
    );
    let three = tlv(
        0x30,
        &[
            &tlv(0x02, &[&[2]]),
            &tlv(0x30, &[&ed_oid]),
            &tlv(0x04, &[&seed]),
        ],
    );
    let mut trailing = tlv(0x30, &[&zero, &tlv(0x30, &[&ed_oid]), &tlv(0x04, &[&seed])]);
    trailing.push(0);
    let parameters = tlv(
        0x30,
        &[
            &zero,
            &tlv(0x30, &[&ed_oid, &[0x05, 0x00]]),
            &tlv(0x04, &[&seed]),
        ],
    );
    for der in [short_seed, three, trailing, parameters] {
        assert!(matches!(
            pem_private_key(&pem("PRIVATE KEY", &der)),
            Err(Error::Malformed)
        ));
    }
    // Zero isn't a key of P-256.
    let zero_key = tlv(
        0x30,
        &[&one, &tlv(0x04, &[&[0u8; 32]]), &tlv(0xa0, &[&p256])],
    );
    assert!(matches!(
        pem_private_key(&pem("EC PRIVATE KEY", &zero_key)),
        Err(Error::Malformed)
    ));
}

/// Base64 for the tests.
pub fn encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        for i in 0..4 {
            if i <= chunk.len() {
                text.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                text.push('=');
            }
        }
    }
    text
}

#[test]
fn encode_decode() {
    for n in 0..70usize {
        let bytes: Vec<u8> = (0..n).map(|i| (i * 37 + 11) as u8).collect();
        assert_eq!(base64(encode(&bytes).as_bytes()).unwrap(), bytes);
    }
}
