use super::{cert, tlv};
use crate::certificate::oid;
use crate::der::{self, Reader};
use crate::{Certificate, Error, Roots};
use tls_signatures::{PublicKey, Scheme};

#[test]
fn reads_every_vector() {
    let cases: [(&str, Scheme, &str); 12] = [
        ("root", Scheme::EcdsaP256Sha256, "p256"),
        ("root-rsa", Scheme::RsaPkcs1Sha256, "rsa"),
        ("root-ed25519", Scheme::Ed25519, "ed25519"),
        ("inter", Scheme::EcdsaP256Sha256, "p384"),
        ("leaf-p256", Scheme::EcdsaP384Sha384, "p256"),
        ("leaf-p384", Scheme::EcdsaP384Sha384, "p384"),
        ("leaf-ed25519", Scheme::Ed25519, "ed25519"),
        ("leaf-rsa", Scheme::RsaPkcs1Sha256, "rsa"),
        ("leaf-rsa-sha384", Scheme::RsaPkcs1Sha384, "rsa"),
        ("leaf-rsa-sha512", Scheme::RsaPkcs1Sha512, "rsa"),
        ("leaf-pss-sha256", Scheme::RsaPssSha256, "rsa"),
        ("leaf-pss-sha512", Scheme::RsaPssSha512, "rsa"),
    ];
    for (name, scheme, kind) in cases {
        let certificate = Certificate::parse(&cert(name)).unwrap();
        assert_eq!(certificate.scheme, scheme, "{name}");
        let found = match &certificate.key {
            PublicKey::P256(point) => {
                assert_eq!(point.len(), 65);
                "p256"
            }
            PublicKey::P384(point) => {
                assert_eq!(point.len(), 97);
                "p384"
            }
            PublicKey::Ed25519(_) => "ed25519",
            PublicKey::Rsa { modulus, exponent } => {
                assert_eq!(modulus.len(), 256);
                assert_ne!(modulus[0], 0);
                assert_eq!(exponent.as_slice(), &[1, 0, 1]);
                "rsa"
            }
        };
        assert_eq!(found, kind, "{name}");
        assert!(certificate.not_before < certificate.not_after);
        assert_eq!(certificate.der, cert(name));
        assert_eq!(certificate.signed[0], 0x30);
    }
    assert_eq!(
        Certificate::parse(&cert("leaf-pss-sha384")).unwrap().scheme,
        Scheme::RsaPssSha384
    );
}

#[test]
fn fields() {
    let root = Certificate::parse(&cert("root")).unwrap();
    let inter = Certificate::parse(&cert("inter")).unwrap();
    let leaf = Certificate::parse(&cert("leaf-p256")).unwrap();
    // 2025-01-01, and 2055-01-01 as a GeneralizedTime.
    assert_eq!(root.not_before, 1_735_689_600);
    assert_eq!(root.not_after, 2_682_374_400);
    assert_eq!(leaf.not_after, 2_051_222_400);
    assert_eq!(root.issuer, root.subject);
    assert_eq!(inter.issuer, root.subject);
    assert_eq!(leaf.issuer, inter.subject);
    assert_eq!(root.serial, [0x10, 0x01]);
    assert!(root.extension(oid::BASIC_CONSTRAINTS).unwrap().critical);
    let san = leaf.extension(oid::SUBJECT_ALT_NAME).unwrap();
    assert!(!san.critical);
    assert_eq!(san.value[0], 0x30);
    assert!(leaf.extension(&[0x55, 0x1d, 0x99]).is_none());
    // The libp2p OID of INTERFACE.md, kept as it is.
    let unknown = Certificate::parse(&cert("unknown-critical")).unwrap();
    let extension = unknown.extension(&[0x2a, 0x03, 0x04]).unwrap();
    assert!(extension.critical);
    assert_eq!(extension.value, [0x05, 0x00]);
}

#[test]
fn unsupported_keys() {
    // RSASSA-PSS as a key's type.
    assert_eq!(
        Certificate::parse(&cert("leaf-pss-key")),
        Err(Error::Unsupported)
    );
    let mut roots = Roots::new();
    assert_eq!(roots.add(&cert("leaf-pss-key")), Err(Error::Unsupported));
}

/// A certificate put together from its parts.
struct Parts {
    version: Vec<u8>,
    serial: Vec<u8>,
    inner: Vec<u8>,
    outer: Vec<u8>,
    validity: Vec<u8>,
    key: Vec<u8>,
    extensions: Vec<u8>,
    signature: Vec<u8>,
}

fn oid_of(value: &[u8]) -> Vec<u8> {
    tlv(der::OID, &[value])
}

fn name(cn: &str) -> Vec<u8> {
    let pair = tlv(
        0x30,
        &[&oid_of(oid::COMMON_NAME), &tlv(0x0c, &[cn.as_bytes()])],
    );
    tlv(0x30, &[&tlv(0x31, &[&pair])])
}

fn extension(id: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let flag = if critical {
        tlv(0x01, &[&[0xff]])
    } else {
        Vec::new()
    };
    tlv(0x30, &[&oid_of(id), &flag, &tlv(0x04, &[value])])
}

impl Parts {
    fn new() -> Parts {
        let algorithm = tlv(0x30, &[&oid_of(oid::ED25519)]);
        let key = tlv(
            0x30,
            &[
                &tlv(0x30, &[&oid_of(oid::ED25519)]),
                &tlv(0x03, &[&[0], &[7; 32]]),
            ],
        );
        Parts {
            version: tlv(0xa0, &[&tlv(0x02, &[&[2]])]),
            serial: tlv(0x02, &[&[0x01, 0x02]]),
            inner: algorithm.clone(),
            outer: algorithm,
            validity: tlv(
                0x30,
                &[
                    &tlv(0x17, &[b"250101000000Z"]),
                    &tlv(0x18, &[b"20550101000000Z"]),
                ],
            ),
            key,
            extensions: tlv(
                0xa3,
                &[&tlv(
                    0x30,
                    &[&extension(oid::BASIC_CONSTRAINTS, true, &[0x30, 0x00])],
                )],
            ),
            signature: tlv(0x03, &[&[0], &[1; 64]]),
        }
    }

    fn der(&self) -> Vec<u8> {
        let tbs = tlv(
            0x30,
            &[
                &self.version,
                &self.serial,
                &self.inner,
                &name("issuer"),
                &self.validity,
                &name("subject"),
                &self.key,
                &self.extensions,
            ],
        );
        tlv(0x30, &[&tbs, &self.outer, &self.signature])
    }
}

/// So many extensions that aren't critical, each of an OID of its own.
fn many_extensions(count: usize) -> Vec<u8> {
    let mut all = Vec::new();
    for i in 0..count {
        all.extend_from_slice(&extension(&[0x2a, 0x03, i as u8 & 0x7f], false, &[]));
    }
    all
}

#[test]
fn by_hand() {
    let good = Parts::new();
    let certificate = Certificate::parse(&good.der()).unwrap();
    assert_eq!(certificate.key, PublicKey::Ed25519([7; 32]));
    assert_eq!(certificate.signature, [1; 64]);
    assert_eq!(certificate.serial, [1, 2]);
    assert_eq!(certificate.issuer, name("issuer"));
    assert_eq!(certificate.extensions.len(), 1);
    // 64 extensions are read.
    let mut many = Parts::new();
    many.extensions = tlv(0xa3, &[&tlv(0x30, &[&many_extensions(64)])]);
    let certificate = Certificate::parse(&many.der()).unwrap();
    assert_eq!(certificate.extensions.len(), 64);
    // A root may be of version 1 and have any serial number.
    let mut v1 = Parts::new();
    v1.version = Vec::new();
    v1.extensions = Vec::new();
    v1.serial = tlv(0x02, &[&[0xff; 30]]);
    assert_eq!(Certificate::parse(&v1.der()), Err(Error::Unsupported));
    let mut roots = Roots::new();
    roots.add(&v1.der()).unwrap();
    assert_eq!(roots.anchors[0].subject, name("subject"));
    // A root's own signature may be of any algorithm.
    let mut sha1 = Parts::new();
    let sha1_rsa = tlv(
        0x30,
        &[
            &oid_of(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05]),
            &[0x05, 0x00],
        ],
    );
    sha1.inner = sha1_rsa.clone();
    sha1.outer = sha1_rsa;
    assert_eq!(Certificate::parse(&sha1.der()), Err(Error::Unsupported));
    roots.add(&sha1.der()).unwrap();
    assert_eq!(roots.len(), 2);
}

#[test]
fn by_hand_refused() {
    let mut cases: Vec<(&str, Parts, Error)> = Vec::new();
    let mut p = Parts::new();
    p.outer = tlv(0x30, &[&oid_of(oid::ECDSA_SHA256)]);
    cases.push(("algorithms differ", p, Error::Malformed));
    let mut p = Parts::new();
    p.inner = tlv(0x30, &[&oid_of(oid::ED25519), &[0x05, 0x00]]);
    p.outer = p.inner.clone();
    cases.push(("Ed25519 with NULL", p, Error::Malformed));
    let mut p = Parts::new();
    p.serial = tlv(0x02, &[&[0x80, 1]]);
    cases.push(("negative serial", p, Error::Malformed));
    let mut p = Parts::new();
    p.serial = tlv(0x02, &[&[0x00, 0x01]]);
    cases.push(("serial not minimal", p, Error::Malformed));
    let mut p = Parts::new();
    p.serial = tlv(0x02, &[&[0x01; 21]]);
    cases.push(("serial of 21 bytes", p, Error::Malformed));
    let mut p = Parts::new();
    p.version = tlv(0xa0, &[&tlv(0x02, &[&[1]])]);
    cases.push(("version 2", p, Error::Unsupported));
    let mut p = Parts::new();
    p.version = tlv(0xa0, &[&tlv(0x02, &[&[3]])]);
    cases.push(("version 4", p, Error::Unsupported));
    let mut p = Parts::new();
    let bc = extension(oid::BASIC_CONSTRAINTS, true, &[0x30, 0x00]);
    p.extensions = tlv(0xa3, &[&tlv(0x30, &[&bc, &bc])]);
    cases.push(("an extension twice", p, Error::Malformed));
    let mut p = Parts::new();
    p.extensions = tlv(0xa3, &[&tlv(0x30, &[&many_extensions(65)])]);
    cases.push(("65 extensions", p, Error::Unsupported));
    let mut p = Parts::new();
    p.extensions = tlv(
        0xa3,
        &[&tlv(
            0x30,
            &[&tlv(
                0x30,
                &[
                    &oid_of(oid::KEY_USAGE),
                    &tlv(0x01, &[&[1]]),
                    &tlv(0x04, &[&[]]),
                ],
            )],
        )],
    );
    cases.push(("a BOOLEAN that isn't DER", p, Error::Malformed));
    let mut p = Parts::new();
    p.validity = tlv(0x30, &[&tlv(0x17, &[b"250101000000Z"])]);
    cases.push(("one time", p, Error::Malformed));
    let mut p = Parts::new();
    p.validity = tlv(
        0x30,
        &[
            &tlv(0x17, &[b"250101000000Z"]),
            &tlv(0x04, &[b"250101000000Z"]),
        ],
    );
    cases.push(("a time of another type", p, Error::Malformed));
    let mut p = Parts::new();
    p.signature = tlv(0x03, &[&[1], &[1; 64]]);
    cases.push(("unused bits in the signature", p, Error::Malformed));
    // Keys.
    let ec = |curve: &[u8], point: &[u8]| -> Vec<u8> {
        tlv(
            0x30,
            &[
                &tlv(0x30, &[&oid_of(oid::EC_PUBLIC_KEY), &oid_of(curve)]),
                &tlv(0x03, &[&[0], point]),
            ],
        )
    };
    let mut p = Parts::new();
    let mut compressed = vec![2u8];
    compressed.extend_from_slice(&[5; 32]);
    p.key = ec(oid::P256, &compressed);
    cases.push(("a compressed point", p, Error::Unsupported));
    let mut p = Parts::new();
    p.key = ec(oid::P256, &[4; 64]);
    cases.push(("a point too short", p, Error::Malformed));
    let mut p = Parts::new();
    // secp256k1
    p.key = ec(&[0x2b, 0x81, 0x04, 0x00, 0x0a], &[4; 65]);
    cases.push(("another curve", p, Error::Unsupported));
    let mut p = Parts::new();
    p.key = tlv(
        0x30,
        &[
            &tlv(0x30, &[&oid_of(oid::ED25519)]),
            &tlv(0x03, &[&[0], &[7; 31]]),
        ],
    );
    cases.push(("an Ed25519 key too short", p, Error::Malformed));
    let rsa = |modulus: &[u8], exponent: &[u8]| -> Vec<u8> {
        let numbers = tlv(0x30, &[&tlv(0x02, &[modulus]), &tlv(0x02, &[exponent])]);
        tlv(
            0x30,
            &[
                &tlv(0x30, &[&oid_of(oid::RSA_ENCRYPTION), &[0x05, 0x00]]),
                &tlv(0x03, &[&[0], &numbers]),
            ],
        )
    };
    let mut modulus = vec![0u8];
    modulus.extend_from_slice(&[0xc5; 256]);
    let mut p = Parts::new();
    p.key = rsa(&modulus[1..], &[1, 0, 1]);
    cases.push(("a negative modulus", p, Error::Malformed));
    let mut p = Parts::new();
    p.key = rsa(&modulus[..65], &[1, 0, 1]);
    cases.push(("a modulus of 512 bits", p, Error::Unsupported));
    let mut p = Parts::new();
    p.key = rsa(&modulus, &[0]);
    cases.push(("exponent 0", p, Error::Malformed));
    for (what, parts, error) in cases {
        assert_eq!(Certificate::parse(&parts.der()), Err(error), "{what}");
    }
    let mut p = Parts::new();
    p.key = rsa(&modulus, &[3]);
    match Certificate::parse(&p.der()).unwrap().key {
        PublicKey::Rsa { modulus, exponent } => {
            assert_eq!(modulus.len(), 256);
            assert_eq!(exponent, [3]);
        }
        _ => panic!("not RSA"),
    }
    // Trailing bytes.
    let mut der = Parts::new().der();
    der.push(0);
    assert_eq!(Certificate::parse(&der), Err(Error::Malformed));
}

/// The parameters of RSASSA-PSS, as RFC 4055 has them.
#[test]
fn pss_parameters() {
    let hash = |id: &[u8], null: bool| -> Vec<u8> {
        if null {
            tlv(0x30, &[&oid_of(id), &[0x05, 0x00]])
        } else {
            tlv(0x30, &[&oid_of(id)])
        }
    };
    let params = |h: &[u8], m: &[u8], salt: u8, extra: &[u8]| -> Vec<u8> {
        let mgf = tlv(0x30, &[&oid_of(oid::MGF1), &hash(m, false)]);
        let fields = tlv(
            0x30,
            &[
                &tlv(0xa0, &[&hash(h, true)]),
                &tlv(0xa1, &[&mgf]),
                &tlv(0xa2, &[&tlv(0x02, &[&[salt]])]),
                extra,
            ],
        );
        let mut value = oid_of(oid::RSA_PSS);
        value.extend_from_slice(&fields);
        value
    };
    use crate::certificate::signature_scheme;
    assert_eq!(
        signature_scheme(&params(oid::SHA256, oid::SHA256, 32, &[])),
        Ok(Scheme::RsaPssSha256)
    );
    assert_eq!(
        signature_scheme(&params(oid::SHA384, oid::SHA384, 48, &[])),
        Ok(Scheme::RsaPssSha384)
    );
    assert_eq!(
        signature_scheme(&params(oid::SHA512, oid::SHA512, 64, &[])),
        Ok(Scheme::RsaPssSha512)
    );
    assert_eq!(
        signature_scheme(&params(oid::SHA256, oid::SHA384, 32, &[])),
        Err(Error::Unsupported)
    );
    assert_eq!(
        signature_scheme(&params(oid::SHA256, oid::SHA256, 20, &[])),
        Err(Error::Unsupported)
    );
    let trailer = tlv(0xa3, &[&tlv(0x02, &[&[1]])]);
    assert_eq!(
        signature_scheme(&params(oid::SHA256, oid::SHA256, 32, &trailer)),
        Err(Error::Malformed)
    );
    let mut defaults = oid_of(oid::RSA_PSS);
    defaults.extend_from_slice(&[0x30, 0x00]);
    assert_eq!(signature_scheme(&defaults), Err(Error::Malformed));
    assert_eq!(
        signature_scheme(&oid_of(oid::RSA_PSS)),
        Err(Error::Malformed)
    );
    // PKCS #1 v1.5 with NULL, without, and with something else.
    let mut with_null = oid_of(oid::RSA_SHA256);
    with_null.extend_from_slice(&[0x05, 0x00]);
    assert_eq!(signature_scheme(&with_null), Ok(Scheme::RsaPkcs1Sha256));
    assert_eq!(
        signature_scheme(&oid_of(oid::RSA_SHA384)),
        Ok(Scheme::RsaPkcs1Sha384)
    );
    let mut other = oid_of(oid::RSA_SHA512);
    other.extend_from_slice(&[0x02, 0x01, 0x00]);
    assert_eq!(signature_scheme(&other), Err(Error::Malformed));
    // The PSS of the vectors, as OpenSSL wrote it.
    let leaf = cert("leaf-pss-sha256");
    let mut reader = Reader::new(&leaf);
    let mut parts = Reader::new(reader.expect(0x30).unwrap());
    parts.expect(0x30).unwrap();
    assert_eq!(
        signature_scheme(parts.expect(0x30).unwrap()),
        Ok(Scheme::RsaPssSha256)
    );
}
