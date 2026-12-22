use super::NOW;
use crate::certificate::oid;
use crate::{
    Certificate, Error, Extension, Params, Roots, ServerName, Usage, check_self_signed,
    public_key_info, self_signed, verify_chain,
};
use tls_signatures::SigningKey;

fn params() -> Params {
    Params {
        serial: vec![0x80, 0x01, 0x02],
        not_before: 1_735_689_600,
        // 2060-01-01, past 2050, as a GeneralizedTime.
        not_after: 2_840_140_800,
        common_name: "self".to_string(),
        dns_names: vec!["self.example".to_string(), "b.example".to_string()],
        extensions: vec![Extension {
            // libp2p's, of INTERFACE.md
            oid: vec![0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0xa2, 0x5a, 0x01, 0x01],
            critical: true,
            value: vec![0x30, 0x00],
        }],
    }
}

fn keys() -> [SigningKey; 2] {
    let mut secret = [0u8; 32];
    secret[31] = 0x2a;
    secret[0] = 0x11;
    [
        SigningKey::p256(&secret).unwrap(),
        SigningKey::Ed25519([0x42; 32]),
    ]
}

#[test]
fn reads_back() {
    for key in keys() {
        let der = self_signed(&key, &params(), &[7; 32]);
        let certificate = Certificate::parse(&der).unwrap();
        assert_eq!(certificate.der, der);
        assert_eq!(certificate.scheme, key.scheme());
        assert_eq!(certificate.key, key.public_key());
        assert_eq!(certificate.serial, [0x00, 0x80, 0x01, 0x02]);
        assert_eq!(certificate.not_before, 1_735_689_600);
        assert_eq!(certificate.not_after, 2_840_140_800);
        assert_eq!(certificate.issuer, certificate.subject);
        assert_eq!(certificate.extensions.len(), 2);
        let san = &certificate.extensions[0];
        assert_eq!(san.oid, oid::SUBJECT_ALT_NAME);
        assert!(!san.critical);
        let libp2p = &certificate.extensions[1];
        assert_eq!(libp2p, &params().extensions[0]);
        // The UTCTime and the GeneralizedTime.
        assert!(der.windows(15).any(|w| w == b"\x17\x0d250101000000Z"));
        assert!(der.windows(17).any(|w| w == b"\x18\x0f20600101000000Z"));
    }
}

/// The SubjectPublicKeyInfo as it came, which libp2p signs, for P-256 and Ed25519.
#[test]
fn key_info_as_it_came() {
    for key in keys() {
        let der = self_signed(&key, &params(), &[7; 32]);
        let certificate = Certificate::parse(&der).unwrap();
        assert_eq!(certificate.key_info, public_key_info(&key.public_key()));
        assert!(
            der.windows(certificate.key_info.len())
                .any(|w| w == certificate.key_info)
        );
    }
}

#[test]
fn empty_subject() {
    let mut p = params();
    p.common_name = String::new();
    p.extensions.clear();
    let der = self_signed(&keys()[1], &p, &[0; 32]);
    let certificate = Certificate::parse(&der).unwrap();
    assert_eq!(certificate.subject, [0x30, 0x00]);
    assert_eq!(certificate.extensions.len(), 1);
    // RFC 5280, 4.2.1.6: critical with an empty subject.
    assert!(certificate.extensions[0].critical);
    p.dns_names.clear();
    let certificate = Certificate::parse(&self_signed(&keys()[1], &p, &[0; 32])).unwrap();
    assert!(certificate.extensions.is_empty());
    p.serial.clear();
    let certificate = Certificate::parse(&self_signed(&keys()[1], &p, &[0; 32])).unwrap();
    assert_eq!(certificate.serial, [0]);
}

/// The certificates sign themselves. This needs `tls_signatures` to sign.
#[test]
fn signs_itself() {
    for key in keys() {
        let der = self_signed(&key, &params(), &[7; 32]);
        let certificate = Certificate::parse(&der).unwrap();
        assert_eq!(check_self_signed(&certificate, NOW), Ok(()));
        assert!(
            key.public_key()
                .verify(key.scheme(), &certificate.signed, &certificate.signature)
        );
        assert_eq!(check_self_signed(&certificate, 0), Err(Error::NotYetValid));
        // As a root of its own, but for its critical extension of libp2p.
        let mut roots = Roots::new();
        roots.add(&der).unwrap();
        let name = ServerName::parse("self.example").unwrap();
        assert_eq!(
            verify_chain(
                std::slice::from_ref(&der),
                &roots,
                Usage::Server,
                Some(&name),
                NOW
            ),
            Err(Error::Unsupported)
        );
        let mut plain = params();
        plain.extensions.clear();
        let der = self_signed(&key, &plain, &[7; 32]);
        let mut roots = Roots::new();
        roots.add(&der).unwrap();
        assert_eq!(
            verify_chain(
                std::slice::from_ref(&der),
                &roots,
                Usage::Server,
                Some(&name),
                NOW
            ),
            Ok(())
        );
        let other = ServerName::parse("c.example").unwrap();
        assert_eq!(
            verify_chain(&[der], &roots, Usage::Server, Some(&other), NOW),
            Err(Error::WrongName)
        );
    }
}
