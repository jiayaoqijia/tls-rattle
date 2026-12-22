// Making a self-signed certificate of one's own.

use crate::certificate::{Extension, oid};
use crate::der::{self, Writer};
use crate::time;
use tls_signatures::{PublicKey, SigningKey};

/// What a certificate of one's own says.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Params {
    /// A positive number of at most 20 bytes, big-endian
    pub serial: Vec<u8>,
    /// Seconds since 1970
    pub not_before: u64,
    pub not_after: u64,
    /// The subject's common name. Empty gives an empty subject.
    pub common_name: String,
    /// The names of subjectAltName. None gives no such extension.
    pub dns_names: Vec<String>,
    /// More extensions, such as libp2p's
    pub extensions: Vec<Extension>,
}

/// A certificate in DER, of version 3, signed by its own key. `entropy` goes into ECDSA's
/// nonce.
///
/// The subject and the issuer are the common name as a UTF8String, or empty. With
/// `dns_names` there is a subjectAltName first, critical when the subject is empty
/// (RFC 5280, 4.2.1.6), then `params.extensions` in their order.
pub fn self_signed(key: &SigningKey, params: &Params, entropy: &[u8; 32]) -> Vec<u8> {
    let algorithm = signature_algorithm(key);
    let name = subject(&params.common_name);

    let mut tbs = Writer::new();
    // [0] EXPLICIT Version: v3 is 2.
    tbs.element(0xa0, &[der::INTEGER, 1, 2]);
    tbs.unsigned(&params.serial);
    tbs.raw(&algorithm);
    tbs.raw(&name);
    let mut validity = Writer::new();
    time::write(&mut validity, params.not_before);
    time::write(&mut validity, params.not_after);
    tbs.element(der::SEQUENCE, &validity.bytes);
    tbs.raw(&name);
    tbs.raw(&public_key_info(&key.public_key()));

    let mut list = Writer::new();
    if !params.dns_names.is_empty() {
        let mut names = Writer::new();
        for dns_name in &params.dns_names {
            // dNSName, [2] IMPLICIT IA5String
            names.element(0x82, dns_name.as_bytes());
        }
        let mut value = Writer::new();
        value.element(der::SEQUENCE, &names.bytes);
        extension(
            &mut list,
            oid::SUBJECT_ALT_NAME,
            params.common_name.is_empty(),
            &value.bytes,
        );
    }
    for other in &params.extensions {
        extension(&mut list, &other.oid, other.critical, &other.value);
    }
    if !list.bytes.is_empty() {
        let mut sequence = Writer::new();
        sequence.element(der::SEQUENCE, &list.bytes);
        tbs.element(0xa3, &sequence.bytes);
    }
    let mut signed = Writer::new();
    signed.element(der::SEQUENCE, &tbs.bytes);

    let signature = key.sign(&signed.bytes, entropy);
    let mut bits = Vec::new();
    bits.push(0);
    bits.extend_from_slice(&signature);

    let mut body = Writer::new();
    body.raw(&signed.bytes);
    body.raw(&algorithm);
    body.element(der::BIT_STRING, &bits);
    let mut certificate = Writer::new();
    certificate.element(der::SEQUENCE, &body.bytes);
    certificate.bytes
}

/// The AlgorithmIdentifier of the key's signatures: ecdsa-with-SHA256 or Ed25519, both
/// with no parameters.
fn signature_algorithm(key: &SigningKey) -> Vec<u8> {
    let id = match key {
        SigningKey::P256(_) => oid::ECDSA_SHA256,
        SigningKey::Ed25519(_) => oid::ED25519,
    };
    let mut inner = Writer::new();
    inner.element(der::OID, id);
    let mut outer = Writer::new();
    outer.element(der::SEQUENCE, &inner.bytes);
    outer.bytes
}

/// A Name of one common name, or the empty Name.
fn subject(common_name: &str) -> Vec<u8> {
    let mut rdns = Writer::new();
    if !common_name.is_empty() {
        let mut pair = Writer::new();
        pair.element(der::OID, oid::COMMON_NAME);
        pair.element(der::UTF8_STRING, common_name.as_bytes());
        let mut attribute = Writer::new();
        attribute.element(der::SEQUENCE, &pair.bytes);
        rdns.element(der::SET, &attribute.bytes);
    }
    let mut name = Writer::new();
    name.element(der::SEQUENCE, &rdns.bytes);
    name.bytes
}

/// One Extension; FALSE for critical is left out, as DER asks.
fn extension(list: &mut Writer, id: &[u8], critical: bool, value: &[u8]) {
    let mut fields = Writer::new();
    fields.element(der::OID, id);
    if critical {
        fields.element(der::BOOLEAN, &[0xff]);
    }
    fields.element(der::OCTET_STRING, value);
    list.element(der::SEQUENCE, &fields.bytes);
}

/// A SubjectPublicKeyInfo in DER, of any key that `Certificate::parse` reads.
pub fn public_key_info(key: &PublicKey) -> Vec<u8> {
    let mut algorithm = Writer::new();
    let mut bits = Vec::new();
    bits.push(0);
    match key {
        PublicKey::P256(point) => {
            algorithm.element(der::OID, oid::EC_PUBLIC_KEY);
            algorithm.element(der::OID, oid::P256);
            bits.extend_from_slice(point);
        }
        PublicKey::P384(point) => {
            algorithm.element(der::OID, oid::EC_PUBLIC_KEY);
            algorithm.element(der::OID, oid::P384);
            bits.extend_from_slice(point);
        }
        PublicKey::Ed25519(point) => {
            algorithm.element(der::OID, oid::ED25519);
            bits.extend_from_slice(point);
        }
        PublicKey::Rsa { modulus, exponent } => {
            algorithm.element(der::OID, oid::RSA_ENCRYPTION);
            algorithm.element(der::NULL, &[]);
            let mut numbers = Writer::new();
            numbers.unsigned(modulus);
            numbers.unsigned(exponent);
            let mut rsa = Writer::new();
            rsa.element(der::SEQUENCE, &numbers.bytes);
            bits.extend_from_slice(&rsa.bytes);
        }
    }
    let mut fields = Writer::new();
    fields.element(der::SEQUENCE, &algorithm.bytes);
    fields.element(der::BIT_STRING, &bits);
    let mut info = Writer::new();
    info.element(der::SEQUENCE, &fields.bytes);
    info.bytes
}
