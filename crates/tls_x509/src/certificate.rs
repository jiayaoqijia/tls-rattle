// What a certificate says, read from its DER (RFC 5280, 4.1).
//
// Learns from the order of checks in rustls-webpki and Go's crypto/x509: the outer and
// the inner algorithm must be the same bytes, keys and signatures are only those that
// `tls_signatures` checks, and the extensions are kept for the verifier to judge.

use crate::der::{self, Reader};
use crate::error::Error;
use crate::time;
use tls_signatures::{PublicKey, Scheme};

/// An extension of a certificate.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Extension {
    /// The object identifier, as the bytes of its DER value, without tag and length
    pub oid: Vec<u8>,
    pub critical: bool,
    /// The value inside the OCTET STRING
    pub value: Vec<u8>,
}

/// A certificate, with the parts that a check needs.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Certificate {
    /// All of it, as it came
    pub der: Vec<u8>,
    /// The part that the issuer signed: tbsCertificate, with its header
    pub signed: Vec<u8>,
    /// How the issuer signed it
    pub scheme: Scheme,
    pub signature: Vec<u8>,
    pub serial: Vec<u8>,
    /// The issuer's and the subject's names, as DER, with their headers
    pub issuer: Vec<u8>,
    pub subject: Vec<u8>,
    /// The time from which and until which it holds, in seconds since 1970
    pub not_before: u64,
    pub not_after: u64,
    pub key: PublicKey,
    /// The SubjectPublicKeyInfo, with its header, as it came
    pub key_info: Vec<u8>,
    pub extensions: Vec<Extension>,
}

/// The OIDs that this crate knows, as DER values.
pub mod oid {
    pub const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    pub const P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    pub const P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
    pub const ED25519: &[u8] = &[0x2b, 0x65, 0x70];
    pub const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
    pub const ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    pub const ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
    pub const RSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
    pub const RSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
    pub const RSA_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];
    pub const RSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
    pub const MGF1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08];
    pub const SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
    pub const SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
    pub const SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
    pub const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
    pub const KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
    pub const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
    pub const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
    pub const NAME_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x1e];
    pub const CERTIFICATE_POLICIES: &[u8] = &[0x55, 0x1d, 0x20];
    pub const EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
    pub const ANY_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25, 0x00];
    pub const SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
    pub const CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
}

/// The most bytes of a serial number (RFC 5280, 4.1.2.2), without a zero byte that only
/// keeps it positive.
const MAX_SERIAL: usize = 20;

/// The sizes of RSA's moduli that are read, in bytes.
const MIN_RSA_MODULUS: usize = 128;
const MAX_RSA_MODULUS: usize = 1024;

/// The most extensions of a certificate. The web's have about ten and libp2p's one or
/// two, and that each OID comes once is checked against all the others: 16,000 of them,
/// as 128 KiB can hold, would take seconds.
const MAX_EXTENSIONS: usize = 64;

/// The version of a certificate, from the [0] that holds it.
fn version(fields: &mut Reader) -> Result<u64, Error> {
    match fields.optional(0xa0)? {
        None => Ok(0),
        Some(inner) => {
            let mut inner = Reader::new(inner);
            let value = inner.expect(der::INTEGER)?;
            inner.finish()?;
            let version = der::small_unsigned(value)?;
            if version > 2 {
                return Err(Error::Unsupported);
            }
            Ok(version)
        }
    }
}

/// The parts of a Certificate.
struct Parts<'a> {
    /// tbsCertificate with its header, and its value
    signed: &'a [u8],
    tbs: &'a [u8],
    /// signatureAlgorithm's value
    algorithm: &'a [u8],
    /// The signature's bits
    signature: &'a [u8],
}

fn parts(der: &[u8]) -> Result<Parts<'_>, Error> {
    let mut outer = Reader::new(der);
    let certificate = outer.expect(der::SEQUENCE)?;
    outer.finish()?;
    let mut parts = Reader::new(certificate);
    let (tag, tbs, signed) = parts.element_whole()?;
    if tag != der::SEQUENCE {
        return Err(Error::Malformed);
    }
    let algorithm = parts.expect(der::SEQUENCE)?;
    let signature = der::whole_bits(parts.expect(der::BIT_STRING)?)?;
    parts.finish()?;
    Ok(Parts {
        signed,
        tbs,
        algorithm,
        signature,
    })
}

impl Certificate {
    /// Reads a certificate of version 3. Keys and signatures that aren't supported, and
    /// two extensions of one kind, are errors.
    pub fn parse(der: &[u8]) -> Result<Certificate, Error> {
        let Parts {
            signed,
            tbs,
            algorithm: outer_algorithm,
            signature,
        } = parts(der)?;
        let mut fields = Reader::new(tbs);
        if version(&mut fields)? != 2 {
            return Err(Error::Unsupported);
        }
        let serial = fields.expect(der::INTEGER)?;
        check_serial(serial)?;
        let inner_algorithm = fields.expect(der::SEQUENCE)?;
        if inner_algorithm != outer_algorithm {
            return Err(Error::Malformed);
        }
        let scheme = signature_scheme(inner_algorithm)?;
        let issuer = fields.expect_whole(der::SEQUENCE)?;
        let (not_before, not_after) = validity(fields.expect(der::SEQUENCE)?)?;
        let subject = fields.expect_whole(der::SEQUENCE)?;
        let (tag, key_value, key_info) = fields.element_whole()?;
        if tag != der::SEQUENCE {
            return Err(Error::Malformed);
        }
        let key = public_key(key_value)?;
        // The unique identifiers of RFC 5280, 4.1.2.8, which nothing uses.
        fields.optional(0x81)?;
        fields.optional(0x82)?;
        let extensions = match fields.optional(0xa3)? {
            Some(wrapped) => extensions(wrapped)?,
            None => Vec::new(),
        };
        fields.finish()?;
        Ok(Certificate {
            der: der.to_vec(),
            signed: signed.to_vec(),
            scheme,
            signature: signature.to_vec(),
            serial: serial.to_vec(),
            issuer: issuer.to_vec(),
            subject: subject.to_vec(),
            not_before,
            not_after,
            key,
            key_info: key_info.to_vec(),
            extensions,
        })
    }

    /// The extension of this identifier, given as the DER value of the OID.
    pub fn extension(&self, oid: &[u8]) -> Option<&Extension> {
        for extension in &self.extensions {
            if extension.oid.as_slice() == oid {
                return Some(extension);
            }
        }
        None
    }

    /// Whether `issuer`'s key signed this.
    pub fn is_signed_by(&self, issuer: &PublicKey) -> bool {
        issuer.verify(self.scheme, &self.signed, &self.signature)
    }
}

/// The subject and the key of a root, read with less care than `Certificate::parse`:
/// versions 1 and 3, any serial number, any algorithm of its own signature and any
/// extensions, since a root's are not checked (RFC 5280, 6.1.1 (d)). Its key must still
/// be one that is supported.
pub fn parse_anchor(der: &[u8]) -> Result<(Vec<u8>, PublicKey), Error> {
    let mut fields = Reader::new(parts(der)?.tbs);
    version(&mut fields)?;
    fields.expect(der::INTEGER)?;
    fields.expect(der::SEQUENCE)?;
    fields.expect(der::SEQUENCE)?;
    fields.expect(der::SEQUENCE)?;
    let subject = fields.expect_whole(der::SEQUENCE)?;
    let key = public_key(fields.expect(der::SEQUENCE)?)?;
    Ok((subject.to_vec(), key))
}

/// A serial number: DER's shortest form, not negative, at most 20 bytes.
fn check_serial(value: &[u8]) -> Result<(), Error> {
    if !der::is_minimal_integer(value) {
        return Err(Error::Malformed);
    }
    let magnitude = der::unsigned(value)?;
    if magnitude.len() > MAX_SERIAL {
        return Err(Error::Malformed);
    }
    Ok(())
}

/// The scheme of an AlgorithmIdentifier's value.
pub fn signature_scheme(algorithm: &[u8]) -> Result<Scheme, Error> {
    let mut fields = Reader::new(algorithm);
    let id = fields.expect(der::OID)?;
    let parameters = fields.rest();
    if id == oid::RSA_PSS {
        return pss_scheme(parameters);
    }
    let rsa = if id == oid::RSA_SHA256 {
        Some(Scheme::RsaPkcs1Sha256)
    } else if id == oid::RSA_SHA384 {
        Some(Scheme::RsaPkcs1Sha384)
    } else if id == oid::RSA_SHA512 {
        Some(Scheme::RsaPkcs1Sha512)
    } else {
        None
    };
    if let Some(scheme) = rsa {
        // RFC 4055, 5: NULL, though some leave it out.
        if !parameters.is_empty() && parameters != [der::NULL, 0] {
            return Err(Error::Malformed);
        }
        return Ok(scheme);
    }
    // RFC 5758, 3.2 and RFC 8410, 3: no parameters at all.
    let scheme = if id == oid::ECDSA_SHA256 {
        Scheme::EcdsaP256Sha256
    } else if id == oid::ECDSA_SHA384 {
        Scheme::EcdsaP384Sha384
    } else if id == oid::ED25519 {
        Scheme::Ed25519
    } else {
        return Err(Error::Unsupported);
    };
    if !parameters.is_empty() {
        return Err(Error::Malformed);
    }
    Ok(scheme)
}

/// A hash's AlgorithmIdentifier, with NULL or no parameters: 0 for SHA-256, 1 for
/// SHA-384 and 2 for SHA-512.
fn hash_algorithm(value: &[u8]) -> Result<usize, Error> {
    let mut fields = Reader::new(value);
    let id = fields.expect(der::OID)?;
    let rest = fields.rest();
    if !rest.is_empty() && rest != [der::NULL, 0] {
        return Err(Error::Malformed);
    }
    if id == oid::SHA256 {
        Ok(0)
    } else if id == oid::SHA384 {
        Ok(1)
    } else if id == oid::SHA512 {
        Ok(2)
    } else {
        Err(Error::Unsupported)
    }
}

/// RSASSA-PSS-params (RFC 4055, 3.1) as TLS 1.3 uses them: the hash named, MGF1 with the
/// same hash, a salt as long as the hash, and the trailer left at its default.
fn pss_scheme(parameters: &[u8]) -> Result<Scheme, Error> {
    let mut outer = Reader::new(parameters);
    let fields = outer.expect(der::SEQUENCE)?;
    outer.finish()?;
    let mut fields = Reader::new(fields);
    let mut hash_field = Reader::new(fields.expect(0xa0)?);
    let hash = hash_algorithm(hash_field.expect(der::SEQUENCE)?)?;
    hash_field.finish()?;
    let mut mask_field = Reader::new(fields.expect(0xa1)?);
    let mut mask = Reader::new(mask_field.expect(der::SEQUENCE)?);
    mask_field.finish()?;
    if mask.expect(der::OID)? != oid::MGF1 {
        return Err(Error::Unsupported);
    }
    let mask_hash = hash_algorithm(mask.expect(der::SEQUENCE)?)?;
    mask.finish()?;
    let mut salt_field = Reader::new(fields.expect(0xa2)?);
    let salt = der::small_unsigned(salt_field.expect(der::INTEGER)?)?;
    salt_field.finish()?;
    fields.finish()?;
    let (scheme, length) = match hash {
        0 => (Scheme::RsaPssSha256, 32),
        1 => (Scheme::RsaPssSha384, 48),
        _ => (Scheme::RsaPssSha512, 64),
    };
    if mask_hash != hash || salt != length {
        return Err(Error::Unsupported);
    }
    Ok(scheme)
}

/// Validity's value: notBefore and notAfter.
fn validity(value: &[u8]) -> Result<(u64, u64), Error> {
    let mut fields = Reader::new(value);
    let (tag, text) = fields.element()?;
    let not_before = time::read(tag, text)?;
    let (tag, text) = fields.element()?;
    let not_after = time::read(tag, text)?;
    fields.finish()?;
    Ok((not_before, not_after))
}

/// A SubjectPublicKeyInfo's value.
pub fn public_key(value: &[u8]) -> Result<PublicKey, Error> {
    let mut fields = Reader::new(value);
    let algorithm = fields.expect(der::SEQUENCE)?;
    let bits = der::whole_bits(fields.expect(der::BIT_STRING)?)?;
    fields.finish()?;
    let mut algorithm = Reader::new(algorithm);
    let id = algorithm.expect(der::OID)?;
    if id == oid::EC_PUBLIC_KEY {
        // RFC 5480, 2.1.1: namedCurve only.
        let curve = match algorithm.element()? {
            (der::OID, curve) => curve,
            _ => return Err(Error::Unsupported),
        };
        algorithm.finish()?;
        let size = if curve == oid::P256 {
            65
        } else if curve == oid::P384 {
            97
        } else {
            return Err(Error::Unsupported);
        };
        if bits.first() != Some(&4) {
            // Compressed points, or none.
            return Err(Error::Unsupported);
        }
        if bits.len() != size {
            return Err(Error::Malformed);
        }
        if size == 65 {
            return Ok(PublicKey::P256(bits.to_vec()));
        }
        return Ok(PublicKey::P384(bits.to_vec()));
    }
    if id == oid::ED25519 {
        algorithm.finish()?;
        if bits.len() != 32 {
            return Err(Error::Malformed);
        }
        let mut key = [0u8; 32];
        for i in 0..32 {
            if let Some(byte) = bits.get(i) {
                key[i] = *byte;
            }
        }
        return Ok(PublicKey::Ed25519(key));
    }
    if id == oid::RSA_ENCRYPTION {
        // RFC 3279, 2.3.1: NULL, which some leave out.
        let rest = algorithm.rest();
        if !rest.is_empty() && rest != [der::NULL, 0] {
            return Err(Error::Malformed);
        }
        return rsa_key(bits);
    }
    Err(Error::Unsupported)
}

/// RSAPublicKey (RFC 8017, A.1.1): modulus and exponent, both positive.
fn rsa_key(der: &[u8]) -> Result<PublicKey, Error> {
    let mut outer = Reader::new(der);
    let mut fields = Reader::new(outer.expect(der::SEQUENCE)?);
    outer.finish()?;
    let modulus = fields.expect(der::INTEGER)?;
    let exponent = fields.expect(der::INTEGER)?;
    fields.finish()?;
    if !der::is_minimal_integer(modulus) || !der::is_minimal_integer(exponent) {
        return Err(Error::Malformed);
    }
    let modulus = strip_zeros(der::unsigned(modulus)?);
    let exponent = strip_zeros(der::unsigned(exponent)?);
    if modulus.is_empty() || exponent.is_empty() {
        return Err(Error::Malformed);
    }
    if modulus.len() < MIN_RSA_MODULUS || modulus.len() > MAX_RSA_MODULUS {
        return Err(Error::Unsupported);
    }
    Ok(PublicKey::Rsa {
        modulus: modulus.to_vec(),
        exponent: exponent.to_vec(),
    })
}

/// A big-endian number without the zero bytes in front.
fn strip_zeros(number: &[u8]) -> &[u8] {
    let mut start = 0usize;
    while start < number.len() {
        match number.get(start) {
            Some(0) => start += 1,
            _ => break,
        }
    }
    match number.get(start..) {
        Some(rest) => rest,
        None => &[],
    }
}

/// The extensions inside [3]: a SEQUENCE of Extension, each OID once.
fn extensions(wrapped: &[u8]) -> Result<Vec<Extension>, Error> {
    let mut outer = Reader::new(wrapped);
    let all = outer.expect(der::SEQUENCE)?;
    outer.finish()?;
    let mut list = Reader::new(all);
    let mut found: Vec<Extension> = Vec::new();
    // Each element takes two bytes at least, so this reads them all.
    for _ in 0..all.len() {
        if list.is_done() {
            break;
        }
        let mut fields = Reader::new(list.expect(der::SEQUENCE)?);
        let id = fields.expect(der::OID)?;
        let critical = match fields.optional(der::BOOLEAN)? {
            None => false,
            Some([0xff]) => true,
            // DER leaves FALSE out, but some write it.
            Some([0x00]) => false,
            Some(_) => return Err(Error::Malformed),
        };
        let value = fields.expect(der::OCTET_STRING)?;
        fields.finish()?;
        if id.is_empty() {
            return Err(Error::Malformed);
        }
        if found.len() >= MAX_EXTENSIONS {
            return Err(Error::Unsupported);
        }
        for other in &found {
            if other.oid.as_slice() == id {
                return Err(Error::Malformed);
            }
        }
        found.push(Extension {
            oid: id.to_vec(),
            critical,
            value: value.to_vec(),
        });
    }
    list.finish()?;
    Ok(found)
}
