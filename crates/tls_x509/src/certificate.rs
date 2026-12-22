// What a certificate says, read from its DER.

use crate::error::Error;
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
    pub extensions: Vec<Extension>,
}

impl Certificate {
    /// Reads a certificate of version 3. Keys and signatures that aren't supported, and
    /// two extensions of one kind, are errors.
    pub fn parse(der: &[u8]) -> Result<Certificate, Error> {
        let _ = der;
        Err(Error::Malformed)
    }

    /// The extension of this identifier, given as the DER value of the OID.
    pub fn extension(&self, oid: &[u8]) -> Option<&Extension> {
        let mut i = 0;
        while i < self.extensions.len() {
            if self.extensions[i].oid.as_slice() == oid {
                return Some(&self.extensions[i]);
            }
            i += 1;
        }
        None
    }

    /// Whether `issuer`'s key signed this.
    pub fn is_signed_by(&self, issuer: &PublicKey) -> bool {
        issuer.verify(self.scheme, &self.signed, &self.signature)
    }
}
