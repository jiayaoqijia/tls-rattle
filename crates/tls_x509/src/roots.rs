// The roots that are trusted: the ends of chains.

use crate::certificate::parse_anchor;
use crate::error::Error;
use crate::pem::pem_certificates;
use tls_signatures::PublicKey;

/// A trusted root: a name and its key. Its other fields aren't checked, as RFC 5280,
/// 6.1.1 (d), says.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Anchor {
    /// The subject's name, as DER with its header
    pub subject: Vec<u8>,
    pub key: PublicKey,
}

/// The roots that are trusted.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Roots {
    pub anchors: Vec<Anchor>,
}

impl Roots {
    pub fn new() -> Roots {
        Roots {
            anchors: Vec::new(),
        }
    }

    /// Adds the root of a certificate in DER. Only its subject and its key are read, so
    /// versions 1 and 3 and any algorithm of its own signature are taken; its key must be
    /// one that is supported.
    pub fn add(&mut self, der: &[u8]) -> Result<(), Error> {
        let (subject, key) = parse_anchor(der)?;
        self.anchors.push(Anchor { subject, key });
        Ok(())
    }

    /// The roots of a PEM file, such as `/etc/ssl/certs/ca-certificates.crt`. Certificates
    /// with keys or algorithms that aren't supported here are left out, and the count of
    /// those comes second.
    pub fn from_pem(text: &[u8]) -> Result<(Roots, usize), Error> {
        let mut roots = Roots::new();
        let mut skipped = 0usize;
        for der in pem_certificates(text)? {
            if roots.add(&der).is_err() {
                skipped = skipped.saturating_add(1);
            }
        }
        Ok((roots, skipped))
    }

    pub fn len(&self) -> usize {
        self.anchors.len()
    }

    pub fn is_empty(&self) -> bool {
        self.anchors.is_empty()
    }
}
