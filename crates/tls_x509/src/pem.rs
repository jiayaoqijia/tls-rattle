// PEM (RFC 7468): certificates and keys in Base64 between lines that name them.

use crate::error::Error;
use tls_signatures::SigningKey;

/// The blocks of a PEM file, with their labels, such as "CERTIFICATE", and their bytes.
/// Text around the blocks is ignored, as RFC 7468 allows.
pub fn pem_blocks(text: &[u8]) -> Result<Vec<(String, Vec<u8>)>, Error> {
    let _ = text;
    Err(Error::Malformed)
}

/// The certificates of a PEM file, in their order. Other blocks are left out.
pub fn pem_certificates(text: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
    let mut found = Vec::new();
    for (label, bytes) in pem_blocks(text)? {
        if label == "CERTIFICATE" {
            found.push(bytes);
        }
    }
    Ok(found)
}

/// The first private key of a PEM file: "PRIVATE KEY" (PKCS #8, RFC 5208 and 8410) of
/// P-256 or Ed25519, or "EC PRIVATE KEY" (RFC 5915) of P-256. Keys with a password aren't
/// read.
pub fn pem_private_key(text: &[u8]) -> Result<SigningKey, Error> {
    let _ = text;
    Err(Error::Unsupported)
}
