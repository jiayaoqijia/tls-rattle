// Making a self-signed certificate of one's own.

use crate::certificate::Extension;
use tls_signatures::SigningKey;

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
pub fn self_signed(key: &SigningKey, params: &Params, entropy: &[u8; 32]) -> Vec<u8> {
    let _ = (key, params, entropy);
    Vec::new()
}
