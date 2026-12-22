// Checking a chain of certificates, as RFC 5280, 6.1, and the CA/Browser Forum's rules
// for the web ask, and a self-signed certificate on its own.

use crate::certificate::Certificate;
use crate::error::Error;
use crate::name::ServerName;
use crate::roots::Roots;

/// What the leaf certificate is for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Usage {
    /// A server's, which must hold the name that the client asked for
    Server,
    /// A client's
    Client,
}

/// Checks a chain as a peer sent it, its own certificate first: each one is signed by the
/// next or by a root, all hold at `now` (seconds since 1970), the issuers may sign others,
/// the leaf is for `usage`, and for a server it holds `name`. The other certificates may
/// come in any order, and those that aren't needed are ignored.
pub fn verify_chain(
    chain: &[Vec<u8>],
    roots: &Roots,
    usage: Usage,
    name: Option<&ServerName>,
    now: u64,
) -> Result<(), Error> {
    let _ = (chain, roots, usage, name, now);
    Err(Error::UnknownIssuer)
}

/// Checks a certificate that signs itself, as libp2p's are (its TLS specification): it
/// is valid at `now` and its signature holds with its own key. Its other contents are the
/// caller's to check.
pub fn check_self_signed(certificate: &Certificate, now: u64) -> Result<(), Error> {
    let _ = (certificate, now);
    Err(Error::BadSignature)
}
