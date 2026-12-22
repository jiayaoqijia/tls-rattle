// What both sides check of the other: its first certificate, and that its
// CertificateVerify was signed with that certificate's key (RFC 8446, 4.4.3).

use crate::alert::{Alert, Error};
use crate::handshake::Common;
use crate::messages::{self, illegal};
use tls_signatures::Scheme;
use tls_x509::Certificate;

/// Keeps the peer's chain, and the key of its first certificate.
pub fn take_chain(common: &mut Common, chain: Vec<Vec<u8>>) -> Result<(), Error> {
    let leaf = match chain.first() {
        Some(leaf) => Certificate::parse(leaf).map_err(Error::Certificate)?,
        None => return Err(messages::decode_error("no certificate")),
    };
    common.peer_key = Some(leaf.key);
    common.peer_chain = chain;
    Ok(())
}

/// Checks the peer's CertificateVerify, which the server sends if `from_server`, with the
/// transcript so far, and then adds it to the transcript. `offered` are the codes that we
/// asked for.
pub fn check_verify(
    common: &mut Common,
    from_server: bool,
    whole: &[u8],
    body: &[u8],
    offered: &[u16],
) -> Result<(), Error> {
    let (code, signature) = messages::read_certificate_verify(body)?;
    let mut asked = false;
    for ours in offered {
        if *ours == code {
            asked = true;
        }
    }
    let scheme = match Scheme::from_code(code) {
        Some(scheme) if asked && scheme.is_for_handshakes() => scheme,
        _ => {
            return Err(illegal(
                "CertificateVerify has a scheme that wasn't offered",
            ));
        }
    };
    let key = match &common.peer_key {
        Some(key) => key,
        None => return Err(Error::local(Alert::INTERNAL_ERROR, "no certificate")),
    };
    let mut fits = false;
    for usable in key.schemes() {
        if usable == scheme {
            fits = true;
        }
    }
    if !fits {
        return Err(illegal("CertificateVerify's scheme doesn't fit the key"));
    }
    let content = messages::signed_content(from_server, &common.transcript_hash());
    if !key.verify(scheme, &content, &signature) {
        return Err(Error::local(
            Alert::DECRYPT_ERROR,
            "CertificateVerify is wrong",
        ));
    }
    common.transcript.extend_from_slice(whole);
    Ok(())
}
