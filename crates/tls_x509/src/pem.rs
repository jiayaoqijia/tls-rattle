// PEM (RFC 7468): certificates and keys in Base64 between lines that name them, and the
// private keys inside: PKCS #8 (RFC 5208, 5958 and 8410) and SEC 1's ECPrivateKey
// (RFC 5915).

use crate::der::{self, Reader};
use crate::error::Error;
use tls_signatures::SigningKey;

/// A block of PEM.
struct Block {
    label: String,
    bytes: Vec<u8>,
    /// Whether it had lines of headers, as the old encrypted keys of OpenSSL have
    headers: bool,
}

/// The blocks of a PEM file, with their labels, such as "CERTIFICATE", and their bytes.
/// Text around the blocks is ignored, as RFC 7468 allows.
pub fn pem_blocks(text: &[u8]) -> Result<Vec<(String, Vec<u8>)>, Error> {
    let mut found = Vec::new();
    for block in blocks(text)? {
        found.push((block.label, block.bytes));
    }
    Ok(found)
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
    for block in blocks(text)? {
        let label = block.label.as_str();
        if label == "PRIVATE KEY" {
            return pkcs8(&block.bytes);
        }
        if label == "EC PRIVATE KEY" {
            if block.headers {
                return Err(Error::Unsupported);
            }
            return ec_private_key(&block.bytes, true);
        }
        if label.ends_with("PRIVATE KEY") {
            // "ENCRYPTED PRIVATE KEY", "RSA PRIVATE KEY" and the like.
            return Err(Error::Unsupported);
        }
    }
    Err(Error::Malformed)
}

/// The lines of a text, without their line ends and the spaces at their ends.
fn lines(text: &[u8]) -> Vec<&[u8]> {
    let mut found = Vec::new();
    let mut start = 0usize;
    for i in 0..text.len() {
        if text.get(i) == Some(&b'\n') {
            if let Some(line) = text.get(start..i) {
                found.push(trim_end(line));
            }
            start = i + 1;
        }
    }
    if let Some(line) = text.get(start..) {
        if !line.is_empty() {
            found.push(trim_end(line));
        }
    }
    found
}

fn trim_end(line: &[u8]) -> &[u8] {
    let mut end = line.len();
    while end > 0 {
        match line.get(end - 1) {
            Some(b' ') | Some(b'\t') | Some(b'\r') => end -= 1,
            _ => break,
        }
    }
    match line.get(..end) {
        Some(trimmed) => trimmed,
        None => line,
    }
}

/// The label of a line "-----BEGIN label-----" or "-----END label-----".
fn boundary(line: &[u8], begin: bool) -> Option<&[u8]> {
    let head: &[u8] = if begin { b"-----BEGIN " } else { b"-----END " };
    let tail: &[u8] = b"-----";
    if line.len() < head.len() + tail.len() {
        return None;
    }
    if line.get(..head.len())? != head {
        return None;
    }
    let end = line.len() - tail.len();
    if line.get(end..)? != tail {
        return None;
    }
    let label = line.get(head.len()..end)?;
    // RFC 7468, 3: printable characters, with hyphens and spaces only between others.
    for byte in label {
        if *byte < 0x20 || *byte > 0x7e {
            return None;
        }
    }
    if let Some(first) = label.first() {
        if *first == b'-' || *first == b' ' {
            return None;
        }
    }
    if let Some(last) = label.last() {
        if *last == b'-' || *last == b' ' {
            return None;
        }
    }
    Some(label)
}

fn blocks(text: &[u8]) -> Result<Vec<Block>, Error> {
    let lines = lines(text);
    let mut found = Vec::new();
    // The label of the open block, and its Base64 so far.
    let mut open: Option<&[u8]> = None;
    let mut body: Vec<u8> = Vec::new();
    let mut headers = false;
    for line in lines {
        match open {
            None => {
                if let Some(label) = boundary(line, true) {
                    open = Some(label);
                    body.clear();
                    headers = false;
                }
            }
            Some(label) => {
                if let Some(end) = boundary(line, false) {
                    if end != label {
                        return Err(Error::Malformed);
                    }
                    let bytes = match base64(&body) {
                        Some(bytes) => bytes,
                        None => return Err(Error::Malformed),
                    };
                    found.push(Block {
                        label: text_of(label),
                        bytes,
                        headers,
                    });
                    open = None;
                } else if boundary(line, true).is_some() {
                    return Err(Error::Malformed);
                } else if contains(line, b':') {
                    // A header of RFC 1421, as in "Proc-Type: 4,ENCRYPTED".
                    if !body.is_empty() {
                        return Err(Error::Malformed);
                    }
                    headers = true;
                } else {
                    body.extend_from_slice(line);
                }
            }
        }
    }
    if open.is_some() {
        return Err(Error::Malformed);
    }
    Ok(found)
}

fn contains(line: &[u8], wanted: u8) -> bool {
    for byte in line {
        if *byte == wanted {
            return true;
        }
    }
    false
}

/// A label as text; it is printable ASCII, as `boundary` checked.
fn text_of(label: &[u8]) -> String {
    let mut text = String::new();
    for byte in label {
        text.push(*byte as char);
    }
    text
}

/// The value of a character of Base64's standard alphabet (RFC 4648, 4).
fn sextet(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c.wrapping_sub(b'A')),
        b'a'..=b'z' => Some(c.wrapping_sub(b'a').wrapping_add(26)),
        b'0'..=b'9' => Some(c.wrapping_sub(b'0').wrapping_add(52)),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Decodes Base64 with its padding. Spaces, tabs and line ends between the characters are
/// skipped. Bits after the last byte must be zero, so that each text has one meaning.
pub fn base64(text: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut group = [0u8; 4];
    let mut have = 0usize;
    // How many '=' were seen; nothing but more '=' and spaces may follow one.
    let mut pad = 0usize;
    for c in text {
        let c = *c;
        if c == b' ' || c == b'\t' || c == b'\r' || c == b'\n' {
            continue;
        }
        if c == b'=' {
            // Only as the third or fourth character of a group.
            if have < 2 || have.saturating_add(pad) >= 4 {
                return None;
            }
            pad += 1;
            continue;
        }
        if pad > 0 {
            return None;
        }
        let value = sextet(c)?;
        if have < 4 {
            group[have] = value;
            have += 1;
        }
        if have == 4 {
            out.push((group[0] << 2) | (group[1] >> 4));
            out.push((group[1] << 4) | (group[2] >> 2));
            out.push((group[2] << 6) | group[3]);
            have = 0;
        }
    }
    match (have, pad) {
        (0, 0) => Some(out),
        (2, 2) => {
            if group[1] & 0x0f != 0 {
                return None;
            }
            out.push((group[0] << 2) | (group[1] >> 4));
            Some(out)
        }
        (3, 1) => {
            if group[2] & 0x03 != 0 {
                return None;
            }
            out.push((group[0] << 2) | (group[1] >> 4));
            out.push((group[1] << 4) | (group[2] >> 2));
            Some(out)
        }
        _ => None,
    }
}

/// The OIDs of keys, as DER values.
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];

/// A PrivateKeyInfo of PKCS #8 (RFC 5208), or a OneAsymmetricKey (RFC 5958).
fn pkcs8(der: &[u8]) -> Result<SigningKey, Error> {
    let mut outer = Reader::new(der);
    let info = outer.expect(der::SEQUENCE)?;
    outer.finish()?;
    let mut fields = Reader::new(info);
    let version = der::small_unsigned(fields.expect(der::INTEGER)?)?;
    if version > 1 {
        return Err(Error::Malformed);
    }
    let algorithm = fields.expect(der::SEQUENCE)?;
    let secret = fields.expect(der::OCTET_STRING)?;
    // Attributes [0] and, in version 2, the public key [1] may follow; they aren't needed.
    fields.optional(0xa0)?;
    if version == 1 {
        fields.optional(0x81)?;
    }
    fields.finish()?;
    let mut algorithm = Reader::new(algorithm);
    let oid = algorithm.expect(der::OID)?;
    if oid == OID_ED25519 {
        algorithm.finish()?;
        // CurvePrivateKey ::= OCTET STRING (RFC 8410, 7)
        let mut inner = Reader::new(secret);
        let seed = inner.expect(der::OCTET_STRING)?;
        inner.finish()?;
        let mut key = [0u8; 32];
        if seed.len() != 32 {
            return Err(Error::Malformed);
        }
        for i in 0..32 {
            if let Some(byte) = seed.get(i) {
                key[i] = *byte;
            }
        }
        return Ok(SigningKey::Ed25519(key));
    }
    if oid == OID_EC_PUBLIC_KEY {
        let curve = algorithm.expect(der::OID)?;
        algorithm.finish()?;
        if curve != OID_P256 {
            return Err(Error::Unsupported);
        }
        return ec_private_key(secret, false);
    }
    Err(Error::Unsupported)
}

/// An ECPrivateKey (RFC 5915, 3). On its own it must name its curve; inside PKCS #8 it
/// may, and that must be P-256 too.
fn ec_private_key(der: &[u8], alone: bool) -> Result<SigningKey, Error> {
    let mut outer = Reader::new(der);
    let fields = outer.expect(der::SEQUENCE)?;
    outer.finish()?;
    let mut fields = Reader::new(fields);
    if der::small_unsigned(fields.expect(der::INTEGER)?)? != 1 {
        return Err(Error::Malformed);
    }
    let secret = fields.expect(der::OCTET_STRING)?;
    match fields.optional(0xa0)? {
        Some(parameters) => {
            let mut parameters = Reader::new(parameters);
            let curve = parameters.expect(der::OID)?;
            parameters.finish()?;
            if curve != OID_P256 {
                return Err(Error::Unsupported);
            }
        }
        None => {
            if alone {
                return Err(Error::Malformed);
            }
        }
    }
    // The public key [1] may follow; it isn't needed.
    fields.optional(0xa1)?;
    fields.finish()?;
    // RFC 5915 fixes the length at 32 bytes for P-256; shorter ones are padded here.
    if secret.is_empty() || secret.len() > 32 {
        return Err(Error::Malformed);
    }
    let mut key = [0u8; 32];
    let offset = 32 - secret.len();
    for i in 0..32 {
        if i >= offset {
            if let Some(byte) = secret.get(i - offset) {
                key[i] = *byte;
            }
        }
    }
    match SigningKey::p256(&key) {
        Some(key) => Ok(key),
        None => Err(Error::Malformed),
    }
}
