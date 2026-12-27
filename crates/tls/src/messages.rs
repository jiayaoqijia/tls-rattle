// The handshake's messages and their extensions (RFC 8446, 4): what a client and a server
// send, and reading what they get.

use crate::alert::{Alert, Error};
use crate::wire::{Reader, put_u16, put_vec8, put_vec16, put_vec24};

pub const CLIENT_HELLO: u8 = 1;
pub const SERVER_HELLO: u8 = 2;
pub const NEW_SESSION_TICKET: u8 = 4;
pub const ENCRYPTED_EXTENSIONS: u8 = 8;
pub const CERTIFICATE: u8 = 11;
pub const CERTIFICATE_REQUEST: u8 = 13;
pub const CERTIFICATE_VERIFY: u8 = 15;
pub const FINISHED: u8 = 20;
pub const KEY_UPDATE: u8 = 24;
pub const MESSAGE_HASH: u8 = 254;

pub const SERVER_NAME: u16 = 0;
pub const SUPPORTED_GROUPS: u16 = 10;
pub const SIGNATURE_ALGORITHMS: u16 = 13;
pub const ALPN: u16 = 16;
pub const PRE_SHARED_KEY: u16 = 41;
pub const SUPPORTED_VERSIONS: u16 = 43;
pub const COOKIE: u16 = 44;
pub const KEY_SHARE: u16 = 51;
pub const QUIC_TRANSPORT_PARAMETERS: u16 = 0x39;

pub const X25519: u16 = 0x001d;
pub const TLS13: u16 = 0x0304;
pub const LEGACY_VERSION: u16 = 0x0303;

/// The random of a HelloRetryRequest: SHA-256 of "HelloRetryRequest" (RFC 8446, 4.1.3).
pub const RETRY_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// The most bytes of one handshake message that are taken. Chains of certificates are the
/// longest, and seldom more than 20 KB.
pub const MOST_MESSAGE: usize = 1 << 17;

pub fn decode_error(reason: &'static str) -> Error {
    Error::local(Alert::DECODE_ERROR, reason)
}

pub fn illegal(reason: &'static str) -> Error {
    Error::local(Alert::ILLEGAL_PARAMETER, reason)
}

/// One extension: its type and its data.
pub struct Extension<'a> {
    pub kind: u16,
    pub data: &'a [u8],
}

/// The numbers of two bytes that were seen, a bit for each. A block of 64 KiB holds
/// 16,000 extensions or shares, and looking for each among those before would take
/// a tenth of a second.
struct Seen {
    bits: Vec<u64>,
}

impl Seen {
    fn new() -> Seen {
        Seen {
            bits: vec![0u64; 1024],
        }
    }

    /// Whether `value` comes for the first time, which it then has.
    fn first_time(&mut self, value: u16) -> bool {
        let bit = 1u64 << (value % 64);
        match self.bits.get_mut((value / 64) as usize) {
            Some(word) => {
                let first = *word & bit == 0;
                *word |= bit;
                first
            }
            None => false,
        }
    }
}

/// Reads a block of extensions, which may not have one type twice.
pub fn extensions(block: &[u8]) -> Result<Vec<Extension<'_>>, Error> {
    let mut reader = Reader::new(block);
    let mut found: Vec<Extension<'_>> = Vec::new();
    let mut seen = Seen::new();
    // Each turn reads four bytes or more, so there are no more turns than bytes.
    for _ in 0..block.len() {
        if reader.is_done() {
            break;
        }
        let kind = reader.u16().ok_or(decode_error("an extension is cut"))?;
        let data = reader.vec16().ok_or(decode_error("an extension is cut"))?;
        if !seen.first_time(kind) {
            return Err(illegal("an extension came twice"));
        }
        found.push(Extension { kind, data });
    }
    Ok(found)
}

/// A list of numbers of two bytes, after a length of two bytes, with nothing after it.
fn u16_list(data: &[u8]) -> Result<Vec<u16>, Error> {
    let mut reader = Reader::new(data);
    let list = reader.vec16().ok_or(decode_error("a list is cut"))?;
    if !reader.is_done() || list.len() % 2 != 0 {
        return Err(decode_error("a list has a bad length"));
    }
    let mut items = Reader::new(list);
    let mut found = Vec::new();
    for _ in 0..list.len() / 2 {
        match items.u16() {
            Some(item) => found.push(item),
            None => break,
        }
    }
    Ok(found)
}

/// The protocols of ALPN (RFC 7301), none of them empty.
pub fn alpn_list(data: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
    let mut reader = Reader::new(data);
    let list = reader.vec16().ok_or(decode_error("ALPN is cut"))?;
    if !reader.is_done() || list.is_empty() {
        return Err(decode_error("ALPN has a bad length"));
    }
    let mut items = Reader::new(list);
    let mut found = Vec::new();
    for _ in 0..list.len() {
        if items.is_done() {
            break;
        }
        let name = items.vec8().ok_or(decode_error("ALPN is cut"))?;
        if name.is_empty() {
            return Err(decode_error("ALPN has an empty name"));
        }
        found.push(name.to_vec());
    }
    Ok(found)
}

fn put_extension(out: &mut Vec<u8>, kind: u16, data: &[u8]) {
    put_u16(out, kind);
    put_vec16(out, data);
}

fn put_u16_list(items: &[u16]) -> Vec<u8> {
    let mut list = Vec::new();
    for item in items {
        put_u16(&mut list, *item);
    }
    let mut out = Vec::new();
    put_vec16(&mut out, &list);
    out
}

fn put_alpn(names: &[Vec<u8>]) -> Vec<u8> {
    let mut list = Vec::new();
    for name in names {
        put_vec8(&mut list, name);
    }
    let mut out = Vec::new();
    put_vec16(&mut out, &list);
    out
}

/// What a client puts in its ClientHello.
pub struct HelloParts<'a> {
    pub random: &'a [u8; 32],
    pub suites: &'a [u16],
    pub server_name: Option<&'a str>,
    pub schemes: &'a [u16],
    pub alpn: &'a [Vec<u8>],
    pub share: &'a [u8; 32],
    pub cookie: Option<&'a [u8]>,
    pub transport: Option<&'a [u8]>,
}

/// The body of a ClientHello.
pub fn client_hello(parts: &HelloParts<'_>) -> Vec<u8> {
    let mut body = Vec::new();
    put_u16(&mut body, LEGACY_VERSION);
    body.extend_from_slice(parts.random);
    put_vec8(&mut body, &[]);
    let mut suites = Vec::new();
    for suite in parts.suites {
        put_u16(&mut suites, *suite);
    }
    put_vec16(&mut body, &suites);
    put_vec8(&mut body, &[0]);
    let mut list = Vec::new();
    if let Some(name) = parts.server_name {
        let mut entry = vec![0u8];
        put_vec16(&mut entry, name.as_bytes());
        let mut names = Vec::new();
        put_vec16(&mut names, &entry);
        put_extension(&mut list, SERVER_NAME, &names);
    }
    put_extension(&mut list, SUPPORTED_VERSIONS, &[2, 3, 4]);
    put_extension(&mut list, SUPPORTED_GROUPS, &put_u16_list(&[X25519]));
    put_extension(
        &mut list,
        SIGNATURE_ALGORITHMS,
        &put_u16_list(parts.schemes),
    );
    let mut share = Vec::new();
    put_u16(&mut share, X25519);
    put_vec16(&mut share, parts.share);
    let mut shares = Vec::new();
    put_vec16(&mut shares, &share);
    put_extension(&mut list, KEY_SHARE, &shares);
    if !parts.alpn.is_empty() {
        put_extension(&mut list, ALPN, &put_alpn(parts.alpn));
    }
    if let Some(cookie) = parts.cookie {
        let mut data = Vec::new();
        put_vec16(&mut data, cookie);
        put_extension(&mut list, COOKIE, &data);
    }
    if let Some(transport) = parts.transport {
        put_extension(&mut list, QUIC_TRANSPORT_PARAMETERS, transport);
    }
    put_vec16(&mut body, &list);
    body
}

/// What a server read in a ClientHello.
pub struct ClientHello {
    pub session_id: Vec<u8>,
    pub suites: Vec<u16>,
    pub server_name: Option<String>,
    pub groups: Vec<u16>,
    pub schemes: Vec<u16>,
    pub alpn: Option<Vec<Vec<u8>>>,
    /// Whether supported_versions holds TLS 1.3
    pub offers_tls13: bool,
    /// The key share of X25519, if it came
    pub share: Option<[u8; 32]>,
    pub cookie: Option<Vec<u8>>,
    pub transport: Option<Vec<u8>>,
}

/// The name of server_name, if it is a host name (RFC 6066, 3).
fn read_server_name(data: &[u8]) -> Result<Option<String>, Error> {
    let mut reader = Reader::new(data);
    let list = reader.vec16().ok_or(decode_error("server_name is cut"))?;
    if !reader.is_done() {
        return Err(decode_error("server_name is too long"));
    }
    let mut entries = Reader::new(list);
    let mut found = None;
    for _ in 0..list.len() {
        if entries.is_done() {
            break;
        }
        let kind = entries.u8().ok_or(decode_error("server_name is cut"))?;
        let name = entries.vec16().ok_or(decode_error("server_name is cut"))?;
        if kind != 0 {
            continue;
        }
        if found.is_some() || name.is_empty() {
            return Err(illegal("server_name has a bad name"));
        }
        let mut text = String::new();
        for byte in name {
            if *byte <= b' ' || *byte >= 0x7f {
                return Err(illegal("server_name has a bad name"));
            }
            text.push(*byte as char);
        }
        found = Some(text);
    }
    Ok(found)
}

/// The X25519 share among the client's shares, which have to be well formed.
fn read_shares(data: &[u8]) -> Result<Option<[u8; 32]>, Error> {
    let mut reader = Reader::new(data);
    let list = reader.vec16().ok_or(decode_error("key_share is cut"))?;
    if !reader.is_done() {
        return Err(decode_error("key_share is too long"));
    }
    let mut entries = Reader::new(list);
    let mut found = None;
    let mut groups = Seen::new();
    for _ in 0..list.len() {
        if entries.is_done() {
            break;
        }
        let group = entries.u16().ok_or(decode_error("key_share is cut"))?;
        let key = entries.vec16().ok_or(decode_error("key_share is cut"))?;
        if !groups.first_time(group) {
            return Err(illegal("key_share has a group twice"));
        }
        if group == X25519 {
            found = Some(share_of(key)?);
        }
    }
    Ok(found)
}

/// A public key of X25519, which has 32 bytes.
pub fn share_of(key: &[u8]) -> Result<[u8; 32], Error> {
    if key.len() != 32 {
        return Err(illegal("an X25519 share doesn't have 32 bytes"));
    }
    let mut share = [0u8; 32];
    for i in 0..32 {
        if let Some(byte) = key.get(i) {
            share[i] = *byte;
        }
    }
    Ok(share)
}

/// Reads the body of a ClientHello.
pub fn read_client_hello(body: &[u8]) -> Result<ClientHello, Error> {
    let mut reader = Reader::new(body);
    let _version = reader.u16().ok_or(decode_error("ClientHello is cut"))?;
    let _random = reader.bytes(32).ok_or(decode_error("ClientHello is cut"))?;
    let session_id = reader.vec8().ok_or(decode_error("ClientHello is cut"))?;
    let suite_bytes = reader.vec16().ok_or(decode_error("ClientHello is cut"))?;
    let compression = reader.vec8().ok_or(decode_error("ClientHello is cut"))?;
    let block = if reader.is_done() {
        &[][..]
    } else {
        reader.vec16().ok_or(decode_error("ClientHello is cut"))?
    };
    if !reader.is_done() {
        return Err(decode_error("ClientHello is too long"));
    }
    if session_id.len() > 32 || suite_bytes.len() % 2 != 0 {
        return Err(decode_error("ClientHello has a bad length"));
    }
    if compression.len() != 1 || compression.first() != Some(&0) {
        return Err(illegal("ClientHello offers compression"));
    }
    let mut suites = Vec::new();
    let mut items = Reader::new(suite_bytes);
    for _ in 0..suite_bytes.len() / 2 {
        if let Some(suite) = items.u16() {
            suites.push(suite);
        }
    }
    let mut hello = ClientHello {
        session_id: session_id.to_vec(),
        suites,
        server_name: None,
        groups: Vec::new(),
        schemes: Vec::new(),
        alpn: None,
        offers_tls13: false,
        share: None,
        cookie: None,
        transport: None,
    };
    let found = extensions(block)?;
    for k in 0..found.len() {
        let extension = match found.get(k) {
            Some(extension) => extension,
            None => break,
        };
        let data = extension.data;
        match extension.kind {
            SERVER_NAME => hello.server_name = read_server_name(data)?,
            SUPPORTED_GROUPS => hello.groups = u16_list(data)?,
            SIGNATURE_ALGORITHMS => hello.schemes = u16_list(data)?,
            ALPN => hello.alpn = Some(alpn_list(data)?),
            SUPPORTED_VERSIONS => {
                let mut versions = Reader::new(data);
                let list = versions.vec8().ok_or(decode_error("versions are cut"))?;
                if !versions.is_done() || list.len() % 2 != 0 || list.is_empty() {
                    return Err(decode_error("versions have a bad length"));
                }
                let mut items = Reader::new(list);
                for _ in 0..list.len() / 2 {
                    if items.u16() == Some(TLS13) {
                        hello.offers_tls13 = true;
                    }
                }
            }
            KEY_SHARE => hello.share = read_shares(data)?,
            COOKIE => {
                let mut cookie = Reader::new(data);
                let value = cookie.vec16().ok_or(decode_error("the cookie is cut"))?;
                if !cookie.is_done() || value.is_empty() {
                    return Err(decode_error("the cookie has a bad length"));
                }
                hello.cookie = Some(value.to_vec());
            }
            QUIC_TRANSPORT_PARAMETERS => hello.transport = Some(data.to_vec()),
            PRE_SHARED_KEY => {
                if k + 1 != found.len() {
                    return Err(illegal("pre_shared_key isn't the last extension"));
                }
            }
            _ => {}
        }
    }
    Ok(hello)
}

/// What a client read in a ServerHello or a HelloRetryRequest.
pub struct ServerHello {
    pub random: [u8; 32],
    pub session_id: Vec<u8>,
    pub suite: u16,
    /// supported_versions
    pub version: Option<u16>,
    /// The server's share, in a ServerHello
    pub share: Option<(u16, Vec<u8>)>,
    /// The group that a HelloRetryRequest asks for
    pub group: Option<u16>,
    pub cookie: Option<Vec<u8>>,
}

/// Reads the body of a ServerHello or HelloRetryRequest. Extensions that a client never
/// offers are refused.
pub fn read_server_hello(body: &[u8]) -> Result<ServerHello, Error> {
    let mut reader = Reader::new(body);
    let version = reader.u16().ok_or(decode_error("ServerHello is cut"))?;
    let random = reader.bytes(32).ok_or(decode_error("ServerHello is cut"))?;
    let session_id = reader.vec8().ok_or(decode_error("ServerHello is cut"))?;
    let suite = reader.u16().ok_or(decode_error("ServerHello is cut"))?;
    let compression = reader.u8().ok_or(decode_error("ServerHello is cut"))?;
    let block = reader.vec16().ok_or(decode_error("ServerHello is cut"))?;
    if !reader.is_done() {
        return Err(decode_error("ServerHello is too long"));
    }
    if version != LEGACY_VERSION || compression != 0 {
        return Err(illegal("ServerHello has a bad version or compression"));
    }
    let mut hello = ServerHello {
        random: [0; 32],
        session_id: session_id.to_vec(),
        suite,
        version: None,
        share: None,
        group: None,
        cookie: None,
    };
    for i in 0..32 {
        if let Some(byte) = random.get(i) {
            hello.random[i] = *byte;
        }
    }
    let is_retry = hello.random == RETRY_RANDOM;
    for extension in &extensions(block)? {
        let mut data = Reader::new(extension.data);
        match extension.kind {
            SUPPORTED_VERSIONS => hello.version = data.u16(),
            KEY_SHARE if is_retry => hello.group = data.u16(),
            KEY_SHARE => {
                let group = data.u16().ok_or(decode_error("key_share is cut"))?;
                let key = data.vec16().ok_or(decode_error("key_share is cut"))?;
                hello.share = Some((group, key.to_vec()));
            }
            COOKIE if is_retry => {
                let value = data.vec16().ok_or(decode_error("the cookie is cut"))?;
                if value.is_empty() {
                    return Err(decode_error("the cookie is empty"));
                }
                hello.cookie = Some(value.to_vec());
            }
            _ => {
                return Err(Error::local(
                    Alert::UNSUPPORTED_EXTENSION,
                    "ServerHello has an extension that wasn't offered",
                ));
            }
        }
        if !data.is_done() {
            return Err(decode_error("a ServerHello extension has a bad length"));
        }
    }
    Ok(hello)
}

/// The body of a ServerHello, or of a HelloRetryRequest with `RETRY_RANDOM`.
pub fn server_hello(
    random: &[u8; 32],
    session_id: &[u8],
    suite: u16,
    share: Option<&[u8; 32]>,
) -> Vec<u8> {
    let mut body = Vec::new();
    put_u16(&mut body, LEGACY_VERSION);
    body.extend_from_slice(random);
    put_vec8(&mut body, session_id);
    put_u16(&mut body, suite);
    body.push(0);
    let mut list = Vec::new();
    put_extension(&mut list, SUPPORTED_VERSIONS, &[3, 4]);
    let mut data = Vec::new();
    put_u16(&mut data, X25519);
    if let Some(share) = share {
        put_vec16(&mut data, share);
    }
    put_extension(&mut list, KEY_SHARE, &data);
    put_vec16(&mut body, &list);
    body
}

/// The body of EncryptedExtensions.
pub fn encrypted_extensions(
    name_seen: bool,
    alpn: Option<&[u8]>,
    transport: Option<&[u8]>,
) -> Vec<u8> {
    let mut list = Vec::new();
    if name_seen {
        put_extension(&mut list, SERVER_NAME, &[]);
    }
    if let Some(name) = alpn {
        put_extension(&mut list, ALPN, &put_alpn(&[name.to_vec()]));
    }
    if let Some(transport) = transport {
        put_extension(&mut list, QUIC_TRANSPORT_PARAMETERS, transport);
    }
    let mut body = Vec::new();
    put_vec16(&mut body, &list);
    body
}

/// What a client read in EncryptedExtensions.
pub struct Encrypted {
    pub alpn: Option<Vec<u8>>,
    pub transport: Option<Vec<u8>>,
}

/// Reads EncryptedExtensions. Only what the client may have offered is taken.
pub fn read_encrypted_extensions(body: &[u8]) -> Result<Encrypted, Error> {
    let mut reader = Reader::new(body);
    let block = reader
        .vec16()
        .ok_or(decode_error("EncryptedExtensions is cut"))?;
    if !reader.is_done() {
        return Err(decode_error("EncryptedExtensions is too long"));
    }
    let mut found = Encrypted {
        alpn: None,
        transport: None,
    };
    for extension in &extensions(block)? {
        match extension.kind {
            SERVER_NAME => {
                if !extension.data.is_empty() {
                    return Err(decode_error("server_name isn't empty"));
                }
            }
            SUPPORTED_GROUPS => {
                u16_list(extension.data)?;
            }
            ALPN => {
                let names = alpn_list(extension.data)?;
                if names.len() != 1 {
                    return Err(decode_error("the server chose more than one protocol"));
                }
                found.alpn = names.first().cloned();
            }
            QUIC_TRANSPORT_PARAMETERS => found.transport = Some(extension.data.to_vec()),
            _ => {
                return Err(Error::local(
                    Alert::UNSUPPORTED_EXTENSION,
                    "EncryptedExtensions has an extension that wasn't offered",
                ));
            }
        }
    }
    Ok(found)
}

/// The body of a CertificateRequest during the handshake, with an empty context.
pub fn certificate_request(schemes: &[u16]) -> Vec<u8> {
    let mut body = Vec::new();
    put_vec8(&mut body, &[]);
    let mut list = Vec::new();
    put_extension(&mut list, SIGNATURE_ALGORITHMS, &put_u16_list(schemes));
    put_vec16(&mut body, &list);
    body
}

/// The schemes of a CertificateRequest, whose context has to be empty.
pub fn read_certificate_request(body: &[u8]) -> Result<Vec<u16>, Error> {
    let mut reader = Reader::new(body);
    let context = reader
        .vec8()
        .ok_or(decode_error("CertificateRequest is cut"))?;
    let block = reader
        .vec16()
        .ok_or(decode_error("CertificateRequest is cut"))?;
    if !reader.is_done() {
        return Err(decode_error("CertificateRequest is too long"));
    }
    if !context.is_empty() {
        return Err(illegal("CertificateRequest has a context"));
    }
    let mut schemes = None;
    for extension in &extensions(block)? {
        if extension.kind == SIGNATURE_ALGORITHMS {
            schemes = Some(u16_list(extension.data)?);
        }
    }
    match schemes {
        Some(schemes) => Ok(schemes),
        None => Err(Error::local(
            Alert::MISSING_EXTENSION,
            "CertificateRequest has no signature_algorithms",
        )),
    }
}

/// The body of a Certificate with an empty context.
pub fn certificate(chain: &[Vec<u8>]) -> Vec<u8> {
    let mut list = Vec::new();
    for der in chain {
        put_vec24(&mut list, der);
        put_vec16(&mut list, &[]);
    }
    let mut body = Vec::new();
    put_vec8(&mut body, &[]);
    put_vec24(&mut body, &list);
    body
}

/// The certificates of a Certificate, whose context has to be empty. Their extensions are
/// ignored, as none was asked for.
pub fn read_certificate(body: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
    let mut reader = Reader::new(body);
    let context = reader.vec8().ok_or(decode_error("Certificate is cut"))?;
    let list = reader.vec24().ok_or(decode_error("Certificate is cut"))?;
    if !reader.is_done() {
        return Err(decode_error("Certificate is too long"));
    }
    if !context.is_empty() {
        return Err(illegal("Certificate has a context"));
    }
    let mut entries = Reader::new(list);
    let mut chain = Vec::new();
    for _ in 0..list.len() {
        if entries.is_done() {
            break;
        }
        let der = entries.vec24().ok_or(decode_error("Certificate is cut"))?;
        let _extensions = entries.vec16().ok_or(decode_error("Certificate is cut"))?;
        if der.is_empty() {
            return Err(decode_error("a certificate is empty"));
        }
        chain.push(der.to_vec());
    }
    Ok(chain)
}

/// The body of a CertificateVerify.
pub fn certificate_verify(scheme: u16, signature: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    put_u16(&mut body, scheme);
    put_vec16(&mut body, signature);
    body
}

/// The scheme and signature of a CertificateVerify.
pub fn read_certificate_verify(body: &[u8]) -> Result<(u16, Vec<u8>), Error> {
    let mut reader = Reader::new(body);
    let scheme = reader
        .u16()
        .ok_or(decode_error("CertificateVerify is cut"))?;
    let signature = reader
        .vec16()
        .ok_or(decode_error("CertificateVerify is cut"))?;
    if !reader.is_done() {
        return Err(decode_error("CertificateVerify is too long"));
    }
    Ok((scheme, signature.to_vec()))
}

/// What a CertificateVerify signs (RFC 8446, 4.4.3).
pub fn signed_content(is_server: bool, transcript_hash: &[u8]) -> Vec<u8> {
    let mut content = vec![0x20u8; 64];
    if is_server {
        content.extend_from_slice(b"TLS 1.3, server CertificateVerify");
    } else {
        content.extend_from_slice(b"TLS 1.3, client CertificateVerify");
    }
    content.push(0);
    content.extend_from_slice(transcript_hash);
    content
}
