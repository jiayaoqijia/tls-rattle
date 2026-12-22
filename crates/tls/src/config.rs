// What a client or a server is set up with.

use tls_crypto::Suite;
use tls_signatures::SigningKey;
use tls_x509::Roots;

/// How the peer's certificates are judged.
#[derive(Clone)]
pub enum Verify {
    /// As on the web: a chain to one of these roots, valid now, for this use, and for a
    /// server the name that the client asked for. There is no way to skip it.
    Web(Roots),
    /// By the caller: the handshake checks only that the peer holds the key of its first
    /// certificate (its CertificateVerify), and then waits with `Event::PeerCertificates`
    /// until `Handshake::accept_peer` or `Handshake::refuse_peer`. libp2p and others with
    /// self-signed certificates choose this.
    Caller,
}

/// A certificate chain of one's own, leaf first, and the key of its leaf.
#[derive(Clone)]
pub struct Identity {
    pub chain: Vec<Vec<u8>>,
    pub key: SigningKey,
}

/// The randomness that one handshake needs, from a good source such as `getrandom`.
#[derive(Clone)]
pub struct Entropy {
    /// The random of the ClientHello or ServerHello
    pub random: [u8; 32],
    /// The secret of the X25519 key share
    pub share: [u8; 32],
    /// What goes into an ECDSA signature's nonce, besides the key and the message
    pub signing: [u8; 32],
}

/// How a client connects.
#[derive(Clone)]
pub struct ClientConfig {
    /// The suites to offer, in the order of preference. Empty offers all.
    pub suites: Vec<Suite>,
    /// The application protocols to offer, such as `b"http/1.1"` or `b"libp2p"`. Empty
    /// sends no ALPN.
    pub alpn: Vec<Vec<u8>>,
    pub verify: Verify,
    /// The certificate to show if the server asks for one. Without it, an empty
    /// Certificate is sent, and the server decides.
    pub identity: Option<Identity>,
    /// QUIC's transport parameters (RFC 9000, 18), opaque here. With them, the handshake
    /// is in QUIC's form (RFC 9001, 8): it sends them in the extension 0x39, needs the
    /// server's, needs ALPN, and sends no change_cipher_spec or legacy session id.
    pub quic: Option<Vec<u8>>,
}

/// How a server answers.
#[derive(Clone)]
pub struct ServerConfig {
    /// The suites to accept, in the server's order of preference. Empty accepts all.
    pub suites: Vec<Suite>,
    /// The application protocols that the server speaks, in its order of preference. If
    /// the client offers some and none of these, the handshake fails with
    /// no_application_protocol. Empty ignores the client's ALPN.
    pub alpn: Vec<Vec<u8>>,
    pub identity: Identity,
    /// Whether a client must show a certificate, and how it is judged. `None` asks for none.
    pub client_auth: Option<Verify>,
    /// QUIC's transport parameters, as in `ClientConfig::quic`.
    pub quic: Option<Vec<u8>>,
}

impl ClientConfig {
    /// A client for the web, with these roots, all suites, and HTTP/1.1.
    pub fn web(roots: Roots) -> ClientConfig {
        ClientConfig {
            suites: Vec::new(),
            alpn: vec![b"http/1.1".to_vec()],
            verify: Verify::Web(roots),
            identity: None,
            quic: None,
        }
    }
}
