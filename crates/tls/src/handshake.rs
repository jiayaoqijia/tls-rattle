// The handshake of TLS 1.3, by encryption level, without the record layer: what QUIC
// carries in its CRYPTO frames (RFC 9001, 4), and what `Session` carries in records.

use crate::alert::{Alert, Error};
use crate::config::{ClientConfig, Entropy, ServerConfig};
use tls_crypto::Suite;
use tls_x509::ServerName;

/// An encryption level, as QUIC names them. 0-RTT isn't here.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Level {
    /// Without encryption: the ClientHello and the ServerHello
    Initial,
    /// With the handshake's keys: from EncryptedExtensions to Finished
    Handshake,
    /// With the application's keys: everything after the handshake
    Application,
}

/// The traffic secrets of one level, for both directions (RFC 8446, 7.1). The key and IV
/// of TLS's records, or QUIC's key, IV and header key, come from them.
#[derive(Clone, PartialEq, Eq)]
pub struct Secrets {
    pub level: Level,
    pub suite: Suite,
    /// client_handshake_traffic_secret or client_application_traffic_secret_0
    pub client: Vec<u8>,
    /// server_handshake_traffic_secret or server_application_traffic_secret_0
    pub server: Vec<u8>,
}

/// What happened in a handshake, in order.
#[derive(Clone, PartialEq, Eq)]
pub enum Event {
    /// Keys for a level. From now on, what is sent at that level uses them. The client
    /// gets the application's secrets after it has the server's Finished, and the server
    /// after it has sent its own. A server may then send at that level, but should read
    /// there only once `Done` came (RFC 9001, 4.1.1).
    Secrets(Secrets),
    /// With `Verify::Caller`: the peer's certificates came, and it holds the key of the
    /// first. The handshake waits for `accept_peer` or `refuse_peer`.
    PeerCertificates,
    /// The handshake is done: the peer's Finished was right, and ours is in the output.
    Done,
    /// Over TCP only: the peer sent a KeyUpdate after the handshake (RFC 8446, 4.6.3), and
    /// its next records use the next secret. `requested` asks us to update ours too.
    /// `Session` does both. QUIC refuses such a message, as RFC 9001, 6, says.
    KeyUpdate { requested: bool },
}

/// One side of a handshake. A client starts with its ClientHello in the output.
pub struct Handshake {
    is_client: bool,
    output: Vec<(Level, Vec<u8>)>,
    events: Vec<Event>,
    failed: Option<Error>,
    done: bool,
}

impl Handshake {
    /// A client that connects to `name`. `now` is the time in seconds since 1970, for the
    /// certificates. The ClientHello is in the output.
    pub fn client(
        config: &ClientConfig,
        name: &ServerName,
        entropy: &Entropy,
        now: u64,
    ) -> Handshake {
        let _ = (config, name, entropy, now);
        Handshake::stub(true)
    }

    /// A server, waiting for a ClientHello. `now` is as for `client`.
    pub fn server(config: &ServerConfig, entropy: &Entropy, now: u64) -> Handshake {
        let _ = (config, entropy, now);
        Handshake::stub(false)
    }

    fn stub(is_client: bool) -> Handshake {
        Handshake {
            is_client,
            output: Vec::new(),
            events: Vec::new(),
            failed: None,
            done: false,
        }
    }

    /// Takes handshake bytes that came at a level, in the order of that level's stream.
    /// They may hold parts of messages, which wait for the rest. After an error, every
    /// call gives that error again, and the caller sends its alert and closes.
    pub fn receive(&mut self, level: Level, bytes: &[u8]) -> Result<(), Error> {
        let _ = (level, bytes);
        if let Some(error) = &self.failed {
            return Err(error.clone());
        }
        Err(Error::local(Alert::INTERNAL_ERROR, "not written yet"))
    }

    /// The handshake bytes to send, with their levels, in order. They are taken away.
    pub fn take_output(&mut self) -> Vec<(Level, Vec<u8>)> {
        std::mem::take(&mut self.output)
    }

    /// What happened since the last call, in order.
    pub fn take_events(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.events)
    }

    /// Accepts the peer's certificates, after `Event::PeerCertificates`.
    pub fn accept_peer(&mut self) -> Result<(), Error> {
        Err(Error::local(Alert::INTERNAL_ERROR, "not written yet"))
    }

    /// Refuses the peer's certificates, after `Event::PeerCertificates`. The handshake
    /// fails with this alert.
    pub fn refuse_peer(&mut self, alert: Alert) {
        self.failed = Some(Error::local(alert, "the caller refused the certificates"));
    }

    pub fn is_client(&self) -> bool {
        self.is_client
    }

    /// Whether `Event::Done` came.
    pub fn is_done(&self) -> bool {
        self.done
    }

    /// The suite, once the ServerHello was sent or came.
    pub fn suite(&self) -> Option<Suite> {
        None
    }

    /// The application protocol that was agreed on, if there is one.
    pub fn alpn(&self) -> Option<&[u8]> {
        None
    }

    /// The peer's QUIC transport parameters, once they came.
    pub fn peer_transport_parameters(&self) -> Option<&[u8]> {
        None
    }

    /// The peer's certificates in DER, first its own, as it sent them. Empty until they
    /// came, and for a client that sent none.
    pub fn peer_certificates(&self) -> &[Vec<u8>] {
        &[]
    }

    /// For a server: the name that the client asked for in server_name, if it did.
    pub fn server_name(&self) -> Option<&str> {
        None
    }
}
