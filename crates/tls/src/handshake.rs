// The handshake of TLS 1.3, by encryption level, without the record layer: what QUIC
// carries in its CRYPTO frames (RFC 9001, 4), and what `Session` carries in records.

use crate::alert::{Alert, Error};
use crate::client::ClientSide;
use crate::config::{ClientConfig, Entropy, ServerConfig};
use crate::messages::{self, MOST_MESSAGE};
use crate::server::ServerSide;
use tls_crypto::Suite;
use tls_signatures::PublicKey;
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

impl Level {
    pub(crate) fn index(self) -> usize {
        match self {
            Level::Initial => 0,
            Level::Handshake => 1,
            Level::Application => 2,
        }
    }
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
    /// `Session` does both. A KeyUpdate ends its record, so nothing may follow it in what
    /// `receive` is given. QUIC refuses such a message, as RFC 9001, 6, says.
    KeyUpdate { requested: bool },
}

/// Where a handshake is: which message may come next.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum State {
    /// A client's ServerHello or HelloRetryRequest, or a server's ClientHello
    Hello,
    /// A client's EncryptedExtensions
    Encrypted,
    /// A client's CertificateRequest or Certificate
    RequestOrCertificate,
    /// A Certificate
    Certificate,
    /// A CertificateVerify
    Verify,
    /// The caller's word on the certificates
    Decision,
    /// A Finished
    Finished,
    /// After the handshake
    Connected,
}

/// What both sides know.
pub(crate) struct Common {
    pub state: State,
    pub quic: bool,
    pub output: Vec<(Level, Vec<u8>)>,
    pub events: Vec<Event>,
    pub suite: Option<Suite>,
    /// The messages so far, whose hash goes into the secrets
    pub transcript: Vec<u8>,
    pub handshake_secret: Vec<u8>,
    pub client_secret: Vec<u8>,
    pub server_secret: Vec<u8>,
    pub alpn: Option<Vec<u8>>,
    pub peer_transport: Option<Vec<u8>>,
    pub peer_chain: Vec<Vec<u8>>,
    pub peer_key: Option<PublicKey>,
    pub server_name: Option<String>,
}

impl Common {
    fn new(quic: bool) -> Common {
        Common {
            state: State::Hello,
            quic,
            output: Vec::new(),
            events: Vec::new(),
            suite: None,
            transcript: Vec::new(),
            handshake_secret: Vec::new(),
            client_secret: Vec::new(),
            server_secret: Vec::new(),
            alpn: None,
            peer_transport: None,
            peer_chain: Vec::new(),
            peer_key: None,
            server_name: None,
        }
    }

    /// The hash of the transcript with the agreed suite's hash.
    pub fn transcript_hash(&self) -> Vec<u8> {
        match self.suite {
            Some(suite) => tls_crypto::hash(suite, &self.transcript),
            None => Vec::new(),
        }
    }

    /// Sends a message at a level, and adds it to the transcript.
    pub fn send(&mut self, level: Level, message: Vec<u8>) {
        self.transcript.extend_from_slice(&message);
        let mut last = self.output.len();
        if last > 0 {
            last -= 1;
            if let Some((at, bytes)) = self.output.get_mut(last)
                && *at == level
            {
                bytes.extend_from_slice(&message);
                return;
            }
        }
        self.output.push((level, message));
    }

    /// The level at which the peer's next messages come.
    pub fn read_level(&self) -> Level {
        match self.state {
            State::Hello => Level::Initial,
            State::Connected => Level::Application,
            _ => Level::Handshake,
        }
    }

    /// Takes a message after the handshake. A client ignores NewSessionTicket, as
    /// resumption isn't supported.
    pub fn after(&mut self, is_client: bool, kind: u8, body: &[u8]) -> Result<(), Error> {
        if kind == messages::NEW_SESSION_TICKET && is_client {
            return Ok(());
        }
        if kind == messages::KEY_UPDATE && !self.quic {
            let requested = match body {
                [0] => false,
                [1] => true,
                [_] => return Err(messages::illegal("KeyUpdate has a bad value")),
                _ => return Err(messages::decode_error("KeyUpdate has a bad length")),
            };
            self.events.push(Event::KeyUpdate { requested });
            return Ok(());
        }
        Err(unexpected("a message came after the handshake"))
    }
}

pub(crate) fn unexpected(reason: &'static str) -> Error {
    Error::local(Alert::UNEXPECTED_MESSAGE, reason)
}

/// The side of a handshake, with what only it knows.
enum Side {
    Client(ClientSide),
    Server(ServerSide),
}

/// One side of a handshake. A client starts with its ClientHello in the output.
pub struct Handshake {
    side: Side,
    common: Common,
    /// What came at each level and is not a whole message yet
    buffers: [Vec<u8>; 3],
    failed: Option<Error>,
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
        let mut common = Common::new(config.quic.is_some());
        let (side, failed) = ClientSide::start(config, name, entropy, now, &mut common);
        Handshake {
            side: Side::Client(side),
            common,
            buffers: [Vec::new(), Vec::new(), Vec::new()],
            failed,
        }
    }

    /// A server, waiting for a ClientHello. `now` is as for `client`.
    pub fn server(config: &ServerConfig, entropy: &Entropy, now: u64) -> Handshake {
        let common = Common::new(config.quic.is_some());
        let (side, failed) = ServerSide::start(config, entropy, now);
        Handshake {
            side: Side::Server(side),
            common,
            buffers: [Vec::new(), Vec::new(), Vec::new()],
            failed,
        }
    }

    /// Takes handshake bytes that came at a level, in the order of that level's stream.
    /// They may hold parts of messages, which wait for the rest. After an error, every
    /// call gives that error again, and the caller sends its alert and closes.
    pub fn receive(&mut self, level: Level, bytes: &[u8]) -> Result<(), Error> {
        if let Some(error) = &self.failed {
            return Err(error.clone());
        }
        let result = self.take(level, bytes);
        if let Err(error) = &result {
            self.failed = Some(error.clone());
        }
        result
    }

    fn take(&mut self, level: Level, bytes: &[u8]) -> Result<(), Error> {
        if level != self.common.read_level() {
            return Err(unexpected("handshake data came at another level"));
        }
        let index = level.index();
        let buffer = match self.buffers.get_mut(index) {
            Some(buffer) => buffer,
            None => return Err(unexpected("no such level")),
        };
        if buffer.len().saturating_add(bytes.len()) > MOST_MESSAGE.saturating_add(4) {
            return Err(Error::local(
                Alert::UNEXPECTED_MESSAGE,
                "a message is too long",
            ));
        }
        buffer.extend_from_slice(bytes);
        self.process()
    }

    /// Handles each whole message that waits, until none is left or the caller has to
    /// decide on certificates.
    fn process(&mut self) -> Result<(), Error> {
        let level = self.common.read_level();
        let most = self.waiting(level);
        // How much of what waits was handled. It is taken out at the end, all at once: that
        // moves what follows, which a message of a few bytes isn't worth.
        let mut done = 0usize;
        // Each message has four bytes or more, so there are no more turns than bytes.
        for _ in 0..most {
            if self.common.state == State::Decision {
                break;
            }
            let message = match self.message_at(level, done)? {
                Some(message) => message,
                None => break,
            };
            done = done.saturating_add(message.len());
            self.handle(&message)?;
            // What comes next has other keys, so it is in another record (RFC 8446, 5.1).
            let new_keys = self.common.read_level() != level
                || message.first().copied() == Some(messages::KEY_UPDATE);
            if new_keys {
                if most > done {
                    return Err(unexpected("handshake data came before a key change"));
                }
                break;
            }
        }
        if done > 0
            && let Some(buffer) = self.buffers.get_mut(level.index())
        {
            *buffer = buffer.split_off(done.min(buffer.len()));
        }
        Ok(())
    }

    /// How many bytes wait at a level.
    fn waiting(&self, level: Level) -> usize {
        match self.buffers.get(level.index()) {
            Some(buffer) => buffer.len(),
            None => 0,
        }
    }

    /// The whole message that starts at a place in a level's buffer, with its header, if
    /// it is all there.
    fn message_at(&self, level: Level, start: usize) -> Result<Option<Vec<u8>>, Error> {
        let buffer = match self.buffers.get(level.index()) {
            Some(buffer) => buffer.get(start..).unwrap_or(&[]),
            None => return Ok(None),
        };
        if buffer.len() < 4 {
            return Ok(None);
        }
        let length = match (buffer.get(1), buffer.get(2), buffer.get(3)) {
            (Some(a), Some(b), Some(c)) => {
                ((*a as usize) << 16) | ((*b as usize) << 8) | *c as usize
            }
            _ => return Ok(None),
        };
        if length > MOST_MESSAGE {
            return Err(Error::local(
                Alert::UNEXPECTED_MESSAGE,
                "a message is too long",
            ));
        }
        match buffer.get(..length + 4) {
            Some(message) => Ok(Some(message.to_vec())),
            None => Ok(None),
        }
    }

    fn handle(&mut self, message: &[u8]) -> Result<(), Error> {
        let kind = match message.first() {
            Some(kind) => *kind,
            None => return Err(messages::decode_error("an empty message")),
        };
        let body = message.get(4..).unwrap_or(&[]);
        let is_client = matches!(self.side, Side::Client(_));
        if self.common.state == State::Connected {
            return self.common.after(is_client, kind, body);
        }
        match &mut self.side {
            Side::Client(side) => side.handle(&mut self.common, kind, message, body),
            Side::Server(side) => side.handle(&mut self.common, kind, message, body),
        }
    }

    /// The handshake bytes to send, with their levels, in order. They are taken away.
    pub fn take_output(&mut self) -> Vec<(Level, Vec<u8>)> {
        std::mem::take(&mut self.common.output)
    }

    /// What happened since the last call, in order.
    pub fn take_events(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.common.events)
    }

    /// Accepts the peer's certificates, after `Event::PeerCertificates`, and goes on with
    /// what came in the meantime.
    pub fn accept_peer(&mut self) -> Result<(), Error> {
        if let Some(error) = &self.failed {
            return Err(error.clone());
        }
        if self.common.state != State::Decision {
            return Err(Error::local(Alert::INTERNAL_ERROR, "no certificates wait"));
        }
        self.common.state = State::Finished;
        let result = self.process();
        if let Err(error) = &result {
            self.failed = Some(error.clone());
        }
        result
    }

    /// Whether the handshake waits for `accept_peer` or `refuse_peer`, with
    /// `Verify::Caller`: from `Event::PeerCertificates` until one of them.
    pub fn waits_for_decision(&self) -> bool {
        self.failed.is_none() && self.common.state == State::Decision
    }

    /// Refuses the peer's certificates, after `Event::PeerCertificates`. The handshake
    /// fails with this alert.
    pub fn refuse_peer(&mut self, alert: Alert) {
        if self.failed.is_none() {
            self.failed = Some(Error::local(alert, "the caller refused the certificates"));
        }
    }

    pub fn is_client(&self) -> bool {
        matches!(self.side, Side::Client(_))
    }

    /// Whether `Event::Done` came.
    pub fn is_done(&self) -> bool {
        self.common.state == State::Connected
    }

    /// The error that ended the handshake, if one did.
    pub fn error(&self) -> Option<&Error> {
        self.failed.as_ref()
    }

    /// The suite, once the ServerHello was sent or came.
    pub fn suite(&self) -> Option<Suite> {
        self.common.suite
    }

    /// The application protocol that was agreed on, if there is one.
    pub fn alpn(&self) -> Option<&[u8]> {
        self.common.alpn.as_deref()
    }

    /// The peer's QUIC transport parameters, once they came.
    pub fn peer_transport_parameters(&self) -> Option<&[u8]> {
        self.common.peer_transport.as_deref()
    }

    /// The peer's certificates in DER, first its own, as it sent them. Empty until they
    /// came, and for a client that sent none.
    pub fn peer_certificates(&self) -> &[Vec<u8>] {
        &self.common.peer_chain
    }

    /// The key of the peer's first certificate, once its CertificateVerify held.
    pub fn peer_key(&self) -> Option<&PublicKey> {
        self.common.peer_key.as_ref()
    }

    /// For a server: the name that the client asked for in server_name, if it did.
    pub fn server_name(&self) -> Option<&str> {
        self.common.server_name.as_deref()
    }
}
