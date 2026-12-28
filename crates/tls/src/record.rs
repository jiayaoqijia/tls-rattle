// TLS's record layer (RFC 8446, 5) around a handshake: a whole session over a stream such
// as TCP, with KeyUpdate and close_notify.

use crate::alert::{Alert, Error};
use crate::config::{ClientConfig, Entropy, ServerConfig};
use crate::handshake::{Event, Handshake, Level, Secrets};
use crate::messages;
use crate::schedule;
use crate::wire::message;
use tls_crypto::{Aead, Suite};
use tls_x509::ServerName;

const CHANGE_CIPHER_SPEC: u8 = 20;
const ALERT: u8 = 21;
const HANDSHAKE: u8 = 22;
const APPLICATION_DATA: u8 = 23;

/// The most plaintext in a record (RFC 8446, 5.1).
const MOST_PLAIN: usize = 1 << 14;
/// The most ciphertext in a record (RFC 8446, 5.2).
const MOST_SEALED: usize = MOST_PLAIN + 256;
/// After so many records with one key, a new one is taken. RFC 8446, 5.5, allows 2^24.5
/// for AES-GCM.
const RECORDS_PER_KEY: u64 = 1 << 23;
/// The most KeyUpdates that the peer may send without any data between them. Each one asks
/// for new keys, which take as long as opening some KB. BoringSSL and rustls take 32, and
/// Go 16.
const MOST_UPDATES: usize = 32;

/// The keys of one direction at one level.
struct Direction {
    suite: Suite,
    secret: Vec<u8>,
    aead: Aead,
    iv: [u8; 12],
    count: u64,
}

impl Direction {
    fn new(suite: Suite, secret: &[u8]) -> Result<Direction, Error> {
        let (key, iv) = schedule::record_key(suite, secret);
        match Aead::new(suite, &key) {
            Some(aead) => Ok(Direction {
                suite,
                secret: secret.to_vec(),
                aead,
                iv,
                count: 0,
            }),
            None => Err(Error::local(Alert::INTERNAL_ERROR, "no key")),
        }
    }

    /// The keys after a KeyUpdate.
    fn next(&self) -> Result<Direction, Error> {
        Direction::new(
            self.suite,
            &schedule::next_traffic_secret(self.suite, &self.secret),
        )
    }

    /// The nonce of the next record, which is then counted.
    fn nonce(&mut self) -> Result<[u8; 12], Error> {
        let mut nonce = self.iv;
        let bytes = self.count.to_be_bytes();
        for i in 0..8 {
            nonce[i + 4] ^= bytes[i];
        }
        self.count = match self.count.checked_add(1) {
            Some(next) => next,
            None => return Err(Error::local(Alert::INTERNAL_ERROR, "too many records")),
        };
        Ok(nonce)
    }
}

/// A session over a stream. Give it what came with `receive`, send what `take_output`
/// gives, write with `write` and read with `read`.
pub struct Session {
    handshake: Handshake,
    is_client: bool,
    /// Bytes that came and are not a whole record yet
    input: Vec<u8>,
    output: Vec<u8>,
    plain: Vec<u8>,
    /// What was written before the handshake was done
    waiting: Vec<u8>,
    read: Option<Direction>,
    /// The peer's first application keys, which are used once the handshake is done
    read_next: Option<Direction>,
    write_handshake: Option<Direction>,
    write_application: Option<Direction>,
    /// Whether the peer sent close_notify
    closed: bool,
    /// Whether we sent it
    sent_close: bool,
    /// Whether the peer asked for a KeyUpdate that wasn't sent yet
    update_wanted: bool,
    /// The peer's KeyUpdates since its last data
    updates: usize,
    failed: Option<Error>,
}

impl Session {
    /// A client that connects to `name`, at `now` (seconds since 1970). Its ClientHello is
    /// in the output.
    pub fn client(
        config: &ClientConfig,
        name: &ServerName,
        entropy: &Entropy,
        now: u64,
    ) -> Session {
        Session::around(Handshake::client(config, name, entropy, now))
    }

    /// A server, waiting for a ClientHello.
    pub fn server(config: &ServerConfig, entropy: &Entropy, now: u64) -> Session {
        Session::around(Handshake::server(config, entropy, now))
    }

    fn around(handshake: Handshake) -> Session {
        let is_client = handshake.is_client();
        let failed = handshake.error().cloned();
        let mut session = Session {
            handshake,
            is_client,
            input: Vec::new(),
            output: Vec::new(),
            plain: Vec::new(),
            waiting: Vec::new(),
            read: None,
            read_next: None,
            write_handshake: None,
            write_application: None,
            closed: false,
            sent_close: false,
            update_wanted: false,
            updates: 0,
            failed,
        };
        if session.failed.is_none()
            && let Err(error) = session.pump()
        {
            session.fail(error);
        }
        session
    }

    /// Takes bytes that came from the peer, in any pieces. On an error, the alert to send
    /// is already in the output: send it, and close the stream.
    pub fn receive(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if let Some(error) = &self.failed {
            return Err(error.clone());
        }
        if self.closed {
            return Ok(());
        }
        self.input.extend_from_slice(bytes);
        let mut result = self.records();
        if result.is_ok() {
            result = self.answer_update();
        }
        if let Err(error) = &result {
            self.fail(error.clone());
        }
        result
    }

    /// Handles each whole record that came. What is left, less than a record, waits.
    fn records(&mut self) -> Result<(), Error> {
        let mut input = std::mem::take(&mut self.input);
        // How much of the input was handled. It is taken out at the end, all at once: that
        // moves what follows, which a record of a few bytes isn't worth.
        let mut done = 0usize;
        // Each record has five bytes or more.
        for _ in 0..input.len() {
            if self.closed {
                return Ok(());
            }
            let rest = input.get(done..).unwrap_or(&[]);
            let (kind, length) = match (rest.first(), rest.get(3), rest.get(4)) {
                (Some(kind), Some(high), Some(low)) => {
                    (*kind, ((*high as usize) << 8) | *low as usize)
                }
                _ => break,
            };
            // Refused from the header, without waiting for the rest.
            if kind != CHANGE_CIPHER_SPEC
                && kind != ALERT
                && kind != HANDSHAKE
                && kind != APPLICATION_DATA
            {
                return Err(Error::local(
                    Alert::UNEXPECTED_MESSAGE,
                    "a record of an unknown type",
                ));
            }
            // Only application_data may be sealed, and then has up to 256 bytes more.
            if length > MOST_SEALED || (kind != APPLICATION_DATA && length > MOST_PLAIN) {
                return Err(Error::local(Alert::RECORD_OVERFLOW, "a record is too long"));
            }
            let record = match rest.get(..length + 5) {
                Some(record) => record,
                None => break,
            };
            self.record(kind, record)?;
            self.pump()?;
            done = done.saturating_add(record.len());
        }
        if done > 0 {
            input = input.split_off(done.min(input.len()));
        }
        self.input = input;
        Ok(())
    }

    /// One KeyUpdate answers all that asked for one while this side was silent
    /// (RFC 8446, 4.6.3), and none goes after close_notify.
    fn answer_update(&mut self) -> Result<(), Error> {
        if !self.update_wanted {
            return Ok(());
        }
        self.update_wanted = false;
        if self.sent_close {
            return Ok(());
        }
        self.send_update(false)
    }

    /// Handles one record, with its header.
    fn record(&mut self, kind: u8, record: &[u8]) -> Result<(), Error> {
        let header = record.get(..5).unwrap_or(&[]);
        let fragment = record.get(5..).unwrap_or(&[]);
        if kind == CHANGE_CIPHER_SPEC {
            // Sent for middleboxes (RFC 8446, D.4), and only during the handshake.
            if fragment != [1] || self.handshake.is_done() {
                return Err(Error::local(
                    Alert::UNEXPECTED_MESSAGE,
                    "a bad change_cipher_spec",
                ));
            }
            return Ok(());
        }
        let read = match &mut self.read {
            Some(read) => read,
            None => return self.content(kind, fragment, Level::Initial),
        };
        if kind == ALERT && !self.handshake.is_done() {
            // Some peers send alerts in plaintext when they can't go on.
            return self.alert(fragment);
        }
        if kind != APPLICATION_DATA {
            return Err(Error::local(
                Alert::UNEXPECTED_MESSAGE,
                "a record in plaintext",
            ));
        }
        let nonce = read.nonce()?;
        let mut text = fragment.to_vec();
        if !read.aead.open(&nonce, header, &mut text) {
            return Err(Error::local(
                Alert::BAD_RECORD_MAC,
                "a record doesn't decrypt",
            ));
        }
        // The content's type is the last byte that isn't zero.
        let mut end = text.len();
        for _ in 0..text.len() {
            match text.get(end.saturating_sub(1)) {
                Some(0) => end = end.saturating_sub(1),
                _ => break,
            }
        }
        if end == 0 {
            return Err(Error::local(
                Alert::UNEXPECTED_MESSAGE,
                "a record has no type",
            ));
        }
        if end - 1 > MOST_PLAIN {
            return Err(Error::local(Alert::RECORD_OVERFLOW, "a record is too long"));
        }
        let inner = match text.get(end - 1) {
            Some(inner) => *inner,
            None => {
                return Err(Error::local(
                    Alert::UNEXPECTED_MESSAGE,
                    "a record has no type",
                ));
            }
        };
        text.truncate(end - 1);
        let level = if self.handshake.is_done() {
            Level::Application
        } else {
            Level::Handshake
        };
        self.content(inner, &text, level)
    }

    /// Handles the content of a record, read at a level.
    fn content(&mut self, kind: u8, content: &[u8], level: Level) -> Result<(), Error> {
        match kind {
            HANDSHAKE => {
                if content.is_empty() {
                    return Err(Error::local(
                        Alert::UNEXPECTED_MESSAGE,
                        "an empty handshake record",
                    ));
                }
                self.handshake.receive(level, content)
            }
            ALERT => self.alert(content),
            APPLICATION_DATA if self.handshake.is_done() => {
                if !content.is_empty() {
                    self.updates = 0;
                }
                self.plain.extend_from_slice(content);
                Ok(())
            }
            _ => Err(Error::local(
                Alert::UNEXPECTED_MESSAGE,
                "a record out of turn",
            )),
        }
    }

    /// An alert from the peer.
    fn alert(&mut self, content: &[u8]) -> Result<(), Error> {
        let description = match content {
            [_, description] => *description,
            _ => return Err(messages::decode_error("an alert has a bad length")),
        };
        match Alert(description) {
            Alert::CLOSE_NOTIFY => {
                self.closed = true;
                Ok(())
            }
            Alert::USER_CANCELED => Ok(()),
            alert => Err(Error::Peer(alert)),
        }
    }

    /// Acts on the handshake's events, and sends its output.
    fn pump(&mut self) -> Result<(), Error> {
        for event in self.handshake.take_events() {
            match event {
                Event::Secrets(secrets) => self.keys(&secrets)?,
                Event::Done => {
                    if let Some(next) = self.read_next.take() {
                        self.read = Some(next);
                    }
                }
                Event::KeyUpdate { requested } => {
                    self.updates = self.updates.saturating_add(1);
                    if self.updates > MOST_UPDATES {
                        return Err(Error::local(
                            Alert::UNEXPECTED_MESSAGE,
                            "too many KeyUpdates without data",
                        ));
                    }
                    if let Some(read) = &self.read {
                        self.read = Some(read.next()?);
                    }
                    if requested {
                        self.update_wanted = true;
                    }
                }
                Event::PeerCertificates => {}
            }
        }
        for (level, bytes) in self.handshake.take_output() {
            self.seal_all(level, HANDSHAKE, &bytes)?;
        }
        if self.handshake.is_done() && !self.waiting.is_empty() {
            let waiting = std::mem::take(&mut self.waiting);
            self.seal_all(Level::Application, APPLICATION_DATA, &waiting)?;
        }
        Ok(())
    }

    /// Takes the keys of a level.
    fn keys(&mut self, secrets: &Secrets) -> Result<(), Error> {
        let (ours, theirs) = if self.is_client {
            (&secrets.client, &secrets.server)
        } else {
            (&secrets.server, &secrets.client)
        };
        let write = Direction::new(secrets.suite, ours)?;
        let read = Direction::new(secrets.suite, theirs)?;
        match secrets.level {
            Level::Handshake => {
                self.write_handshake = Some(write);
                self.read = Some(read);
            }
            _ => {
                self.write_application = Some(write);
                self.read_next = Some(read);
            }
        }
        Ok(())
    }

    /// Sends bytes of a type at a level, in records of at most 16 KB.
    fn seal_all(&mut self, level: Level, kind: u8, bytes: &[u8]) -> Result<(), Error> {
        let count = bytes.len().div_ceil(MOST_PLAIN);
        for i in 0..count {
            let start = i.saturating_mul(MOST_PLAIN);
            let end = start.saturating_add(MOST_PLAIN).min(bytes.len());
            let piece = bytes.get(start..end).unwrap_or(&[]);
            self.seal(level, kind, piece)?;
        }
        Ok(())
    }

    /// Sends one record.
    fn seal(&mut self, level: Level, kind: u8, content: &[u8]) -> Result<(), Error> {
        if level == Level::Application && kind == APPLICATION_DATA {
            let used = match &self.write_application {
                Some(write) => write.count,
                None => 0,
            };
            if used >= RECORDS_PER_KEY {
                self.send_update(false)?;
            }
        }
        let write = match level {
            Level::Initial => None,
            Level::Handshake => self.write_handshake.as_mut(),
            Level::Application => self.write_application.as_mut(),
        };
        let write = match write {
            Some(write) => write,
            None if level == Level::Initial => {
                self.output.push(kind);
                self.output.extend_from_slice(&[3, 3]);
                self.output
                    .extend_from_slice(&(content.len() as u16).to_be_bytes());
                self.output.extend_from_slice(content);
                return Ok(());
            }
            None => return Err(Error::local(Alert::INTERNAL_ERROR, "no keys to send with")),
        };
        let mut text = content.to_vec();
        text.push(kind);
        let length = text.len() + 16;
        let header = [APPLICATION_DATA, 3, 3, (length >> 8) as u8, length as u8];
        let nonce = write.nonce()?;
        if !write.aead.seal(&nonce, &header, &mut text) {
            return Err(Error::local(
                Alert::INTERNAL_ERROR,
                "a record didn't encrypt",
            ));
        }
        self.output.extend_from_slice(&header);
        self.output.extend_from_slice(&text);
        Ok(())
    }

    /// Sends a KeyUpdate, and takes the next keys for what we send.
    fn send_update(&mut self, ask_peer: bool) -> Result<(), Error> {
        let body = [ask_peer as u8];
        let update = message(messages::KEY_UPDATE, &body);
        let mut text = update;
        text.push(HANDSHAKE);
        let write = match self.write_application.as_mut() {
            Some(write) => write,
            None => return Err(Error::local(Alert::INTERNAL_ERROR, "no keys to send with")),
        };
        let length = text.len() + 16;
        let header = [APPLICATION_DATA, 3, 3, (length >> 8) as u8, length as u8];
        let nonce = write.nonce()?;
        if !write.aead.seal(&nonce, &header, &mut text) {
            return Err(Error::local(
                Alert::INTERNAL_ERROR,
                "a record didn't encrypt",
            ));
        }
        let next = write.next()?;
        self.output.extend_from_slice(&header);
        self.output.extend_from_slice(&text);
        self.write_application = Some(next);
        Ok(())
    }

    /// Sends an alert with the best keys that there are.
    fn send_alert(&mut self, alert: Alert, fatal: bool) {
        let content = [if fatal { 2 } else { 1 }, alert.0];
        let level = if self.handshake.is_done() && self.write_application.is_some() {
            Level::Application
        } else if self.write_handshake.is_some() {
            Level::Handshake
        } else {
            Level::Initial
        };
        let _ = self.seal(level, ALERT, &content);
    }

    /// Ends the session after an error, with an alert if one is due.
    fn fail(&mut self, error: Error) {
        if self.failed.is_some() {
            return;
        }
        if let Some(alert) = error.alert() {
            self.send_alert(alert, true);
        }
        self.failed = Some(error);
    }

    /// The bytes to send, which are taken away.
    pub fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.output)
    }

    /// Encrypts data for the peer, into the output. Before the handshake is done, it waits
    /// and goes out once it is.
    pub fn write(&mut self, data: &[u8]) -> Result<(), Error> {
        if let Some(error) = &self.failed {
            return Err(error.clone());
        }
        if self.sent_close {
            return Err(Error::Closed);
        }
        if !self.handshake.is_done() {
            self.waiting.extend_from_slice(data);
            return Ok(());
        }
        let result = self.seal_all(Level::Application, APPLICATION_DATA, data);
        if let Err(error) = &result {
            self.fail(error.clone());
        }
        result
    }

    /// The data that came from the peer since the last call.
    pub fn read(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.plain)
    }

    /// Whether the handshake is done, so that data goes out at once.
    pub fn is_ready(&self) -> bool {
        self.handshake.is_done() && self.failed.is_none()
    }

    /// Whether the peer sent close_notify: nothing more will come.
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// The error that ended the session, if one did.
    pub fn error(&self) -> Option<&Error> {
        self.failed.as_ref()
    }

    /// Sends close_notify. Nothing can be written after it.
    pub fn close(&mut self) {
        if !self.sent_close && self.failed.is_none() {
            self.send_alert(Alert::CLOSE_NOTIFY, false);
        }
        self.sent_close = true;
    }

    /// Sends a KeyUpdate and uses the next secret from now on. `ask_peer` asks the peer to
    /// update its own too.
    pub fn update_keys(&mut self, ask_peer: bool) -> Result<(), Error> {
        if let Some(error) = &self.failed {
            return Err(error.clone());
        }
        if !self.handshake.is_done() || self.sent_close {
            return Err(Error::Closed);
        }
        self.send_update(ask_peer)
    }

    /// Accepts the peer's certificates, with `Verify::Caller`, after
    /// `handshake().peer_certificates()` was looked at.
    pub fn accept_peer(&mut self) -> Result<(), Error> {
        if let Some(error) = &self.failed {
            return Err(error.clone());
        }
        let result = match self.handshake.accept_peer() {
            Ok(()) => self.pump(),
            Err(error) => Err(error),
        };
        if let Err(error) = &result {
            self.fail(error.clone());
        }
        result
    }

    /// Whether the handshake waits for `accept_peer` or `refuse_peer`, with
    /// `Verify::Caller`; `handshake().peer_certificates()` has the certificates.
    pub fn waits_for_decision(&self) -> bool {
        self.failed.is_none() && self.handshake.waits_for_decision()
    }

    /// Refuses the peer's certificates, with `Verify::Caller`. The alert goes out.
    pub fn refuse_peer(&mut self, alert: Alert) {
        self.handshake.refuse_peer(alert);
        self.fail(Error::local(alert, "the caller refused the certificates"));
    }

    /// The handshake, for its ALPN, certificates and the like.
    pub fn handshake(&self) -> &Handshake {
        &self.handshake
    }
}
