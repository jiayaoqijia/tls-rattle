// The server's side of the handshake (RFC 8446, 2 and 4).

use crate::alert::{Alert, Error};
use crate::client::all_schemes;
use crate::config::{Entropy, Identity, ServerConfig, Verify};
use crate::handshake::{Common, Event, Level, Secrets, State, unexpected};
use crate::messages::{self, illegal};
use crate::peer;
use crate::schedule;
use crate::wire::{message, same};
use tls_crypto::Suite;
use tls_x509::Usage;

/// What only a server knows.
pub(crate) struct ServerSide {
    suites: Vec<Suite>,
    alpn: Vec<Vec<u8>>,
    identity: Identity,
    client_auth: Option<Verify>,
    transport: Option<Vec<u8>>,
    entropy: Entropy,
    now: u64,
    /// The suite of the HelloRetryRequest that we sent, if we did
    retried: Option<Suite>,
}

fn failure(reason: &'static str) -> Error {
    Error::local(Alert::HANDSHAKE_FAILURE, reason)
}

fn missing(reason: &'static str) -> Error {
    Error::local(Alert::MISSING_EXTENSION, reason)
}

impl ServerSide {
    /// A server that waits for a ClientHello. A configuration that can't work gives the
    /// error too.
    pub fn start(
        config: &ServerConfig,
        entropy: &Entropy,
        now: u64,
    ) -> (ServerSide, Option<Error>) {
        let mut suites = config.suites.clone();
        if suites.is_empty() {
            suites = Suite::ALL.to_vec();
        }
        let side = ServerSide {
            suites,
            alpn: config.alpn.clone(),
            identity: config.identity.clone(),
            client_auth: config.client_auth.clone(),
            transport: config.quic.clone(),
            entropy: entropy.clone(),
            now,
            retried: None,
        };
        let mut failed = None;
        if side.identity.chain.is_empty() {
            failed = Some(Error::local(
                Alert::INTERNAL_ERROR,
                "the server has no certificate",
            ));
        }
        if side.transport.is_some() && side.alpn.is_empty() {
            failed = Some(Error::local(Alert::INTERNAL_ERROR, "QUIC needs ALPN"));
        }
        (side, failed)
    }

    pub fn handle(
        &mut self,
        common: &mut Common,
        kind: u8,
        whole: &[u8],
        body: &[u8],
    ) -> Result<(), Error> {
        match (common.state, kind) {
            (State::Hello, messages::CLIENT_HELLO) => self.client_hello(common, whole, body),
            (State::Certificate, messages::CERTIFICATE) => self.certificate(common, whole, body),
            (State::Verify, messages::CERTIFICATE_VERIFY) => {
                peer::check_verify(common, false, whole, body, &all_schemes())?;
                common.state = match self.client_auth {
                    Some(Verify::Caller) => {
                        common.events.push(Event::PeerCertificates);
                        State::Decision
                    }
                    _ => State::Finished,
                };
                Ok(())
            }
            (State::Finished, messages::FINISHED) => self.finished(common, body),
            _ => Err(unexpected("the client sent a message out of turn")),
        }
    }

    /// The suite to take: ours first, among the client's.
    fn choose_suite(&self, offered: &[u16]) -> Option<Suite> {
        for suite in &self.suites {
            for code in offered {
                if *code == suite.code() {
                    return Some(*suite);
                }
            }
        }
        None
    }

    /// The protocol to take: ours first, among the client's. `Err` if none fits.
    fn choose_alpn(
        &self,
        offered: &Option<Vec<Vec<u8>>>,
        quic: bool,
    ) -> Result<Option<Vec<u8>>, Error> {
        if self.alpn.is_empty() {
            return Ok(None);
        }
        let none = Error::local(Alert::NO_APPLICATION_PROTOCOL, "no protocol fits");
        let names = match offered {
            Some(names) => names,
            None if quic => return Err(none),
            None => return Ok(None),
        };
        for ours in &self.alpn {
            for name in names {
                if name == ours {
                    return Ok(Some(ours.clone()));
                }
            }
        }
        Err(none)
    }

    fn client_hello(
        &mut self,
        common: &mut Common,
        whole: &[u8],
        body: &[u8],
    ) -> Result<(), Error> {
        let hello = messages::read_client_hello(body)?;
        if !hello.offers_tls13 {
            return Err(Error::local(
                Alert::PROTOCOL_VERSION,
                "the client has no TLS 1.3",
            ));
        }
        let suite = match self.choose_suite(&hello.suites) {
            Some(suite) => suite,
            None => return Err(failure("no suite fits")),
        };
        if hello.schemes.is_empty() {
            return Err(missing("ClientHello has no signature_algorithms"));
        }
        let ours = self.identity.key.scheme().code();
        let mut takes = false;
        for code in &hello.schemes {
            if *code == ours {
                takes = true;
            }
        }
        if !takes {
            return Err(failure("the client takes no signature of our key"));
        }
        if hello.groups.is_empty() {
            return Err(missing("ClientHello has no supported_groups"));
        }
        let mut has_x25519 = false;
        for group in &hello.groups {
            if *group == messages::X25519 {
                has_x25519 = true;
            }
        }
        if !has_x25519 {
            return Err(failure("the client has no X25519"));
        }
        if common.quic {
            if hello.transport.is_none() {
                return Err(missing("the client sent no transport parameters"));
            }
            if !hello.session_id.is_empty() {
                return Err(illegal("QUIC's ClientHello has a session id"));
            }
        }
        let alpn = self.choose_alpn(&hello.alpn, common.quic)?;
        if let Some(before) = self.retried {
            if before != suite {
                return Err(illegal("the suite changed after HelloRetryRequest"));
            }
            if hello.cookie.is_some() {
                return Err(illegal("a cookie that we didn't send"));
            }
        }
        let share = match hello.share {
            Some(share) => share,
            None if self.retried.is_none() => {
                return self.retry(common, whole, suite, &hello.session_id);
            }
            None => return Err(illegal("no X25519 share after HelloRetryRequest")),
        };
        let shared = match tls_x25519::agree(&self.entropy.share, &share) {
            Some(shared) => shared,
            None => return Err(illegal("the client's share gives no secret")),
        };
        common.suite = Some(suite);
        common.alpn = alpn;
        common.peer_transport = hello.transport.clone();
        common.server_name = hello.server_name.clone();
        common.transcript.extend_from_slice(whole);
        let public = tls_x25519::public_key(&self.entropy.share);
        let reply = messages::server_hello(
            &self.entropy.random,
            &hello.session_id,
            suite.code(),
            Some(&public),
        );
        common.send(Level::Initial, message(messages::SERVER_HELLO, &reply));
        let secrets = schedule::handshake_secrets(suite, &shared, &common.transcript_hash());
        common.handshake_secret = secrets.secret;
        common.client_secret = secrets.client;
        common.server_secret = secrets.server;
        common.events.push(Event::Secrets(Secrets {
            level: Level::Handshake,
            suite,
            client: common.client_secret.clone(),
            server: common.server_secret.clone(),
        }));
        self.flight(common, suite, hello.server_name.is_some())
    }

    /// Asks for an X25519 share (RFC 8446, 4.1.4).
    fn retry(
        &mut self,
        common: &mut Common,
        whole: &[u8],
        suite: Suite,
        session_id: &[u8],
    ) -> Result<(), Error> {
        self.retried = Some(suite);
        let first = tls_crypto::hash(suite, whole);
        common.transcript = message(messages::MESSAGE_HASH, &first);
        let reply = messages::server_hello(&messages::RETRY_RANDOM, session_id, suite.code(), None);
        common.send(Level::Initial, message(messages::SERVER_HELLO, &reply));
        Ok(())
    }

    /// EncryptedExtensions to Finished, and the application's secrets.
    fn flight(&mut self, common: &mut Common, suite: Suite, name_seen: bool) -> Result<(), Error> {
        let extensions = messages::encrypted_extensions(
            name_seen,
            common.alpn.as_deref(),
            self.transport.as_deref(),
        );
        common.send(
            Level::Handshake,
            message(messages::ENCRYPTED_EXTENSIONS, &extensions),
        );
        if self.client_auth.is_some() {
            let request = messages::certificate_request(&all_schemes());
            common.send(
                Level::Handshake,
                message(messages::CERTIFICATE_REQUEST, &request),
            );
        }
        let chain = messages::certificate(&self.identity.chain);
        common.send(Level::Handshake, message(messages::CERTIFICATE, &chain));
        let content = messages::signed_content(true, &common.transcript_hash());
        let signature = self.identity.key.sign(&content, &self.entropy.signing);
        if signature.is_empty() {
            return Err(Error::local(Alert::INTERNAL_ERROR, "the key didn't sign"));
        }
        let verify = messages::certificate_verify(self.identity.key.scheme().code(), &signature);
        common.send(
            Level::Handshake,
            message(messages::CERTIFICATE_VERIFY, &verify),
        );
        let finished = schedule::finished(suite, &common.server_secret, &common.transcript_hash());
        common.send(Level::Handshake, message(messages::FINISHED, &finished));
        let (client, server) = schedule::application_secrets(
            suite,
            &common.handshake_secret,
            &common.transcript_hash(),
        );
        common.events.push(Event::Secrets(Secrets {
            level: Level::Application,
            suite,
            client,
            server,
        }));
        common.state = if self.client_auth.is_some() {
            State::Certificate
        } else {
            State::Finished
        };
        Ok(())
    }

    fn certificate(&mut self, common: &mut Common, whole: &[u8], body: &[u8]) -> Result<(), Error> {
        let chain = messages::read_certificate(body)?;
        if chain.is_empty() {
            return Err(Error::local(
                Alert::CERTIFICATE_REQUIRED,
                "the client sent no certificate",
            ));
        }
        if let Some(Verify::Web(roots)) = &self.client_auth {
            tls_x509::verify_chain(&chain, roots, Usage::Client, None, self.now)
                .map_err(Error::Certificate)?;
        }
        peer::take_chain(common, chain)?;
        common.transcript.extend_from_slice(whole);
        common.state = State::Verify;
        Ok(())
    }

    fn finished(&mut self, common: &mut Common, body: &[u8]) -> Result<(), Error> {
        let suite = match common.suite {
            Some(suite) => suite,
            None => return Err(Error::local(Alert::INTERNAL_ERROR, "no suite")),
        };
        let expected = schedule::finished(suite, &common.client_secret, &common.transcript_hash());
        if !same(body, &expected) {
            return Err(Error::local(
                Alert::DECRYPT_ERROR,
                "the client's Finished is wrong",
            ));
        }
        common.state = State::Connected;
        common.events.push(Event::Done);
        common.transcript = Vec::new();
        Ok(())
    }
}
