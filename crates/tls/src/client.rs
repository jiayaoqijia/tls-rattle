// The client's side of the handshake (RFC 8446, 2 and 4).

use crate::alert::{Alert, Error};
use crate::config::{ClientConfig, Entropy, Identity, Verify};
use crate::handshake::{Common, Event, Level, Secrets, State, unexpected};
use crate::messages::{self, HelloParts, decode_error, illegal};
use crate::peer;
use crate::schedule;
use crate::wire::{message, same};
use tls_crypto::Suite;
use tls_signatures::Scheme;
use tls_x509::{ServerName, Usage};

/// What only a client knows.
pub(crate) struct ClientSide {
    name: ServerName,
    verify: Verify,
    identity: Option<Identity>,
    entropy: Entropy,
    now: u64,
    suites: Vec<u16>,
    alpn: Vec<Vec<u8>>,
    transport: Option<Vec<u8>>,
    /// The suite of a HelloRetryRequest, once one came
    retried: Option<Suite>,
    /// The schemes of a CertificateRequest, once one came
    requested: Option<Vec<u16>>,
}

/// The codes of all schemes, which a client offers.
pub(crate) fn all_schemes() -> Vec<u16> {
    let mut codes = Vec::new();
    for scheme in Scheme::ALL {
        codes.push(scheme.code());
    }
    codes
}

impl ClientSide {
    /// Sends the ClientHello. A configuration that can't work gives the error too.
    pub fn start(
        config: &ClientConfig,
        name: &ServerName,
        entropy: &Entropy,
        now: u64,
        common: &mut Common,
    ) -> (ClientSide, Option<Error>) {
        let mut suites = Vec::new();
        for suite in &config.suites {
            suites.push(suite.code());
        }
        if suites.is_empty() {
            for suite in Suite::ALL {
                suites.push(suite.code());
            }
        }
        let side = ClientSide {
            name: name.clone(),
            verify: config.verify.clone(),
            identity: config.identity.clone(),
            entropy: entropy.clone(),
            now,
            suites,
            alpn: config.alpn.clone(),
            transport: config.quic.clone(),
            retried: None,
            requested: None,
        };
        if side.transport.is_some() && side.alpn.is_empty() {
            let error = Error::local(Alert::INTERNAL_ERROR, "QUIC needs ALPN");
            return (side, Some(error));
        }
        let hello = side.hello(None);
        common.send(Level::Initial, hello);
        (side, None)
    }

    /// A ClientHello, with a cookie after a HelloRetryRequest that sent one.
    fn hello(&self, cookie: Option<&[u8]>) -> Vec<u8> {
        let schemes = all_schemes();
        let share = tls_x25519::public_key(&self.entropy.share);
        let parts = HelloParts {
            random: &self.entropy.random,
            suites: &self.suites,
            server_name: self.name.sni(),
            schemes: &schemes,
            alpn: &self.alpn,
            share: &share,
            cookie,
            transport: self.transport.as_deref(),
        };
        message(messages::CLIENT_HELLO, &messages::client_hello(&parts))
    }

    pub fn handle(
        &mut self,
        common: &mut Common,
        kind: u8,
        whole: &[u8],
        body: &[u8],
    ) -> Result<(), Error> {
        match (common.state, kind) {
            (State::Hello, messages::SERVER_HELLO) => self.server_hello(common, whole, body),
            (State::Encrypted, messages::ENCRYPTED_EXTENSIONS) => {
                self.encrypted(common, whole, body)
            }
            (State::RequestOrCertificate, messages::CERTIFICATE_REQUEST) => {
                self.requested = Some(messages::read_certificate_request(body)?);
                common.transcript.extend_from_slice(whole);
                common.state = State::Certificate;
                Ok(())
            }
            (State::RequestOrCertificate | State::Certificate, messages::CERTIFICATE) => {
                self.certificate(common, whole, body)
            }
            (State::Verify, messages::CERTIFICATE_VERIFY) => {
                peer::check_verify(common, true, whole, body, &all_schemes())?;
                common.state = match self.verify {
                    Verify::Caller => {
                        common.events.push(Event::PeerCertificates);
                        State::Decision
                    }
                    Verify::Web(_) => State::Finished,
                };
                Ok(())
            }
            (State::Finished, messages::FINISHED) => self.finished(common, whole, body),
            _ => Err(unexpected("the server sent a message out of turn")),
        }
    }

    fn server_hello(
        &mut self,
        common: &mut Common,
        whole: &[u8],
        body: &[u8],
    ) -> Result<(), Error> {
        let hello = messages::read_server_hello(body)?;
        if hello.version != Some(messages::TLS13) {
            return Err(Error::local(
                Alert::PROTOCOL_VERSION,
                "the server has no TLS 1.3",
            ));
        }
        if !hello.session_id.is_empty() {
            return Err(illegal("the server sent another session id"));
        }
        let mut offered = false;
        for code in &self.suites {
            if *code == hello.suite {
                offered = true;
            }
        }
        let suite = match Suite::from_code(hello.suite) {
            Some(suite) if offered => suite,
            _ => return Err(illegal("the server chose a suite that wasn't offered")),
        };
        if hello.random == messages::RETRY_RANDOM {
            return self.retry(common, whole, suite, &hello);
        }
        if let Some(before) = self.retried
            && before != suite
        {
            return Err(illegal("the suite changed after HelloRetryRequest"));
        }
        let share = match &hello.share {
            Some((group, key)) if *group == messages::X25519 => messages::share_of(key)?,
            Some(_) => return Err(illegal("the server chose a group that wasn't offered")),
            None => {
                return Err(Error::local(
                    Alert::MISSING_EXTENSION,
                    "ServerHello has no key_share",
                ));
            }
        };
        let shared = match tls_x25519::agree(&self.entropy.share, &share) {
            Some(shared) => shared,
            None => return Err(illegal("the server's share gives no secret")),
        };
        common.suite = Some(suite);
        common.transcript.extend_from_slice(whole);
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
        common.state = State::Encrypted;
        Ok(())
    }

    /// A HelloRetryRequest (RFC 8446, 4.1.4). Only X25519 is offered, so the server can
    /// only ask for a cookie to come back.
    fn retry(
        &mut self,
        common: &mut Common,
        whole: &[u8],
        suite: Suite,
        hello: &messages::ServerHello,
    ) -> Result<(), Error> {
        if self.retried.is_some() {
            return Err(unexpected("a second HelloRetryRequest"));
        }
        if hello.group.is_some() {
            return Err(illegal(
                "HelloRetryRequest asks for a group that was offered or not",
            ));
        }
        let cookie = match &hello.cookie {
            Some(cookie) => cookie.clone(),
            None => return Err(illegal("HelloRetryRequest changes nothing")),
        };
        self.retried = Some(suite);
        let first = tls_crypto::hash(suite, &common.transcript);
        common.transcript = message(messages::MESSAGE_HASH, &first);
        common.transcript.extend_from_slice(whole);
        let hello = self.hello(Some(&cookie));
        common.send(Level::Initial, hello);
        Ok(())
    }

    fn encrypted(&mut self, common: &mut Common, whole: &[u8], body: &[u8]) -> Result<(), Error> {
        let found = messages::read_encrypted_extensions(body)?;
        if let Some(name) = &found.alpn {
            let mut offered = false;
            for ours in &self.alpn {
                if ours == name {
                    offered = true;
                }
            }
            if !offered {
                return Err(illegal("the server chose a protocol that wasn't offered"));
            }
        } else if common.quic {
            return Err(Error::local(
                Alert::NO_APPLICATION_PROTOCOL,
                "the server chose no protocol",
            ));
        }
        match (&found.transport, common.quic) {
            (None, true) => {
                return Err(Error::local(
                    Alert::MISSING_EXTENSION,
                    "the server sent no transport parameters",
                ));
            }
            (Some(_), false) => {
                return Err(Error::local(
                    Alert::UNSUPPORTED_EXTENSION,
                    "the server sent transport parameters",
                ));
            }
            _ => {}
        }
        common.alpn = found.alpn;
        common.peer_transport = found.transport;
        common.transcript.extend_from_slice(whole);
        common.state = State::RequestOrCertificate;
        Ok(())
    }

    fn certificate(&mut self, common: &mut Common, whole: &[u8], body: &[u8]) -> Result<(), Error> {
        let chain = messages::read_certificate(body)?;
        if chain.is_empty() {
            return Err(decode_error("the server sent no certificate"));
        }
        if let Verify::Web(roots) = &self.verify {
            tls_x509::verify_chain(&chain, roots, Usage::Server, Some(&self.name), self.now)
                .map_err(Error::Certificate)?;
        }
        peer::take_chain(common, chain)?;
        common.transcript.extend_from_slice(whole);
        common.state = State::Verify;
        Ok(())
    }

    fn finished(&mut self, common: &mut Common, whole: &[u8], body: &[u8]) -> Result<(), Error> {
        let suite = match common.suite {
            Some(suite) => suite,
            None => return Err(Error::local(Alert::INTERNAL_ERROR, "no suite")),
        };
        let expected = schedule::finished(suite, &common.server_secret, &common.transcript_hash());
        if !same(body, &expected) {
            return Err(Error::local(
                Alert::DECRYPT_ERROR,
                "the server's Finished is wrong",
            ));
        }
        common.transcript.extend_from_slice(whole);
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
        if let Some(schemes) = self.requested.take() {
            self.show_identity(common, &schemes);
        }
        let verify = schedule::finished(suite, &common.client_secret, &common.transcript_hash());
        common.send(Level::Handshake, message(messages::FINISHED, &verify));
        common.state = State::Connected;
        common.events.push(Event::Done);
        common.transcript = Vec::new();
        Ok(())
    }

    /// Sends our certificate and its CertificateVerify, if we have one with a scheme that
    /// the server takes, and else an empty Certificate.
    fn show_identity(&self, common: &mut Common, schemes: &[u16]) {
        let identity = match &self.identity {
            Some(identity) => identity,
            None => {
                common.send(
                    Level::Handshake,
                    message(messages::CERTIFICATE, &messages::certificate(&[])),
                );
                return;
            }
        };
        let scheme = identity.key.scheme().code();
        let mut taken = false;
        for code in schemes {
            if *code == scheme {
                taken = true;
            }
        }
        if !taken || identity.chain.is_empty() {
            common.send(
                Level::Handshake,
                message(messages::CERTIFICATE, &messages::certificate(&[])),
            );
            return;
        }
        common.send(
            Level::Handshake,
            message(
                messages::CERTIFICATE,
                &messages::certificate(&identity.chain),
            ),
        );
        let content = messages::signed_content(false, &common.transcript_hash());
        let signature = identity.key.sign(&content, &self.entropy.signing);
        common.send(
            Level::Handshake,
            message(
                messages::CERTIFICATE_VERIFY,
                &messages::certificate_verify(scheme, &signature),
            ),
        );
    }
}
