// Clients and servers of this library talking to each other in memory: every suite and
// key, ALPN, client certificates, the caller's decision, HelloRetryRequest, KeyUpdate,
// close_notify, QUIC's levels, refusals and damaged or cut input.

use crate::messages;
use crate::{
    Alert, ClientConfig, Entropy, Error, Event, Handshake, Identity, Level, Roots, ServerConfig,
    ServerName, Session, SigningKey, Suite, Verify,
};
use tls_x509::{Params, self_signed};

mod pieces;

/// A time inside the certificates' validity, in seconds since 1970.
const NOW: u64 = 1_800_000_000;

fn entropy(seed: u8) -> Entropy {
    let mut random = [0u8; 32];
    let mut share = [0u8; 32];
    let mut signing = [0u8; 32];
    for i in 0..32 {
        random[i] = seed ^ (i as u8);
        share[i] = seed.wrapping_mul(7) ^ (3 * i as u8);
        signing[i] = seed.wrapping_add(101) ^ (5 * i as u8);
    }
    Entropy {
        random,
        share,
        signing,
    }
}

fn p256_key(seed: u8) -> SigningKey {
    let mut scalar = [seed; 32];
    scalar[0] = 0x11;
    SigningKey::p256(&scalar).unwrap()
}

fn ed25519_key(seed: u8) -> SigningKey {
    SigningKey::Ed25519([seed; 32])
}

/// A self-signed certificate for `name`, valid from `from` to `to`.
fn identity_for(key: SigningKey, name: &str, from: u64, to: u64) -> Identity {
    let params = Params {
        serial: vec![1, 2, 3],
        not_before: from,
        not_after: to,
        common_name: name.to_string(),
        dns_names: vec![name.to_string()],
        extensions: Vec::new(),
    };
    let der = self_signed(&key, &params, &[9; 32]);
    Identity {
        chain: vec![der],
        key,
    }
}

fn identity(key: SigningKey) -> Identity {
    identity_for(key, "server.test", NOW - 1000, NOW + 1000)
}

fn roots_of(identity: &Identity) -> Roots {
    let mut roots = Roots::new();
    roots.add(&identity.chain[0]).unwrap();
    roots
}

fn server_config(identity: Identity) -> ServerConfig {
    ServerConfig {
        suites: Suite::ALL.to_vec(),
        alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        identity,
        client_auth: None,
        quic: None,
    }
}

fn name() -> ServerName {
    ServerName::parse("server.test").unwrap()
}

/// Moves bytes both ways until neither side has any to send. Stops at the first error.
fn run(client: &mut Session, server: &mut Session) -> Result<(), (bool, Error)> {
    for _ in 0..50 {
        let to_server = client.take_output();
        let to_client = server.take_output();
        if to_server.is_empty() && to_client.is_empty() {
            return Ok(());
        }
        if !to_server.is_empty() {
            server.receive(&to_server).map_err(|error| (false, error))?;
        }
        if !to_client.is_empty() {
            client.receive(&to_client).map_err(|error| (true, error))?;
        }
    }
    panic!("the sides keep talking");
}

fn connect(config: &ClientConfig, server: &ServerConfig) -> (Session, Session) {
    let mut client = Session::client(config, &name(), &entropy(1), NOW);
    let mut server = Session::server(server, &entropy(2), NOW);
    run(&mut client, &mut server).unwrap();
    assert!(client.is_ready());
    assert!(server.is_ready());
    (client, server)
}

fn talk(client: &mut Session, server: &mut Session) {
    client.write(b"GET / HTTP/1.1\r\n\r\n").unwrap();
    run(client, server).unwrap();
    assert_eq!(server.read(), b"GET / HTTP/1.1\r\n\r\n");
    let big = vec![0x5a; 40_000];
    server.write(&big).unwrap();
    run(client, server).unwrap();
    assert_eq!(client.read(), big);
}

#[test]
fn every_suite_and_key() {
    for suite in Suite::ALL {
        for key in [p256_key(3), ed25519_key(4)] {
            let identity = identity(key);
            let mut config = ClientConfig::web(roots_of(&identity));
            config.suites = vec![suite];
            let (mut client, mut server) = connect(&config, &server_config(identity));
            assert_eq!(client.handshake().suite(), Some(suite));
            assert_eq!(server.handshake().suite(), Some(suite));
            assert_eq!(client.handshake().alpn(), Some(&b"http/1.1"[..]));
            assert_eq!(server.handshake().server_name(), Some("server.test"));
            talk(&mut client, &mut server);

            client.close();
            run(&mut client, &mut server).unwrap();
            assert!(server.is_closed());
            assert!(client.write(b"more").is_err());
            server.close();
            run(&mut client, &mut server).unwrap();
            assert!(client.is_closed());
        }
    }
}

#[test]
fn data_written_early_waits() {
    let identity = identity(p256_key(5));
    let config = ClientConfig::web(roots_of(&identity));
    let mut client = Session::client(&config, &name(), &entropy(1), NOW);
    client.write(b"early").unwrap();
    let mut server = Session::server(&server_config(identity), &entropy(2), NOW);
    run(&mut client, &mut server).unwrap();
    assert_eq!(server.read(), b"early");
}

#[test]
fn key_updates() {
    let identity = identity(ed25519_key(6));
    let config = ClientConfig::web(roots_of(&identity));
    let (mut client, mut server) = connect(&config, &server_config(identity));
    for ask in [true, false, true] {
        client.update_keys(ask).unwrap();
        talk(&mut client, &mut server);
        server.update_keys(ask).unwrap();
        talk(&mut client, &mut server);
    }
}

fn refused(config: &ClientConfig, server: &ServerConfig, now: u64) -> (bool, Error) {
    let mut client = Session::client(config, &name(), &entropy(1), now);
    let mut server = Session::server(server, &entropy(2), now);
    let (at_client, error) = run(&mut client, &mut server).unwrap_err();
    // A client is done before the server checks its certificate, as in TLS 1.3.
    if at_client {
        assert!(!client.is_ready());
    }
    (at_client, error)
}

#[test]
fn wrong_name() {
    let identity = identity_for(p256_key(7), "other.test", NOW - 10, NOW + 10);
    let config = ClientConfig::web(roots_of(&identity));
    let (at_client, error) = refused(&config, &server_config(identity), NOW);
    assert!(at_client);
    assert_eq!(error, Error::Certificate(tls_x509::Error::WrongName));
}

#[test]
fn expired_and_not_yet_valid() {
    let identity = identity_for(p256_key(8), "server.test", NOW - 100, NOW - 10);
    let config = ClientConfig::web(roots_of(&identity));
    let (at_client, error) = refused(&config, &server_config(identity.clone()), NOW);
    assert!(at_client);
    assert_eq!(error, Error::Certificate(tls_x509::Error::Expired));
    let (_, error) = refused(&config, &server_config(identity), NOW - 200);
    assert_eq!(error, Error::Certificate(tls_x509::Error::NotYetValid));
}

#[test]
fn unknown_root() {
    let identity = identity(p256_key(9));
    let other = identity_for(p256_key(10), "elsewhere.test", NOW - 10, NOW + 10);
    let config = ClientConfig::web(roots_of(&other));
    let (at_client, error) = refused(&config, &server_config(identity.clone()), NOW);
    assert!(at_client);
    assert_eq!(error, Error::Certificate(tls_x509::Error::UnknownIssuer));
    // No roots at all
    let config = ClientConfig::web(Roots::new());
    let (_, error) = refused(&config, &server_config(identity.clone()), NOW);
    assert_eq!(error, Error::Certificate(tls_x509::Error::UnknownIssuer));
    // A root of the same name with another key
    let same_name = identity_for(p256_key(10), "server.test", NOW - 10, NOW + 10);
    let config = ClientConfig::web(roots_of(&same_name));
    let (_, error) = refused(&config, &server_config(identity), NOW);
    assert_eq!(error, Error::Certificate(tls_x509::Error::BadSignature));
}

#[test]
fn wrong_signature() {
    // The certificate holds one key and the server signs with another.
    let shown = identity(p256_key(11));
    let identity = Identity {
        chain: shown.chain.clone(),
        key: p256_key(12),
    };
    let config = ClientConfig::web(roots_of(&shown));
    let (at_client, error) = refused(&config, &server_config(identity), NOW);
    assert!(at_client);
    assert_eq!(error.alert(), Some(Alert::DECRYPT_ERROR));
}

#[test]
fn no_common_protocol() {
    let identity = identity(p256_key(13));
    let mut config = ClientConfig::web(roots_of(&identity));
    config.alpn = vec![b"spdy/1".to_vec()];
    let (at_client, error) = refused(&config, &server_config(identity), NOW);
    assert!(!at_client);
    assert_eq!(error.alert(), Some(Alert::NO_APPLICATION_PROTOCOL));
}

#[test]
fn no_common_suite() {
    let identity = identity(p256_key(14));
    let mut config = ClientConfig::web(roots_of(&identity));
    config.suites = vec![Suite::ChaCha20Poly1305];
    let mut server = server_config(identity);
    server.suites = vec![Suite::Aes128Gcm];
    let (at_client, error) = refused(&config, &server, NOW);
    assert!(!at_client);
    assert_eq!(error.alert(), Some(Alert::HANDSHAKE_FAILURE));
}

#[test]
fn client_certificates() {
    let server_identity = identity(p256_key(15));
    let client_identity = identity_for(ed25519_key(16), "client.test", NOW - 10, NOW + 10);
    let mut config = ClientConfig::web(roots_of(&server_identity));
    config.identity = Some(client_identity.clone());
    let mut server = server_config(server_identity);
    server.client_auth = Some(Verify::Web(roots_of(&client_identity)));
    let (mut client, mut server_side) = connect(&config, &server);
    assert_eq!(
        server_side.handshake().peer_certificates(),
        &client_identity.chain[..]
    );
    assert_eq!(
        server_side.handshake().peer_key(),
        Some(&client_identity.key.public_key())
    );
    talk(&mut client, &mut server_side);

    // Without a certificate, the server refuses.
    config.identity = None;
    let (at_client, error) = refused(&config, &server, NOW);
    assert!(!at_client);
    assert_eq!(error.alert(), Some(Alert::CERTIFICATE_REQUIRED));

    // With one from a root the server doesn't know
    config.identity = Some(identity_for(
        ed25519_key(17),
        "stranger.test",
        NOW - 10,
        NOW + 10,
    ));
    let (at_client, error) = refused(&config, &server, NOW);
    assert!(!at_client);
    assert_eq!(error, Error::Certificate(tls_x509::Error::UnknownIssuer));
}

#[test]
fn the_caller_decides() {
    let identity = identity_for(p256_key(18), "anything", NOW - 10, NOW + 10);
    let mut config = ClientConfig::web(Roots::new());
    config.verify = Verify::Caller;
    let server = server_config(identity.clone());
    for accept in [true, false] {
        let mut client = Session::client(&config, &name(), &entropy(1), NOW);
        let mut server_side = Session::server(&server, &entropy(2), NOW);
        run(&mut client, &mut server_side).unwrap();
        assert!(client.waits_for_decision());
        assert!(!client.is_ready());
        assert_eq!(client.handshake().peer_certificates(), &identity.chain[..]);
        assert_eq!(
            client.handshake().peer_key(),
            Some(&identity.key.public_key())
        );
        if accept {
            client.accept_peer().unwrap();
            run(&mut client, &mut server_side).unwrap();
            assert!(client.is_ready() && server_side.is_ready());
            talk(&mut client, &mut server_side);
        } else {
            client.refuse_peer(Alert::BAD_CERTIFICATE);
            let to_server = client.take_output();
            let error = server_side.receive(&to_server).unwrap_err();
            assert_eq!(error, Error::Peer(Alert::BAD_CERTIFICATE));
        }
    }
}

/// A ClientHello message without its key_share, as from a client that waits to be asked.
fn without_share(hello: &[u8]) -> Vec<u8> {
    // type, length (3), version (2), random (32), session id, suites, compression
    let mut at = 4 + 2 + 32;
    at += 1 + hello[at] as usize;
    at += 2 + ((hello[at] as usize) << 8 | hello[at + 1] as usize);
    at += 1 + hello[at] as usize;
    let mut extensions = Vec::new();
    let mut i = at + 2;
    while i < hello.len() {
        let kind = (hello[i] as u16) << 8 | hello[i + 1] as u16;
        let length = (hello[i + 2] as usize) << 8 | hello[i + 3] as usize;
        if kind != messages::KEY_SHARE {
            extensions.extend_from_slice(&hello[i..i + 4 + length]);
        }
        i += 4 + length;
    }
    let mut body = hello[4..at].to_vec();
    body.push((extensions.len() >> 8) as u8);
    body.push(extensions.len() as u8);
    body.extend_from_slice(&extensions);
    crate::wire::message(messages::CLIENT_HELLO, &body)
}

fn handshake_bytes(output: Vec<(Level, Vec<u8>)>) -> Vec<u8> {
    let mut all = Vec::new();
    for (level, bytes) in output {
        assert_eq!(level, Level::Initial);
        all.extend_from_slice(&bytes);
    }
    all
}

#[test]
fn server_asks_for_a_share() {
    let identity = identity(p256_key(19));
    let mut config = ClientConfig::web(roots_of(&identity));
    config.quic = Some(vec![1, 2, 3]);
    let mut server_config = server_config(identity);
    server_config.quic = Some(vec![4, 5]);
    let mut client = Handshake::client(&config, &name(), &entropy(1), NOW);
    let hello = handshake_bytes(client.take_output());

    let mut server = Handshake::server(&server_config, &entropy(2), NOW);
    server
        .receive(Level::Initial, &without_share(&hello))
        .unwrap();
    let retry = handshake_bytes(server.take_output());
    let parsed = messages::read_server_hello(&retry[4..]).unwrap();
    assert_eq!(parsed.random, messages::RETRY_RANDOM);
    assert_eq!(parsed.group, Some(messages::X25519));
    assert!(server.take_events().is_empty());

    // A second ClientHello still without a share is refused.
    let mut again = Handshake::server(&server_config, &entropy(2), NOW);
    again
        .receive(Level::Initial, &without_share(&hello))
        .unwrap();
    let error = again
        .receive(Level::Initial, &without_share(&hello))
        .unwrap_err();
    assert_eq!(error.alert(), Some(Alert::ILLEGAL_PARAMETER));

    // With a share, the server goes on to its flight.
    server.receive(Level::Initial, &hello).unwrap();
    let output = server.take_output();
    assert_eq!(output.first().map(|part| part.0), Some(Level::Initial));
    assert!(output.iter().any(|part| part.0 == Level::Handshake));
}

#[test]
fn client_answers_a_retry() {
    let identity = identity(p256_key(20));
    let config = ClientConfig::web(roots_of(&identity));
    let mut client = Handshake::client(&config, &name(), &entropy(1), NOW);
    let first = handshake_bytes(client.take_output());
    let session_id = messages::read_client_hello(&first[4..]).unwrap().session_id;

    // A HelloRetryRequest with a cookie and no group
    let mut body = Vec::new();
    body.extend_from_slice(&[3, 3]);
    body.extend_from_slice(&messages::RETRY_RANDOM);
    body.push(session_id.len() as u8);
    body.extend_from_slice(&session_id);
    body.extend_from_slice(&[0x13, 0x01, 0]);
    let extensions = [0, 43, 0, 2, 3, 4, 0, 44, 0, 5, 0, 3, 7, 8, 9];
    body.extend_from_slice(&[0, extensions.len() as u8]);
    body.extend_from_slice(&extensions);
    let retry = crate::wire::message(messages::SERVER_HELLO, &body);
    client.receive(Level::Initial, &retry).unwrap();
    let second = handshake_bytes(client.take_output());
    let parsed = messages::read_client_hello(&second[4..]).unwrap();
    assert_eq!(parsed.cookie, Some(vec![7, 8, 9]));
    assert!(parsed.share.is_some());

    // A second HelloRetryRequest is refused.
    let error = client.receive(Level::Initial, &retry).unwrap_err();
    assert_eq!(error.alert(), Some(Alert::UNEXPECTED_MESSAGE));
}

#[test]
fn quic_levels() {
    let identity = identity(ed25519_key(21));
    let mut config = ClientConfig::web(roots_of(&identity));
    config.alpn = vec![b"h3".to_vec()];
    config.quic = Some(vec![0x01, 0x02, 0x03]);
    let mut server_config = server_config(identity);
    server_config.alpn = vec![b"h3".to_vec()];
    server_config.quic = Some(vec![0x0f, 0x00]);
    let mut client = Handshake::client(&config, &name(), &entropy(1), NOW);
    let mut server = Handshake::server(&server_config, &entropy(2), NOW);
    let mut client_events = Vec::new();
    let mut server_events = Vec::new();
    for _ in 0..10 {
        let to_server = client.take_output();
        let to_client = server.take_output();
        if to_server.is_empty() && to_client.is_empty() {
            break;
        }
        for (level, bytes) in to_server {
            server.receive(level, &bytes).unwrap();
        }
        for (level, bytes) in to_client {
            client.receive(level, &bytes).unwrap();
        }
        client_events.extend(client.take_events());
        server_events.extend(server.take_events());
    }
    assert!(client.is_done() && server.is_done());
    assert_eq!(client.alpn(), Some(&b"h3"[..]));
    assert_eq!(client.peer_transport_parameters(), Some(&[0x0f, 0x00][..]));
    assert_eq!(server.peer_transport_parameters(), Some(&[1, 2, 3][..]));
    // Both sides have the same secrets at each level, and Done comes last.
    let secrets = |events: &[Event]| {
        let mut found = Vec::new();
        for event in events {
            if let Event::Secrets(secrets) = event {
                found.push(secrets.clone());
            }
        }
        found
    };
    let a = secrets(&client_events);
    let b = secrets(&server_events);
    assert_eq!(a.len(), 2);
    assert!(a == b);
    assert_eq!(a[0].level, Level::Handshake);
    assert_eq!(a[1].level, Level::Application);
    assert!(client_events.last() == Some(&Event::Done));
    assert!(server_events.last() == Some(&Event::Done));

    // QUIC needs ALPN and the transport parameters.
    let mut plain = config.clone();
    plain.quic = None;
    let mut client = Handshake::client(&plain, &name(), &entropy(1), NOW);
    let mut server = Handshake::server(&server_config, &entropy(2), NOW);
    let hello = handshake_bytes(client.take_output());
    let error = server.receive(Level::Initial, &hello).unwrap_err();
    assert_eq!(error.alert(), Some(Alert::MISSING_EXTENSION));
}

/// The server's first bytes to a client, and a fresh client that has sent its hello.
fn first_flight() -> (ClientConfig, Vec<u8>) {
    let identity = identity(p256_key(22));
    let config = ClientConfig::web(roots_of(&identity));
    let mut client = Session::client(&config, &name(), &entropy(1), NOW);
    let mut server = Session::server(&server_config(identity), &entropy(2), NOW);
    server.receive(&client.take_output()).unwrap();
    (config, server.take_output())
}

#[test]
fn damaged_server_flight() {
    let (config, flight) = first_flight();
    // The legacy version in the header of a plaintext record is ignored (RFC 8446, 5.1).
    // In a sealed record it is part of the additional data, so a change there fails.
    let mut ignored = Vec::new();
    let mut lengths = Vec::new();
    let mut at = 0;
    while at + 5 <= flight.len() {
        if flight[at] == 22 {
            ignored.push(at + 1);
            ignored.push(at + 2);
        }
        lengths.push(at + 3);
        lengths.push(at + 4);
        at += 5 + ((flight[at + 3] as usize) << 8 | flight[at + 4] as usize);
    }
    assert_eq!(at, flight.len());
    // Any other byte changed leads to an error, never to a handshake that is done.
    for i in 0..flight.len() {
        let mut damaged = flight.clone();
        damaged[i] ^= 0x41;
        let mut client = Session::client(&config, &name(), &entropy(1), NOW);
        client.take_output();
        let result = client.receive(&damaged);
        if ignored.contains(&i) {
            assert!(result.is_ok() && client.is_ready(), "byte {i}");
        } else {
            assert!(!client.is_ready(), "byte {i}");
            // A longer length may only make it wait for more.
            assert!(result.is_err() || lengths.contains(&i), "byte {i}");
        }
    }
}

#[test]
fn cut_server_flight() {
    let (config, flight) = first_flight();
    for end in 0..flight.len() {
        let mut client = Session::client(&config, &name(), &entropy(1), NOW);
        client.take_output();
        client.receive(&flight[..end]).unwrap();
        assert!(!client.is_ready());
        client.receive(&flight[end..]).unwrap();
        assert!(client.is_ready(), "split at {end}");
    }
    // Byte by byte
    let mut client = Session::client(&config, &name(), &entropy(1), NOW);
    client.take_output();
    for byte in &flight {
        client.receive(&[*byte]).unwrap();
    }
    assert!(client.is_ready());
}

#[test]
fn damaged_application_data() {
    let identity = identity(p256_key(23));
    let config = ClientConfig::web(roots_of(&identity));
    let (mut client, mut server) = connect(&config, &server_config(identity));
    server.write(b"hello").unwrap();
    let mut record = server.take_output();
    let last = record.len() - 1;
    record[last] ^= 1;
    let error = client.receive(&record).unwrap_err();
    assert_eq!(error.alert(), Some(Alert::BAD_RECORD_MAC));
    assert!(client.write(b"x").is_err());
    // The alert goes to the peer.
    let alert = client.take_output();
    assert!(!alert.is_empty());
}

#[test]
fn garbage_and_overlong_records() {
    let identity = identity(p256_key(24));
    let server_config = server_config(identity);
    let mut server = Session::server(&server_config, &entropy(2), NOW);
    let error = server.receive(b"GET / HTTP/1.1\r\n\r\n").unwrap_err();
    assert!(error.alert().is_some());
    // A plaintext record over 2^14 bytes
    let mut server = Session::server(&server_config, &entropy(2), NOW);
    let error = server.receive(&[22, 3, 1, 0x40, 0x01]).unwrap_err();
    assert_eq!(error.alert(), Some(Alert::RECORD_OVERFLOW));
}

/// A small generator of numbers, for random damage that is the same on each run.
struct Numbers(u64);

impl Numbers {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

#[test]
fn random_damage_to_every_message() {
    // The whole conversation, each side's bytes damaged in random places: it must end in
    // an error or be unchanged, and never panic.
    let identity = identity(ed25519_key(25));
    let mut config = ClientConfig::web(roots_of(&identity));
    config.identity = Some(identity_for(
        p256_key(26),
        "client.test",
        NOW - 10,
        NOW + 10,
    ));
    let mut server_config = server_config(identity);
    server_config.client_auth = Some(Verify::Caller);
    let mut numbers = Numbers(0x9e37_79b9_7f4a_7c15);
    for _ in 0..300 {
        let mut client = Session::client(&config, &name(), &entropy(1), NOW);
        let mut server = Session::server(&server_config, &entropy(2), NOW);
        let target = numbers.next() % 3;
        for round in 0..6 {
            let mut to_server = client.take_output();
            let mut to_client = server.take_output();
            if round as u64 == target {
                for bytes in [&mut to_server, &mut to_client] {
                    if !bytes.is_empty() {
                        let at = (numbers.next() as usize) % bytes.len();
                        match numbers.next() % 3 {
                            0 => bytes[at] ^= 1 << (numbers.next() % 8),
                            1 => bytes.truncate(at),
                            _ => bytes.insert(at, numbers.next() as u8),
                        }
                    }
                }
            }
            let _ = server.receive(&to_server);
            if server.waits_for_decision() {
                let _ = server.accept_peer();
            }
            let _ = client.receive(&to_client);
        }
        assert!(
            !(client.is_ready() && server.is_ready()) || {
                client.write(b"ping").unwrap();
                let bytes = client.take_output();
                server.receive(&bytes).is_ok() && server.read() == b"ping"
            }
        );
    }
}

/// One KeyUpdate answers all those that asked for one while this side was silent
/// (RFC 8446, 4.6.3), not one each.
#[test]
fn one_answer_to_many_key_updates() {
    let identity = identity(ed25519_key(28));
    let config = ClientConfig::web(roots_of(&identity));
    let (mut client, mut server) = connect(&config, &server_config(identity));
    for _ in 0..100 {
        server.update_keys(true).unwrap();
    }
    client.receive(&server.take_output()).unwrap();
    let answer = client.take_output();
    // A record of one KeyUpdate: the header, the message, its type and the tag.
    assert_eq!(answer.len(), 5 + 5 + 1 + 16);
    server.receive(&answer).unwrap();
    talk(&mut client, &mut server);
    // None after close_notify.
    server.update_keys(true).unwrap();
    let update = server.take_output();
    client.close();
    let close = client.take_output();
    client.receive(&update).unwrap();
    assert!(client.take_output().is_empty());
    server.receive(&close).unwrap();
    assert!(server.is_closed());
}
