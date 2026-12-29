// Messages and records in pieces of any size: what comes out, and how long it takes.

use super::*;
use crate::Secrets;
use crate::messages::{KEY_UPDATE, MOST_MESSAGE, NEW_SESSION_TICKET};
use crate::schedule;
use crate::wire::message;
use std::time::{Duration, Instant};
use tls_crypto::Aead;

const ALERT: u8 = 21;
const HANDSHAKE: u8 = 22;
const DATA: u8 = 23;

/// Seals records as a peer does, whatever they hold.
struct Sealer {
    suite: Suite,
    secret: Vec<u8>,
    aead: Aead,
    iv: [u8; 12],
    count: u64,
}

impl Sealer {
    fn new(suite: Suite, secret: &[u8]) -> Sealer {
        let (key, iv) = schedule::record_key(suite, secret);
        Sealer {
            suite,
            secret: secret.to_vec(),
            aead: Aead::new(suite, &key).unwrap(),
            iv,
            count: 0,
        }
    }

    /// A record of this type, with zeros after its content.
    fn padded(&mut self, kind: u8, content: &[u8], zeros: usize) -> Vec<u8> {
        let mut text = content.to_vec();
        text.push(kind);
        text.resize(text.len() + zeros, 0);
        let length = text.len() + 16;
        let mut record = vec![DATA, 3, 3, (length >> 8) as u8, length as u8];
        let mut nonce = self.iv;
        for (a, b) in nonce[4..].iter_mut().zip(self.count.to_be_bytes()) {
            *a ^= b;
        }
        self.count += 1;
        assert!(self.aead.seal(&nonce, &record, &mut text));
        record.extend_from_slice(&text);
        record
    }

    fn seal(&mut self, kind: u8, content: &[u8]) -> Vec<u8> {
        self.padded(kind, content, 0)
    }

    /// The record of a KeyUpdate, after which the next keys are used.
    fn update(&mut self, ask: bool) -> Vec<u8> {
        let record = self.seal(HANDSHAKE, &message(KEY_UPDATE, &[ask as u8]));
        *self = Sealer::new(
            self.suite,
            &schedule::next_traffic_secret(self.suite, &self.secret),
        );
        record
    }
}

/// A client's and a server's settings, with the suite that is quickest without Rattle.
fn settings() -> (ClientConfig, ServerConfig) {
    let identity = identity(ed25519_key(31));
    let mut config = ClientConfig::web(roots_of(&identity));
    config.suites = vec![Suite::ChaCha20Poly1305];
    (config, server_config(identity))
}

/// Two handshakes that are done, and the secrets of each level.
fn handshakes(
    config: &ClientConfig,
    server: &ServerConfig,
) -> (Handshake, Handshake, [Secrets; 2]) {
    let mut client = Handshake::client(config, &name(), &entropy(1), NOW);
    let mut server = Handshake::server(server, &entropy(2), NOW);
    let mut found = Vec::new();
    for _ in 0..3 {
        for (level, bytes) in client.take_output() {
            server.receive(level, &bytes).unwrap();
        }
        for (level, bytes) in server.take_output() {
            client.receive(level, &bytes).unwrap();
        }
        for event in client.take_events() {
            if let Event::Secrets(secrets) = event {
                found.push(secrets);
            }
        }
    }
    server.take_events();
    assert!(client.is_done() && server.is_done());
    match <[Secrets; 2]>::try_from(found) {
        Ok(found) => (client, server, found),
        Err(_) => panic!("not two levels"),
    }
}

/// A client's session that is ready, and what seals the server's records for it: the same
/// settings and entropy give the same keys.
fn ready_client() -> (Session, Sealer) {
    let (config, server) = settings();
    let (_, _, secrets) = handshakes(&config, &server);
    let (client, _) = connect(&config, &server);
    let sealer = Sealer::new(secrets[1].suite, &secrets[1].server);
    (client, sealer)
}

fn ticket(length: usize) -> Vec<u8> {
    message(NEW_SESSION_TICKET, &vec![7; length])
}

/// A length that is often tiny, and now and then large.
fn some_length(numbers: &mut Numbers) -> usize {
    let most = match numbers.next() % 8 {
        0 => 1,
        1..=4 => 8,
        5 | 6 => 400,
        _ => 20_000,
    };
    numbers.next() as usize % most
}

/// Messages of random sizes in random pieces, far more in all than may wait: after each
/// piece, just the events of the messages that are all there have come.
#[test]
fn random_messages_in_random_pieces() {
    let (config, server) = settings();
    let mut numbers = Numbers(0x1234_5678_9abc_def1);
    for round in 0..40 {
        let (mut client, _, _) = handshakes(&config, &server);
        // All messages in a row, where each KeyUpdate ends, and whether it asks for one.
        let mut stream = Vec::new();
        let mut updates = Vec::new();
        while stream.len() < 300_000 {
            if numbers.next() % 4 == 0 {
                let requested = numbers.next() % 2 == 0;
                stream.extend_from_slice(&message(KEY_UPDATE, &[requested as u8]));
                updates.push((stream.len(), requested));
            } else {
                stream.extend_from_slice(&ticket(some_length(&mut numbers)));
            }
        }
        // Last comes a message that is refused.
        let end = stream.len();
        stream.extend_from_slice(&message(99, &[0; 50]));

        let mut at = 0;
        let mut next = 0;
        while at < end {
            // Nothing may follow a KeyUpdate in its piece.
            let wall = updates.get(next).map_or(end + 53, |update| update.0);
            let piece = 1 + some_length(&mut numbers) * (1 + round % 4);
            let to = (at + piece).min(wall);
            client.receive(Level::Application, &stream[at..to]).unwrap();
            at = to;
            let mut expected = Vec::new();
            if to == wall && next < updates.len() {
                let requested = updates[next].1;
                expected.push(Event::KeyUpdate { requested });
                next += 1;
            }
            assert!(client.take_events() == expected, "at {at}");
        }
        assert_eq!(next, updates.len());
        // The refused one is refused with its last byte, and not before.
        client
            .receive(Level::Application, &stream[at..end + 53])
            .unwrap();
        let error = client.receive(Level::Application, &[0]).unwrap_err();
        assert_eq!(error.alert(), Some(Alert::UNEXPECTED_MESSAGE));
        assert_eq!(client.receive(Level::Application, &[0]), Err(error));
    }
}

/// Gives what one side sent to the other in random pieces, accepts its certificates, and
/// adds the events to those before.
fn pass(from: &mut Handshake, to: &mut Handshake, numbers: &mut Numbers, events: &mut Vec<Event>) {
    for (level, bytes) in from.take_output() {
        let mut at = 0;
        while at < bytes.len() {
            let end = (at + 1 + some_length(numbers) % 900).min(bytes.len());
            to.receive(level, &bytes[at..end]).unwrap();
            at = end;
        }
    }
    if to.waits_for_decision() {
        to.accept_peer().unwrap();
    }
    events.extend(to.take_events());
}

/// The messages of the handshake itself, in random pieces, always give the same events.
#[test]
fn a_handshake_in_random_pieces() {
    let (mut config, mut server_config) = settings();
    config.identity = Some(identity_for(p256_key(32), "client.test", NOW - 9, NOW + 9));
    server_config.client_auth = Some(Verify::Caller);
    let mut numbers = Numbers(77);
    let mut first: Option<(Vec<Event>, Vec<Event>)> = None;
    for _ in 0..60 {
        let mut client = Handshake::client(&config, &name(), &entropy(1), NOW);
        let mut server = Handshake::server(&server_config, &entropy(2), NOW);
        let (mut at_client, mut at_server) = (Vec::new(), Vec::new());
        for _ in 0..3 {
            pass(&mut client, &mut server, &mut numbers, &mut at_server);
            pass(&mut server, &mut client, &mut numbers, &mut at_client);
        }
        assert!(client.is_done() && server.is_done());
        assert_eq!((at_client.len(), at_server.len()), (3, 4));
        let events = (at_client, at_server);
        match &first {
            Some(first) => assert!(*first == events),
            None => first = Some(events),
        }
    }
}

/// Bytes after a message that changes the keys are refused, be they a message or a part of
/// one, in its piece or in one before.
#[test]
fn nothing_follows_a_key_change() {
    let (config, server_config) = settings();
    let start = || {
        let mut client = Handshake::client(&config, &name(), &entropy(1), NOW);
        let mut server = Handshake::server(&server_config, &entropy(2), NOW);
        for (level, bytes) in client.take_output() {
            server.receive(level, &bytes).unwrap();
        }
        let flight = server.take_output();
        assert_eq!(flight.len(), 2);
        (client, server, flight)
    };
    let more = |bytes: &[u8], more: &[u8]| [bytes, more].concat();
    for (after, fine) in [
        (&[][..], true),
        (&[4][..], false),
        (&[4, 0, 0][..], false),
        (&[4, 0, 0, 0][..], false),
        (&[4, 0, 0, 0, 4, 0, 0, 0][..], false),
        (&[24, 0, 0, 1, 0][..], false),
    ] {
        let check = |result: Result<(), Error>| match result {
            Ok(()) => assert!(fine, "{after:?}"),
            Err(error) => {
                assert!(!fine, "{after:?}");
                assert_eq!(error.alert(), Some(Alert::UNEXPECTED_MESSAGE));
            }
        };
        // ServerHello
        let (mut client, _, flight) = start();
        let hello = more(&flight[0].1, after);
        check(client.receive(Level::Initial, &hello));
        // ClientHello
        let mut other = Handshake::client(&config, &name(), &entropy(1), NOW);
        let hello = more(&other.take_output()[0].1, after);
        let mut server = Handshake::server(&server_config, &entropy(2), NOW);
        check(server.receive(Level::Initial, &hello));
        // The server's Finished, with all that comes before it, and in two pieces
        for cut in [0, 100] {
            let (mut client, _, flight) = start();
            client.receive(Level::Initial, &flight[0].1).unwrap();
            let rest = more(&flight[1].1, after);
            client.receive(Level::Handshake, &rest[..cut]).unwrap();
            check(client.receive(Level::Handshake, &rest[cut..]));
        }
        // The client's Finished
        let (mut client, mut server, flight) = start();
        for (level, bytes) in flight {
            client.receive(level, &bytes).unwrap();
        }
        let finished = more(&client.take_output()[0].1, after);
        check(server.receive(Level::Handshake, &finished));
        // A KeyUpdate, alone, in two pieces and after a ticket
        let update = message(KEY_UPDATE, &[1]);
        for (before, cut) in [(vec![], 0), (vec![], 3), (ticket(9), 0), (ticket(9), 15)] {
            let (mut client, _, _) = handshakes(&config, &server_config);
            let all = more(&more(&before, &update), after);
            client.receive(Level::Application, &all[..cut]).unwrap();
            check(client.receive(Level::Application, &all[cut..]));
        }
    }
}

/// While the caller decides, the rest waits, up to as much as before, and is looked at
/// afterwards.
#[test]
fn what_waits_for_the_caller() {
    let (mut config, server_config) = settings();
    config.verify = Verify::Caller;
    let start = || {
        let mut client = Handshake::client(&config, &name(), &entropy(1), NOW);
        let mut server = Handshake::server(&server_config, &entropy(2), NOW);
        for (level, bytes) in client.take_output() {
            server.receive(level, &bytes).unwrap();
        }
        for (level, bytes) in server.take_output() {
            client.receive(level, &bytes).unwrap();
        }
        assert!(client.waits_for_decision());
        client
    };
    // Finished, of 36 bytes, waits already.
    let room = MOST_MESSAGE + 4 - 36;
    let mut client = start();
    client.accept_peer().unwrap();
    assert!(client.is_done());
    let mut client = start();
    client.receive(Level::Handshake, &ticket(room - 4)).unwrap();
    let error = client.accept_peer().unwrap_err();
    assert_eq!(error.alert(), Some(Alert::UNEXPECTED_MESSAGE));
    let mut client = start();
    let error = client
        .receive(Level::Handshake, &ticket(room - 3))
        .unwrap_err();
    assert_eq!(error.alert(), Some(Alert::UNEXPECTED_MESSAGE));
}

/// The largest message may come, in any pieces and after others, and a larger one is
/// refused from its header.
#[test]
fn the_largest_message() {
    let (config, server) = settings();
    for (before, piece) in [(0, 1 << 20), (0, 1_000), (3, 50_000), (3, 1)] {
        let (mut client, _, _) = handshakes(&config, &server);
        for _ in 0..before {
            client.receive(Level::Application, &ticket(5)).unwrap();
        }
        for _ in 0..2 {
            for bytes in ticket(MOST_MESSAGE).chunks(piece) {
                client.receive(Level::Application, bytes).unwrap();
            }
        }
        let header = [NEW_SESSION_TICKET, 2, 0, 1];
        client.receive(Level::Application, &header[..3]).unwrap();
        let error = client
            .receive(Level::Application, &header[3..])
            .unwrap_err();
        assert_eq!(error.alert(), Some(Alert::UNEXPECTED_MESSAGE));
    }
    // What came in one piece is handled before the next, so that more than may wait can
    // come in all, but not at once.
    let (mut client, _, _) = handshakes(&config, &server);
    let two = [ticket(MOST_MESSAGE - 10), ticket(6)].concat();
    assert_eq!(two.len(), MOST_MESSAGE + 4);
    client.receive(Level::Application, &two).unwrap();
    client.receive(Level::Application, &two).unwrap();
    let error = client
        .receive(Level::Application, &[&two[..], &[4]].concat())
        .unwrap_err();
    assert_eq!(error.alert(), Some(Alert::UNEXPECTED_MESSAGE));
}

/// Records of random kinds and sizes in random pieces: after each piece, just the data of
/// the records that are all there can be read, and nothing after close_notify.
#[test]
fn random_records_in_random_pieces() {
    let mut numbers = Numbers(0xfeed_beef);
    for round in 0..20 {
        let (mut client, mut sealer) = ready_client();
        // All records in a row, and where the data of each ends in the stream.
        let mut stream = Vec::new();
        let mut data = Vec::new();
        let mut ends = Vec::new();
        while stream.len() < 200_000 {
            let record = match numbers.next() % 8 {
                0 => sealer.seal(DATA, &[]),
                1 => sealer.seal(HANDSHAKE, &ticket(some_length(&mut numbers) % 9_000)),
                2 => sealer.seal(ALERT, &[1, 90]),
                3 => sealer.update(numbers.next() % 2 == 0),
                kind => {
                    let length = some_length(&mut numbers).min(16_384);
                    let content = vec![numbers.next() as u8; length];
                    data.extend_from_slice(&content);
                    let zeros = if kind == 4 { 16_384 - length } else { 0 };
                    sealer.padded(DATA, &content, zeros)
                }
            };
            stream.extend_from_slice(&record);
            ends.push((stream.len(), data.len()));
        }
        stream.extend_from_slice(&sealer.seal(ALERT, &[1, 0]));
        let closed = stream.len();
        stream.extend_from_slice(&sealer.seal(DATA, b"after the end"));

        let mut at = 0;
        let mut read = 0;
        while at < stream.len() {
            let piece = 1 + some_length(&mut numbers) * (1 + round % 5);
            let to = (at + piece).min(stream.len());
            client.receive(&stream[at..to]).unwrap();
            at = to;
            let whole = ends.partition_point(|end| end.0 <= at);
            let until = if whole == 0 { 0 } else { ends[whole - 1].1 };
            assert_eq!(client.read(), &data[read..until], "at {at}");
            read = until;
            assert_eq!(client.is_closed(), at >= closed);
        }
        assert_eq!(read, data.len());
    }
}

/// So many KeyUpdates may come without data between them, and no more. Records without
/// data don't count as data.
#[test]
fn key_updates_without_data() {
    let too_many = Some(Alert::UNEXPECTED_MESSAGE);
    let (mut client, mut sealer) = ready_client();
    for i in 0..3 {
        for _ in 0..32 {
            client.receive(&sealer.update(true)).unwrap();
            // Each piece gets its answer.
            assert_eq!(client.take_output().len(), 5 + 5 + 1 + 16);
        }
        client.receive(&sealer.seal(DATA, &[i])).unwrap();
        assert_eq!(client.read(), [i]);
    }
    for _ in 0..32 {
        client.receive(&sealer.update(false)).unwrap();
        client.receive(&sealer.seal(DATA, &[])).unwrap();
        client.receive(&sealer.seal(HANDSHAKE, &ticket(3))).unwrap();
        client.receive(&sealer.seal(ALERT, &[1, 90])).unwrap();
    }
    assert!(client.take_output().is_empty());
    let error = client.receive(&sealer.update(true)).unwrap_err();
    assert_eq!(error.alert(), too_many);

    // All at once
    let (mut client, mut sealer) = ready_client();
    let mut all = Vec::new();
    for _ in 0..33 {
        all.extend_from_slice(&sealer.update(true));
    }
    assert_eq!(client.receive(&all).unwrap_err().alert(), too_many);

    // Two in one record: the second would come under the keys that the first ended.
    let (mut client, mut sealer) = ready_client();
    let two = message(KEY_UPDATE, &[0]).repeat(2);
    let error = client.receive(&sealer.seal(HANDSHAKE, &two)).unwrap_err();
    assert_eq!(error.alert(), too_many);
}

/// The least time of five runs, each from its own start.
fn least<T>(start: impl Fn() -> T, run: impl Fn(&mut T)) -> Duration {
    let mut least = Duration::MAX;
    for _ in 0..5 {
        let mut state = start();
        let now = Instant::now();
        run(&mut state);
        least = least.min(now.elapsed());
    }
    least
}

/// Many small messages take about as long at once as in small pieces, and a large one byte
/// by byte about as long as small ones.
#[test]
fn messages_take_time_for_their_bytes() {
    let (config, server) = settings();
    let connected = || handshakes(&config, &server).0;
    let tickets = |tickets: &[u8], piece: usize| {
        least(connected, |client| {
            for bytes in tickets.chunks(piece) {
                client.receive(Level::Application, bytes).unwrap();
            }
        })
    };
    let small = ticket(0).repeat(MOST_MESSAGE / 4);
    let (at_once, in_pieces) = (tickets(&small, MOST_MESSAGE), tickets(&small, 1_000));
    assert!(at_once < in_pieces * 8, "{at_once:?} {in_pieces:?}");

    let large = ticket(MOST_MESSAGE - 4);
    let small = ticket(100).repeat(MOST_MESSAGE / 104);
    let (one, many) = (tickets(&large, 1), tickets(&small, 1));
    assert!(one < many * 8, "{one:?} {many:?}");
}

/// The same for records, while a server waits for the client's Finished.
#[test]
fn records_take_time_for_their_bytes() {
    let (config, server) = settings();
    let halfway = || {
        let mut client = Session::client(&config, &name(), &entropy(1), NOW);
        let mut session = Session::server(&server, &entropy(2), NOW);
        session.receive(&client.take_output()).unwrap();
        session
    };
    let small = [20, 3, 3, 0, 1, 1].repeat(80_000);
    let records = |piece: usize| {
        least(halfway, |session| {
            for bytes in small.chunks(piece) {
                session.receive(bytes).unwrap();
            }
        })
    };
    let (at_once, in_pieces) = (records(small.len()), records(1_000));
    assert!(at_once < in_pieces * 8, "{at_once:?} {in_pieces:?}");

    // Records of 16 KB, all but its last byte, and of six bytes
    let mut large = vec![HANDSHAKE, 3, 3, 0x40, 0];
    large.resize(5 + 16_383, 0);
    let bytewise = |all: &[u8]| {
        least(halfway, |session| {
            for byte in all {
                session.receive(&[*byte]).unwrap();
            }
        })
    };
    let (one, many) = (bytewise(&large), bytewise(&small[..large.len()]));
    assert!(one < many * 2, "{one:?} {many:?}");
}
