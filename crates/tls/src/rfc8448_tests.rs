// The traces of RFC 8448: messages are read as they are there, and the key schedule, the
// Finished values and the records come out byte for byte the same.

use crate::messages;
use crate::rfc8448_vectors::{s3, s5, s6};
use crate::schedule;
use crate::wire::message;
use tls_crypto::{Aead, Suite, hash};
use tls_x509::Certificate;

fn h(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i + 1 < bytes.len() {
        let pair = std::str::from_utf8(&bytes[i..i + 2]).unwrap();
        out.push(u8::from_str_radix(pair, 16).unwrap());
        i += 2;
    }
    out
}

fn array(text: &str) -> [u8; 32] {
    h(text).try_into().unwrap()
}

/// The body of a handshake message, after its header of four bytes.
fn body(text: &str) -> Vec<u8> {
    h(text)[4..].to_vec()
}

fn cat(parts: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
        out.extend_from_slice(&h(part));
    }
    out
}

const SUITE: Suite = Suite::Aes128Gcm;

#[test]
fn simple_hellos() {
    let client = messages::read_client_hello(&body(s3::CLIENT_HELLO)).unwrap();
    assert!(client.offers_tls13);
    assert!(client.suites.contains(&0x1301));
    assert_eq!(client.server_name.as_deref(), Some("server"));
    assert!(client.groups.contains(&messages::X25519));
    assert_eq!(client.share, Some(array(s3::CLIENT_PUBLIC)));
    assert!(client.alpn.is_none());

    let server = messages::read_server_hello(&body(s3::SERVER_HELLO)).unwrap();
    assert_eq!(server.suite, 0x1301);
    assert_eq!(server.version, Some(messages::TLS13));
    assert_eq!(server.share, Some((messages::X25519, h(s3::SERVER_PUBLIC))));
    assert!(server.random != messages::RETRY_RANDOM);
}

#[test]
fn simple_shared_secret() {
    let client = array(s3::CLIENT_PRIVATE);
    let server = array(s3::SERVER_PRIVATE);
    assert_eq!(tls_x25519::public_key(&client), array(s3::CLIENT_PUBLIC));
    assert_eq!(tls_x25519::public_key(&server), array(s3::SERVER_PUBLIC));
    let shared = tls_x25519::agree(&client, &array(s3::SERVER_PUBLIC)).unwrap();
    assert_eq!(shared.to_vec(), h(s3::SHARED));
    let other = tls_x25519::agree(&server, &array(s3::CLIENT_PUBLIC)).unwrap();
    assert_eq!(other, shared);
}

#[test]
fn simple_schedule() {
    let hellos = hash(SUITE, &cat(&[s3::CLIENT_HELLO, s3::SERVER_HELLO]));
    let secrets = schedule::handshake_secrets(SUITE, &h(s3::SHARED), &hellos);
    assert_eq!(secrets.secret, h(s3::HANDSHAKE_SECRET));
    assert_eq!(secrets.client, h(s3::C_HS));
    assert_eq!(secrets.server, h(s3::S_HS));

    let (key, iv) = schedule::record_key(SUITE, &secrets.server);
    assert_eq!(key, h(s3::S_HS_KEY));
    assert_eq!(iv.to_vec(), h(s3::S_HS_IV));
    let (key, iv) = schedule::record_key(SUITE, &secrets.client);
    assert_eq!(key, h(s3::C_HS_KEY));
    assert_eq!(iv.to_vec(), h(s3::C_HS_IV));

    let before_finished = hash(
        SUITE,
        &cat(&[
            s3::CLIENT_HELLO,
            s3::SERVER_HELLO,
            s3::ENCRYPTED_EXTENSIONS,
            s3::CERTIFICATE,
            s3::CERTIFICATE_VERIFY,
        ]),
    );
    let verify_data = schedule::finished(SUITE, &secrets.server, &before_finished);
    assert_eq!(
        message(messages::FINISHED, &verify_data),
        h(s3::SERVER_FINISHED)
    );

    let to_finished = hash(
        SUITE,
        &cat(&[
            s3::CLIENT_HELLO,
            s3::SERVER_HELLO,
            s3::ENCRYPTED_EXTENSIONS,
            s3::CERTIFICATE,
            s3::CERTIFICATE_VERIFY,
            s3::SERVER_FINISHED,
        ]),
    );
    let (client, server) = schedule::application_secrets(SUITE, &secrets.secret, &to_finished);
    assert_eq!(client, h(s3::C_AP));
    assert_eq!(server, h(s3::S_AP));
    let (key, iv) = schedule::record_key(SUITE, &server);
    assert_eq!(key, h(s3::S_AP_KEY));
    assert_eq!(iv.to_vec(), h(s3::S_AP_IV));
    let (key, iv) = schedule::record_key(SUITE, &client);
    assert_eq!(key, h(s3::C_AP_KEY));
    assert_eq!(iv.to_vec(), h(s3::C_AP_IV));

    let client_data = schedule::finished(SUITE, &secrets.client, &to_finished);
    assert_eq!(
        message(messages::FINISHED, &client_data),
        h(s3::CLIENT_FINISHED)
    );
}

/// Seals `payload` of content type `kind` as the record of sequence number `count`.
fn seal(key: &str, iv: &str, count: u64, kind: u8, payload: &[u8]) -> Vec<u8> {
    let aead = Aead::new(SUITE, &h(key)).unwrap();
    let mut nonce: [u8; 12] = h(iv).try_into().unwrap();
    let bytes = count.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= bytes[i];
    }
    let mut text = payload.to_vec();
    text.push(kind);
    let length = text.len() + 16;
    let header = [23, 3, 3, (length >> 8) as u8, length as u8];
    assert!(aead.seal(&nonce, &header, &mut text));
    let mut record = header.to_vec();
    record.extend_from_slice(&text);
    record
}

#[test]
fn simple_records() {
    let flight = cat(&[
        s3::ENCRYPTED_EXTENSIONS,
        s3::CERTIFICATE,
        s3::CERTIFICATE_VERIFY,
        s3::SERVER_FINISHED,
    ]);
    // A ClientHello goes in the clear, with 0x0301 as the record's version.
    let hello = h(s3::CLIENT_HELLO_RECORD);
    assert_eq!(hello[..3], [22, 3, 1]);
    assert_eq!(hello[5..], h(s3::CLIENT_HELLO)[..]);
    assert_eq!(flight, h(s3::SERVER_FLIGHT));
    assert_eq!(
        seal(s3::S_HS_KEY, s3::S_HS_IV, 0, 22, &flight),
        h(s3::SERVER_FLIGHT_RECORD)
    );
    assert_eq!(
        seal(s3::C_HS_KEY, s3::C_HS_IV, 0, 22, &h(s3::CLIENT_FINISHED)),
        h(s3::CLIENT_FINISHED_RECORD)
    );
    assert_eq!(
        seal(s3::S_AP_KEY, s3::S_AP_IV, 0, 22, &h(s3::NEW_SESSION_TICKET)),
        h(s3::TICKET_RECORD)
    );
    assert_eq!(
        seal(s3::C_AP_KEY, s3::C_AP_IV, 0, 23, &h(s3::CLIENT_DATA)),
        h(s3::CLIENT_DATA_RECORD)
    );
    assert_eq!(
        seal(s3::S_AP_KEY, s3::S_AP_IV, 1, 23, &h(s3::SERVER_DATA)),
        h(s3::SERVER_DATA_RECORD)
    );
    // close_notify, a warning: 1, 0
    assert_eq!(
        seal(s3::C_AP_KEY, s3::C_AP_IV, 1, 21, &[1, 0]),
        h(s3::CLIENT_ALERT_RECORD)
    );
    assert_eq!(
        seal(s3::S_AP_KEY, s3::S_AP_IV, 2, 21, &[1, 0]),
        h(s3::SERVER_ALERT_RECORD)
    );
}

#[test]
fn simple_encrypted_extensions() {
    // The server sends supported_groups, record_size_limit and an empty server_name. The
    // client of the trace offered record_size_limit (RFC 8449), which ours never does, so
    // ours refuses it as RFC 8446, 4.2, says.
    let found = messages::read_encrypted_extensions(&body(s3::ENCRYPTED_EXTENSIONS));
    assert_eq!(
        found.err().and_then(|error| error.alert()),
        Some(crate::Alert::UNSUPPORTED_EXTENSION)
    );
    // Without record_size_limit (type 0x1c, 2 bytes of data), the rest is taken.
    let whole = body(s3::ENCRYPTED_EXTENSIONS);
    let at = whole
        .windows(4)
        .position(|w| w == [0x00, 0x1c, 0x00, 0x02])
        .unwrap();
    let mut list = whole[2..at].to_vec();
    list.extend_from_slice(&whole[at + 6..]);
    let mut shorter = vec![(list.len() >> 8) as u8, list.len() as u8];
    shorter.extend_from_slice(&list);
    let found = messages::read_encrypted_extensions(&shorter).unwrap();
    assert!(found.alpn.is_none());
    assert!(found.transport.is_none());
}

#[test]
fn simple_certificate_verify() {
    let chain = messages::read_certificate(&body(s3::CERTIFICATE)).unwrap();
    assert_eq!(chain.len(), 1);
    let certificate = Certificate::parse(&chain[0]).unwrap();
    let (scheme, signature) =
        messages::read_certificate_verify(&body(s3::CERTIFICATE_VERIFY)).unwrap();
    assert_eq!(scheme, 0x0804);
    let scheme = tls_signatures::Scheme::from_code(scheme).unwrap();
    let transcript = hash(
        SUITE,
        &cat(&[
            s3::CLIENT_HELLO,
            s3::SERVER_HELLO,
            s3::ENCRYPTED_EXTENSIONS,
            s3::CERTIFICATE,
        ]),
    );
    let content = messages::signed_content(true, &transcript);
    // The trace's RSA key has 1024 bits, and keys under 2048 bits are refused, as webpki
    // and BoringSSL's defaults for the web do. RSA itself is tested in tls_signatures.
    match &certificate.key {
        tls_signatures::PublicKey::Rsa { modulus, .. } => assert_eq!(modulus.len(), 128),
        _ => panic!("the trace has an RSA key"),
    }
    assert!(!certificate.key.verify(scheme, &content, &signature));
}

#[test]
fn retry_transcript() {
    let retry = messages::read_server_hello(&body(s5::RETRY)).unwrap();
    assert_eq!(retry.random, messages::RETRY_RANDOM);
    // secp256r1, which this library doesn't have
    assert_eq!(retry.group, Some(0x0017));
    let first = messages::read_client_hello(&body(s5::CLIENT_HELLO_1)).unwrap();
    let second = messages::read_client_hello(&body(s5::CLIENT_HELLO_2)).unwrap();
    assert_eq!(first.suites, second.suites);

    // ClientHello1 stands in the transcript as message_hash, its hash (RFC 8446, 4.4.1).
    let mut transcript = message(messages::MESSAGE_HASH, &hash(SUITE, &h(s5::CLIENT_HELLO_1)));
    transcript.extend_from_slice(&cat(&[s5::RETRY, s5::CLIENT_HELLO_2, s5::SERVER_HELLO]));
    let secrets = schedule::handshake_secrets(SUITE, &h(s5::SHARED), &hash(SUITE, &transcript));
    assert_eq!(secrets.client, h(s5::C_HS));
    assert_eq!(secrets.server, h(s5::S_HS));
}

#[test]
fn client_authentication() {
    let hellos = hash(SUITE, &cat(&[s6::CLIENT_HELLO, s6::SERVER_HELLO]));
    let secrets = schedule::handshake_secrets(SUITE, &h(s6::SHARED), &hellos);
    assert_eq!(secrets.client, h(s6::C_HS));
    assert_eq!(secrets.server, h(s6::S_HS));

    let schemes = messages::read_certificate_request(&body(s6::CERTIFICATE_REQUEST)).unwrap();
    assert!(schemes.contains(&0x0804));

    let mut parts = vec![
        s6::CLIENT_HELLO,
        s6::SERVER_HELLO,
        s6::ENCRYPTED_EXTENSIONS,
        s6::CERTIFICATE_REQUEST,
        s6::SERVER_CERTIFICATE,
    ];
    let server_chain = messages::read_certificate(&body(s6::SERVER_CERTIFICATE)).unwrap();
    let server_key = Certificate::parse(&server_chain[0]).unwrap().key;
    let (scheme, signature) =
        messages::read_certificate_verify(&body(s6::SERVER_CERTIFICATE_VERIFY)).unwrap();
    let scheme = tls_signatures::Scheme::from_code(scheme).unwrap();
    let content = messages::signed_content(true, &hash(SUITE, &cat(&parts)));
    assert!(server_key.verify(scheme, &content, &signature));

    parts.push(s6::SERVER_CERTIFICATE_VERIFY);
    let verify_data = schedule::finished(SUITE, &secrets.server, &hash(SUITE, &cat(&parts)));
    assert_eq!(
        message(messages::FINISHED, &verify_data),
        h(s6::SERVER_FINISHED)
    );
    parts.push(s6::SERVER_FINISHED);

    parts.push(s6::CLIENT_CERTIFICATE);
    // The client's key is the 1024-bit RSA key of section 3, which is refused.
    let client_chain = messages::read_certificate(&body(s6::CLIENT_CERTIFICATE)).unwrap();
    let client_key = Certificate::parse(&client_chain[0]).unwrap().key;
    let (scheme, signature) =
        messages::read_certificate_verify(&body(s6::CLIENT_CERTIFICATE_VERIFY)).unwrap();
    assert_eq!(scheme, 0x0804);
    let scheme = tls_signatures::Scheme::from_code(scheme).unwrap();
    let content = messages::signed_content(false, &hash(SUITE, &cat(&parts)));
    assert!(!client_key.verify(scheme, &content, &signature));

    parts.push(s6::CLIENT_CERTIFICATE_VERIFY);
    let verify_data = schedule::finished(SUITE, &secrets.client, &hash(SUITE, &cat(&parts)));
    assert_eq!(
        message(messages::FINISHED, &verify_data),
        h(s6::CLIENT_FINISHED)
    );
}
