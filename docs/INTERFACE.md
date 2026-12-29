# The interface

What the crates offer to their users, above all to a QUIC that takes the handshake
without TLS's records (RFC 9001). Nothing here opens a socket, reads a clock or makes a
random number: the caller gives bytes, the time (`now`, seconds since 1970) and entropy.

All of it is written and tested, and Rattle proves that none of it panics or runs forever
(see the README). Changes since the first version are listed at the end.

## The handshake, by level

```rust
use tls::{ClientConfig, Entropy, Event, Handshake, Level, ServerConfig, ServerName, Verify};

let mut hs = Handshake::client(&config, &ServerName::parse("node.example")?, &entropy, now);
// or Handshake::server(&server_config, &entropy, now)

for (level, bytes) in hs.take_output() { /* CRYPTO frames at `level` */ }
hs.receive(Level::Initial, &crypto_bytes)?;          // in stream order, any pieces
for event in hs.take_events() {
    match event {
        Event::Secrets(s) => { /* keys for s.level, both directions */ }
        Event::PeerCertificates => { /* Verify::Caller: look, then decide */ }
        Event::Done => {}
        Event::KeyUpdate { .. } => {}                 // never in QUIC's form
    }
}
```

| Item | What it is |
|---|---|
| `Level` | `Initial`, `Handshake`, `Application`. No 0-RTT. |
| `Handshake::receive(level, bytes) -> Result<(), Error>` | CRYPTO bytes of one level, in order. Parts of messages wait for the rest. Bytes at a level that isn't the expected one are an error (unexpected_message). After an error, it gives that error again. |
| `take_output() -> Vec<(Level, Vec<u8>)>` | Handshake bytes to send, in order, each with its level. |
| `take_events() -> Vec<Event>` | In order: `Secrets`, `PeerCertificates`, `Done`, `KeyUpdate`. |
| `Secrets { level, suite, client, server }` | Both traffic secrets of a level (RFC 8446, 7.1). Handshake keys come after the ServerHello. The server gets the application's secrets as soon as it has sent its Finished, the client once it has the server's Finished. |
| `accept_peer()`, `refuse_peer(alert)` | With `Verify::Caller`, after `Event::PeerCertificates`. By then the peer has proved, by its CertificateVerify, that it holds the key of its first certificate. The handshake waits until one of the two is called. |
| `waits_for_decision() -> bool` | Whether the handshake waits for `accept_peer` or `refuse_peer`. |
| `peer_certificates() -> &[Vec<u8>]` | DER, the peer's own first, as it sent them. |
| `peer_key() -> Option<&PublicKey>` | The key of the peer's first certificate, once it came. libp2p's check of its extension needs it. |
| `error() -> Option<&Error>` | The error that ended the handshake, if one did. |
| `alpn()`, `peer_transport_parameters()`, `suite()`, `server_name()`, `is_done()`, `is_client()` | |
| `Error` | `Local { alert, reason }`: we found a fault, and QUIC sends CRYPTO_ERROR `0x100 + alert.0`. `Certificate(tls_x509::Error)`: the peer's certificates were refused, and `error.alert()` gives the alert. `Peer(alert)`, `Closed`: only from `Session`. |

QUIC's form: set `quic: Some(transport_parameters)` in `ClientConfig` or `ServerConfig`. Then
the handshake

- sends them in the extension quic_transport_parameters (0x39), and refuses a peer
  without it (missing_extension),
- needs ALPN: a client sends `alpn`, and a server with none in common fails with
  no_application_protocol; a client refuses a server that chose none,
- sends no change_cipher_spec and an empty legacy_session_id, and refuses a non-empty one
  from a client (RFC 9001, 8.4),
- refuses KeyUpdate (QUIC has its own key update), and ignores NewSessionTicket.

## Configuration

```rust
pub struct ClientConfig { suites: Vec<Suite>, alpn: Vec<Vec<u8>>, verify: Verify,
                          identity: Option<Identity>, quic: Option<Vec<u8>> }
pub struct ServerConfig { suites: Vec<Suite>, alpn: Vec<Vec<u8>>, identity: Identity,
                          client_auth: Option<Verify>, quic: Option<Vec<u8>> }
pub enum Verify { Web(Roots), Caller }
pub struct Identity { chain: Vec<Vec<u8>>, key: SigningKey }
pub struct Entropy { random: [u8; 32], share: [u8; 32], signing: [u8; 32] }
```

- Empty `suites` means all three: TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384,
  TLS_CHACHA20_POLY1305_SHA256. The only group is X25519.
- `client_auth: Some(..)` sends a CertificateRequest, and a client that sends no
  certificate fails with certificate_required. libp2p's TLS wants
  `client_auth: Some(Verify::Caller)` and `verify: Verify::Caller` on the client.
- `Verify::Web(roots)` checks the chain to a root, the validity at `now`, basic
  constraints, key usage and extended key usage, and on a client the server's name.
  There is no setting that skips it.
- A HelloRetryRequest happens only when a client offers no X25519 share, or sends a
  cookie back. QUIC's Retry is QUIC's own.

## Keys of one's own and certificates

```rust
use tls_signatures::{SigningKey, PublicKey, Scheme};
use tls_x509::{self_signed, public_key_info, Params, Extension, Certificate, check_self_signed};

let key = SigningKey::Ed25519(seed);                 // or SigningKey::p256(&secret)?
let der = self_signed(&key, &Params { serial, not_before, not_after,
                          common_name, dns_names, extensions }, &entropy32);
let certificate = Certificate::parse(&der)?;         // fields: key, extensions, times..
certificate.key_info                                 // its SubjectPublicKeyInfo, as it came
public_key_info(&key.public_key())                   // the same, made from a key
certificate.extension(&oid_value)                    // Option<&Extension>
check_self_signed(&certificate, now)?;               // time and own signature
public_key.verify(Scheme::EcdsaP256Sha256, message, der_signature) -> bool
```

`Extension { oid, critical, value }` holds the OID as its DER value bytes, without tag and
length; libp2p's 1.3.6.1.4.1.53594.1.1 is `2b 06 01 04 01 83 a2 5a 01 01`. `value` is the
content of the extension's OCTET STRING. A critical extension that the verifier doesn't
know makes `verify_chain` fail, but `Certificate::parse` and `check_self_signed` keep it
for the caller.

## Packet protection for QUIC

```rust
use tls::{initial_secrets, next_secret, PacketKey, HeaderKey, Version};

let initial = initial_secrets(Version::V1, &client_dcid);  // Secrets at Level::Initial
let key = PacketKey::new(Version::V1, secrets.suite, &secrets.client)?;
key.seal(packet_number, &header, &mut payload);     // appends the tag of 16 bytes
key.open(packet_number, &header, &mut payload) -> bool
let hp = HeaderKey::new(Version::V1, secrets.suite, &secrets.client)?;
hp.mask(&sample) -> [u8; 5]
next_secret(Version::V1, suite, &secret)             // "quic ku"
```

The labels are "quic key", "quic iv", "quic hp" and "quic ku", or those of version 2
(RFC 9369). `tls_crypto` has the pieces under them: `Aead`, `HeaderMask`, `hkdf_extract`,
`hkdf_expand_label`, `hash`, `hmac`, `Transcript`.

## Over TCP

`Session::client(..)` and `Session::server(..)` wrap a `Handshake` in records:
`receive(bytes)`, `take_output()`, `write(data)`, `read()`, `is_ready()`, `is_closed()`
(close_notify came), `close()`, `update_keys(ask_peer)`, `error()`, `handshake()`, and with
`Verify::Caller` `waits_for_decision()`, `accept_peer()` and `refuse_peer(alert)`. On an
error, the alert is already in the output. A KeyUpdate has to be the last message of its
record (RFC 8446, 5.1), and more than 32 of them without data in between end the session.

## Changes since the first version (9432281)

- `Session::accept_peer()`, `Session::refuse_peer(alert)` and `Session::error()` are new;
  `Session::handshake_mut()` is gone, since a decision taken on the inner handshake would
  skip the records.
- `Handshake::error()` and `Handshake::peer_key()` are new.
- `Handshake::waits_for_decision()` and `Session::waits_for_decision()` are new.
- `tls_x509::public_key_info(&key)` is exported, and `Certificate` has a new field,
  `key_info`: its SubjectPublicKeyInfo with its header, as it came in the DER. libp2p
  signs that after "libp2p-tls-handshake:".
