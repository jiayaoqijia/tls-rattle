// TLS 1.3 (RFC 8446), client and server, with nothing but bytes in and out: no socket, no
// clock and no randomness of its own. The caller gives the bytes that came, the time and
// the entropy, and sends the bytes that it is given.
//
// `Handshake` is the handshake alone, by encryption level, as QUIC needs it (RFC 9001).
// `Session` puts it under TLS's record layer, for TCP. `quic` has QUIC's keys.

mod alert;
mod client;
mod config;
mod handshake;
mod messages;
mod peer;
mod quic;
mod record;
mod schedule;
mod server;
mod wire;

pub use alert::{Alert, Error};
pub use config::{ClientConfig, Entropy, Identity, ServerConfig, Verify};
pub use handshake::{Event, Handshake, Level, Secrets};
pub use quic::{HeaderKey, PacketKey, Version, initial_secrets, next_secret};
pub use record::Session;

pub use tls_crypto::Suite;
pub use tls_signatures::{PublicKey, Scheme, SigningKey};
pub use tls_x509::{Certificate, Roots, ServerName};

#[cfg(test)]
mod quic_tests;
#[cfg(test)]
mod rfc8448_tests;
#[cfg(test)]
mod rfc8448_vectors;
#[cfg(test)]
mod session_tests;
#[cfg(test)]
mod tests;
