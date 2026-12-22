# tls-rattle

TLS 1.3 and the certificates of the web, written in [Rattle](https://github.com/anthropics/rattle):
a client and a server, and the handshake alone for QUIC. None of the crates opens a socket,
reads a clock or makes a random number.

It is new, nobody has audited it, and it is not ready for anything with something to lose.

**This is the interface, with stubs.** [docs/INTERFACE.md](docs/INTERFACE.md) describes it.

| Crate | What it does |
|---|---|
| [`tls`](crates/tls) | The handshake by encryption level, the record layer, and QUIC's keys |
| [`tls_x509`](crates/tls_x509) | Certificates: DER, PEM, chains to roots, names, and certificates of one's own |
| [`tls_signatures`](crates/tls_signatures) | ECDSA on P-256 and P-384, Ed25519, RSA |
| [`tls_crypto`](crates/tls_crypto) | The suites' hashes, HKDF and AEADs, and QUIC's header masks |
| [`tls_x25519`](crates/tls_x25519) | X25519 |
