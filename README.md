# tls-rattle

TLS 1.3 and the certificates of the web, written in [Rattle](https://github.com/anthropics/rattle):
a client and a server, and the handshake alone for QUIC. None of the crates opens a socket,
reads a clock or makes a random number.

It is new, nobody has audited it, and it is not ready for anything with something to lose.

[docs/INTERFACE.md](docs/INTERFACE.md) describes the interface. The code is tested, as
below, but Rattle hasn't checked it yet: nothing here is proved so far, except what the
vendored crates bring from their own projects.

| Crate | What it does |
|---|---|
| [`tls`](crates/tls) | The handshake by encryption level, the record layer, and QUIC's keys |
| [`tls_x509`](crates/tls_x509) | Certificates: DER, PEM, chains to roots, names, and certificates of one's own |
| [`tls_signatures`](crates/tls_signatures) | ECDSA on P-256 and P-384, Ed25519, RSA |
| [`tls_crypto`](crates/tls_crypto) | The suites' hashes, HKDF and AEADs, and QUIC's header masks |
| [`tls_x25519`](crates/tls_x25519) | X25519 |
| `tls_sha256`, `tls_sha512`, `tls_hmac`, `tls_hkdf` | SHA-2, HMAC and HKDF, from openssl-rattle |
| `tls_aes_core`, `tls_aes_sixteen`, `tls_aes_ctr`, `tls_ghash`, `tls_aes_gcm` | AES-GCM, from openssl-rattle |
| `tls_chacha`, `tls_poly1305`, `tls_chacha20_poly1305` | ChaCha20-Poly1305, from libp2p-rattle |

Vendored crates that are proved in their own projects keep their `.rt` files. Cargo builds
a stand-in of each, `plain.rs`, in plain Rust and with the same interface, so the
workspace builds and tests without Rattle.

## Tests

`cargo test --release --workspace` passes 130 tests, with 1 ignored that reads the system's
roots. Among them:

| Crate | What is checked |
|---|---|
| `tls` | The traces of RFC 8448 (sections 3, 5 and 6): messages, key schedule, Finished and records, byte for byte, and the P-256 CertificateVerify of section 6. The traces' RSA key has 1024 bits and is refused, as every key under 2048 bits is. Clients and servers of this library in memory: every suite with P-256 and Ed25519 keys, ALPN, client certificates, the caller's decision, HelloRetryRequest, KeyUpdate, close_notify and QUIC's levels. Refusals of a wrong name, an expired or future certificate, an unknown root, a wrong signature and no common protocol or suite. Every byte of the server's first flight changed, the flight cut at every point and fed byte by byte, and 300 conversations damaged at random. RFC 9001 and RFC 9369's packets. |
| `tls_signatures` | Wycheproof: 368 valid and 620 invalid ECDSA signatures on P-256 and P-384, 117 valid, 64 invalid and 29 "acceptable" Ed25519 ones, and 182 valid and 840 invalid RSA ones (PKCS#1 v1.5 at 2048 bits, PSS at 2048 and 4096). RFC 8032 and RFC 6979. |
| `tls_x509` | 57 certificates and keys made with OpenSSL: chains, names, constraints, uses and times. Every byte of four certificates changed, and 10,000 random changes. |
| `tls_crypto` and the vendored crates | RFCs 8448, 4231, 5869 and 8439, FIPS 197 and 180-4, and the GCM test cases |

Against other stacks, with `crates/tls/examples/interop.rs` (see
[tools/interop](tools/interop)), these ran on a Mac:

- 33 cases against OpenSSL 4.1.1's `s_server` and `s_client` and against curl 8.14.1
  (LibreSSL 3.3.6), all passed;
- 11 cases against rustls 0.23 with ring, client and server, with and without client
  certificates and with a wrong name, all passed. The rustls side is a small program that
  needs crates.io, so it isn't in this repository.
