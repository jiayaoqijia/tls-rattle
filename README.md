# tls-rattle

TLS 1.3 and the certificates of the web, written in [Rattle](https://github.com/anthropics/rattle):
a client and a server, and the handshake alone for QUIC. None of the crates opens a socket,
reads a clock or makes a random number.

It is new, nobody has audited it, and it is not ready for anything with something to lose.

[docs/INTERFACE.md](docs/INTERFACE.md) describes the interface. The code is tested, as
below, and Rattle accepts the proofs of all 17 crates: no function in them panics, and each
one ends, whatever its input. That is all that is proved of the four crates written here.
It says nothing of whether they compute the right thing, which only the tests check, and
nothing of time or of what Cargo builds. The vendored hashes and ciphers are also proved to
compute what their standards define. [SOUNDNESS.md](SOUNDNESS.md) has the details.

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

`cargo test --release --workspace` passes 142 tests, with 1 ignored that reads the system's
roots. Among them:

| Crate | What is checked |
|---|---|
| `tls` | The traces of RFC 8448 (sections 3, 5 and 6): messages, key schedule, Finished and records, byte for byte, and the P-256 CertificateVerify of section 6. The traces' RSA key has 1024 bits and is refused, as every key under 2048 bits is. Clients and servers of this library in memory: every suite with P-256 and Ed25519 keys, ALPN, client certificates, the caller's decision, HelloRetryRequest, KeyUpdate, close_notify and QUIC's levels. Refusals of a wrong name, an expired or future certificate, an unknown root, a wrong signature and no common protocol or suite. Every byte of the server's first flight changed, the flight cut at every point and fed byte by byte, and 300 conversations damaged at random. Messages and records of random sizes in random pieces, and the time that many small ones take. RFC 9001 and RFC 9369's packets. |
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

## Proofs

```sh
bazel build //...    # x86-64 Linux, with Rattle in ../rattle
```

checks every proof and exits with 0 only if all hold. With Rattle at 3237c1496, it did, for
all 17 crates and their builds with tests. That is the verdict of `#![total]` for each: in
`tls`, `tls_crypto`, `tls_signatures`, `tls_x509` and `tls_x25519` it is the only claim, and
the other 12 vendored crates add the `ensures` that their own projects proved. No goal is left
open, and nothing is unproved or assumed. The proofs of the new code are the measures and
bounds of its loops in each crate's `proofs/Invariants.antt`; the default tactic does the
rest.

The build took 410.6 s from an empty cache, Rattle's library included, on a machine of 32
virtual CPUs that others were using too, and 19 to 26 s after a change to one crate.

`tools/break_proofs.py FOLDER` breaks the new crates in 20 places, one at a time: slices and
indices past the end, DER, record and message parsers without their length checks, sums
that overflow, differences that underflow, a division by zero and loops that don't end. The
build refused each of the 20 with open goals. It accepted the 2 changes that look alike but
are safe. That took 1,453 s, on the same code as this page and on a machine that others
kept busy.

