# Formal verification in tls-rattle: scope, assumptions, risks

This page says what the proofs are about, what they take for granted, and where they could
mislead you. It follows the one of
[libp2p-rattle](https://github.com/jiayaoqijia/libp2p-rattle/blob/main/SOUNDNESS.md).

What you would like to know is: *this code speaks TLS 1.3, and nobody can fool it, read
what it protects or stop it.* What is proved is less: *no input makes it panic, run forever
or have undefined behavior.*

## What is proved

| Code | Claim | Where it is made |
|---|---|---|
| All 17 crates in `crates/` | No function panics, and each one ends, whatever its input | `#![total]` in `src/total.rt`, or in `src/lib.rt` for the vendored ciphers and hashes |
| `tls_sha256`, `tls_sha512`, `tls_hmac`, `tls_hkdf` | They compute what FIPS 180-4, FIPS 198-1 and RFC 5869 define, as written down in their `specs/` | `ensures` in `src/*.rt` |
| `tls_aes_core`, `tls_aes_sixteen`, `tls_aes_ctr`, `tls_ghash`, `tls_aes_gcm` | They compute what FIPS 197, NIST SP 800-38A and SP 800-38D define, as written down in their `specs/` | The same |
| `tls_chacha`, `tls_poly1305`, `tls_chacha20_poly1305` | They compute what RFC 8439 defines, as written down in their `specs/` | The same |

The claims of the vendored crates come from their own projects, which
[THIRD_PARTY.md](THIRD_PARTY.md) names; here they are checked again by the same build. The
four crates written here, `tls`, `tls_crypto`, `tls_signatures` and `tls_x509`, and
`tls_x25519`, claim no more than the first line: they have no `ensures` that says what they
compute.

There are no unproved modules, no axioms, no foreign code and no `unsafe`. You can check
that, and that no crate is left out. All of these print nothing:

```bash
grep -rnE "proved|axioms|cc_deps" --include=BUILD.bazel crates
grep -rnwE "unsafe|extern" --include='*.rt' --include='*.rs' crates | grep -v /plain.rs
grep -L '^#!\[total\]' crates/*/src/total.rt crates/*/src/lib.rt
grep -rnE "#\[(partial|unconfined)\]" --include='*.rt' --include='*.rs' crates
```

`tools/break_proofs.py` breaks the new code in many places and shows that the build refuses
it. [The README](README.md#proofs) has the result.

## What is not proved

| Property | What there is instead |
|---|---|
| The handshake is right: messages, key schedule, transcript, the checks of RFC 8446 | The traces of RFC 8448, byte for byte, conversations of this library with itself, and runs against OpenSSL, curl and rustls (see the README). Nothing in the proofs looks at what a message means. |
| Nobody can pose as a server or a client, or read a connection | Tests with wrong names, wrong roots, wrong signatures, expired certificates and changed bytes. The handshake as a whole has no proof. |
| Certificates are judged as RFC 5280 and RFC 9525 ask | 57 certificates made with OpenSSL, and changed bytes. Path building, names, constraints and times have no spec here. |
| ECDSA, Ed25519, RSA and X25519 compute the right thing | Wycheproof, RFC 8032, RFC 6979 and RFC 7748's vectors. Their arithmetic on limbs wraps where a product or a carry is meant to, so it can't panic. That the numbers stay in the ranges that the code assumes is argued in comments in `tls_x25519`, and nowhere proved. |
| `tls_crypto` uses the proved ciphers and hashes rightly | Its tests, with RFC 8448's and RFC 9001's values. Its functions have no `ensures` that ties them to the specs of the crates below. |
| Constant time: secrets don't leak through time or memory | Some sources take care that no branch or index depends on a secret: see the comments of `tls_x25519`, `tls_aes_core`, `tls_aes_sixteen`, `tls_poly1305` and the curves of `tls_signatures`. Nothing is proved or measured about timing, a compiler may add branches, and nothing is wiped from memory. RSA is only verified here, with a public key. |
| What a peer can make the code keep | Limits on messages, records and certificate chains in the code. Nothing proves a bound, and a program that runs out of memory stops. |
| How long a call takes | Each one ends. Nothing is proved about how soon. Tests compare the time of many small messages and records at once with that of a few at a time. |
| What Cargo builds | Nothing. Cargo compiles each vendored crate from its `src/plain.rs`, a stand-in in plain Rust that Rattle never sees, and the four new crates with `rustc` from `src/lib.rs`, which only Cargo reads. The tests in `tests.rs`, `rfc8448_tests.rs`, `rfc8448_vectors.rs`, `session_tests.rs`, `quic_tests.rs`, `src/session_tests/` and `src/tests/` are Cargo's only. Use Cargo for tests and Bazel for the rest. |

## What the caller has to do right

- **Randomness.** `Entropy` has to be new and unpredictable for each handshake, and so has
  the entropy for `self_signed` and for a signature. Nothing can check that. Who repeats it
  can give away the connection's keys, or a signing key.
- **Time.** `now` is trusted. A wrong clock makes expired certificates good, or good ones
  expired.
- **Roots.** A chain is only as good as the roots that it is checked against.
- **`Verify::Caller`.** The caller decides about the peer's certificates, and the proofs say
  nothing about that decision.
- **QUIC.** Packet numbers and nonces are the caller's. `PacketKey` must never seal two
  packets with the same number.
- **AVX2.** AES-GCM needs a processor with AVX2. Rattle compiles for x86-64-v3, and nothing
  checks that when it runs.

"Never panics" isn't "right". Where a sum or an index couldn't be shown to be fine, the code
gives an error, saturates, or goes on with a limit. That is meant for cases that can't come
up, and some are argued in comments, but nothing proves that they can't.

## What the proofs rest on

The proofs are about models of the language, of x86-64 and of Linux, and they are checked by
AnTT's kernel. A mistake in Rattle's front end, in those models, in the kernel or in the
build could make a proof worthless. The four new crates and `tls_x25519` are in Rattle's Rust
dialect, whose desugaring is trusted too. Rattle's
[threat model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md)
has the full lists. For a result that matters, build once more in a new folder:

```bash
bazel --output_base=/tmp/fresh build //...
```
