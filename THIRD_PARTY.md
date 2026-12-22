# Third-party sources

The code and documents here are under the GNU General Public License, version 3 (see
[LICENSE](LICENSE)). This page lists what else went into them.

## Code from sibling projects

| Here | From | Changes |
|---|---|---|
| `crates/tls_x25519` | [libp2p-rattle](https://github.com/jiayaoqijia/libp2p-rattle), `crates/x25519`, at 9b53203, which has it from [pqc-rattle](https://github.com/jiayaoqijia/pqc-rattle) | Only its name. It follows the number layout of TweetNaCl, which is in the public domain. |
| `crates/tls_sha256`, `crates/tls_sha512` | [openssl-rattle](https://github.com/jiayaoqijia/openssl-rattle), `crypto/sha256` and `crypto/sha512`, at 43cc374 | Only the crates' names. `plain.rs`, for Cargo, is new. |
| `crates/tls_hmac`, `crates/tls_hkdf`, `crates/tls_aes_core`, `crates/tls_aes_sixteen`, `crates/tls_aes_ctr`, `crates/tls_ghash`, `crates/tls_aes_gcm` | openssl-rattle, `crypto/hmac_sha2`, `crypto/hkdf_sha2`, `crypto/aes_core`, `crypto/aes_sixteen`, `crypto/aes_ctr`, `crypto/ghash` and `crypto/aes_gcm`, at 43cc374 | Only the crates' names. `plain.rs` and `tests.rs`, for Cargo, are new. Parts follow OpenSSL, under the Apache License 2.0 ([licenses/openssl](licenses/openssl)); `aes_sixteen` and `ghash` use the ideas of Käsper and Schwabe and of Boyar and Peralta, as openssl-rattle says. |
| `crates/tls_chacha`, `crates/tls_poly1305`, `crates/tls_chacha20_poly1305` | libp2p-rattle, `crates/chacha`, `crates/poly1305` and `crates/chacha20_poly1305`, at 9b53203 | Only the crates' names. `plain.rs` and `tests.rs` of `tls_chacha` are new. `chacha` learns from RustCrypto's `chacha20` (MIT or Apache-2.0, [licenses/chacha20](licenses/chacha20)) and sidewinder (MIT, [licenses/sidewinder](licenses/sidewinder)); the interfaces of `chacha` and `poly1305` follow OpenSSL. |

Everything else (`tls`, `tls_crypto`, `tls_signatures`, `tls_x509`) is written anew. It
learns from RFCs 8446, 5280, 9525, 9001, 9369, 8017, 8032, 6979 and 5480, from SEC 1 and
FIPS 186-5, from the structure of rustls, rustls-webpki, BoringSSL and Go's crypto/x509,
from the complete addition formulas of Renes, Costello and Batina, the extended coordinates
of Hisil, Wong, Carter and Dawson, and the CIOS multiplication of Koç, Acar and Kaliski. No
code was taken from them. The field arithmetic of `tls_signatures` learns from
eth-cl-rattle's `crates/bls/src/fp.rs`.

## Test vectors

| Where | From | License |
|---|---|---|
| `crates/tls_signatures/vectors/ecdsa_*`, `ed25519.txt`, `rsa_*` | [Wycheproof](https://github.com/C2SP/wycheproof), `testvectors_v1`, converted to one line per test | Apache-2.0 |
| `crates/tls_signatures/vectors/rfc8032.txt`; tests of RFC 6979, A.2.5 | RFCs 8032 and 6979 | IETF Trust |
| `crates/tls/src/rfc8448_vectors.rs`; tests of `tls_crypto`, `tls_hmac`, `tls_hkdf`, `tls_chacha` and `tls/src/quic_tests.rs` | RFCs 8448, 4231, 5869, 8439, 9001 and 9369 | IETF Trust |
| Tests of `tls_aes_core`, `tls_sha256`, `tls_sha512` | FIPS 197 and FIPS 180-4 | Public domain |
| Tests of `tls_aes_gcm` | The test cases of McGrew and Viega's GCM specification, as OpenSSL's `evpciph_aes_common.txt` has them | Apache-2.0 |
| `crates/tls_x509/vectors` | Made here by `make.sh` with the OpenSSL command line; the keys are for tests only | GPL-3.0, like the rest |

