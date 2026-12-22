# Third-party sources

The code and documents here are under the GNU General Public License, version 3 (see
[LICENSE](LICENSE)). This page lists what else went into them.

## Code from sibling projects

| Here | From | Changes |
|---|---|---|
| `crates/tls_x25519` | [libp2p-rattle](https://github.com/jiayaoqijia/libp2p-rattle), `crates/x25519`, at 9b53203, which has it from [pqc-rattle](https://github.com/jiayaoqijia/pqc-rattle) | Only its name. It follows the number layout of TweetNaCl, which is in the public domain. |
| `crates/tls_sha256`, `crates/tls_sha512` | [openssl-rattle](https://github.com/jiayaoqijia/openssl-rattle), `crypto/sha256` and `crypto/sha512`, at 43cc374 | Only the crates' names. `plain.rs`, for Cargo, is new. |
