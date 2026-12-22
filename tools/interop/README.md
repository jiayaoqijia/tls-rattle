# Interop with OpenSSL and curl

`crates/tls/examples/interop.rs` is a client and a server over TCP. These scripts run them
against `openssl s_server`, `openssl s_client` and `curl`, in a folder of their own:

```bash
cargo build --release --example interop
mkdir -p /tmp/interop && cd /tmp/interop
bash $REPO/tools/interop/pki.sh
INTEROP=$REPO/target/release/examples/interop bash $REPO/tools/interop/run.sh
```

It covers:

- our client to `s_server` with P-256, P-384, RSA and Ed25519 certificates, each suite;
- by IP address;
- a client certificate;
- a server that prefers P-256;
- refusals of a wrong name, an expired certificate, an unknown root and TLS 1.2;
- `s_client` and `curl` to our server with P-256 and Ed25519;
- client certificates required (given, missing, from an unknown root);
- a TLS 1.2 client;
- a KeyUpdate from `s_client`.

An RSA key can't serve here, since the library signs only with P-256 and Ed25519. Apple's
curl drops connections asked to use `--tlsv1.3`, so the script checks curl's own log
instead.
