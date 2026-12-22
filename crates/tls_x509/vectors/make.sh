#!/bin/sh
# Makes the certificates and keys that the tests read, with OpenSSL's command line
# (3.4 or later, for -not_before and -not_after; these were made with 4.1). Keys and
# signatures are new each time, so the bytes differ from run to run, but what the tests
# check doesn't. The tests take "now" as 2026-06-01 00:00:00 UTC.
#
#   sh make.sh            writes the files next to this script
#   OPENSSL=/path/to/openssl sh make.sh

set -eu
OPENSSL=${OPENSSL:-openssl}
out=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "${work:?}"' EXIT
cd "$work"

FROM=20250101000000Z
UNTIL=20350101000000Z
# Roots last past 2050, so that their notAfter is a GeneralizedTime.
ROOT_UNTIL=20550101000000Z

cat > ext.cnf <<'CNF'
[root]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash

[inter]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid

[inter_open]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign

[inter_no_bc]
keyUsage = critical, keyCertSign, cRLSign

[inter_no_sign]
basicConstraints = critical, CA:TRUE
keyUsage = critical, cRLSign

[inter_client_only]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign
extendedKeyUsage = clientAuth

[inter_nc]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign
nameConstraints = critical, permitted;DNS:allowed.example, permitted;IP:192.0.2.0/255.255.255.0, excluded;DNS:bad.allowed.example

[inter_nc_dir]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign
nameConstraints = critical, permitted;dirName:nc_dir

[nc_dir]
O = Example

[server]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:server.example, DNS:www.server.example
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid

[client]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
subjectAltName = DNS:client.example

[both]
keyUsage = digitalSignature
subjectAltName = DNS:both.example

[wildcard]
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:*.wild.example

[ip]
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = IP:192.0.2.1, IP:2001:db8::1

[unknown_critical]
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:server.example
1.2.3.4 = critical, DER:05:00

[code_signing]
keyUsage = critical, digitalSignature
extendedKeyUsage = codeSigning
subjectAltName = DNS:server.example

[any_eku]
keyUsage = critical, digitalSignature
extendedKeyUsage = anyExtendedKeyUsage
subjectAltName = DNS:server.example

[ca_leaf]
basicConstraints = critical, CA:TRUE
keyUsage = critical, digitalSignature, keyCertSign
subjectAltName = DNS:server.example

[no_digital_signature]
keyUsage = critical, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:server.example

[cn_only]
extendedKeyUsage = serverAuth

[nc_ok]
extendedKeyUsage = serverAuth
subjectAltName = DNS:ok.allowed.example, IP:192.0.2.7

[nc_outside]
extendedKeyUsage = serverAuth
subjectAltName = DNS:other.example

[nc_excluded]
extendedKeyUsage = serverAuth
subjectAltName = DNS:bad.allowed.example

[nc_ip_outside]
extendedKeyUsage = serverAuth
subjectAltName = DNS:ok.allowed.example, IP:198.51.100.1

[self]
subjectAltName = DNS:self.example
CNF

serial=4096

# key NAME OPTIONS..
key() {
    name=$1
    shift
    "$OPENSSL" genpkey "$@" -out "$name.key" 2>/dev/null
}

# root NAME "SUBJECT": a self-signed root.
root() {
    "$OPENSSL" req -new -key "$1.key" -subj "/CN=$2" -out "$1.csr"
    serial=$((serial + 1))
    "$OPENSSL" x509 -req -in "$1.csr" -key "$1.key" -set_serial "$serial" \
        -not_before "$FROM" -not_after "$ROOT_UNTIL" \
        -extfile ext.cnf -extensions root -out "$1.pem" 2>/dev/null
}

# issue NAME "SUBJECT" ISSUER SECTION [OPTIONS..]: a certificate signed by ISSUER.
issue() {
    name=$1 subject=$2 issuer=$3 section=$4
    shift 4
    "$OPENSSL" req -new -key "$name.key" -subj "/CN=$subject" -out "$name.csr"
    serial=$((serial + 1))
    "$OPENSSL" x509 -req -in "$name.csr" -CA "$issuer.pem" -CAkey "$issuer.key" \
        -set_serial "$serial" -extfile ext.cnf -extensions "$section" "$@" \
        -out "$name.pem" 2>/dev/null
}

valid="-not_before $FROM -not_after $UNTIL"

key root -algorithm EC -pkeyopt ec_paramgen_curve:P-256
root root "Test Root P-256"
key root-rsa -algorithm RSA -pkeyopt rsa_keygen_bits:2048
root root-rsa "Test Root RSA"
key root-ed25519 -algorithm ED25519
root root-ed25519 "Test Root Ed25519"
key other-root -algorithm EC -pkeyopt ec_paramgen_curve:P-256
root other-root "Other Root"
# A root with the name of "Test Root P-256" and another key.
key fake-root -algorithm EC -pkeyopt ec_paramgen_curve:P-256
root fake-root "Test Root P-256"

key inter -algorithm EC -pkeyopt ec_paramgen_curve:P-384
issue inter "Test Intermediate P-384" root inter $valid -sha256

key leaf-p256 -algorithm EC -pkeyopt ec_paramgen_curve:P-256
key leaf-p384 -algorithm EC -pkeyopt ec_paramgen_curve:P-384
key leaf-ed25519 -algorithm ED25519
key leaf-rsa -algorithm RSA -pkeyopt rsa_keygen_bits:2048
issue leaf-p256 "server p256" inter server $valid -sha384
issue leaf-p384 "server p384" inter server $valid -sha384
issue leaf-ed25519 "server ed25519" root-ed25519 server $valid
issue leaf-rsa "server rsa" root-rsa server $valid -sha256
cp leaf-rsa.key leaf-rsa-sha384.key
issue leaf-rsa-sha384 "server rsa sha384" root-rsa server $valid -sha384
cp leaf-rsa.key leaf-rsa-sha512.key
issue leaf-rsa-sha512 "server rsa sha512" root-rsa server $valid -sha512
for bits in 256 384 512; do
    cp leaf-rsa.key leaf-pss-sha$bits.key
    issue leaf-pss-sha$bits "server pss sha$bits" root-rsa server $valid -sha$bits \
        -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest
done
# A key of the type RSASSA-PSS, which isn't read.
key leaf-pss-key -algorithm RSA-PSS -pkeyopt rsa_keygen_bits:2048
issue leaf-pss-key "pss key" root-rsa server $valid -sha256

# leaf NAME SECTION ISSUER [OPTIONS..]: a P-256 leaf.
leaf() {
    leaf_name=$1 leaf_section=$2 leaf_issuer=$3
    shift 3
    key "$leaf_name" -algorithm EC -pkeyopt ec_paramgen_curve:P-256
    issue "$leaf_name" "$leaf_name" "$leaf_issuer" "$leaf_section" "$@"
}

leaf client client inter $valid -sha384
leaf both both inter $valid -sha384
leaf wildcard wildcard inter $valid -sha384
leaf ip ip inter $valid -sha384
leaf expired server inter -not_before $FROM -not_after 20260101000000Z -sha384
leaf not-yet-valid server inter -not_before 20300101000000Z -not_after $UNTIL -sha384
leaf unknown-critical unknown_critical inter $valid -sha384
leaf code-signing code_signing inter $valid -sha384
leaf any-eku any_eku inter $valid -sha384
leaf ca-leaf ca_leaf inter $valid -sha384
leaf no-digital-signature no_digital_signature inter $valid -sha384
leaf cn-only cn_only inter $valid -sha384
leaf unknown-root server other-root $valid
leaf fake-signed server fake-root $valid

# Intermediates that may not sign, and the leaves under them.
key inter-no-bc -algorithm EC -pkeyopt ec_paramgen_curve:P-256
issue inter-no-bc "Intermediate without basicConstraints" root inter_no_bc $valid
leaf under-no-bc server inter-no-bc $valid
key inter-no-sign -algorithm EC -pkeyopt ec_paramgen_curve:P-256
issue inter-no-sign "Intermediate without keyCertSign" root inter_no_sign $valid
leaf under-no-sign server inter-no-sign $valid
key inter-client-only -algorithm EC -pkeyopt ec_paramgen_curve:P-256
issue inter-client-only "Intermediate for clients" root inter_client_only $valid
leaf under-client-only server inter-client-only $valid
key inter-expired -algorithm EC -pkeyopt ec_paramgen_curve:P-256
issue inter-expired "Intermediate expired" root inter_open -not_before $FROM \
    -not_after 20260101000000Z
leaf under-expired server inter-expired $valid

# pathlen 0: "inter" may not sign another CA.
key inter-deep -algorithm EC -pkeyopt ec_paramgen_curve:P-256
issue inter-deep "Intermediate under pathlen 0" inter inter_open $valid -sha384
leaf under-deep server inter-deep $valid

# Name constraints.
key inter-nc -algorithm EC -pkeyopt ec_paramgen_curve:P-256
issue inter-nc "Intermediate with name constraints" root inter_nc $valid
leaf nc-ok nc_ok inter-nc $valid
leaf nc-outside nc_outside inter-nc $valid
leaf nc-excluded nc_excluded inter-nc $valid
leaf nc-ip-outside nc_ip_outside inter-nc $valid
key inter-nc-dir -algorithm EC -pkeyopt ec_paramgen_curve:P-256
issue inter-nc-dir "Intermediate with dirName constraints" root inter_nc_dir $valid
leaf nc-dir nc_ok inter-nc-dir $valid

# Self-signed certificates that are no CA, as libp2p makes them.
key self-p256 -algorithm EC -pkeyopt ec_paramgen_curve:P-256
key self-ed25519 -algorithm ED25519
for kind in p256 ed25519; do
    "$OPENSSL" req -new -key self-$kind.key -subj "/CN=self $kind" -out self-$kind.csr
    serial=$((serial + 1))
    "$OPENSSL" x509 -req -in self-$kind.csr -key self-$kind.key -set_serial "$serial" \
        $valid -extfile ext.cnf -extensions self -out self-$kind.pem 2>/dev/null
done

# Keys in the forms that pem_private_key reads, and some that it doesn't.
"$OPENSSL" pkey -in leaf-p256.key -out key-p256-pkcs8.pem
"$OPENSSL" ec -in leaf-p256.key -out key-p256-sec1.pem 2>/dev/null
"$OPENSSL" ecparam -name prime256v1 -genkey -out key-p256-with-params.pem
"$OPENSSL" pkey -in leaf-ed25519.key -out key-ed25519-pkcs8.pem
"$OPENSSL" pkcs8 -topk8 -in leaf-p256.key -v2 aes-256-cbc -passout pass:test \
    -out key-p256-encrypted.pem
"$OPENSSL" ec -in leaf-p256.key -aes128 -passout pass:test \
    -out key-p256-sec1-encrypted.pem 2>/dev/null
"$OPENSSL" pkey -in leaf-rsa.key -out key-rsa-pkcs8.pem
"$OPENSSL" pkey -in leaf-p384.key -out key-p384-pkcs8.pem

for file in "$out"/*.pem; do
    [ -e "$file" ] && rm -f -- "$file"
done
for file in *.pem; do
    cp "$file" "$out/$file"
done
