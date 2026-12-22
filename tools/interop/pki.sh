# Makes the certificates of run.sh in the current folder, with the OpenSSL command line
# (3.0 or later).
set -e
O=${OPENSSL:-openssl}
$O req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem -days 30 -subj /CN=Test-CA \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null
leaf() { # name keyargs days extra-san
  $O req -new -newkey $2 -nodes -keyout $1.key -out $1.csr -subj /CN=$1 2>/dev/null
  printf "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=$5\nsubjectAltName=$4\n" > $1.ext
  $O x509 -req -in $1.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out $1.pem -days $3 -extfile $1.ext 2>/dev/null
}
leaf p256 "ec -pkeyopt ec_paramgen_curve:P-256" 10 "DNS:localhost,IP:127.0.0.1" serverAuth
leaf p384 "ec -pkeyopt ec_paramgen_curve:P-384" 10 "DNS:localhost,IP:127.0.0.1" serverAuth
leaf rsa "rsa:2048" 10 "DNS:localhost,IP:127.0.0.1" serverAuth
leaf ed "ed25519" 10 "DNS:localhost,IP:127.0.0.1" serverAuth
leaf wrong "ec -pkeyopt ec_paramgen_curve:P-256" 10 "DNS:elsewhere.test" serverAuth
leaf client "ec -pkeyopt ec_paramgen_curve:P-256" 10 "DNS:client.test" clientAuth
leaf clientonly "ec -pkeyopt ec_paramgen_curve:P-256" 10 "DNS:localhost" clientAuth
# expired: valid in the past
$O req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout expired.key -out expired.csr -subj /CN=expired 2>/dev/null
printf "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n" > expired.ext
$O x509 -req -in expired.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out expired.pem -not_before 20200101000000Z -not_after 20200201000000Z -extfile expired.ext 2>/dev/null
# another CA, unknown to the client
$O req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout other-ca.key -out other-ca.pem -days 30 -subj /CN=Other-CA \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign 2>/dev/null
$O req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout stranger.key -out stranger.csr -subj /CN=stranger 2>/dev/null
printf "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\nsubjectAltName=DNS:client.test\n" > stranger.ext
$O x509 -req -in stranger.csr -CA other-ca.pem -CAkey other-ca.key -CAcreateserial -out stranger.pem -days 10 -extfile stranger.ext 2>/dev/null
for k in p256 p384 rsa ed wrong expired; do cat $k.pem ca.pem > $k-chain.pem; done
