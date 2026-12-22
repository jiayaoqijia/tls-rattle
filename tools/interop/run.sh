# Interop of tls-rattle's example with OpenSSL and curl. Prints one line per case.
O=${OPENSSL:-openssl}
# cargo build --release --example interop
I=${INTEROP:?the path of the interop example}
P=${PORT:-45100}
pass=0; failn=0
ok() { echo "PASS $*"; pass=$((pass+1)); }
no() { echo "FAIL $*"; failn=$((failn+1)); }
s_server() { # port, args...
  local port=$1; shift
  $O s_server -accept $port -tls1_3 -www -quiet "$@" >/dev/null 2>&1 & echo $! > s.pid; sleep 0.4
}
stop() { kill $(cat s.pid) 2>/dev/null; wait $(cat s.pid) 2>/dev/null; }

# 1. our client to s_server: each key, each suite
for k in p256 p384 rsa ed; do
  for suite in TLS_AES_128_GCM_SHA256 TLS_AES_256_GCM_SHA384 TLS_CHACHA20_POLY1305_SHA256; do
    P=$((P+1)); s_server $P -cert $k.pem -key $k.key -cert_chain ca.pem -ciphersuites $suite
    out=$($I client 127.0.0.1 $P ca.pem localhost 2>err.txt)
    if echo "$out" | grep -q 'HTTP/1.0 200 ok'; then ok "client->s_server $k $suite: $(tail -1 err.txt | cut -c10-60)"; else no "client->s_server $k $suite: $(cat err.txt)"; fi
    stop
  done
done
# by IP address
P=$((P+1)); s_server $P -cert p256.pem -key p256.key
out=$($I client 127.0.0.1 $P ca.pem 127.0.0.1 2>err.txt); echo "$out" | grep -q '200 ok' && ok "client->s_server by IP" || no "client->s_server by IP: $(cat err.txt)"; stop
# client certificate required by s_server
P=$((P+1)); s_server $P -cert p256.pem -key p256.key -Verify 1 -CAfile ca.pem
out=$($I client 127.0.0.1 $P ca.pem localhost --cert client.pem --key client.key 2>err.txt); echo "$out" | grep -q '200 ok' && ok "client cert to s_server -Verify" || no "client cert to s_server: $(cat err.txt)"; stop
# HelloRetryRequest: s_server wants P-256 first... it must still pick x25519 after HRR
P=$((P+1)); s_server $P -cert p256.pem -key p256.key -groups P-256:X25519
out=$($I client 127.0.0.1 $P ca.pem localhost 2>err.txt); echo "$out" | grep -q '200 ok' && ok "s_server preferring P-256 (x25519 offered only)" || no "s_server preferring P-256: $(cat err.txt)"; stop
# refusals by our client
for case in "wrong:localhost:WrongName" "expired:localhost:Expired" "p256:elsewhere.test:WrongName"; do
  k=${case%%:*}; rest=${case#*:}; name=${rest%%:*}; want=${rest#*:}
  P=$((P+1)); s_server $P -cert $k.pem -key $k.key
  $I client 127.0.0.1 $P ca.pem $name >/dev/null 2>err.txt && no "refuse $k as $name: accepted" || { grep -q "$want" err.txt && ok "refuse $k as $name: $(cut -c10-80 err.txt)" || no "refuse $k as $name: $(cat err.txt)"; }
  stop
done
P=$((P+1)); s_server $P -cert p256.pem -key p256.key
$I client 127.0.0.1 $P other-ca.pem localhost >/dev/null 2>err.txt && no "unknown root accepted" || { grep -q 'UnknownIssuer\|BadSignature' err.txt && ok "refuse unknown root: $(cut -c10-80 err.txt)" || no "unknown root: $(cat err.txt)"; }; stop
# no TLS 1.3 at the server
P=$((P+1)); $O s_server -accept $P -tls1_2 -www -quiet -cert p256.pem -key p256.key >/dev/null 2>&1 & echo $! > s.pid; sleep 0.4
$I client 127.0.0.1 $P ca.pem localhost >/dev/null 2>err.txt && no "TLS 1.2 server accepted" || ok "refuse TLS 1.2 server: $(cut -c10-80 err.txt)"; stop

# 2. s_client and curl to our server
for k in p256 ed; do
  for suite in TLS_AES_128_GCM_SHA256 TLS_AES_256_GCM_SHA384 TLS_CHACHA20_POLY1305_SHA256; do
    P=$((P+1)); $I server $P $k-chain.pem $k.key 2>serr.txt & sp=$!; sleep 0.6
    out=$(printf 'GET / HTTP/1.1\r\nHost: localhost\r\n\r\n' | $O s_client -connect 127.0.0.1:$P -servername localhost -CAfile ca.pem -verify_return_error -tls1_3 -ciphersuites $suite -ign_eof 2>&1)
    wait $sp; echo "$out" | grep -q '^hello' && echo "$out" | grep -q 'Verify return code: 0' && ok "s_client->server $k $suite" || no "s_client->server $k $suite: $(echo "$out" | grep -i 'error\|alert' | head -2) $(cat serr.txt)"
  done
done
P=$((P+1)); $I server $P p256-chain.pem p256.key --count 2 2>serr.txt & sp=$!; sleep 0.6
out=$(curl -sv --cacert ca.pem https://localhost:$P/ 2>&1); echo "$out" | grep -q '^hello' && echo "$out" | grep -q 'using TLSv1.3' && ok "curl->server (localhost, TLSv1.3, verify ok)" || no "curl localhost: $out"
out=$(curl -s --cacert ca.pem --http1.1 https://127.0.0.1:$P/ 2>&1); [ "$out" = hello ] && ok "curl->server (127.0.0.1)" || no "curl 127.0.0.1: $out"
wait $sp
# client certificates required by our server
P=$((P+1)); $I server $P p256-chain.pem p256.key --client-ca ca.pem --count 3 2>serr.txt & sp=$!; sleep 0.6
out=$(curl -s --cacert ca.pem --cert client.pem --key client.key https://localhost:$P/ 2>&1); [ "$out" = hello ] && ok "curl with client cert" || no "curl with client cert: $out"
out=$(curl -s --cacert ca.pem https://localhost:$P/ 2>&1); [ "$out" != hello ] && ok "curl without client cert refused (curl exit/status: $(echo $out | cut -c1-40))" || no "curl without client cert accepted"
out=$(curl -s --cacert ca.pem --cert stranger.pem --key stranger.key https://localhost:$P/ 2>&1); [ "$out" != hello ] && ok "curl with unknown client cert refused" || no "unknown client cert accepted"
wait $sp; sed 's/^/  server: /' serr.txt
# TLS 1.2 client refused
P=$((P+1)); $I server $P p256-chain.pem p256.key 2>serr.txt & sp=$!; sleep 0.6
out=$(echo | $O s_client -connect 127.0.0.1:$P -tls1_2 2>&1); wait $sp; echo "$out" | grep -qi 'alert protocol version\|handshake failure\|alert' && ok "s_client TLS 1.2 refused: $(grep -o 'alert [a-z ]*' <<<"$out" | head -1)" || no "TLS 1.2: $(echo "$out" | tail -3)"
# KeyUpdate from s_client (k / K commands) during a session
P=$((P+1)); $I server $P p256-chain.pem p256.key 2>serr.txt & sp=$!; sleep 0.6
out=$( (printf 'K\n'; sleep 0.6; printf 'GET / HTTP/1.1\r\n\r\n'; sleep 0.5) | $O s_client -connect 127.0.0.1:$P -CAfile ca.pem -servername localhost -ign_eof 2>&1); wait $sp
echo "$out" | grep -q '^hello' && ok "KeyUpdate (update_requested) from s_client then data" || no "KeyUpdate: $(echo "$out" | grep -i 'key\|error' | head -3) $(cat serr.txt)"
echo "passed $pass failed $failn"
