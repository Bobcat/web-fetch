#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
bash network.sh
export OPENSSL_CONF=/etc/ssl/openssl.cnf
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -days 1 -nodes \
  -subj '/CN=site.test' -addext 'subjectAltName=DNS:site.test,DNS:second.test,DNS:switch.test,DNS:dual.test' \
  -keyout /run/site.key -out /run/site.pem
python3 -u sites.py >/run/sites.log 2>&1 &
server=$!
trap 'kill "$server" 2>/dev/null || true' EXIT
for i in {1..100}; do test ! -f /run/sites-ready || break; sleep .05; done
test -f /run/sites-ready || { cat /run/sites.log; exit 1; }
check() {
    ip netns exec client setpriv --reuid=1001 --regid=1001 --clear-groups python3 -u check.py "$1"
}
# A real listener makes the router check meaningful even if the filter disappears.
ip netns exec router setpriv --reuid=1001 --regid=1001 --clear-groups python3 -c '
import socket
with socket.create_server(("0.0.0.0", 8080)) as server:
    while True:
        server.accept()[0].close()
' &
listener=$!
trap 'kill "$listener" "$server" 2>/dev/null || true' EXIT
prove_listener() {
    # The router drops even local input. Check LISTEN on 0.0.0.0:8080 directly.
    ip netns exec router grep -q ' 00000000:1F90 00000000:0000 0A ' /proc/net/tcp
}
for i in {1..50}; do prove_listener 2>/dev/null && break; sleep .05; done
prove_listener
check ready
check client
test "$(grep -c '^DNS switch 1' /run/sites.log)" = 2
if grep -E '^DNS invalid |^DNS .* 28$|^GET (10\.|192\.|93\.184\.216\.33 )' /run/sites.log; then exit 1; fi
grep -q '^TCP dual$' /run/sites.log
echo 'PASS DNS over TCP, one IPv4 lookup per switch request and no denied HTTP requests'
ip netns exec router nft list table ip test >/run/filter.nft
ip netns exec router nft delete table ip test
prove_listener
check disconnected
ip netns exec router nft -f /run/filter.nft
check ready
echo 'PASS both router addresses blocked with and without the filter'
ip netns exec router nft add element ip test own '{ 93.184.216.31 }'
prove_listener
check changed
echo 'PASS second destination still works after a simulated address change'
bash activation.sh
