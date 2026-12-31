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
check ready
check client
test "$(grep -c '^DNS switch 1' /run/sites.log)" = 2
if grep -E '^DNS invalid |^DNS .* 28$|^GET (10\.|192\.|93\.184\.216\.33 )' /run/sites.log; then exit 1; fi
echo 'PASS one IPv4 lookup per switch request and no denied HTTP requests'
ip netns exec router nft list table ip test >/run/filter.nft
ip netns exec router nft delete table ip test
check disconnected
ip netns exec router nft -f /run/filter.nft
check ready
echo 'PASS router filter removed and restored'
ip netns exec router nft add element ip test own '{ 93.184.216.31 }'
check changed
echo 'PASS second destination still works after a simulated address change'
bash activation.sh
