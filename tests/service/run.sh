#!/bin/bash
# This test provisions the production units in an offline, disposable guest.
set -euo pipefail
grep -qw web_fetch_isolated_lab=1 /proc/cmdline
grep -qx QEMU /sys/class/dmi/id/sys_vendor
test "$(cat /proc/1/comm)" = systemd
test "$(ls /sys/class/net)" = lo
test "$EUID" = 0
cd "$(dirname "$0")/../.."
PYTHONPATH=/opt/packages python3 -c 'import charset_normalizer, requests, AntiSSRF'
mkdir -p /run/systemd/system /etc/web-fetch /run/web-fetch
chmod 0750 /run/web-fetch
chown 0:1000 /run/web-fetch
echo CLIENT_UID=1000 >/etc/web-fetch/client.env
# Minimal initramfs has no normal boot targets. Map the two users to test IDs.
for file in deploy/web-fetch{.socket,@.service}; do
    sed -e '/^\[Unit\]/a DefaultDependencies=no' -e 's/=web-fetch-client$/=1000/' \
        -e 's/=web-fetch$/=1001/' "$file" >"/run/systemd/system/$(basename "$file")"
done
systemctl daemon-reload
systemctl start systemd-journald.socket
systemctl start web-fetch.socket
test ! -S /run/web-fetch/request.sock
echo 'PASS no socket before network policy'

bash deploy/network.sh
ip netns add sites
ip -n sites link set lo up
ip -n sites link add fixtures type veth peer name outside netns fetch-router
ip -n fetch-router addr add 10.77.1.2/30 dev outside
ip -n fetch-router link set outside up
ip -n sites addr add 10.77.1.1/30 dev fixtures
ip -n sites link set fixtures up
ip -n sites route add 10.77.0.0/30 via 10.77.1.2
for address in 93.184.216.{30..33} 192.0.2.9 10.55.0.1; do
    ip -n sites addr add "$address/32" dev lo
done
OPENSSL_CONF=/etc/ssl/openssl.cnf openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -days 1 -nodes \
  -subj '/CN=site.test' -addext 'subjectAltName=DNS:site.test,DNS:second.test,DNS:switch.test,DNS:dual.test' \
  -keyout /run/site.key -out /run/site.pem
ip netns exec sites python3 -u tests/isolated/sites.py >/run/sites.log 2>&1 &
server=$!
trap 'kill "$server" 2>/dev/null || true' EXIT
for i in {1..100}; do test ! -f /run/sites-ready || break; sleep .05; done
test -f /run/sites-ready || { cat /run/sites.log; exit 1; }

root=/opt/web-fetch/root
mkdir -p "$root"/{app,etc,usr/bin,dev,proc,sys,run,tmp}
busybox cp -a /lib /lib64 "$root/"
busybox cp -a /usr/lib /usr/lib64 "$root/usr/"
busybox cp -a /usr/bin/python3* "$root/usr/bin/"
busybox cp -a /opt/packages/. web_fetch/*.py "$root/app/"
busybox cp /run/site.pem "$root/etc/ca.pem"
echo 'hosts: dns' >"$root/etc/nsswitch.conf"
touch "$root/etc/deny" "$root/etc/resolv.conf"
lease() {
    until=$(awk -v ttl="$1" '{print int($1)+ttl}' /proc/uptime)
    printf '{"boot":"%s","until":%s,"resolver":"93.184.216.30","public":["%s"],"internal":[]}\n' \
        "$(cat /proc/sys/kernel/random/boot_id)" "$until" "$2" >/run/web-fetch-uplink.json
    python3 deploy/policy.py open
}
client() { setpriv --reuid=1000 --regid=1000 --clear-groups python3 -u tests/service/check.py "$1"; }
lease 60 93.184.216.33
systemctl start web-fetch.socket
client smoke
client capacity
echo CLIENT_UID=65534 >/etc/web-fetch/client.env
client wrong_peer
echo CLIENT_UID=1000 >/etc/web-fetch/client.env
client responses
lease 60 93.184.216.33
client refusals
lease 60 93.184.216.33
client timing
lease 60 93.184.216.33
client urls
client invalid
test "$(grep -c '^DNS switch 1' /run/sites.log)" = 2
if grep -E '^DNS invalid |^DNS .* 28$|^GET (10\.|192\.|93\.184\.216\.33 )|/unused|#private' /run/sites.log; then exit 1; fi
grep -q '^TCP dual$' /run/sites.log
echo 'PASS resolver, TLS, no denied HTTP requests, fragments or HTML subresources'
journalctl -b --no-pager -o cat >/run/journal.log
grep -Eq '^[0-9a-f]{32} 2 GET ok ' /run/journal.log
grep -Eq '^[0-9a-f]{32} 1 GET transport ' /run/journal.log
grep -Eq '^[0-9a-f]{32} 1 GET cancelled ' /run/journal.log
grep -Eq '^[0-9a-f]{32} 1 GET deadline 0 10[0-9]{3}$' /run/journal.log
if { cat /run/journal.log; busybox dmesg; } | grep -Ei 'secret-canary|[.]test|93[.]184[.]216[.]'; then exit 1; fi
echo 'PASS redacted service journal and kernel log'

# Test a real listener on both router interfaces, even after the filter disappears.
ip netns exec fetch-router setpriv --reuid=1001 --regid=1001 --clear-groups python3 -c '
import socket
with socket.create_server(("0.0.0.0", 8080)) as server:
    while True:
        server.accept()[0].close()
' &
listener=$!
trap 'kill "$listener" "$server" 2>/dev/null || true' EXIT
raw() {
    ip netns exec fetch-router grep -q ' 00000000:1F90 00000000:0000 0A ' /proc/net/tcp
    ip netns exec fetch-client setpriv --reuid=1001 --regid=1001 --clear-groups python3 -u tests/service/check.py "$1"
}
lease 60 93.184.216.33
raw ready
ip netns exec fetch-router nft delete table ip fetch
raw closed
lease 60 93.184.216.31
raw changed
python3 deploy/policy.py close
ip route add 93.184.216.31/32 dev lo table 150
lease 60 93.184.216.33
raw changed
python3 deploy/policy.py close
ip route del 93.184.216.31/32 dev lo table 150
lease 60 93.184.216.33
raw ready
if lease -1 93.184.216.33; then exit 1; fi
raw closed
lease 60 93.184.216.33
rm /run/web-fetch-uplink.json
if python3 deploy/policy.py open; then exit 1; fi
raw closed
lease 7 93.184.216.33
raw ready
sleep 8
raw closed
echo 'PASS filter loss and reload, public IP change, VPN table change and lease expiry'
lease 60 93.184.216.33
systemctl restart web-fetch.socket
client smoke
echo 'PASS socket restart'
