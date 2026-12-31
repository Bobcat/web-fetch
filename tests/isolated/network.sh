#!/bin/bash
# This lab uses only a disposable VM with no external interface.
set -euo pipefail
cd "$(dirname "$0")"
grep -qw web_fetch_isolated_lab=1 /proc/cmdline
test "$(ls /sys/class/net)" = lo
test "$(cat /proc/1/comm)" = systemd
test "$EUID" = 0
grep -qx QEMU /sys/class/dmi/id/sys_vendor

# Guest loopback hosts the fixtures. Only the test router connects to them.
ip netns add client
ip netns add router
client() { ip netns exec client "$@"; }
router() { ip netns exec router "$@"; }
client sh -c 'echo 1 >/proc/sys/net/ipv6/conf/all/disable_ipv6; echo 1 >/proc/sys/net/ipv6/conf/default/disable_ipv6'
router sh -c 'echo 1 >/proc/sys/net/ipv4/ip_forward'
ip link add fixtures type veth peer name outside netns router
ip -n router link add inside type veth peer name worker netns client
ip addr add 10.77.1.1/30 dev fixtures
ip link set fixtures up
ip -n router addr add 10.77.1.2/30 dev outside
ip -n router addr add 10.77.0.1/30 dev inside
ip -n router link set outside up
ip -n router link set inside up
ip -n client addr add 10.77.0.2/30 dev worker
ip -n client link set worker up
ip -n client route add default via 10.77.0.1
ip route add 10.77.0.0/30 via 10.77.1.2
# Public-looking numbers exist only on this VM's lo. There is no uplink.
for address in 93.184.216.{30..33} 192.0.2.9 10.55.0.1; do
    ip addr add "$address/32" dev lo
done
mkdir -p /etc/netns/client
printf 'nameserver 93.184.216.30\noptions no-aaaa timeout:5 attempts:1\n' > /etc/netns/client/resolv.conf
printf 'hosts: dns\n' > /etc/netns/client/nsswitch.conf

# The only forward route requires a mark from the independent router.
ip -n router route add default via 10.77.1.1 table 200
ip -n router rule add pref 50 iif inside fwmark 1 lookup 200
# Deny worker traffic before local delivery, even without the nftables table.
# Keep the kernel's ARP route lookups working on both virtual interfaces.
for protocol in 1 6 17; do
    ip -n router rule add pref 51 iif inside ipproto "$protocol" prohibit
done
ip -n router rule add pref 60 lookup local
ip -n router rule add pref 61 iif inside prohibit
ip -n router rule del pref 0
router nft -f - <<'RULES'
table ip test {
    set own { type ipv4_addr; elements = { 93.184.216.33 }; }
    chain inbound {
        type filter hook input priority 0; policy drop;
    }
    chain check {
        type filter hook prerouting priority 0; policy accept;
        iifname "inside" ip daddr 93.184.216.30 udp dport 53 meta mark set 1
        iifname "inside" ip daddr 93.184.216.30 tcp dport 53 meta mark set 1
        iifname "inside" ip daddr @own drop
        iifname "inside" ip daddr { 93.184.216.31, 93.184.216.32 } tcp dport { 80, 443 } meta mark set 1
    }
}
RULES
test -z "$(ip -n client -6 addr show)"
echo 'PASS isolated client and router, no IPv6, no external interface'
