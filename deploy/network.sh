#!/bin/bash
# Once per boot. A separate, trusted uplink must provide outside afterwards.
set -euo pipefail
ip netns add fetch-router
ip netns add fetch-client
for ns in fetch-client fetch-router; do
    ip netns exec "$ns" sh -ec 'echo 1 >/proc/sys/net/ipv6/conf/all/disable_ipv6
                               echo 1 >/proc/sys/net/ipv6/conf/default/disable_ipv6'
done
router() { ip -n fetch-router "$@"; }
router link add inside type veth peer name worker netns fetch-client
router addr add 10.77.0.1/30 dev inside
router link set inside up
ip -n fetch-client addr add 10.77.0.2/30 dev worker
ip -n fetch-client link set worker up
ip -n fetch-client route add default via 10.77.0.1

# Only marked packets get a route. Keep ARP working, but deny local delivery.
router rule add pref 50 iif inside fwmark 1 lookup 200
router rule add pref 50 iif outside fwmark 2 lookup 201
router route add 10.77.0.2/32 dev inside table 201
for protocol in 1 6 17; do
    router rule add pref 51 ipproto "$protocol" prohibit
done
router rule add pref 60 lookup local
router rule add pref 61 prohibit
router rule del pref 0
ip netns exec fetch-router sh -ec 'echo 1 >/proc/sys/net/ipv4/ip_forward'
