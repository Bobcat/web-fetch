# Deployment requirements

The offline fixture supplies the gateway and the client identity. Each
installation must supply its own. Keep the socket disabled on any machine
that cannot meet these conditions.

## Worker and socket

Use systemd with cgroup v2, seccomp and network namespaces. Create a
dedicated unprivileged user and group named `web-fetch`. Only the
calling app belongs to the separate `web-fetch-client` group. Put its
numeric UID in a root-owned `/etc/web-fetch/client.env` as `CLIENT_UID=…`.
Never give the caller write access to the socket directory, units, worker
root, policy files or namespaces.

Install [web-fetch.conf](web-fetch.conf) in the system tmpfiles directory.
Verify `/run/web-fetch` is owned by root and group `web-fetch-client`
with mode 0750. The socket must have the same owner and group and mode
0660. Check these attributes and the server peer in the calling app.

Build a minimal, root-owned filesystem at `/opt/web-fetch/root`. Include
only the following runtime files and their parent directories.

| Path inside the worker | Contents |
| --- | --- |
| `/usr/bin/python3` | Python 3.12 with its standard library, loader and required shared libraries |
| `/app` | Both [worker modules](../web_fetch/) and the unpacked [pinned packages](../requirements.txt) |
| `/etc/ca.pem` | Trusted TLS roots for public sites |
| `/etc/nsswitch.conf` | A single line, `hosts: dns` |
| `/etc/resolv.conf` and `/etc/deny` | Empty mount targets for the generated read-only policy files |

Provide empty mount points for systemd. Exclude host configurations, keys,
home directories, general tools and package installers. The [service
template](web-fetch@.service) sets the filesystem root and network
namespace. It accepts only the inherited socket and can create only IPv4
sockets. Install the template and [socket unit](web-fetch.socket) together.
Verify the restrictions and the gateway in isolation before starting the
socket. Do not enable a TCP listener.

## Dedicated gateway

[network.sh](network.sh) creates fresh `fetch-router` and `fetch-client`
network namespaces once per boot. Only the worker gets the client
namespace. Keep the router free of other services and firewall managers.
It has no IPv6 route. If setup is interrupted, discard the incomplete
namespaces before retrying.

Supply an isolated interface named `outside` in the router with
`10.77.1.2/30`. Its only next hop is `10.77.1.1`, with a return route to
`10.77.0.2` via `10.77.1.2`. Never route worker packets through the host's
network namespace. The dedicated gateway must exclude the host, private
networks, hairpin routes and internal services after translation too.
No shared LAN or general VPN path is suitable.

## Address changes

A trusted gateway controller must supply `/run/web-fetch-uplink.json`.
Write a new root-owned file atomically, without group or other write
access. Obtain the inventory from the network and ingress configuration.
Looking up one external IP cannot discover all inbound aliases.

| Field | Required value |
| --- | --- |
| `boot` | Current host boot ID from `/proc/sys/kernel/random/boot_id` |
| `until` | Absolute expiry in host `CLOCK_BOOTTIME` seconds, at most 60 seconds ahead |
| `resolver` | One public IPv4 resolver without internal zones |
| `public` | Nonempty list of all own public IPv4 addresses, including inbound aliases |
| `internal` | Additional internal and VPN IPv4 networks in CIDR notation, possibly empty |

Run [policy.py](policy.py) with `open` only after verifying the inventory.
It includes host and router routes in the deny list and installs a timed
nftables rule. The router forwards only marked packets. If the table
disappears or the lease expires, packets lose their route. Refresh while
the inventory remains authoritative. Each refresh briefly closes the route.

Before a VPN, firewall, NAT or address change, stop accepting work,
run `policy.py close`, verify the route is closed, and drain old workers.
Do the same before suspend. Reopen only after verifying the new state.
If the gateway cannot coordinate these changes, keep the service off.

The project supplies the socket units and policy consumer. Provisioning
an isolated uplink and publishing a verified inventory are site-specific.
