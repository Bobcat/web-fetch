# Installation

Use Linux with systemd, cgroup v2 and seccomp. Install the
[socket](web-fetch.socket) and [worker template](web-fetch@.service)
as system units. Each connection starts one worker under a dedicated
unprivileged `web-fetch` account.

## Client

Add the calling app to the `web-fetch-client` group. Put its numeric UID
in root-owned `/etc/web-fetch/client.env` as `CLIENT_UID=…`. Install
[web-fetch.conf](web-fetch.conf) in `/etc/tmpfiles.d/` and apply it
before starting the socket. Verify that root owns the directory (0750)
and socket (0660) and that both use the client group.

## Worker

Populate `/opt/web-fetch/root` with root-owned runtime files. Keep the
worker and client accounts from writing to this tree or the system units.

| Path inside the worker | Contents |
| --- | --- |
| `/usr/bin/python3` | Python 3.12 with its standard library, loader and required shared libraries |
| `/app` | [Worker modules](../web_fetch/) and unpacked [pinned packages](../requirements.txt) |
| `/etc/ca.pem` | Trusted TLS roots for public sites |
| `/etc/nsswitch.conf` | `hosts: dns` |
| `/etc/resolv.conf` | A trusted IPv4 DNS resolver, `search .` and `options no-aaaa timeout:4 attempts:1` on glibc 2.36 or later |
| `/etc/deny` | Your public IPv4 addresses and any additional local or VPN ranges, one address or CIDR per line |

Microsoft AntiSSRF already blocks private and special-use ranges.
Include public addresses that route back to your own services. The
worker reads `/etc/deny` on every request. An empty or missing file
prevents downloads. A stale list can still allow a new public address.

Verify the files and permissions before starting `web-fetch.socket`.
Stop the socket and let workers exit before changing addresses. Update
the list before restarting. Leave the socket off if you cannot keep
the list current.
