# Offline service test

Use the [disposable QEMU recipe](../isolated/README.md#vm-recipe)
with no network adapter, no host shares and no credentials. The test
requires an empty guest with systemd as PID 1 and cgroup v2. It creates
namespaces, routes, a temporary CA, service units and a worker root in
the guest. Discard the VM after each run.

Stage the repository in the guest. The example uses Ubuntu 24.04 with
Python 3.12 and these additions to the component test image.

- Provide UID and GID 1000 for the client and 1001 for the worker.
- Put the unpacked [wheels](../../requirements.txt) under `/opt/packages`.
  Include the shared library dependencies of native extensions such as
  `libpthread.so.0` for the tested charset-normalizer wheel.
- Include BusyBox, journalctl, systemd-journald, its service and stream
  and dev-log socket units. Load `nft_ct` and its dependencies as well as
  the base network modules.
- Provide the OpenSSL configuration at `/etc/ssl/openssl.cnf`.
  The worker copies only runtime files from this purpose-built guest.
  Never use the fixture to build a root from a workstation.

Boot with `web_fetch_isolated_lab=1`. Run the following as root **inside
the guest only**, from the repository root.

```sh
bash tests/service/run.sh
```

Check exit status 0 and the final `PASS socket restart`. A busy socket
and refused leases produce expected diagnostics. Boot a fresh guest
and repeat to check startup with empty volatile storage. The separate
component test requires another fresh boot.

## What the checks prove

The test uses the real worker and deployment rules. It maps the two
service identities to fixture UIDs and disables the units' default boot
dependencies in the minimal guest. All DNS, HTTP and HTTPS traffic ends
in the guest's `sites` namespace. The fixture supplies a synthetic address
inventory. It simulates a VPN route by adding a destination in a separate
routing table.

The client checks the systemd peer, response framing, redirects, TLS,
DNS, text extraction and byte limits. Four open connections occupy the
worker slots. A fifth must close. A slow response sends bytes every
half second to exercise the total deadline. The client closes the
socket during DNS and response reads and polls for worker exit every
25 ms. The test checks the service journal and kernel messages for
fixture destinations and a query marker. The fixture web server has its
own temporary request log to verify what it received.

A separate process opens TCP sockets without using the HTTP client.
It checks both permitted sites and denied destinations, including a
listener on the router. Removing the filter, changing the inventory,
adding a route or letting the lease expire must change reachability as
expected. These checks cover the guest network only.
