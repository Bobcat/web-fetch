# Offline service test

Use a disposable x86-64 QEMU guest with `-nic none`, no host shares and
no credentials. The test assigns synthetic DNS, HTTP and HTTPS addresses
to loopback and installs temporary units. Run it only inside the guest.

## Guest

- Boot systemd as PID 1 with cgroup v2, seccomp and loopback up. Add
  `web_fetch_isolated_lab=1` to the guest kernel command line.
- Provide Bash, BusyBox, coreutils, grep, iproute2, OpenSSL, util-linux,
  systemd-journald with its sockets, journalctl and Python 3.12. Include
  the OpenSSL configuration and shared libraries for native extensions.
- Stage this repository and unpack the [wheels](../../requirements.txt)
  under `/opt/packages`. The test copies runtime files from this guest
  into the worker root. It uses client UID/GID 1000 and worker UID/GID 1001.

As root inside the guest, run `bash tests/service/run.sh` from the
repository root. Check for exit status 0 and `PASS socket restart`.
Discard the guest after the run. The tested guest used Ubuntu 24.04,
Linux 6.8 and systemd 255.

## Coverage

The test uses the production units with numeric identities and minimal
boot dependencies. It checks peer credentials, framing, DNS, redirects,
TLS, byte limits, blocked destinations, journal privacy and resource
limits. It also checks cancellation during DNS and response reads,
a slow response, worker recovery and changes to the local AntiSSRF list.
