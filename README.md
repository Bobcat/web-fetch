# web-fetch

Can an app fetch a public web page without giving a URL access to the
host or its private network? This repository tests two independent
controls. An HTTP client checks each destination. A separate router
restricts where the client can connect, even when it opens a socket
directly.

**Status** · Offline experiments only. The repository has no running
service, public endpoint or installation for a connected machine.

[Isolation](#isolation) · [Results](#results) · [Repeat the tests](#repeat-the-tests) · [Limits](#limits)

## Isolation

A URL may resolve to a private address, change its answer or redirect
to another host. The fixtures simulate all three inside one disposable
virtual machine. All addresses, including the public-looking ones, end
inside the guest. The VM has no network adapter.

```text
QEMU guest
  client namespace          router namespace          fixture servers
  unprivileged process ───► nftables + route rule ───► DNS, HTTP, HTTPS
         │                         │
         └─ raw TCP test           └─ no matching rule, no route
```

For example, `GET https://site.test/go` returns a redirect to
`https://second.test/end`. The client starts a fresh request, checks
the new destination and verifies its TLS certificate. A redirect to
`private.test` must stop before an HTTP request reaches that server.

## Results

The following checks passed in an offline Linux guest on 31 December 2026.
The first four rows apply the [OWASP guidance for external destinations](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html#case-2-application-can-send-requests-to-any-external-ip-address-or-domain-name)
to the test network. The last two cover resource use and cancellation.

| Control | What the tests observed |
| --- | --- |
| Limit requests | The fixture's URL rules rejected an unsupported scheme, explicit port, userinfo and an IP literal. Only names ending in `.test` are accepted |
| Check each address | Private, mixed and simulated own addresses failed. A DNS change stopped the second request. The dual-stack fixture worked over IPv4. A truncated DNS response triggered a retry over TCP. A wrong-name certificate failed |
| Check redirects | A second site worked without a cookie. A private target, an HTTPS downgrade and a loop failed |
| Restrict routes independently | Removing the filter cut off both sites. Both router addresses stayed unreachable even with a listener. Marking one site as our own blocked only that site |
| Bound responses | The client read an HTML snippet and two binary signatures. It rejected non-identity encoding and bodies over 1 KiB. A silent server hit the one-second read timeout |
| Limit workers | An unrelated user and a second connection while busy were refused. Closing the socket freed the worker during both DNS and an HTTP read |

[The HTTP test](tests/isolated/check.py) uses Microsoft AntiSSRF with
Requests. It uses the mounted adapter directly because Requests 2.34.2
can consume a redirect body while preparing the next request, even with
`allow_redirects=False`. The adapter streams each response. The test
closes redirects without reading their bodies.

[The socket test](tests/isolated/activation.py) runs separately.
With systemd `Accept=yes` the client saw PID 1 and UID 0. The worker saw
the client's UID. It ran with no effective capabilities, no new privileges,
64 MiB of memory and a limit of eight tasks. A new process handled the
next connection after each cancellation. The worker could use its
inherited socket but could not create another Unix socket. In these
fully emulated runs, we observed exit within about 55 ms of disconnect.
The test polls every 25 ms. This is no guarantee of production latency.

## Repeat the tests

Use a **disposable offline QEMU guest**. The scripts change network
namespaces, routing and temporary systemd units inside it. Discard the
guest after each run.

1. Prepare an x86-64 Linux guest with systemd as PID 1, cgroup v2,
   Bash, iproute2, nftables, OpenSSL, util-linux and Python 3.12. Provide
   UIDs and GIDs 1000, 1001 and 65534. Stage [the test directory](tests/isolated)
   and the wheels in [requirements.txt](tests/isolated/requirements.txt)
   in advance. Make the packages importable by the unprivileged client.
   The recorded run used QEMU 8.2, kernel 6.8 and systemd 255.
2. Boot with `-nic none` and the guest kernel argument
   `web_fetch_isolated_lab=1`. Use no host shares, data or credentials.
   Only loopback should exist and be up. The guest needs veth, network
   namespaces, policy routing, nftables and memory and task controllers.
3. As root **inside that guest**, run `bash tests/isolated/run.sh`.
   Check for exit code 0 and `PASS new worker after both disconnects`.
   The log should include two expected refusals while the slot is busy.

### VM recipe

The run used an Ubuntu 24.04 x86-64 kernel and an in-memory root
filesystem. Prepare the guest image separately. No image is distributed.

- Host packages for the build and boot include `qemu-system-x86`,
  `seabios`, `cpio`, `kmod` and `zstd`.
- Guest packages include `bash`, `busybox`, `coreutils`, `grep`,
  `iproute2`, `nftables`, `openssl`, `python3.12`, `systemd` and
  `util-linux`, with their libraries. Include `nf_tables`, `nfnetlink`,
  `nft_reject_inet` and `veth` with their kernel dependencies.
- The guest's `/init` mounts proc, sysfs, devtmpfs, devpts and tmpfs
  for `/run` and `/dev/shm`, brings up loopback, loads the modules and
  executes systemd. A one-shot unit runs the test with its wheel directory
  on `PYTHONPATH`, writes to the serial console and powers off the guest.
  Build the initramfs from this prepared tree in `newc` format.

Run QEMU as an unprivileged user. The example uses the packaged QEMU
firmware paths and names the prepared kernel and initramfs explicitly.

```sh
qemu-system-x86_64 -no-user-config -nodefaults -display none \
  -monitor none -serial stdio -m 3100 -cpu max -accel tcg,thread=multi \
  -smp 3 -nic none -no-reboot \
  -sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny \
  -kernel vmlinuz-6.8.0-163-generic -initrd offline-lab.img \
  -append 'console=ttyS0 quiet panic=-1 rdinit=/init web_fetch_isolated_lab=1 systemd.show_status=false'
```

Read the guest test result on the serial console. A clean QEMU exit
only tells you that the VM stopped.

## Limits

The lab permits only fixed destinations. It does not discover a host's
public IP, track VPN routes or prove that a production firewall stays
closed during startup and address changes. The test servers return
synthetic bytes. No document parser or real website is involved. These
checks cover individual controls. A deployable fetch service still needs
an authenticated protocol, general URL validation, process and filesystem
isolation, header limits and verification of its network policy. A read
timeout limits silence. A separate deadline must bound the entire request
across redirects, even if a server keeps sending a few bytes at a time.
