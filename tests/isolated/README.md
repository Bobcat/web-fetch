## Repeat the tests

Use a **disposable offline QEMU guest**. The scripts change network
namespaces, routing and temporary systemd units inside it. Discard the
guest after each run.

1. Prepare an x86-64 Linux guest with systemd as PID 1, cgroup v2,
   Bash, iproute2, nftables, OpenSSL, util-linux and Python 3.12. Provide
   UIDs and GIDs 1000, 1001 and 65534. Stage this test directory
   and the wheels in [requirements.txt](../../requirements.txt)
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
