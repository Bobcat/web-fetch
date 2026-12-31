#!/bin/bash
set -euo pipefail
grep -qw web_fetch_isolated_lab=1 /proc/cmdline
grep -qx QEMU /sys/class/dmi/id/sys_vendor
test -e /run/netns/client
mkdir -p /run/systemd/system
cat > /run/systemd/system/lab-fetch.socket <<'SOCKET'
[Unit]
DefaultDependencies=no
[Socket]
ListenStream=/run/lab-fetch.sock
SocketUser=1000
SocketMode=0600
Accept=yes
MaxConnections=1
SOCKET
cat > /run/systemd/system/lab-fetch@.service <<UNIT
[Unit]
DefaultDependencies=no
[Service]
User=1001
Group=1001
NetworkNamespacePath=/run/netns/client
BindReadOnlyPaths=/etc/netns/client/resolv.conf:/etc/resolv.conf /etc/netns/client/nsswitch.conf:/etc/nsswitch.conf
NoNewPrivileges=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_UNIX
MemoryMax=64M
TasksMax=8
RuntimeMaxSec=12
StandardInput=socket
StandardOutput=null
StandardError=tty
TTYPath=/dev/console
ExecStart=/usr/bin/python3 $PWD/activation.py worker
UNIT
systemctl daemon-reload
systemctl start lab-fetch.socket
setpriv --reuid=65534 --regid=65534 --clear-groups python3 -u activation.py deny
setpriv --reuid=1000 --regid=1000 --clear-groups python3 -u activation.py check
