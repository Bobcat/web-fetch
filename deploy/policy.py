"""Install one short lease from a trusted, isolated gateway. Run as root."""

import fcntl
from ipaddress import IPv4Address, IPv4Network, collapse_addresses
import json
import os
from pathlib import Path
import subprocess
import sys
import time

POLICY = Path("/run/web-fetch-policy")
LEASE = Path("/run/web-fetch-uplink.json")
ROUTER = ["ip", "netns", "exec", "fetch-router"]
SPECIAL = """0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 168.63.129.16/32
169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.31.196.0/24
192.52.193.0/24 192.88.99.0/24 192.168.0.0/16 192.175.48.0/24 198.18.0.0/15
198.51.100.0/24 203.0.113.0/24 224.0.0.0/3""".split()


def require(condition):
    if not condition:
        raise ValueError


def routes(namespace):
    entries = json.loads(subprocess.check_output([*namespace, "ip", "-j", "-4", "route", "show", "table", "all"]))
    return {entry["dst"] for entry in entries if entry.get("dst") not in (None, "default")}


def activate():
    info = LEASE.lstat()
    require(info.st_uid == 0 and not info.st_mode & 0o022 and not LEASE.is_symlink())
    lease = json.loads(LEASE.read_text())
    require(lease["boot"] == Path("/proc/sys/kernel/random/boot_id").read_text().strip())
    require(isinstance(lease["public"], list) and isinstance(lease["internal"], list))
    public = {IPv4Address(ip) for ip in lease["public"]}
    require(public and all(ip.is_global and not ip.is_multicast for ip in public))
    local = routes([])
    blocked = [*SPECIAL, *public, *lease["internal"], *local, *routes(ROUTER)]
    denied = list(collapse_addresses(IPv4Network(ip) for ip in blocked))
    dns = IPv4Address(lease["resolver"])
    require(not any(dns in net for net in denied))
    (POLICY / "resolv.conf").write_text(f"nameserver {dns}\nsearch .\noptions no-aaaa timeout:4 attempts:1\n")
    subprocess.run([*ROUTER, "ip", "route", "replace", "default", "via", "10.77.1.1", "dev", "outside",
                    "onlink", "table", "200"], check=True)
    latest = LEASE.lstat()
    require(local == routes([]) and (info.st_ino, info.st_mtime_ns) == (latest.st_ino, latest.st_mtime_ns))
    seconds = int(lease["until"] - time.clock_gettime(time.CLOCK_BOOTTIME))
    require(0 < seconds <= 60)
    rules = f"""
table ip fetch {{
    set active {{ type ipv4_addr; flags timeout; elements = {{ 10.77.0.2 timeout {seconds}s }}; }}
    set blocked {{ type ipv4_addr; flags interval; elements = {{ {', '.join(map(str, denied))} }}; }}
    chain check {{
        type filter hook prerouting priority 100; policy drop;
        ip daddr @blocked iifname "inside" counter drop
        iifname "inside" ip saddr @active ip daddr {dns} udp dport 53 meta mark set 1 accept
        iifname "inside" ip saddr @active ip daddr {dns} tcp dport 53 meta mark set 1 accept
        iifname "inside" ip saddr @active tcp dport {{ 80, 443 }} meta mark set 1 accept
        iifname "outside" ip daddr @active ct state established meta mark set 2 accept
    }}
    chain local {{ type filter hook input priority 0; policy drop; }}
}}"""
    subprocess.run([*ROUTER, "nft", "-f", "-"], input=rules, text=True, check=True, stderr=subprocess.DEVNULL)
    (POLICY / "deny").write_text("".join(f"{net}\n" for net in denied))


if __name__ == "__main__":
    try:
        # Never act on the caller's network namespace. A failed refresh stays closed.
        require(os.stat("/run/netns/fetch-router").st_ino != os.stat("/proc/self/ns/net").st_ino)
        POLICY.mkdir(exist_ok=True)
        fcntl.flock(os.open(POLICY, os.O_RDONLY), fcntl.LOCK_EX)
        subprocess.run([*ROUTER, "nft", "-f", "-"], input=b"table ip fetch\ndelete table ip fetch\n", check=True)
        (POLICY / "deny").unlink(missing_ok=True)
        if sys.argv[1:] == ["open"]:
            activate()
        else:
            require(sys.argv[1:] == ["close"])
    except Exception:
        sys.exit("Web fetch policy unavailable")
