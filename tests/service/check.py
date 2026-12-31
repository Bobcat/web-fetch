"""Client for the disposable, disconnected QEMU fixture only."""

import json
import os
from pathlib import Path
import secrets
import socket
import struct
import sys
import time

NAME = "/run/web-fetch/request.sock"


def connect():
    for path, mode in ((Path(NAME).parent, 0o750), (Path(NAME), 0o660)):
        info = path.lstat()
        assert (info.st_uid, info.st_gid, info.st_mode & 0o7777) == (0, 1000, mode)
    sock = socket.socket(socket.AF_UNIX)
    sock.settimeout(20)
    sock.connect(NAME)
    pid, uid, _ = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    assert (pid, uid) == (1, 0)
    return sock


def send(sock, fields):
    data = json.dumps(fields).encode()
    sock.sendall(len(data).to_bytes(4, "big") + data)


def get(url, mode="text", status="ok"):
    fetch_id = secrets.token_hex(16)
    with connect() as sock, sock.makefile("rb") as stream:
        send(sock, dict(v=1, fetch_id=fetch_id, url=url, mode=mode))
        n = int.from_bytes(stream.read(4), "big")
        assert 0 < n <= 8192, n
        header = json.loads(stream.read(n))
        assert header["v"] == 1 and header["fetch_id"] == fetch_id
        body = stream.read(header["size"])
        assert len(body) == header["size"] and not stream.read(1)
        assert header["status"] == status, (status, header)
        if status != "ok":
            assert not body
        return header, body


def invalid():
    fields = dict(v=1, fetch_id="0" * 32, url="https://invalid.test/", mode="bytes")
    for edit in (dict(v=2), dict(v=True), dict(fetch_id="wrong"), dict(mode="file"), dict(path="file")):
        with connect() as sock:
            send(sock, fields | edit)
            assert not sock.recv(1)
    for data in (b"\0", b"\0\0\0\0", b"\0\0\x20\1", b"\0\0\0\x05{}"):
        with connect() as sock:
            sock.sendall(data)
            sock.shutdown(socket.SHUT_WR)
            assert not sock.recv(1)
    print("PASS malformed, oversize, short and wrong-version frames")


def responses():
    for path, want in (("http://site.test:80/csv#private", b"col\nfoo"),
                       ("https://site.test:443/json", b'{"value":12}'),
                       ("https://dual.test/", b"93.184.216.31"),
                       ("https://switch.test/", b"93.184.216.31")):
        assert get(path)[1] == want
    header, data = get("https://site.test/go?secret-canary")
    assert data == b"93.184.216.32" and [h["status"] for h in header["hops"]] == [302, 200]
    assert get("https://site.test/manual", "bytes")[1] == b"%PDF-1.7"
    header, data = get("https://site.test/long")
    assert header["truncated"] and len(data) == 8000
    header, data = get("https://site.test/unicode")
    assert header["truncated"] and data.decode() == "ë" * 8000
    assert get("http://site.test/limit", "bytes")[1] == b"x" * 8388608
    print("PASS plain HTTP, bytes up to 8 MiB, Unicode text limit, JSON, CSV, TLS redirects")


def refusals():
    for path, status in (("private.test/", "blocked"), ("mixed.test/", "blocked"),
                         ("own.test/", "blocked"), ("switch.test/", "blocked"),
                         ("wrong.test/?secret-canary", "transport"), ("site.test/internal", "blocked"),
                         ("site.test/down", "downgrade"), ("site.test/loop", "redirect"),
                         ("site.test/compressed", "encoding"), ("site.test/headers", "headers"),
                         ("site.test/oversize", "size"), ("site.test/manual", "use_bytes"),
                         ("site.test/empty", "empty")):
        get("https://" + path, status=status)
    print("PASS DNS policy, TLS errors, redirects, encoding, headers, size, binary and empty text")


def timing():
    start = time.monotonic()
    get("http://site.test/trickle", status="deadline")
    print("PASS total deadline for trickle response, seconds including startup", round(time.monotonic()-start, 2))
    for host, path, operation in (("pause", "", "dns"), ("site", "pause", "read")):
        with connect() as sock:
            send(sock, dict(v=1, fetch_id=secrets.token_hex(16), url=f"http://{host}.test/{path}", mode="bytes"))
            for _ in range(400):
                if Path(f"/run/{operation}-waiting").exists():
                    break
                time.sleep(.025)
            else:
                raise AssertionError(operation)
            workers = [p for p in Path("/proc").glob("[0-9]*/cmdline") if b"/app/worker.py" in p.read_bytes()]
            assert len(workers) == 1, workers
            start = time.monotonic()
        for _ in range(80):
            if not workers[0].exists():
                break
            time.sleep(.025)
        else:
            raise AssertionError("worker retained after disconnect")
        print("PASS", operation, "Stop to worker exit ms", round(1000 * (time.monotonic()-start)))
    get("https://site.test/page")
    print("PASS fresh worker after Stop")


def capacity():
    pending = [connect() for _ in range(4)]
    with connect() as fifth:
        assert not fifth.recv(1), "worker limit exceeded"
    for _ in range(60):
        processes = [p.parent for p in Path("/proc").glob("[0-9]*/cmdline") if b"/app/worker.py" in p.read_bytes()]
        if len(processes) == 4:
            break
        time.sleep(.025)
    assert len(processes) == 4
    for proc in processes:
        status = dict(row.split(":", 1) for row in (proc/"status").read_text().splitlines())
        assert int(status["CapEff"], 16) == 0 and int(status["NoNewPrivs"]) == 1
        group = Path("/sys/fs/cgroup") / (proc/"cgroup").read_text().strip().split("::/")[1]
        assert int((group/"memory.max").read_text()) == 128 * 1024**2
        assert int((group/"pids.max").read_text()) == 8
    for waiting in pending:
        waiting.close()
    for _ in range(100):
        if not any(proc.exists() for proc in processes):
            break
        time.sleep(.025)
    assert not any(proc.exists() for proc in processes)
    get("https://site.test/page")
    print("PASS four isolated workers, capabilities, cgroup limits, overload and recovery")


def raw(state):
    expected = {"ready": {31, 32}, "changed": {32}, "closed": set()}[state]
    allowed = {f"93.184.216.{i}" for i in expected}
    targets = [(f"93.184.216.{i}", 80) for i in (31, 32)]
    if state in ("ready", "closed"):
        targets += [("10.55.0.1", 80), ("192.0.2.9", 80), ("10.77.0.1", 8080), ("10.77.1.2", 8080)]
    for address, port in targets:
        try:
            with socket.create_connection((address, port), timeout=.4):
                assert address in allowed, (state, address)
        except OSError:
            assert address not in allowed, (state, address)
    print("PASS direct sockets", state)


if __name__ == "__main__":
    case = sys.argv[1]
    assert "web_fetch_isolated_lab=1" in Path("/proc/cmdline").read_text().split()
    assert os.getuid() == (1001 if case in {"ready", "changed", "closed"} else 1000)
    if case == "smoke":
        header, data = get("https://site.test/page")
        assert data == b"News\nTea & coffee" and header["title"] == "Title", (header, data)
        assert header["hops"] == [{"scheme": "https", "host": "site.test", "peer": "93.184.216.31", "status": 200}], header
        print("PASS TLS, pinned peer, title, headings and text")
    elif case == "wrong_peer":
        with connect() as sock:
            assert not sock.recv(1)
        print("PASS unexpected peer UID")
    elif case == "urls":
        for url in ("file:///invalid.test/", "http://invalid.test:443", "https://invalid.test:80",
                    "https://me@invalid.test/", "https://127.1", "http://[::1]", "http://0x7f.0x1/",
                    "https://invalid.test\\", "https://invalid.test/\n", "https://invalid.test/%xz"):
            get(url, status="url")
        print("PASS refused ambiguous URLs before DNS")
    elif case in {"ready", "changed", "closed"}:
        raw(case)
    else:
        {"timing": timing, "invalid": invalid, "responses": responses, "refusals": refusals,
         "capacity": capacity}[case]()
