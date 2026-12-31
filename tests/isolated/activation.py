"""Observe peer credentials, limits and a disconnect during a real, stalled DNS query."""

import errno
import os
from pathlib import Path
import socket
import struct
import sys
import threading
import time

NAME = "/run/lab-fetch.sock"


def peer(sock):
    pid, uid, _ = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    return pid, uid


def stalled_read():
    with socket.create_connection(("93.184.216.32", 80), timeout=5) as sock:
        sock.sendall(b"GET /pause HTTP/1.0\r\nHost: second.test\r\n\r\n")
        sock.recv(1)


def worker():
    with socket.socket(fileno=0) as connection:
        if peer(connection)[1] != 1000 or os.getuid() != 1001:
            raise RuntimeError("Unexpected client or service identity")
        try:
            socket.socket(socket.AF_UNIX).close()
        except OSError as exc:
            if exc.errno not in (errno.EAFNOSUPPORT, errno.EPERM):
                raise
        else:
            raise RuntimeError("Worker can create Unix sockets")
        status = dict(row.split(":", 1) for row in Path("/proc/self/status").read_text().splitlines())
        if int(status["CapEff"], 16) or int(status["NoNewPrivs"]) != 1:
            raise RuntimeError("Unexpected worker privileges")
        group = Path("/sys/fs/cgroup") / Path("/proc/self/cgroup").read_text().strip().split("::/")[1]
        if int((group / "memory.max").read_text()) != 64 * 1024**2 or int((group / "pids.max").read_text()) != 8:
            raise RuntimeError("Worker limits missing")
        connection.sendall(f"{os.getpid()}\n".encode())
        task = {b"D": lambda: socket.getaddrinfo("pause.test", 443), b"R": stalled_read}.get(connection.recv(1))
        if task:
            threading.Thread(target=task, daemon=True).start()
            connection.recv(1)  # EOF releases the process, including its blocked thread.


def connect():
    sock = socket.socket(socket.AF_UNIX)
    sock.settimeout(4)
    sock.connect(NAME)
    if peer(sock) != (1, 0):
        raise RuntimeError(f"Unexpected socket owner {peer(sock)}")
    return sock


def verify(command, operation, previous=None):
    with connect() as sock:
        pid = int(sock.makefile("rb").readline())
        if pid == previous:
            raise RuntimeError("Worker was reused")
        print("PASS client sees PID 1 uid 0, service uid 1001 sees client uid 1000")
        print("PASS 64 MiB, 8 tasks, NoNewPrivileges, no capabilities or new Unix sockets")
        sock.sendall(command)
        for _ in range(100):
            if Path(f"/run/{operation}-waiting").exists():
                break
            time.sleep(.025)
        else:
            raise RuntimeError(f"Did not observe pending {operation}")
        if not Path(f"/proc/{pid}").exists():
            raise RuntimeError("Worker exited before Stop")
        with connect() as extra:
            if extra.recv(1):
                raise RuntimeError("Admitted another worker while busy")
        print("PASS refused a second connection while busy")
        start = time.monotonic()
    for _ in range(120):
        if not Path(f"/proc/{pid}").exists():
            break
        time.sleep(.025)
    else:
        raise RuntimeError("Worker is still alive")
    print(f"PASS {operation} disconnect to process exit, guest ms", round(1000 * (time.monotonic() - start)))
    return pid


if __name__ == "__main__":
    if "web_fetch_isolated_lab=1" not in Path("/proc/cmdline").read_text().split():
        raise SystemExit("Offline VM only")
    if sys.argv[1] == "worker":
        worker()
    elif sys.argv[1] == "deny":
        try:
            connect()
        except PermissionError:
            print("PASS unrelated uid cannot access the socket")
        else:
            raise RuntimeError("Wrong user admitted")
    else:
        first = verify(b"D", "dns")
        second = verify(b"R", "read", first)
        with connect() as sock:
            if int(sock.makefile("rb").readline()) == second:
                raise RuntimeError("Worker was reused")
            sock.sendall(b"X")
            print("PASS new worker after both disconnects")
