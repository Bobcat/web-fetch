"""Handle one systemd Accept=yes connection and exit on disconnect."""

import json
import os
import re
import select
import socket
import struct
import sys
import threading
import time

# The read-only worker root contains only this application and its dependencies.
sys.path.insert(0, "/app")


def request(stream):
    size, = struct.unpack("!I", stream.read(4))
    if not 0 < size <= 8192:
        raise ValueError
    data = stream.read(size)
    if len(data) != size:
        raise ValueError
    header = json.loads(data.decode())
    if (header.keys() != {"v", "fetch_id", "url", "mode"} or type(header["v"]) is not int
            or header["v"] != 1 or header["mode"] not in ("text", "bytes")
            or not re.fullmatch("[0-9a-f]{32}", header["fetch_id"]) or not isinstance(header["url"], str)):
        raise ValueError
    return header


def serve(sock):
    pid, uid, _ = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    if pid <= 0 or uid != int(sys.argv[1]) or not os.getuid() or os.getuid() == uid:
        return
    with sock.makefile("rb") as stream:
        sock.settimeout(2)
        header = request(stream)
    sock.settimeout(None)
    start = time.monotonic()
    meta = {"v": 1, "fetch_id": header["fetch_id"], "hops": []}
    ready, signal = os.pipe()
    result = ("transport", b"")

    def run():
        nonlocal result
        try:
            from client import fetch
            result = fetch(header["url"], header["mode"], meta)
        except Exception:
            result = ("transport", b"")
        finally:
            os.write(signal, b"1")

    # Exiting the process also interrupts a thread blocked in libc DNS.
    threading.Thread(target=run, daemon=True).start()
    readable = select.select([sock, ready], [], [], max(0, start + 10 - time.monotonic()))[0]
    status, body = result
    if sock in readable:
        status, body = "cancelled", b""
    elif not readable or time.monotonic() >= start + 10:
        status, body = "deadline", b""
    size = len(body)
    elapsed = round(1000 * (time.monotonic() - start))
    print(f'{meta["fetch_id"]} {len(meta["hops"])} GET {status} {size} {elapsed}', flush=True)
    if status != "cancelled":
        data = json.dumps(dict(meta, status=status, size=size), separators=(",", ":")).encode()
        if len(data) <= 8192:
            sock.settimeout(1)
            sock.sendall(len(data).to_bytes(4, "big") + data)
            if size:
                sock.sendall(body)


if __name__ == "__main__":
    try:
        os.environ.clear()
        with socket.socket(fileno=0) as connection:
            serve(connection)
    except Exception:
        pass  # Invalid frames and peer disconnects never expose exception details.
    os._exit(0)
