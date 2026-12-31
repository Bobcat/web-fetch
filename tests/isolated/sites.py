"""Fixed DNS, HTTP and TLS fixtures reachable only inside the test VM."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import socket
import ssl
import struct
import threading
import time
from pathlib import Path

SITE = "93.184.216.31"
SECOND = "93.184.216.32"
OWN = "93.184.216.33"


def dns():
    endpoint = ("93.184.216.30", 53)
    with socket.socket(type=socket.SOCK_DGRAM) as sock, socket.create_server(endpoint) as tcp:
        sock.bind(endpoint)
        seen = set()
        while True:
            data, peer = sock.recvfrom(1024)
            end = data.index(b"\0", 12) + 1
            qtype = struct.unpack_from("!H", data, end)[0]
            key = data[13:13 + data[12]].decode("ascii")
            print("DNS", key, qtype, flush=True)
            if key == "pause":
                Path("/run/dns-waiting").touch()
                continue
            answers = {
                "private": ["10.55.0.1"], "mixed": [SITE, "10.55.0.1"],
                "own": [OWN], "switch": ["10.55.0.1" if key in seen else SITE],
                "second": [SECOND],
            }.get(key, [SITE])
            seen.add(key)
            if qtype == 28 and key == "dual":
                answers = ["2001:db8::1"]
            elif qtype != 1:
                answers = []
            reply = data[:2] + struct.pack("!5H", 0x8180, 1, len(answers), 0, 0) + data[12:end+4]
            for ip in answers:
                address = socket.inet_pton(socket.AF_INET6 if qtype == 28 else socket.AF_INET, ip)
                reply += struct.pack("!6H", 0xc00c, qtype, 1, 0, 0, len(address)) + address
            if key == "dual" and qtype == 1:
                # A truncated UDP reply makes the resolver retry the same question over TCP.
                sock.sendto(data[:2] + struct.pack("!5H", 0x8380, 1, 0, 0, 0) + data[12:end+4], peer)
                with tcp.accept()[0] as conn:
                    size = int.from_bytes(conn.recv(2, socket.MSG_WAITALL), "big")
                    query = conn.recv(size, socket.MSG_WAITALL)
                    if query[12:end+4] != data[12:end+4]:
                        raise ValueError("Unexpected TCP question")
                    conn.sendall(len(reply).to_bytes(2, "big") + query[:2] + reply[2:])
                    print("TCP dual", flush=True)
            else:
                sock.sendto(reply, peer)


class Site(BaseHTTPRequestHandler):
    def do_GET(self):
        address = self.connection.getsockname()[0]
        print("GET", address, self.path, flush=True)
        if any(self.headers.get(h) for h in ("X-Forwarded-For", "Authorization", "Cookie", "Referer")):
            return self.send_error(403)
        if self.path == "/trickle":
            self.send_response(200)
            self.send_header("Content-Length", "40")
            self.end_headers()
            for _ in range(40):
                self.wfile.write(b"x")
                time.sleep(.5)
            return
        if self.path == "/pause":
            Path("/run/read-waiting").touch()
            time.sleep(10)
        if self.path == "/slow":
            time.sleep(5)
        targets = {"/go": "https://second.test/end", "/internal": "https://private.test/",
                   "/loop": "https://site.test/loop", "/down": "http://site.test/"}
        target = targets.get(self.path.split("?")[0])
        self.send_response(302 if target else 200)
        if target:
            self.send_header("Location", target)
            self.send_header("Set-Cookie", "fixture=1")
        if self.path == "/compressed":
            self.send_header("Content-Encoding", "gzip")
        if self.path == "/headers":
            for i in range(10):
                self.send_header(f"X-{i}", "x" * 4000)
        if self.path == "/oversize":
            self.send_header("Content-Length", str(8 * 1024**2 + 1))
            self.end_headers()
            return
        media = {"/page": "text/html", "/manual": "application/pdf", "/json": "application/json",
                 "/csv": "text/csv"}.get(self.path, "text/plain")
        self.send_header("Content-Type", media + "; charset=utf-8")
        body = {"/long": b"x" * 10000, "/manual": b"%PDF-1.7", "/photo": b"\xff\xd8\xff",
                "/page": b"<title>Title</title><style>x</style><h2>News</h2><p>Tea &amp; coffee</p><script>hidden</script><img src='/unused'>",
                "/empty": b"", "/json": b'{"value":12}', "/csv": b"col\nfoo",
                "/limit": b"x" * 8388608 if self.path == "/limit" else b"",
                "/unicode": "ë".encode() * 8001,
                "/article": b"<p>Fixture</p>"}.get(self.path, address.encode())
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ssl.SSLEOFError):
            if self.path not in {"/slow", "/pause"}:
                raise

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    if ("web_fetch_isolated_lab=1" not in Path("/proc/cmdline").read_text().split()
            or {p.name for p in Path("/sys/class/net").iterdir()} != {"lo", "fixtures"}):
        raise SystemExit("Offline VM only")
    threading.Thread(target=dns, daemon=True).start()
    http = ThreadingHTTPServer(("0.0.0.0", 80), Site)
    threading.Thread(target=http.serve_forever, daemon=True).start()
    https = ThreadingHTTPServer(("0.0.0.0", 443), Site)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("/run/site.pem", "/run/site.key")
    https.socket = context.wrap_socket(https.socket, server_side=True)
    Path("/run/sites-ready").touch()
    https.serve_forever()
