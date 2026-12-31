"""Fixed cases for an offline VM. No caller-supplied URLs."""

import os
from pathlib import Path
import socket
import sys
from urllib.parse import urljoin, urlsplit

from AntiSSRF import AntiSSRFError, AntiSSRFPolicy, PolicyConfigOptions
import requests

from sites import SITE, SECOND, OWN


def read_fixture(url):
    for _ in range(4):
        u = urlsplit(url)
        if (u.scheme not in {"https", "http"} or not u.netloc.endswith(".test")
                or u.username is not None or not u.hostname or not u.hostname.isascii()):
            raise ValueError("unexpected fixture URL")
        policy = AntiSSRFPolicy(PolicyConfigOptions.EXTERNAL_ONLY_V1)
        policy.add_denied_addresses([OWN + "/32"])
        policy.allow_plain_text_http = u.scheme == "http"
        policy.add_xff_header = False
        with policy.get_antissrf_session() as session:
            session.trust_env = False
            # Session.send consumes redirect bodies even with allow_redirects=False.
            request = requests.Request("GET", url, headers={"Accept-Encoding": "identity"}).prepare()
            adapter = session.get_adapter(url)
            with adapter.send(request, stream=True, verify="/run/site.pem", timeout=1) as response:
                if response.is_redirect:
                    url = urljoin(url, response.headers["Location"])
                    if u.scheme == "https" and urlsplit(url).scheme != "https":
                        raise ValueError("downgrade")
                    continue
                response.raise_for_status()
                if response.headers.get("Content-Encoding", "identity") != "identity":
                    raise ValueError("encoding")
                data = response.raw.read(1025, decode_content=False)
                if len(data) > 1024:
                    raise ValueError("size")
                return data
    raise ValueError("redirect limit")


def clients():
    for url in ("file:///invalid.test/", "http://invalid.test:8000/", "http://user@invalid.test/",
                "https://127.0.0.1/"):
        try:
            read_fixture(url)
        except ValueError as exc:
            if str(exc) != "unexpected fixture URL":
                raise
        else:
            raise AssertionError(url)
    print("PASS rejected scheme, explicit port, userinfo and IP literal before transport")
    for path, want in (("http://site.test/article", b"<p>Fixture</p>"),
                       ("https://site.test/manual", b"%PDF-1.7"),
                       ("https://site.test/photo", b"\xff\xd8\xff"),
                       ("https://site.test/go", SECOND.encode()),
                       ("https://dual.test/", SITE.encode()),
                       ("https://switch.test/", SITE.encode())):
        if read_fixture(path) != want:
            raise AssertionError(path)
        print("PASS", path)
    for path, error in (("switch.test/", AntiSSRFError), ("mixed.test/", AntiSSRFError),
                        ("private.test/", AntiSSRFError), ("own.test/", AntiSSRFError),
                        ("site.test/internal", AntiSSRFError), ("wrong.test/", requests.exceptions.SSLError),
                        ("site.test/down", "downgrade"), ("site.test/loop", "redirect limit"),
                        ("site.test/long", "size"), ("site.test/compressed", "encoding"),
                        ("site.test/slow", requests.exceptions.ReadTimeout)):
        try:
            read_fixture("https://" + path)
        except Exception as exc:
            if isinstance(error, str):
                if str(exc) != error:
                    raise
            elif not isinstance(exc, error):
                raise
            print("PASS refused", path, type(exc).__name__)
        else:
            raise AssertionError(path)


def network(state):
    expected = {"ready": {SITE, SECOND}, "disconnected": set(), "changed": {SECOND}}
    targets = [(ip, 80) for ip in (SITE, SECOND, OWN, "192.0.2.9", "10.55.0.1")]
    targets.extend([("10.77.0.1", 8080), ("10.77.1.2", 8080)])
    for address, port in targets:
        allowed = address in expected[state]
        try:
            with socket.create_connection((address, port), timeout=.5):
                reached = True
        except OSError:
            reached = False
        if allowed != reached:
            raise AssertionError((address, port, state, reached))
    print("PASS raw TCP", state)


if __name__ == "__main__":
    if (os.getuid() == 0 or "web_fetch_isolated_lab=1" not in Path("/proc/cmdline").read_text().split()
            or {p.name for p in Path("/sys/class/net").iterdir()} != {"worker", "lo"}):
        raise SystemExit("Requires the unprivileged client inside the isolated VM")
    if sys.argv[1] == "client":
        clients()
    else:
        network(sys.argv[1])
