"""One checked GET per hop. This module runs only in the disposable worker."""

from html.parser import HTMLParser
import http.client
from pathlib import Path
import re
from urllib.parse import urljoin, urlsplit

from AntiSSRF import AntiSSRFError, AntiSSRFPolicy, PolicyConfigOptions
import requests

MAX_BODY = 8 * 1024**2
MAX_TEXT = 8000
BLOCKS = {"br", "p", "li", "tr", "div", "section", "article", "h1", "h2", "h3", "h4", "h5", "h6"}
# Bound the HTTP parser's work before checking the aggregate header size.
http.client._MAXLINE = 8192
http.client._MAXHEADERS = 64


class Refused(Exception):
    """Only fixed reason codes may cross the socket or enter the journal."""


def checked(url):
    if (not url.isascii() or not 1 <= len(url) <= 4096 or re.search(r"[\x00- \x7f\\]", url)
            or re.search(r"%(?![0-9a-fA-F]{2})", url)):
        raise Refused("url")
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        port = {"http": 80, "https": 443}.get(parts.scheme)
        labels = host.split(".")
        if (not port or parts.netloc.lower() not in (host, f"{host}:{port}") or len(host) > 253
                or len(labels) < 2 or not labels[-1][0:1].isalpha()
                or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", s) for s in labels)):
            raise Refused("url")
    except ValueError:
        raise Refused("url") from None
    return parts._replace(fragment="")


class Article(HTMLParser):
    def __init__(self):
        super().__init__()
        self.skip = []
        self.title = ""
        self.in_title = False
        self.text = ""
        self.break_line = False

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "template", "noscript", "svg", "iframe"):
            self.skip.append(tag)
        elif tag == "title":
            self.in_title = True
        elif tag in BLOCKS:
            self.break_line = True

    def handle_endtag(self, tag):
        if self.skip and self.skip[-1] == tag:
            self.skip.pop()
        elif tag == "title":
            self.in_title = False
        elif tag in BLOCKS:
            self.break_line = True

    def handle_data(self, data):
        if self.skip or len(self.text) > MAX_TEXT:
            return
        words = re.finditer(r"\S+", data)
        if self.in_title:
            self.title = " ".join(data[:400].split())[:200]
            return
        for word in words:
            if self.text:
                self.text += "\n" if self.break_line else " "
            self.text += word[0][:MAX_TEXT + 1 - len(self.text)]
            self.break_line = False
            if len(self.text) > MAX_TEXT:
                break


def extract(body, meta):
    media = meta["media_type"]
    if media not in {"text/html", "text/plain", "text/csv", "application/json"}:
        raise Refused("use_bytes")
    try:
        text = body.decode("utf-8-sig")
    except UnicodeError:
        raise Refused("use_bytes") from None
    if media == "text/html":
        parser = Article()
        parser.feed(text)
        parser.close()
        text, meta["title"] = parser.text, parser.title
    if not text or text.isspace():
        raise Refused("empty")
    meta["truncated"] = len(text) > MAX_TEXT
    return text[:MAX_TEXT].encode()


def fetch(url, mode, meta):
    try:
        return "ok", read(url, mode, meta)
    except Refused as exc:
        return str(exc), b""
    except AntiSSRFError:
        return "blocked", b""


def read(url, mode, meta):
    denied = Path("/etc/deny").read_text().splitlines()
    if not denied:
        raise Refused("policy")
    for number in range(4):
        parts = checked(url)
        hop = {"host": parts.hostname, "scheme": parts.scheme}
        meta["hops"].append(hop)
        policy = AntiSSRFPolicy(PolicyConfigOptions.EXTERNAL_ONLY_V1)
        policy.add_denied_addresses(denied)
        policy.allow_plain_text_http = parts.scheme == "http"
        policy.add_xff_header = False
        url = parts.geturl()
        with policy.get_antissrf_session() as session:
            session.trust_env = False
            request = requests.Request("GET", url, headers={"Accept-Encoding": "identity"}).prepare()
            # Session.send may read a redirect body even with allow_redirects=False.
            adapter = session.get_adapter(url)
            with adapter.send(request, stream=True, verify="/etc/ca.pem", timeout=4) as response:
                # The adapter pins the pool host to the checked numeric address.
                hop.update(peer=response.raw.connection.host, status=response.status_code)
                if sum(len(k) + len(v) + 4 for k, v in response.raw.headers.iteritems()) > 32768:
                    raise Refused("headers")
                if response.headers.get("Content-Encoding", "identity").lower() != "identity":
                    raise Refused("encoding")
                if response.is_redirect:
                    target = response.headers["Location"]
                    if number == 3 or not target or re.search(r"[\x00- \x7f\\]", target):
                        raise Refused("redirect")
                    url = urljoin(url, target)
                    if parts.scheme == "https" and checked(url).scheme != "https":
                        raise Refused("downgrade")
                    continue
                if response.status_code != 200:
                    raise Refused("http")
                media = response.headers.get("Content-Type", "").partition(";")[0].strip().lower()
                if not re.fullmatch(r"[\w.+-]{1,60}/[\w.+-]{1,80}", media, re.ASCII):
                    media = "application/octet-stream"
                meta["media_type"] = media
                transfer = response.headers.get("Transfer-Encoding")
                if transfer is not None and (transfer.lower() != "chunked" or "Content-Length" in response.headers):
                    raise Refused("encoding")
                if int(response.headers.get("Content-Length", 0)) > MAX_BODY:
                    raise Refused("size")
                data = response.raw.read(MAX_BODY + 1, decode_content=False)
                if len(data) > MAX_BODY:
                    raise Refused("size")
                return extract(data, meta) if mode == "text" else data
