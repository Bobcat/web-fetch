# web-fetch

Fetch a public web page or download a file through a private Unix socket.
Each request runs in a fresh Linux process. The caller gets up to 8,000
characters of text or 8 MiB of bytes. The worker has no access to the
caller's files, browser session or API keys.

**Tested offline in QEMU.** A connected installation needs a separate
uplink and an authoritative list of the site's public and internal
addresses. Leave the socket off until you can enforce both requirements.

[How it works](#how-it-works) · [Request and reply](#request-and-reply) ·
[Network policy](#network-policy) · [Tests](#tests)

## How it works

```text
local app ── Unix socket ──► systemd ──► disposable worker
                                            │
                                 checked HTTP(S) request
                                            │
                                  isolated IPv4 router
                                            │
                                    dedicated uplink
```

The calling app decides which URLs a user may request and where to save
a download. The [worker](web_fetch/worker.py) checks the connecting UID.
The [HTTP client](web_fetch/client.py) uses Microsoft AntiSSRF and Requests
to resolve and validate each hop. A separate router limits connections
even if a process opens a socket directly.

| [OWASP guidance for external destinations](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html#case-2-application-can-send-requests-to-any-external-ip-address-or-domain-name) and local controls | Enforcement |
| --- | --- |
| Limit protocols | GET to a DNS name over HTTP on 80 or HTTPS on 443. No caller headers, IP literals or credentials |
| Check each destination | Reject mixed public and denied answers. Pin the first checked IPv4 address and verify TLS against the original hostname |
| Check redirects | At most three. Start a fresh request without cookies and reject HTTPS downgrades |
| Restrict network access | Permit the designated DNS resolver and public web destinations only while the network policy is current |
| Bound resources | Four workers, eight tasks and 128 MiB per worker. A ten-second deadline covers all hops. Disconnect to cancel |

The client asks for identity encoding and rejects compressed responses.
It reads redirects through the mounted adapter because Requests can read
a redirect body even when automatic redirects are disabled.

## Request and reply

Connect to `/run/web-fetch/request.sock` and verify the peer before
sending anything. On the tested systemd setup the listening peer is PID 1,
UID 0. Use a fresh connection and a random 16-byte ID for each request.

Prefix each UTF-8 JSON header with its length as a four-byte unsigned
big-endian integer. The header limit is 8 KiB. Send just the request
header and keep the socket open.

```json
{"v":1,"fetch_id":"7bda048626a9458b87b2c8a17937e210","mode":"text","url":"https://example.org/article"}
```

An example reply header for a five-byte body containing `Hello` follows.

```json
{
  "v": 1,
  "fetch_id": "7bda048626a9458b87b2c8a17937e210",
  "status": "ok",
  "hops": [{"host":"example.org","scheme":"https","peer":"93.184.216.34","status":200}],
  "media_type": "text/plain",
  "truncated": false,
  "size": 5
}
```

Read exactly `size` bytes after the header. Check version, ID, field
types, limits and EOF. Discard partial replies. A rejected peer, malformed
request or busy service can close the connection without a reply.

- `text` accepts UTF-8 HTML, plain text, CSV and JSON. HTML yields the title
  and readable text, with headings on separate lines. The parser runs no
  scripts and loads no subresources. Check `truncated` before using the text.
- `bytes` returns the complete body of a successful response. Treat it as
  untrusted. No filename or filesystem path crosses the socket.
- A refusal carries a fixed status and zero bytes. For example, `blocked`
  means the address policy refused a request, `use_bytes` means the content
  cannot be read as text and `size` means the body exceeded 8 MiB.

The service journal records the request ID, hop count, GET, outcome, byte
count and elapsed milliseconds. Hostnames and addresses in the reply are
diagnostics for the caller. URLs and response data stay out of the log.

## Network policy

[Deployment requirements](deploy/README.md) cover the worker root,
socket permissions, network namespaces and address inventory.
A stale or missing inventory closes the route. The site must withdraw
access **before** its addresses or routes change. A short expiry alone
cannot guarantee this. The destination sees the uplink's public address.

## Tests

Use a disposable VM with no network adapter. The tests create network
namespaces, change routes and start temporary systemd units inside it.
Never run them on a workstation or a connected server.

- [Service tests](tests/service/README.md) exercise the production units,
  client and network rules together, including cancellation, worker
  limits, redirects, expired policy and journal checks.
- [Component tests](tests/isolated/README.md) exercise the original fixed
  network and socket fixtures independently.

Both use the [same pinned packages](requirements.txt). The offline tests
cannot verify a real gateway's NAT, address inventory or change hooks.
