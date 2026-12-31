# web-fetch

Send a public URL over a private Unix socket. Get the response body
unchanged, up to 8 MiB. The worker has no access to the caller's files,
browser session or API keys.

The worker uses the host's network. Microsoft AntiSSRF checks each
destination, including redirects. A public address can lead back to
your own services. Keep those addresses in the worker's
[local deny list](deploy/README.md#worker). A bug in the client or a
stale list can expose local services. Sites see your public IP address.

[How it works](#how-it-works) · [Request and reply](#request-and-reply) ·
[Installation](deploy/README.md) · [Tests](#tests)

## How it works

```text
Application
    │ URL over a Unix socket
    ▼
web-fetch
    ├── Microsoft AntiSSRF
    ├── Time and size limits
    └── HTTP GET
         │
         ▼
    Bytes + content type + status
```

The calling app decides which URLs a user may request and where to save
a download. systemd starts a fresh [worker](web_fetch/worker.py) for
each connection. The worker checks the caller's UID and exits after
one request. The [HTTP client](web_fetch/client.py) uses Requests with
Microsoft AntiSSRF.

| [OWASP guidance for external destinations](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html#case-2-application-can-send-requests-to-any-external-ip-address-or-domain-name) and local controls | Enforcement |
| --- | --- |
| Limit protocols | GET to a DNS name over HTTP on 80 or HTTPS on 443. No caller headers, IP literals or credentials |
| Check each destination | Reject mixed public and denied answers. Pin the first checked IPv4 address and verify TLS against the original hostname |
| Check redirects | At most three. Start a fresh request without cookies and reject HTTPS downgrades |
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
{"v":2,"fetch_id":"7bda048626a9458b87b2c8a17937e210","url":"https://example.org/article"}
```

An example reply header for a five-byte body containing `Hello` follows.

```json
{
  "v": 2,
  "fetch_id": "7bda048626a9458b87b2c8a17937e210",
  "status": "ok",
  "hops": [{"host":"example.org","scheme":"https","peer":"93.184.216.34","status":200}],
  "media_type": "text/plain",
  "size": 5
}
```

Read exactly `size` bytes after the header. Check version, ID, field
types, limits and EOF. Discard partial replies. A rejected peer, malformed
request or busy service can close the connection without a reply.

On `ok`, the body contains the original bytes, including any HTML markup.
An empty file is valid. Treat both the bytes and the reported media type
as untrusted. A refusal such as `blocked` or `size` has no body. No local
filename crosses the socket.

The service journal records the request ID, hop count, GET, outcome, byte
count and elapsed milliseconds. Hostnames and addresses in the reply are
diagnostics for the caller. URLs and response data stay out of the log.

## Tests

Run the [service tests](tests/service/README.md) in a disposable QEMU
guest without a network adapter. They exercise the real systemd units,
Microsoft AntiSSRF and the socket protocol against local test sites.
