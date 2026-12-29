# WebWatch 0.1

A small self-hosted monitor for public websites, written in Go with SQLite.

| Desktop | Mobile |
| --- | --- |
| ![Dashboard with invented demo data](docs/screenshots/desktop.png) | <img src="docs/screenshots/mobile.png" alt="Dashboard on mobile" width="220"> |

- HTTP/HTTPS checks with timeout and concurrency limit
- Status, latency, history and TLS certificate expiry
- Responsive dashboard with a "How it works" page
- Small REST API
- SSRF protection

## Run

Requires Go 1.27+.

```sh
go run ./cmd/webwatch -demo
```

Open http://127.0.0.1:8080. `-demo` adds invented sample data to an empty database; demo monitors are never contacted.

| Flag | Default | Meaning |
|---|---|---|
| `-addr` | `127.0.0.1:8080` | Listen address |
| `-db` | `webwatch.db` | SQLite file |
| `-timeout` | `10s` | Timeout per check, redirects included |
| `-concurrency` | `4` | Maximum simultaneous checks |
| `-hosts` | `localhost,127.0.0.1,::1` | Accepted `Host` header names |
| `-demo` | off | Seed sample data |

## Docker

```sh
docker build -t webwatch:0.1 .
docker run --rm -p 127.0.0.1:8080:8080 -v webwatch-data:/data webwatch:0.1 -demo
```

## API

| Method and path | Description |
|---|---|
| `GET /healthz` | Liveness |
| `GET /api/monitors` | Monitors with their last check |
| `POST /api/monitors` | Create: `{"url":"https://example.com","name":"optional","interval_seconds":60}` (30–86400) |
| `DELETE /api/monitors/{id}` | Delete monitor and history |
| `POST /api/monitors/{id}/check` | Check now |
| `GET /api/monitors/{id}/history?limit=50` | Newest first, limit up to 1000 |

`POST` bodies must be `application/json`. Errors are `{"error":"..."}`.

## Security

- Only `http`/`https` on ports 80 and 443; no credentials in URLs.
- Private, loopback, link-local, multicast and reserved IPv4/IPv6 ranges are refused. If any DNS answer for a host is non-public, the check is blocked.
- The connection goes to the validated IP, which prevents DNS rebinding. Environment proxies are ignored.
- Redirects are revalidated, limited to 5, and may not downgrade https to http.
- The dashboard rejects unknown `Host` names and cross-origin browser writes.

**There is no authentication.** Keep WebWatch bound to localhost; do not expose it to a network or the internet. A host firewall that blocks egress to internal networks is a sensible second layer.

## Test

```sh
go test ./...
```

```sh
./scripts/smoke.sh
```

Tests use local mock servers: a fake resolver and dialer route a "public" name to them, so the SSRF policy stays enabled.

## Not included yet

Authentication, alerts/notifications, editing monitors, custom ports or methods, content checks, and data export.

## License

[MIT](LICENSE)
