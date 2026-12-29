# WebWatch 0.2 (Phase 2)

A small self-hosted monitor for public websites, written in Go with SQLite. It evolves [WebWatch 0.1](https://github.com/nt-r-software/webwatch), whose history is preserved here.

| Desktop | Mobile |
| --- | --- |
| ![Dashboard with invented demo data](docs/screenshots/desktop.png) | <img src="docs/screenshots/mobile.png" alt="Dashboard on mobile" width="220"> |

- HTTP/HTTPS checks with timeout and concurrency limit
- Status, latency, history and TLS certificate expiry
- Failures classified by kind (DNS, connect, timeout, TLS, HTTP status, ...)
- Responsive dashboard with an interactive "Architecture & How it works" page
- Small REST API
- SSRF protection

## Architecture

```
cmd/webwatch            composition root
internal/domain         types and rules (no dependencies on adapters)
internal/app            use cases and ports: Repository, Prober, TargetPolicy
internal/adapter/       httpapi (REST + UI), httpprobe (HTTP/TLS), netguard (SSRF),
                        sqlite, memory
internal/e2e            full stack against local fixtures
```

Decisions: [hexagonal core](docs/adr/0001-hexagonal-core.md) · [SSRF guard](docs/adr/0002-ssrf-guard-at-dial.md) · [scheduling and cancellation](docs/adr/0003-bounded-scheduling.md) · [error classification](docs/adr/0004-error-classification.md) · [SQLite](docs/adr/0005-sqlite.md)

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
docker build -t webwatch:0.2 .
docker run --rm -p 127.0.0.1:8080:8080 -v webwatch-data:/data webwatch:0.2 -demo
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

`POST` bodies must be `application/json`. Errors are `{"error":"..."}`. A failed check carries `error` and `error_kind`: `blocked`, `dns`, `connect`, `timeout`, `tls_expired`, `tls_untrusted`, `tls_hostname`, `tls`, `redirect`, `http_status` or `protocol`. A 0.1 database is upgraded on startup.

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

Tests use local mock servers: a fake resolver and dialer route a "public" name to them, so the SSRF policy stays enabled and nothing leaves the machine. They cover unit rules, repository and API contracts, failure cases and the full stack. CI (`.github/workflows/ci.yml`) runs only when started by hand and deploys nothing.

To try the UI against fixtures (try `http://ok.example/`, `http://broken.example/`, `http://rebind.example/`):

```sh
WEBWATCH_UI_ADDR=127.0.0.1:18090 go test -run UIFixture -timeout 0 -v ./internal/e2e
```

## Not included yet

Authentication, alerts/notifications, editing monitors, custom ports or methods, content checks, certificate-only (non-HTTP) TLS checks, data export, and running more than one instance.

## License

[MIT](LICENSE)
