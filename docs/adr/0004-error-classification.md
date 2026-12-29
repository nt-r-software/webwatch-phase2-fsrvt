# 4. Classify failures and hide raw errors

Status: accepted

## Context
Raw Go errors are unstable for clients and can reveal the local DNS server or local addresses.

## Decision
The probe maps failures to `error_kind` (dns, connect, timeout, tls_*, redirect, http_status, protocol, blocked) with a fixed message. TLS is checked as part of the HTTPS request. Status stays `up`, `down` or `blocked`.

## Consequences
Less low-level detail in the UI. Older rows have an empty kind.
