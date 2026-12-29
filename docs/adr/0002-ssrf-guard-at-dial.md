# 2. Enforce the SSRF policy at dial time

Status: accepted

## Context
Users supply URLs that the server requests. Validating the URL text does not stop DNS rebinding or redirects to internal addresses.

## Decision
Allow only http/https on ports 80/443. Resolve, reject the host if any answer is non-public, and dial the validated IP. Revalidate every redirect, refuse https to http, ignore proxy variables. Tests swap the resolver and dialer, never the policy.

## Consequences
Internal sites cannot be monitored. The guard covers this process only; egress filtering is still a sensible second layer.
