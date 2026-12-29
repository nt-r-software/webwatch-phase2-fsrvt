# 1. Small hexagonal core

Status: accepted

## Context
In 0.1 the scheduler and API used the SQLite store and HTTP checker types directly, so use cases could not be tested without them.

## Decision
`domain` (types, rules) and `app` (use cases) form the core. `app` declares three ports, each with a real reason to vary: `Repository`, `Prober`, `TargetPolicy`. Adapters implement them; `cmd/webwatch` wires them. Inbound HTTP calls `app.Service` directly: no interface without a second implementation.

## Consequences
Concurrency and cancellation are tested with fakes. `repotest` is the contract for repositories. A test guards the dependency rule. Cost: more packages for a small program.
