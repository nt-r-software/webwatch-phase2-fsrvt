# 5. Keep SQLite

Status: accepted

## Decision
One SQLite file (pure Go driver, WAL, one connection), 100 monitors and 1000 checks per monitor at most. The 0.1 schema is upgraded in place by adding `checks.error_kind`.

## Consequences
No database server. Not suited to multiple writers or instances. There is no downgrade tool, but 0.1 queries name their columns and the new one has a default.
