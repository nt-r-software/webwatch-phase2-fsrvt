# 3. In-process bounded scheduling and cancellation

Status: accepted

## Decision
A one-second tick starts due checks, longest-waiting first, under a shared slot limit, one per monitor. The scheduler blocks when slots are full instead of queueing. Each check has its own context with a timeout; deleting its monitor or shutting down cancels it, and cancelled checks are not recorded.

## Consequences
No broker or worker fleet. With many slow targets, checks start later than their interval. Running several instances would need shared storage and distributed claims.
