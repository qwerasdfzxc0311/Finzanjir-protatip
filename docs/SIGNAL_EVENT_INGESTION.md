# Synthetic signal event intake and idempotency

## Implemented
- POST /api/signal-events runs the 15-signal synthetic detector and stores the input payload and detection result.
- The event reference is the SYN-prefixed transaction_ref. A tenant-scoped primary key prevents duplicate event records.
- The canonical payload is SHA-256 hashed. Repeating the same event reference with an identical payload returns the existing result with replayed=true and does not append another ingestion audit event.
- Reusing an event reference with a different payload returns HTTP 409.
- The first intake is recorded in the audit chain with payload hash, detector version and candidate count.
- GET endpoints list and retrieve stored synthetic signal events.

## Boundaries
This is synthetic event storage only. It does not connect to a bank, authenticate a source, calculate a Risk Score, create a Case or trigger a bank action. The payload and result are retained in the selected database backend; production durability still requires a provisioned PostgreSQL service, backup/restore tests and approved data lifecycle rules.