# Explicit Case-to-signal-event correlation

## Implemented
- A synthetic signal event is first persisted independently in the tenant event store.
- A reviewer must explicitly link that existing event to an existing Case and provide a reason plus reviewer-role metadata.
- The link is tenant-scoped and references both an existing Case and an existing signal event.
- Repeating the same link is idempotent; it returns replayed=true and does not create a duplicate link/audit event.
- Link creation is appended to the Case audit chain and is readable through the Case signal-events endpoint.

## Authority boundary
This endpoint does not create a Case, infer a relationship, change Risk Score, make a fraud finding or trigger a bank action. Reviewer role is demo metadata only; it is not authenticated RBAC. Writes remain disabled outside demo mode.