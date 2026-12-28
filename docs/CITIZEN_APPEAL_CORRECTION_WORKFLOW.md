# Citizen appeal and correction workflow — synthetic prototype

## Implemented
- A synthetic appeal can be attached to an existing Case using a SYN-prefixed request reference.
- The request records issue type, explanation and requested correction.
- A reviewer can record one of three outcomes: correction accepted for processing, no change required, or more information required.
- Appeal intake and review are appended to the Case audit chain.
- Tenant-scoped list/read endpoints expose the appeal status.

## Important boundary
This is not a real citizen identity, authentication, notification or statutory appeal service. Reviewer role is metadata in demo mode, not an independently authenticated permission. The outcome CORRECTION_ACCEPTED_FOR_PROCESSING does not modify the original evidence, graph, bank record or transaction. It records that a separate controlled correction step is required. The API remains synthetic-only; all writes are disabled outside demo mode until RBAC and source governance exist.

## Future correction controls
A production correction process must preserve the original record and append a correction event with reason, old/new value references, actor, authority, time, source, approval and downstream propagation status. It must update or invalidate dependent graph edges and risk explanations without erasing the audit trail, and must provide the citizen with a clear status and review route.