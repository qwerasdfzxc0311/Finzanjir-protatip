# Case graph and Cross-Match boundary

## Implemented synthetic graph slice
- A graph edge must be explicitly submitted with source entity type/reference, relationship type, target entity type/reference, timezone-aware observation time, limitations and an evidence reference.
- The evidence reference must already exist in the same Case evidence registry. Edges cannot be added using an invented/unattached evidence reference.
- Graph reads return only the nodes and edges explicitly recorded for that Case.
- Declared confidence is retained as caller-provided metadata; it is not treated as independently verified.
- Every edge is marked source_authentication=not_verified and risk_score_effect=false.
- Duplicate edge/evidence combinations are rejected and graph changes are written to the Case audit chain.

## What this is not
This is not a production Fraud Graph, cross-bank graph, identity resolution service, automated Cross-Match, or proof of common control. It performs no inference and no cross-Case matching. Shared device, phone, IP or other relationship is context only. The entity labels and relationship vocabulary are prototype schema choices, not a claim that every bank provides these fields.

## Required next gates
Before cross-Case correlation: approve a bank-specific data contract and lawful purpose; authenticate each source; define entity identifier semantics and collision handling; define temporal validity and relationship provenance; test false matches and shared-device/network alternatives; implement RBAC and tenant isolation; obtain expert approval; and ensure corrections/deletions propagate through graph and audit references.