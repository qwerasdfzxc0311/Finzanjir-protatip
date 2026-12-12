# FINZANJIR implementation status

Updated: 2026-12-12

| Capability | Current state | Evidence |
|---|---|---|
| Synthetic risk scoring | Implemented in prototype; weights not calibrated | `finzanjir_app/risk.py` |
| Formal source signal catalogue | 15 base + 10 small-signal examples + 6 future advanced entries; read-only, not active | `finzanjir_app/signal_registry.py`, `/api/signals/registry` |
| Event-level SIG detector | 15 deterministic synthetic shadow checks; no score/Case/bank action | `finzanjir_app/signal_detector.py`, `/api/signals/detect-synthetic` |
| Signal event intake | Tenant-scoped synthetic event persistence, SHA-256 idempotency and audit event | `signal_events`, `/api/signal-events` |
| Case signal-event correlation | Explicit reviewer link between an existing Case and stored signal event; idempotent, no score effect | `case_signal_events`, `/api/cases/{case_id}/signal-events` |
| Indicator provenance | Optional synthetic evidence references, timestamps and limitations; source authentication not verified | `finzanjir_app/risk.py`, `POST /api/demo/run` |
| Explainable indicator contributions | Implemented in prototype | API response reason codes |
| Case creation | Implemented in prototype | SQLite demo store |
| Case graph | Evidence-backed synthetic edges within one Case; no inference | `case_graph_edges`, `/api/cases/{case_id}/graph` |
| Cross-Match | Tenant-scoped exact-reference search over explicit synthetic graph edges only | `/api/cross-match`; no fuzzy identity resolution or risk-score effect |
| Human review | Implemented in prototype | Review API + audit event |
| Case outcomes/feedback | Synthetic outcome records are audited; never eligible for production calibration | `/api/cases/{case_id}/outcomes` |
| Citizen appeal/correction intake | Synthetic-only request and review workflow; actual correction is a separate controlled step | `/api/cases/{case_id}/appeals`, `/api/appeals/{appeal_id}/review` |
| Hash-chained audit | Implemented in prototype | Audit verification endpoint |
| Tenant-scoped reads/writes | Prototype-level | `X-Tenant-ID` filter; not production isolation |
| Research hypothesis validation | Synthetic-only validation record workflow; never activates scoring | `finzanjir_app/research_validation.py`, `/api/research/validations` |
| 16-layer readiness view | Status declared, not certified | `GET /api/readiness` |
| 16-layer requirements register | 24 source requirements and test methods; all source statuses remain proposed/unapproved | `finzanjir_app/requirements_registry.py`, `/api/requirements` |
| Live bank API | Disabled | No credentials or connector |
| Cross-bank exchange | Disabled | No data-sharing contract |
| Transaction block/freeze/reversal | Not supported | No bank action endpoint |
| Production storage | Not ready | SQLite prototype only |
| Production authentication/RBAC | Not ready | Optional single API key is not enterprise IAM |
| Independent security/model audit | Not completed | Required before pilot |

## Next engineering gates

The research validation workflow (including a persisted synthetic source reference), privacy checks and dashboard entry form are implemented on branch `implementation/research-validation-gate-v1`; GitHub Actions run 275 passed 40 tests on SQLite and 40 tests on PostgreSQL, and the dashboard JavaScript syntax check passed. The change is not deployed to Render or merged to `main`. The workflow records synthetic assessment metadata only; it does not validate external evidence, grant legal authority, or activate SINBAD/ATMOS as Risk Engine indicators. The API rejects email addresses, long numeric identifiers and explicitly sensitive identifier field names in free-text validation metadata.


1. Add managed PostgreSQL and database-enforced tenant isolation.
2. Replace single API-key option with bank SSO/OIDC, scoped service identities and MFA.
3. Add event idempotency, signed message envelopes, schema registry and replay protection.
4. Add configurable rule governance, approvals, rollback and shadow evaluation.
5. Add privacy retention/deletion workflows and auditable data export.
6. Add observability, SLOs, backup/restore and incident response drills.
7. Add bank-specific adapter only after written authorisation and an approved field-level data contract.
8. Complete penetration testing, threat modelling, independent model validation and legal review.

A successful build or synthetic test is not production readiness, bank integration, legal compliance or security certification.
