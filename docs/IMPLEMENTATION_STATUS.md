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

The research validation workflow (including a persisted synthetic source reference), privacy checks and dashboard entry form are implemented on branch `implementation/research-validation-gate-v1`; GitHub Actions run 294 passed 41 tests on SQLite and 41 tests on PostgreSQL, and the dashboard JavaScript syntax check passed. The change is not deployed to Render or merged to `main`. The workflow records synthetic assessment metadata only; it does not validate external evidence, grant legal authority, or activate SINBAD/ATMOS as Risk Engine indicators. The API rejects email addresses, long numeric identifiers and explicitly sensitive identifier field names in free-text validation metadata.


1. Add managed PostgreSQL and database-enforced tenant isolation.
2. Replace single API-key option with bank SSO/OIDC, scoped service identities and MFA.
3. Add event idempotency, signed message envelopes, schema registry and replay protection.
4. Add configurable rule governance, approvals, rollback and shadow evaluation.
5. Add privacy retention/deletion workflows and auditable data export.
6. Add observability, SLOs, backup/restore and incident response drills.
7. Add bank-specific adapter only after written authorisation and an approved field-level data contract.
8. Complete penetration testing, threat modelling, independent model validation and legal review.

A successful build or synthetic test is not production readiness, bank integration, legal compliance or security certification.


## 16-layer governance architecture — implementation increment

The branch now exposes a governed layer catalogue through `GET /api/layers` and `GET /api/layers/{layer_id}`, backed by `finzanjir_app/layer_governance.py`. It defines all 16 layers, explicit status labels, current implementation limits, control objectives, dependencies, linked source requirement IDs and next gates. Three cross-cutting control groups cover security/access, fault tolerance/replay safety and release governance.

The dashboard renders the same API-backed architecture rather than maintaining a separate hard-coded layer list. API tests check all 16 IDs, dependency references, required control metadata, unknown-layer handling and the explicit non-production boundaries.

Status labels are conservative: `partial`, `boundary_enforced`, `not_implemented` and `blocked`. They are not certification, legal approval, bank acceptance or proof that a control is production-ready. The source requirement register remains `TAKLIF / TASDIQLANMAGAN`. Bank integration remains disabled; transaction blocking/freezing/reversal remains unsupported. No changes are deployed to Render or merged to `main`.


## Requirement-to-test traceability increment

Added `finzanjir_app/traceability.py` and `GET /api/traceability`. The endpoint maps REQ-001…REQ-024 to exact test function names found in `tests/test_platform.py`, distinguishes partial/boundary/blocked coverage from missing direct tests, and records a specific gap for every requirement. It deliberately sets `ci_pass_claim=false`: source-code mapping is not itself a CI pass, full acceptance or independent evaluation.

Current source inspection maps all 24 requirements to exact test functions. Two additional tests now check that mapped test names exist and that CI contains dashboard JavaScript, SQLite and PostgreSQL validation jobs. This is mapping evidence, not independent acceptance. GitHub branch protection and mandatory reviewer approval are not enabled, so CI is not yet a hard merge blocker. Several mapped requirements remain only partially covered; for example, a production write lock does not prove field-level disclosure or egress enforcement.

The dashboard now renders the requirement-to-test map and explicitly visible gaps. The architecture API and traceability API are read-only; no new production write path was opened.


## L10 Privacy & Data Lifecycle — synthetic workflow increment

Added `finzanjir_app/governance_workflows.py` with tenant-scoped retention policy records, disposition requests, review transitions and audit-chain events. API endpoints:
- `GET/POST /api/privacy/retention-policies`
- `GET/POST /api/privacy/disposition-requests`
- `POST /api/privacy/disposition-requests/{request_id}/review`

The dashboard can create a synthetic retention policy and a retention/archive/deletion review request. A review approval means `APPROVED_PENDING_MANUAL_EXECUTION` only. It does not delete, archive, anonymise or alter source records, backups or audit history. Retention enforcement is explicitly disabled. No lawful retention period is assumed to be approved.

## L11 Security Incident Response — synthetic workflow increment

Added a tenant-scoped incident register, event history and controlled status transitions:
- `GET/POST /api/security/incidents`
- `GET /api/security/incidents/{incident_id}`
- `POST /api/security/incidents/{incident_id}/updates`

Transitions are explicit: OPEN → TRIAGED → CONTAINMENT_RECOMMENDED → MONITORING → CLOSED, with limited re-triage from MONITORING. Invalid transitions are rejected. Each event is recorded in the tenant audit chain. The dashboard supports synthetic incident intake and reviewer status updates.

No automated containment, network isolation, credential revocation, external notification, bank action or recovery drill is implemented. The API records recommendations and status only. L10/L11 free-text fields reuse the synthetic metadata guard against email addresses, long numeric identifiers and sensitive identifier field names.

Tests added for retention policy creation/version collision, tenant-scoped disposition review, non-destructive approval, invalid re-decision, incident lifecycle, invalid transitions, tenant isolation, timezone-aware detection timestamps, PII guard and readiness status. CI run #335 is pending at the time of this update; do not treat the tests as passed until its SQLite, PostgreSQL and JavaScript steps complete successfully.


L10 additional governance hardening: disposition requests now require any referenced retention policy to match the requested data category. The requester cannot review their own request; a different actor must record the review. These checks are covered by a dedicated regression test. This is a prototype separation-of-duties guard, not verified identity or production RBAC.

Latest verification: GitHub Actions run #350 on commit `cc1149c26d558582f90c0db86c887d73d9630d38` completed successfully. Dashboard JavaScript syntax passed; SQLite suite: 51 passed; PostgreSQL suite: 51 passed. Three deprecation warnings remain from Starlette/httpx and FastAPI startup event usage. The run is test evidence for this commit, not production certification.


## L12 Knowledge Governance & AI Reliability — synthetic workflow increment

Added `finzanjir_app/knowledge_governance.py` and APIs:
- `GET/POST /api/knowledge/entries`
- `POST /api/knowledge/entries/{entry_id}/review`
- `GET /api/knowledge/answer/{topic_key}`

Knowledge entries are versioned and retain a synthetic source reference, source title/locator, evidence summary, uncertainty, conflict notes and reviewer trail. Entries begin in `REVIEW_REQUIRED`; the author cannot review their own entry. Conflicting claims cannot be approved. A newly approved version supersedes the previous approved demo entry for the same topic. Unknown topics return `INSUFFICIENT_EVIDENCE` with no answer. An available answer includes its source locator and `source_authentication=not_verified`; it is explicitly demo-only and has no Risk Engine effect.

The dashboard now supports creating a knowledge entry, reviewing it for demo use, and looking up an approved demo answer by exact topic key. No LLM generation, public-source ingestion, source authentication or independent answer-quality evaluation is claimed.

Tests cover unknown-answer abstention, reviewer separation, source metadata, approval, conflicts, version supersession, PII rejection and non-synthetic rejection. GitHub Actions run #368 on commit `5e451af5076713c523bda2646b66373291c0358d` passed: dashboard JavaScript syntax, SQLite 55 passed, PostgreSQL 55 passed. Three deprecation warnings remain. The test evidence applies to this source commit; any later docs-only update does not alter source code.


## L15 Performance & Capacity Management — synthetic benchmark increment

Added `finzanjir_app/performance.py` and read-only endpoints `GET /api/performance/profile` and `GET /api/performance/benchmark?iterations=N`. The benchmark is bounded to 1–500 in-process synthetic rule evaluations, reports min/median/p95/max/mean latency and approximate local throughput, and records no Case, audit or database writes. HTTP concurrency, database throughput, memory, multi-instance capacity, saturation and recovery remain unmeasured; no SLO is defined and no capacity certification is claimed.

## L16 Impact & Harm Reduction — synthetic metric harness increment

Added `finzanjir_app/impact.py` with `GET /api/impact/metric-definitions` and `POST /api/impact/evaluate-synthetic`. The endpoint calculates TP/FP/TN/FN, precision, recall, false-positive rate, false-negative rate, specificity and accuracy with explicit denominators, plus cohort breakdowns. Zero denominators return null. Input labels must be explicitly synthetic; outputs are not feedback eligible, do not calibrate rules and make no causal or real-world impact claim. Pilot baseline and authorised real labels remain unavailable.

Dashboard controls now run the bounded L15 benchmark and a fixed synthetic L16 example. Regression tests cover read-only benchmark behavior, iteration bounds, confusion matrix values, cohort grouping, null denominators and non-synthetic rejection.

Latest verification: GitHub Actions run #391 passed on code commit `6414b3dea633151c23fbb0941d4cb502cfcce85d`. Dashboard JavaScript syntax passed; SQLite 59 passed; PostgreSQL 59 passed. Three deprecation warnings remain. Docs-only updates after this commit do not change source code.

## Repository/deployment correction note

Two L15/L16 module files were briefly created on the default `main` branch by mistake; they were not imported by the then-current `main.py`. Both files were deleted from `main`. Render auto-deployed the intermediate commits; the corrective deployment for revert commit `84483666c36983cea9409ecf68c7901bd0e364cf` is now reported `live`. The two module files are absent from `main` and exist only on `implementation/research-validation-gate-v1`. The Render service configuration remains linked to `main`; the branch implementation remains unmerged and undeployed. This incident must not be described as “main/Render never changed”.


## L04 Human Oversight, L06 Data Disclosure and L09 Citizen Transparency — access policy contract

Added `finzanjir_app/access_governance.py` with a default-deny role permission matrix, explicit prohibited bank/credential actions, and field visibility sets for Case, Evidence and Appeal resources. API:
- `GET /api/access/policy`
- `POST /api/access/evaluate`
- `GET /api/access/fields/{role}/{resource}`

The policy denies unknown roles/actions and explicitly denies bank transaction execution, blocking/freezing/reversal and credential/secret reads. Citizen, analyst, reviewer, privacy officer, security officer, auditor, bank operator and system administrator permissions are described. Field sets are role/resource-specific and sensitive fields are excluded. Dashboard displays the policy matrix.

Critical limitation: this is a declarative policy contract only. It is not connected to verified principals, authentication/session identity, endpoint dependencies, response serializers or export execution. Production RBAC/ABAC is not implemented; production writes remain disabled. Demo tenant pinning is not production tenant isolation.

Tests cover default deny, role permissions, explicit prohibited actions, sensitive field exclusion, unknown roles and updated readiness states. GitHub Actions run #415 passed on code commit `750e81102dbabbee5c32a27d71888efd8b376b65`: dashboard JavaScript syntax passed; SQLite 62 passed; PostgreSQL 62 passed. Three deprecation warnings remain.


## Registry consistency and L13 regression increment

The requirement catalogue was reconciled with implemented synthetic workflows: REQ-010 (retention/disposition review), REQ-011 (incident lifecycle), REQ-012 (versioned knowledge review), REQ-015 (bounded synthetic benchmark), REQ-022 (idempotent synthetic intake) and REQ-023 (synthetic impact metrics) now describe their actual partial coverage rather than stale `not_implemented` labels. Physical deletion, operational containment, source authentication, production load tests, transactional outbox recovery and pilot measurement remain open.

Two direct tests were added for REQ-020 and REQ-024. The first checks that every requirement-to-test mapping resolves to an actual test function. The second checks that CI runs dashboard JavaScript, SQLite and PostgreSQL validation. These tests do not establish independent evaluation or enforce GitHub merge protection. The active branch currently has no branch protection; mandatory status checks and reviewer approval must be configured separately before treating CI as a release blocker.


## L13 persisted verification evidence ledger — 2026-12-13

Added `finzanjir_app/verification_evidence.py` and the following API routes:
- `POST /api/verification/runs` — record a synthetic, operator-supplied CI run metadata record.
- `GET /api/verification/runs` — list records for the server-pinned demo tenant or authenticated tenant.
- `GET /api/verification/runs/{evidence_id}` — retrieve one record within the resolved tenant.
- `GET /api/verification/runs/{evidence_id}/verify` — recompute and compare the stored record hash.

Each record stores provider/run identifiers, workflow/event/conclusion, exact commit SHA and branch, a non-secret environment fingerprint, test-summary counters, linked REQ identifiers, optional SHA-256 artifact digest/status, recorded actor/time and a record hash. Creation is idempotency-protected by tenant/provider/run ID; duplicate run IDs return conflict and records are not overwritten. Creation appends a hash-chained audit event. SQLite and PostgreSQL use the same schema.

Important evidence boundary: the API does not fetch or cryptographically verify GitHub Actions. A successful result entered through this API is marked `operator_supplied_unverified`; it is not a GitHub attestation, immutable external artifact, independent reviewer rerun, or proof that the linked requirement passed. The artifact digest is optional and an unattached artifact is shown explicitly. Production writes remain disabled by the existing write guard. The dashboard now lists stored L13 records and lets a reviewer check the stored record hash. It does not create or import GitHub records automatically. A GitHub-authenticated evidence importer, signed artifact provenance and independent reviewer rerun remain future work.

Two API tests cover persistence, retrieval, audit verification, duplicate rejection, synthetic-only input and requirement-ID validation. The tests are mapped to REQ-013, REQ-017 and REQ-019. Do not claim L13 complete: this increment creates the persisted evidence ledger only.


## L14 Bank Integration Readiness — auditable checklist increment

Added `finzanjir_app/bank_readiness.py` and tenant-scoped endpoints:
- `GET /api/integration/readiness/profile`
- `GET /api/integration/readiness`
- `GET /api/integration/readiness/{readiness_id}`
- `POST /api/integration/readiness`

The checklist records six prerequisites from the source architecture: written agreement, field-level data contract, security review, bank sandbox, test evidence and operational owner. Each state is explicitly `missing`, `documented_unverified` or `reviewed_pending_authorisation`. Records are append-only at the API level, tenant-scoped and hash-linked to the audit chain.

Even if every checklist item is marked `reviewed_pending_authorisation`, the result is only `READY_FOR_INDEPENDENT_AND_BANK_APPROVAL`; the system never enables a connection, accepts credentials, transmits customer data or performs bank actions. Source evidence remains operator-supplied and unverified. The live integration remains blocked until written bank/legal/security authorisation and independent verification exist.


## 2026-12-13 — L14 readiness and L16 harm-measurement expansion

L14:
- Added `finzanjir_app/bank_readiness.py` with persisted, tenant-scoped readiness records and audit-chain events.
- APIs: `GET /api/integration/readiness/profile`, `GET /api/integration/readiness`, `GET /api/integration/readiness/{readiness_id}`, `POST /api/integration/readiness`.
- Six readiness gates: written agreement, data contract, security review, sandbox, test evidence and operational owner. Each gate records missing, documented-unverified or reviewed-pending-authorisation.
- Even when all gates are marked reviewed-pending-authorisation, the result is only ready for independent and bank approval. External connection, credentials, customer-data transfer and bank actions remain disabled.
- Dashboard includes the L14 checklist and saved record view. Entries remain operator-supplied and unverified.

L15:
- Corrected p95 to the nearest-rank percentile formula. Benchmark remains bounded to 1–500 in-process synthetic rule evaluations and read-only.
- HTTP concurrency, database throughput, queue lag, memory, saturation, multi-instance capacity, disaster recovery and SLOs remain unmeasured. No capacity certification is claimed.

L16:
- Expanded synthetic-only measurement to include appeal submissions/upheld appeals, correction latency, repeat-error counts, privacy-incident counts and synthetic bank recovery outcomes, overall and by cohort.
- Added explicit denominators and deterministic SHA-256 fixture digest. Duplicate sample references are rejected; an upheld appeal requires a submitted appeal.
- No real-world labels, pilot baseline, causal effect, calibration or recovery performance is claimed.

All these changes remain on `implementation/research-validation-gate-v1`. CI must pass on the final branch SHA before the increment is considered verified. PR #1 remains Draft/unmerged; Render/main is not changed.


## L13 reproducible CI evidence retention — verified 2026-12-13

The CI workflow now writes a run manifest and retains separate JUnit XML reports for SQLite and PostgreSQL using GitHub Actions artifacts:
- `artifacts/ci-run-manifest.json`: workflow run ID/number, event, ref, commit SHA, runner OS, Python/platform versions and PostgreSQL service image.
- `artifacts/sqlite-junit.xml` and `artifacts/postgresql-junit.xml`: separate test result reports.
- Artifact upload runs with `if: always()` and 30-day retention. GitHub's artifact API supplies an archive SHA-256 digest.

Verified branch commit: `4fdc3d74ee82d057469ba8fd69b5aaa1e8c022c0`.
- Actions #493 (push): success; dashboard JavaScript syntax passed; SQLite 70 passed; PostgreSQL 70 passed; artifact upload succeeded.
- Actions #494 (pull request): success; same test matrix passed; artifact upload succeeded.
- Push artifact digest: `sha256:1fe86b2b33d7ab2006fe36fbaf1a58292c71a47448950e61f943c0e0625c82ec`.
- PR artifact digest: `sha256:cfaed7b769345d5aa06debb83539b3df79481c6e5a7105a295a16c90ad0e1fd0`.

These artifacts improve repeatability and preserve test output; they are not signed attestations, do not authenticate external sources, and do not establish independent evaluation. Branch protection remains disabled. PR #1 remains Draft/open/unmerged. No main-branch write, merge or Render deployment was performed.


## Cross-layer pilot/production release evidence gate — verified 2026-12-13

Added `finzanjir_app/release_gate.py` and read-only `GET /api/release/gate?target=pilot|production`. The evaluator composes the 16-layer architecture, access policy, L14 readiness profile, L15 performance profile, L16 metric definitions, REQ→TEST traceability, L13 evidence records and storage backend into explicit release blockers. The dashboard now renders the pilot blockers and required evidence.

The gate is intentionally conservative and currently returns `BLOCKED` for both pilot and production. It does not deploy, merge, enforce GitHub branch protection or enable any external connection. Production PostgreSQL configuration alone does not satisfy the durability gate; verified backup/restore, tenant isolation and operations acceptance are still required.

Verified code commit: `0dd3d6ef3b84e489467beb122400a1c4ddaca8b6`.
- Actions #507 (push) and #508 (pull request) both passed.
- Dashboard JavaScript syntax passed.
- SQLite: 71 passed, 3 warnings.
- PostgreSQL: 71 passed, 3 warnings.
- Both runs uploaded CI manifest and JUnit artifacts.
- Push artifact digest: `sha256:5aaf093e327111d9c77b3b52c4bfe0a80a7cf5f46c5ea675493f5c9230c160c9`.
- PR artifact digest: `sha256:5bb1ace73f1dd68fe2cf757df62a6cad66097e065ea3539e0271a74c934df157`.

The artifact manifests are unsigned CI execution metadata, not authenticated GitHub attestations or independent reviewer reports. Branch protection remains disabled; PR #1 remains Draft/open/unmerged. No main-branch write, merge or Render deployment was performed.


## 2026-12-13 — L14/L15/L16 evidence and dashboard increment

### L14 — bank integration readiness record integrity
- Added `verify_bank_readiness` and read-only `GET /api/integration/readiness/{readiness_id}/verify`.
- The endpoint recomputes the stored readiness record hash and returns `valid` or `tampered_or_corrupt`. It explicitly reports `source_documents_authenticated=false` and never enables a connection.
- Added regression coverage for valid records, tamper detection and the server-pinned synthetic demo tenant. The demo tenant intentionally ignores caller-supplied tenant headers; this is not a production tenant-isolation proof.

### L15 — bounded concurrency probe
- Added `run_synthetic_concurrency_benchmark` and `GET /api/performance/concurrency-benchmark?workers=1..8&iterations=1..500`.
- Reports wall-clock duration, per-operation min/median/P95/max/mean, worker durations and approximate throughput. The probe writes no database or audit records.
- It measures only in-process Python thread contention. It is not an ASGI/HTTP, database, network, queue, multi-instance, saturation or recovery test; no SLO or capacity certification is claimed.

### L16 — KPI governance and harm denominators
- Expanded synthetic harm outputs with repeat-error rate and denominator, privacy-incident rate and denominator, correction-latency median/P95 and explicit recovery denominator.
- Added a 13-field KPI specification contract covering objective, definition, formula/unit, population/denominator, exclusions, source/timestamp, period, baseline, target/acceptance threshold, version/environment, owner, evidence and limitations.
- Baseline remains unavailable until an authorised pilot; targets and acceptance thresholds must be approved before pilot; independent recalculation is required for material KPIs. No real-world harm-reduction claim is made.

### Dashboard integration
- L14 records now expose a hash-integrity verification control.
- L15 panel now runs both sequential and bounded multi-thread synthetic benchmarks.
- L16 panel displays harm denominators and KPI governance status.

### Verification
Code/dashboard commit: `310a0d3f10f624d048e89d46608ae47bf261344a`.
- Actions #529 (push) and #530 (pull request) both passed.
- Dashboard JavaScript syntax passed.
- SQLite: 74 passed, 3 warnings.
- PostgreSQL: 74 passed, 3 warnings.
- Push artifact digest: `sha256:bfa07eda8c3df02764f799101e5c5c611f71929af11d7f76a45fc31fdddd3a0e`.
- PR artifact digest: `sha256:9e91faf7c33e23b0cf5c93dece97debcd96032f10df546180b5855353ab3f9f9`.
- The earlier #525/#526 run exposed an incorrect test assumption about tenant selection in demo mode; the test was corrected to assert the documented server-pinned demo behavior. The corrected #527/#528 run passed 74 tests on both backends, and #529/#530 revalidated the dashboard-integrated changes.
- CI artifacts are retained for 30 days. These are unsigned test-run artifacts, not signed attestations or independent review. GitHub documentation advises against attesting frequent test-only builds; artifact attestations should be reserved for release artifacts intended for consumers.

PR #1 remains Draft/open/unmerged. No merge, main-branch write or Render deployment was performed. Pilot and production release gates remain blocked.


## 2026-12-13 — L13 append-only finding → change → retest chain

Added an append-only L13 verification finding event ledger in `finzanjir_app/verification_evidence.py`:
- `POST /api/verification/findings`: opens a finding only when its source CI evidence exists in the same tenant, the requirement is present on that run, and the named test is mapped to that requirement in the repository traceability register.
- `POST /api/verification/findings/{finding_id}/events`: records controlled transitions OPEN → FIX_IN_PROGRESS → RETEST_PASSED_PENDING_INDEPENDENT_REVIEW, with REOPENED paths for regression.
- `GET /api/verification/findings` and `GET /api/verification/findings/{finding_id}`: list current findings and full append-only event history.
- `GET /api/verification/findings/{finding_id}/verify`: verifies each event hash and previous-event hash link.

A passed retest requires a different commit from the source finding run, a successful CI conclusion, and the same requirement ID on the retest evidence. The system deliberately stops at `RETEST_PASSED_PENDING_INDEPENDENT_REVIEW`; it does not allow a synthetic operator to mark an independent review complete. All records remain operator-supplied and unauthenticated. The append-only finding events are also linked to the existing audit chain.

The dashboard now allows opening a finding from an L13 evidence record, recording the defect and change reference, linking a later successful retest run and checking the finding hash chain. The UI clearly states that independent review is still required.

Verified code/dashboard commit: `588107c8c6fa53a40d881ec126cb4f9290c906a2`.
- Actions #541 (push) and #542 (pull request) both passed.
- Dashboard JavaScript syntax passed.
- SQLite: 76 passed, 3 warnings.
- PostgreSQL: 76 passed, 3 warnings.
- Push artifact digest: `sha256:e50b2cfc02e872386b3b4c4b5a28e8bc0a8fd882d2b2ff0f4d3a9269989aef49`.
- PR artifact digest: `sha256:1e4d5cff7462ef3ca8dd9c1267a8b7ae61d06ae8331df68798b63b8081eff2a6`.

This is synthetic traceability evidence, not a signed GitHub attestation or independent reviewer approval. Artifact retention is 30 days. PR #1 remains Draft/open/unmerged; no main-branch write, merge or Render deployment. Pilot and production release gates remain blocked.


## 2026-12-13 — L14 minimised bank data-contract registry

Based on the dossier's integration/security requirements, each data category must have an agreed purpose, authorised role, retention period, transmission channel and archive/deletion handling; the current prototype must not be represented as live bank integration. Added a versioned synthetic contract-metadata registry:
- `POST /api/integration/data-contracts`, `GET /api/integration/data-contracts`, `GET /api/integration/data-contracts/{contract_id}`, and `GET /api/integration/data-contracts/{contract_id}/verify`.
- Captures partner/contract/version, purpose and purpose detail, authorised role, allowlisted fields, retention days/trigger, proposed channel, lawful-basis status and data-residency status.
- Field allowlist currently includes bank name, card last four, event timestamp, transaction reference, amount minor units, currency, and pseudonymous device/IP/recipient/signal/risk/case references. CVV, OTP, PIN, passwords, secrets, tokens and full PAN are not accepted.
- Duplicate contract versions are rejected. Stored record hashes are verifiable and each creation is audited.
- Contract profile is included in the cross-layer release gate. A recorded contract is not authenticated approval; lawful basis, residency, bank signature and external connection remain false/disabled.
- Dashboard now supports creating and verifying minimised contract metadata.

Verified code checkpoint: `1372cbeba98a7e8fcd7384feddcb88b074de57ec`.
- Actions #562 (push) and #563 (pull request) both passed dashboard JavaScript syntax.
- SQLite: 78 passed, 3 warnings.
- PostgreSQL: 78 passed, 3 warnings.
- Push artifact digest: `sha256:f5800ab1f7d6a87542eb8781d64f96c44e92cd442932bffa530e5f80184b2d78`.
- PR artifact digest: `sha256:354e7ffb4b504682e0e7ee64d122771f707c2c86a9db8dfa95621df487f5e588`.

No bank API, credentials, live data exchange, mTLS session or legal approval was configured. PR #1 remains Draft/open/unmerged; no main-branch write, merge or Render deployment. Pilot/production remain blocked.


## 2026-12-13 — L15 bounded database roundtrip probe

Added `run_storage_roundtrip_benchmark` and `POST /api/performance/storage-benchmark`.
- Accepts only synthetic requests and at most 100 rows per run; mutating route is protected by the existing write guard and returns 503 outside demo mode.
- Measures insert latency distribution (min/median/P95/max/mean), select total, delete total, elapsed time and approximate insert throughput on the configured SQLite or PostgreSQL backend.
- Uses a unique run ID, verifies the exact row count, deletes the synthetic rows before transaction commit and verifies no rows remain. It does not write business records or audit events and does not persist the measurement result.
- Dashboard now exposes the database roundtrip probe beside sequential and multi-thread rule benchmarks.
- This is a bounded database roundtrip probe, not an HTTP/ASGI load test, production database throughput certification, connection-pool test, queue test, network saturation test, multi-instance test or failover/DR test. Production SLO remains undefined and capacity remains uncertified.

Verified code/dashboard commit: `dcb570e4f5ebf3d1c2e3ecf7e82175fd67e6a614`.
- Actions #580 (push) and #581 (pull request) both passed dashboard JavaScript syntax.
- SQLite: 79 passed, 3 warnings.
- PostgreSQL: 79 passed, 3 warnings.
- Push artifact digest: `sha256:86196119cde7be65cea978864e24c279ac11893b5b7b84f6f453d66ee3bc9214`.
- PR artifact digest: `sha256:7486dcb11355140b26fb878fa80e389d37c8f74fad5d8168032c0971eba03ac4`.

PR #1 remains Draft/open/unmerged. No main-branch write, merge or Render deployment. Pilot/production release gates remain blocked.


## 2026-12-13 — L16 cohort sample and fairness gate

- Synthetic cohort outputs now carry explicit sample-governance metadata: sample count, minimum-sample threshold status, baseline status, interpretation limits and independent fairness-review requirement.
- Cohort comparison is always disabled in the prototype. A minimum sample threshold and pilot baseline must be approved before pilot; independent fairness/harm review is required before any cohort comparison. No sensitive-attribute inference is performed.
- KPI definitions now expose cohort governance status; dashboard states that cohort comparison is not authorised and that the threshold must be approved before pilot.
- Synthetic confusion-matrix and harm metrics remain descriptive only; no causal impact, model calibration or real-world harm reduction is claimed.

Verified code/dashboard commit: `c2e33fec47f8afc5dea19fd0ea36b7a81d64cb33`.
- Actions #588 (push) and #589 (pull request) both passed dashboard JavaScript syntax.
- SQLite: 79 passed, 3 warnings.
- PostgreSQL: 79 passed, 3 warnings.
- Push artifact digest: `sha256:a91807144f67deaf244f1c468e164d8200af8d81f5ad43a333af9324fd05cb0d`.
- PR artifact digest: `sha256:b06ae3480ab064b4208b065dd4f1407f11f3197b583924a8f82793ae2465a061`.

PR #1 remains Draft/open/unmerged; no main-branch write, merge or Render deployment. Pilot/production release gates remain blocked.


## 2026-12-14 — L13 second-person review attestation

- Added `POST /api/verification/findings/{finding_id}/review` with explicit synthetic-only decision (ACCEPT/REJECT), note and reviewer actor identifier.
- Review is permitted only after a successful retest is linked. The reviewer identifier must differ from every prior actor identifier in that finding's event chain. Rejected findings can return to `FIX_IN_PROGRESS`; accepted findings are marked `REVIEW_ACCEPTED_UNVERIFIED` rather than a verified/production closure.
- The review event is append-only, audited and included in the finding hash chain. Hash verification now returns the recorded review state.
- Dashboard provides accept/reject controls for a second-person actor identifier.
- Important limitation: actor identifiers are operator-supplied strings. No authenticated identity, independent reviewer account, RBAC enforcement or cryptographic reviewer signature is established by this feature. It is a second-person attestation workflow, not proof of independent review.

Verified L13 code checkpoint before this follow-up: `01ae25cea837cb41b4d89b02c4224479449ebe69`.
- Actions #604 (push) and #605 (pull request) passed dashboard JavaScript syntax.
- SQLite: 79 passed, 3 warnings.
- PostgreSQL: 79 passed, 3 warnings.
- Push artifact digest: `sha256:2bfb6a3b2fbcd9910844a3ba13d8222e2e2ad003c3e835476d5afb5573633a6a`.
- PR artifact digest: `sha256:8c52ccf0b68acab101d1399616a6467b945e25985dee08eafaab43b27f2810c3`.
- The prior checkpoint #602/#603 failed one assertion because the test expected the pre-review status after a review event. The assertion was corrected to expect the latest review state; #604/#605 then passed.

The subsequent hash-verification status propagation, regression assertion and traceability wording were verified on documentation checkpoint `348ad4d727eb6e706c886577156ef9fe6d1feac9`: Actions #612 (push) and #613 (pull request) both passed. Dashboard JavaScript syntax passed; SQLite 79 passed, 3 warnings; PostgreSQL 79 passed, 3 warnings. Push artifact digest: `sha256:3627a30e9522a506658a72addeec6cd537d55115a20d39183fc4af197b7868de`. PR artifact digest: `sha256:6e6b2dfe6eb6b3c27bd41cabcf0d473ae48bbefc29dcd28377fdad64b0da561e`. Artifacts are unsigned CI run records, not authenticated reviewer identities or signed release attestations. PR #1 remains Draft/open/unmerged. No main-branch write, merge or Render deployment. Pilot/production remain blocked.


## 2026-12-14 — L06 disclosure policy preview verified

- Added `POST /api/disclosure/evaluate`, a read-only, synthetic-only dry-run evaluator for role, resource, purpose, recipient allowlist, requested fields, operator-declared lawful-basis status and consent/exception status.
- Evaluator checks role-purpose mapping, recipient reference, and requested fields against role/resource field sets; sensitive and unknown fields are denied.
- Successful result is `PREVIEW_ONLY`, never `ALLOW`. External sharing and export execution remain disabled for every outcome. The evaluator does not create a download, serialize a live case, or transmit data.
- Identity, recipient ownership, lawful basis and consent remain unauthenticated/operator-supplied. The preview is not a disclosure authorisation and is not connected to production serializers/exports.
- Dashboard now exposes the dry-run fields and displays preview/denied fields plus the non-enforcement limits.
- L06 architecture next gate now states the remaining work: authenticated identity, independently verified recipient and lawful basis/consent, serializer field filtering, and approval before any export.
- Regression tests cover allowed preview, sensitive field denial, role/purpose mismatch, unlisted recipient and non-synthetic input. REQ-006 traceability updated.

Verified code checkpoint: `49eafbb1f9428afe87a16b5b7ad2b9a41491ef88`.
- Actions #628 (push) and #629 (pull request) both passed dashboard JavaScript syntax.
- SQLite: 81 passed, 3 warnings.
- PostgreSQL: 81 passed, 3 warnings.
- Push artifact digest: `sha256:1313db41e0a9844b2542799bdbeee193a6bbf451b7ca61b2d0ea3347565357ab`.
- PR artifact digest: `sha256:8d6432267d5fb85b19d1a93c824bf94f157336d12e7616642a029693c2f6e1f9`.
- Artifacts are unsigned CI execution records, not signed release attestations or independent reviewer evidence.

PR #1 remains Draft/open/unmerged. No main-branch write, merge or Render deployment. Pilot/production remain blocked.


## 2026-12-14 — L07 synthetic action-intent governance verified

- Added `finzanjir_app/automation_governance.py` with tenant-scoped `automation_action_intents` persistence, idempotency key uniqueness, audit events and human-review status transitions.
- Allowed synthetic intent types are limited to `case_escalation_request`, `citizen_notification_preview` and `security_incident_escalation_request`. Transaction block/freeze/reverse, bank action execution, credential revocation and account lock are not accepted.
- Conflicting payload reuse of an idempotency key is rejected; identical retries return the original intent. Requester cannot review their own intent. A second actor can APPROVE/REJECT, but actor identity is operator-supplied and unauthenticated.
- Even `APPROVED_UNVERIFIED` does not execute anything. No external/bank action endpoint exists; execution is always disabled. No timeout/retry/outbox/safe-stop orchestration or fault-injection suite exists yet.
- APIs: `GET /api/automation/intents`, `POST /api/automation/intents`, `POST /api/automation/intents/{intent_id}/review`. Dashboard provides intent creation and review controls.
- REQ-007 traceability and L07 architecture next gate updated.

Verified code checkpoint: `1b84229d6f02ea6029be8a637afdef7b107bcd09`.
- Actions #644 (push) and #645 (pull request) both passed dashboard JavaScript syntax.
- SQLite: 83 passed, 3 warnings.
- PostgreSQL: 83 passed, 3 warnings.
- Push artifact digest: `sha256:df3f664b7a434f1f88e52b70ac1eb87d9ce832e8f3dbdae597d687d6fbc6bcbd`.
- PR artifact digest: `sha256:1c8a89b7e707f154a4d3f6d8bab534c92abc1ffc06013654856740d8067a7101`.
- Artifacts are unsigned CI execution records, not signed release attestations or authenticated reviewer evidence.

PR #1 remains Draft/open/unmerged. No main-branch write, merge or Render deployment. Pilot/production remain blocked.

## 2026-12-14 — L07 requester cancellation added; CI verification pending

- Added POST /api/automation/intents/{intent_id}/cancel for pending synthetic action intents. Only the declared requester identifier can cancel; an intent already reviewed or cancelled cannot be cancelled again.
- Cancellation writes CANCELLED_BY_REQUESTER, records cancelled_by, updates the audit chain and remains non-executing. The endpoint is protected by the existing demo-only write guard; production-mode writes remain disabled.
- Dashboard now displays a cancellation control for pending intents created by its own fixed demo requester identifier.
- Added regression coverage for wrong-actor denial, requester cancellation, terminal-state review rejection and audit-chain verification. REQ-007 traceability and L07 governance notes were updated.
- Important limitation: actor identifiers remain operator-supplied strings, not authenticated principals. This is a synthetic workflow control, not secure identity proof or a production cancellation guarantee.
- Code checkpoint `3b1f73bc6f32a914eed6abc6a2b34b2b453b8e43` passed Actions #661 (push) and #662 (pull request). Dashboard JavaScript syntax passed; SQLite: 84 passed (3 warnings); PostgreSQL: 84 passed (3 warnings).
- Push CI artifact digest: `sha256:8a4a65055d9f9deac3a762d642444c500970d647656f906470c5d9328920cacc`. PR CI artifact digest: `sha256:49d791e0a576a49608b260eafffe533dc42d8fb08123ded0f32d58ef1e8e4bad`. Artifacts are unsigned test-execution records, not signed release attestations.
- Timeout/expiry, retry orchestration, transactional outbox, fault-injection and authenticated RBAC remain open.

PR #1 remains Draft/open/unmerged. No main-branch write, merge or Render deployment. Pilot/production remain blocked.

## L07 production write-lock regression — 2026-12-14

- Extended the production-mode write-lock test to cover all L07 mutation routes: create, review and requester cancellation. The test creates a demo intent, switches to production mode with a valid synthetic API-key fixture, then confirms all three mutations return HTTP 503 until RBAC is implemented.
- Code checkpoint `c7bd4bd5421b3492080596cda390aec4fa91811d`: Actions #665 push and #666 pull request passed dashboard JavaScript syntax; SQLite 84 passed (3 warnings); PostgreSQL 84 passed (3 warnings).
- Push artifact digest: `sha256:eb090df11c0a409a5d16deb9390ba71ab90e6edd4b8be10e33f7c17f86b362e9`.
- PR artifact digest: `sha256:863f6d7781e8864eee445c9d4037e0257d17ce4439532689e1f1154c4e83b3b9`.
- Artifacts are unsigned CI execution records. Production-mode writes remain intentionally disabled; no authentication or role enforcement is being claimed.
## L07 documentation checkpoint — 2026-12-14

- Documentation commit `8cebaf31f7b12518ea591875ff552ce4028407b5` passed Actions #667 (push) and #668 (pull request).
- Dashboard JavaScript syntax passed; SQLite 84 passed (3 warnings); PostgreSQL 84 passed (3 warnings).
- Push artifact digest: `sha256:15ed64dbcee3e75d879702b59209b211555da5e07646fbd3b9a43d4556800939`.
- PR artifact digest: `sha256:ab45273d92e109c6647c89b042a2f61206dfe59dabcf027e20adcb11d8943022`.
- Artifacts are unsigned CI execution records. PR #1 remains Draft/open/unmerged; no main-branch write or Render deployment.
## 2026-12-14 — L04 OIDC identity foundation and production read-role gates

Implemented on the protected working branch:

- Added finzanjir_app/authentication.py. Production requests now require an OIDC Bearer access token whose signature is resolved through an HTTPS JWKS endpoint. Validation checks configured issuer and audience, signature algorithm (RS256 or ES256), expiry, issued-at, subject, tenant claim and roles claim.
- The verifier accepts only HTTPS issuer/JWKS URLs. It does not accept X-API-Key as proof of a human identity. The tenant is bound to the signed token claim; caller-supplied tenant headers are not used.
- Added current_principal, tenant_id and require_roles dependencies. Role gates now cover tenant-scoped case, signal, appeal, graph, evidence, timeline, audit, verification, knowledge, privacy, security incident, integration contract/readiness, release-gate and automation-intent read routes, plus the disclosure preview.
- Role names are drawn from the FINZANJIR role catalogue: citizen, analyst, reviewer, privacy_officer, security_officer, auditor, bank_operator, system_admin. Each route accepts only its declared roles. The citizen role is not granted broad case-list access.
- Added regression tests for missing bearer denial, role denial/allow, tenant claim binding, JWKS signature validation, issuer/audience validation and fail-closed behavior when OIDC configuration is absent. Access-policy and readiness descriptions plus REQ-004/018/021 traceability were updated.
- Required production environment: FINZANJIR_AUTH_MODE=production, FINZANJIR_OIDC_ISSUER (HTTPS), FINZANJIR_OIDC_AUDIENCE, and FINZANJIR_OIDC_JWKS_URL (HTTPS). Optional claim-name overrides: FINZANJIR_OIDC_TENANT_CLAIM (default tenant_id) and FINZANJIR_OIDC_ROLES_CLAIM (default roles). No provider or credentials have been configured in this repository.
- Production writes remain HTTP 503 under write_guard, even for a correctly authenticated and role-bearing principal. This work does not enable case reviews, privacy changes, external disclosure, bank integration, transaction actions or production deployment.
- Remaining L04/security gates: connect and independently validate a bank-approved IdP; validate token revocation/role-change propagation and clock/key-rotation operations; complete a reviewed endpoint/action matrix; authenticate reviewer write attribution and implement append-only correction propagation; add serializer-level field enforcement and egress tests.

Status: OIDC verifier and selected production read-route role gates are implemented in code; live IdP configuration is not present. This is not production certification or a pilot approval.
## L04 OIDC code checkpoint — CI verified

- Code/test checkpoint `68ec5d56fbae5f8df8c040c92f02b4b31db66fb6` passed Actions #693 (push) and #694 (pull request).
- Dashboard JavaScript syntax passed; SQLite: 87 passed, 3 warnings; PostgreSQL: 87 passed, 3 warnings.
- Push CI evidence artifact digest: `sha256:74c5e3ef8bf85386c7ebeb3e9f0e42638b29e13a9496276e9382e784c2b2f61b`.
- PR CI evidence artifact digest: `sha256:51a5d225b55f2d77a0112d754c2d88f2fc247ec4db82b6395c7aa6610d8876bd`.
- Artifacts are unsigned CI execution records. They prove the recorded test run only; they are not signed release attestations, live identity-provider validation or independent security certification.
## 2026-12-14 — L06 selected production response serializers

- Added filter_record_fields in access_governance.py. It applies default-deny field allowlists by authenticated role and resource; unknown role/resource combinations return an empty object. Explicit sensitive fields are excluded even if accidentally added to a field set.
- Production GET /api/cases now omits tenant_id, transaction_ref, raw summary and update metadata. It emits only role-approved case identifiers/status/risk summary fields and derived reason codes/evidence references.
- Production GET case evidence, appeals and timeline now use separate role/resource allowlists. Evidence responses omit internal evidence IDs, free-text descriptions and reliability fields; appeal responses omit request references and reviewer-only fields; timeline responses omit actor strings, payloads and audit hashes for analyst/reviewer roles.
- Demo responses remain unchanged for the synthetic public demo. Role gates still require the appropriate OIDC role in production.
- Added regression coverage for case, evidence, appeal and timeline serializers, alongside OIDC signature/tenant/role tests.
- Code/test checkpoint `6640e2081ea9129c976ae2783436b3f9dc4b276a`: Actions #717 push and #718 PR passed; dashboard JavaScript syntax passed; SQLite 88 passed (3 warnings); PostgreSQL 88 passed (3 warnings).
- Push evidence digest: `sha256:520d31b7dcff1750238b6be9c49d3a4dd9c063b248c5c0d4c2ecfddebc2fdf0c`.
- PR evidence digest: `sha256:f895acb6bc0b782b3b90bc7def29d48de98de5d9029bba87032836e548c746a6`.
- Scope limitation: these are selected read serializers, not a complete data-disclosure/export pipeline. Disclosure preview remains PREVIEW_ONLY; export/download/sharing are disabled. Remaining serializers, nested object schemas, lawful basis/consent verification and recipient ownership checks are not complete.
## L06 privacy and security serializer extension — CI verified

- Extended role-aware field allowlists to privacy retention policies, privacy disposition requests and security incidents.
- Privacy officers receive the fields required for synthetic privacy review; auditors receive metadata-only views without subject_ref, purpose, reason, free-text incident summary or reporter identity.
- Security officers can see incident detail and event notes, but actor identifiers are omitted. Auditors receive a narrower incident metadata view; nested event actor/note fields are filtered.
- Added regression coverage for auditor/privacy_officer/security_officer differences and nested security incident event filtering.
- Code/test checkpoint `9dd9771888fcde1cf1c25ceb6a2b421724046d38` with governance/traceability/readiness follow-ups through `2fdb7216ee0ae5a7dc0ab891169d92dd2c390ff1`: Actions #734 push and #735 PR passed; dashboard JavaScript syntax passed; SQLite 89 passed (3 warnings); PostgreSQL 89 passed (3 warnings).
- Push CI evidence digest: `sha256:cad264a9ceadc80bfa3218c40c2d56ce15e10e2545d3154204ecad7af52df937`.
- PR CI evidence digest: `sha256:2e5cb51c1d498e71b619a19541694ffc4b58fac52304cec134b0ed2aac805b70`.
- This remains selected serializer coverage. Export/download/sharing are disabled; other tenant-scoped serializers and the complete disclosure authorisation chain remain open.
## L06 cross-layer production read serializer extension — 2026-12-14

- Extended role/resource field allowlists to Case outcomes, signal-event metadata, case-linked signal metadata, knowledge-entry indexes, bank integration readiness records, bank data contracts, CI verification runs and verification findings (including nested finding-event records).
- Raw signal payloads/detection details are excluded from production signal-event reads. Knowledge index free text (question, answer, source title, author and review note) is excluded. Outcome notes, internal tenant IDs, record hashes, actor identities, free-text bank contract descriptions and CI test-summary/environment metadata are excluded from the added read serializers.
- Bank operators/system administrators and auditors receive distinct bank readiness/contract views; auditors receive a narrower metadata-only contract/readiness view. Verification records remain restricted to auditor/system-admin roles and retain source-authentication status as unverified.
- Demo-mode responses remain unchanged. Production mode still requires OIDC bearer verification and route-specific roles. All production writes remain HTTP 503; no bank connection, export, transaction action or deployment is enabled.
- Added cross-layer regression test `test_l06_extended_production_read_serializers_minimise_cross_layer_records`, covering outcome, signal, knowledge, bank readiness/contract and verification responses.
- Code/test checkpoint `1df6816ee05ace34ac94e2f4af8fe42c07d88720`: Actions #744 push and #745 PR passed. Dashboard JavaScript syntax passed; SQLite: 90 passed (3 warnings); PostgreSQL: 90 passed (3 warnings).
- Push CI evidence digest: `sha256:73da5a969ae7fedb2eb74a207e498876a295f75b497978339988935bca00ab14`.
- PR CI evidence digest: `sha256:876afc90c21c1e0be05524a92ce439f684e1befc247118b79a9140a044a10aaa`.
- CI artifacts are unsigned execution records, not signed release attestations, live bank IdP validation or independent security certification.
- Remaining L06 gates: authenticated recipient ownership, lawful basis/consent verification, complete serializer inventory, nested-schema review, export/outbound controls, and independent privacy/security review.
## L06 graph, cross-match and research validation serializers — 2026-12-14

- Added production field allowlists for Case Fraud Graph nodes/edges, exact-reference Cross-Match results and research-validation records.
- Graph node identifiers are retained only as synthetic references; graph edge output omits free-text limitations, internal edge IDs and evidence references. Nested source/target entities are independently filtered.
- Cross-Match output omits edge IDs, free-text limitations and unneeded evidence references. Its exact-reference match basis, non-finding status and no-risk-score/no-cross-tenant flags remain visible.
- Research validation views expose only role-approved metadata and omit free-text source descriptions, collection methods, sample definitions, alternative explanations, lawful-basis narratives, false-positive/false-negative analysis and privacy/security review text.
- Added `test_l06_graph_cross_match_and_research_validation_serializers_are_minimised` for production-mode graph, Cross-Match and research validation response filtering.
- Code/test checkpoint `f0e2ef36296a18574d1992b9c7477a2607c9dc96`: Actions #758 push and #759 PR passed. Dashboard JavaScript syntax passed; SQLite: 91 passed (3 warnings); PostgreSQL: 91 passed (3 warnings).
- Push CI evidence digest: `sha256:8e39d85d70999b9a64ee37a377a79d9a5785a39f937203eb79703cec9798b0af`.
- PR CI evidence digest: `sha256:1d437feea68468a09e43a12fa990ddf90f79f5ea10ecbcff2d9c4d32f1a41f67`.
- These CI artifacts are unsigned test-execution records; they do not authenticate external sources, a live bank IdP or bank permissions.
- Remaining L06 work: review every remaining read route and nested response schema, verify the knowledge-answer output policy, and complete export/egress authorization only after independently verified recipient, lawful basis and consent controls.
## L06 source-aware knowledge answer serializer — 2026-12-14

- Added an explicit production allowlist for the source-aware knowledge answer endpoint. Approved demo answers remain visible to analyst/reviewer roles together with the bounded source reference/title/locator/authentication/version, uncertainty and non-authoritative status.
- The response does not expose tenant IDs, authors, reviewer identities or unrelated knowledge-entry metadata. Conflict text is not exposed by the serializer; when present, it is represented only as a count.
- This preserves the distinction between a demo-approved answer and an authoritative or authenticated source. Source authentication remains `not_verified`; Risk Engine effect remains false.
- Added `test_l06_production_knowledge_answer_keeps_provenance_and_filters_unapproved_fields`.
- Code/test checkpoint `cf69f061bddc57be1595e2fbb86fd0e2e5479d0b`: Actions #769 push and #770 PR passed. Dashboard JavaScript syntax passed; SQLite: 92 passed (3 warnings); PostgreSQL: 92 passed (3 warnings).
- Push CI evidence digest: `sha256:80d6674766e18df5af1c80a2ad515cf68a4b03b36ccf74e061452e62461a0104`.
- PR CI evidence digest: `sha256:f34badeefca43218d4b938df83ed9e48cec1ff6e4153e389e3ec1a94655c7671`.
- CI artifacts are unsigned test-execution records, not signed attestations or independent source authentication.
## L07 automation intent production list serializer — 2026-12-14

- Added role/resource allowlists for the production automation-intent list. Reviewer/security-officer views retain the intent ID, safe action type, synthetic target reference, purpose, status, timestamps and explicit disabled-execution flags.
- Production list responses omit tenant IDs, idempotency keys, free-text reason/review notes and requester/reviewer/canceller actor identifiers.
- Added `test_l06_production_automation_intent_list_omits_actor_and_free_text`; REQ-007 and REQ-021 traceability now include the test.
- Code/test checkpoint `a6328282dd64f45c1509857c54e0141580397688`: Actions #780 push and #781 PR passed; SQLite 93 passed (3 warnings); PostgreSQL 93 passed (3 warnings).
- Push CI evidence digest: `sha256:6425edf735bb232f0af70a9e99e2ab1b8057b87b023b12e30c5a1f62a9c45049`.
- PR CI evidence digest: `sha256:ba67aac7344fc652f8da0ffc24109bdc5dfa6e545d5d45c850023945536f2e27`.
- Execution remains disabled. This serializer does not authenticate actor identity, enable action execution or replace a full L07 action authorization model.
## L04/L06 least-privilege multi-role serialization — 2026-12-14

- Replaced first-matching-role serialization with a resource-aware least-privilege selector. If an authenticated principal has multiple roles accepted by an endpoint, the serializer selects the role with the smallest declared field allowlist; ties use a stable conservative role order.
- This prevents a principal carrying both an operational role and auditor role from automatically receiving the broader operational response. Regression coverage checks combined `bank_operator` + `auditor` access to bank data contracts and readiness records.
- All selected production serializers now use the resource-specific role selector; this does not change endpoint authentication requirements or enable writes.
- Code/test checkpoint `79f006d9ac8abb13299f48581de86d241315f770`: Actions #790 push and #791 PR passed; SQLite 93 passed (3 warnings); PostgreSQL 93 passed (3 warnings).
- Push CI evidence digest: `sha256:516ce109a2fd6a600e60b5680884ce94d90c36dec9ed03b89463e5396749e720`.
- PR CI evidence digest: `sha256:76a4366553ddbfcc3a88c0c0a7f85c5cafd9f191daa881dd8c94eed9a3f3a578`.
- Remaining: independent review of the full role/resource matrix, complete ABAC and write authorization, token revocation/role-change propagation and bank IdP configuration.
## L04 OIDC token and JWKS transport hardening — 2026-12-14

- Added an 8 KiB maximum Bearer token length before JWT/JWKS processing.
- Bound JWKS HTTP request timeout to 5 seconds and cached the JWKS set for 300 seconds to reduce request stalls while retaining bounded key-refresh behavior.
- Added regression tests for oversized token rejection, HTTPS-only issuer/JWKS configuration, expired-token rejection and invalid-signature rejection.
- Code/test checkpoint `39387aac0f2073e3e88bf792f6dad1b9df852475`: Actions #801 push and #802 PR passed; SQLite 94 passed (3 warnings); PostgreSQL 94 passed (3 warnings).
- Push CI evidence digest: `sha256:743ac6becb94c93c2c7ad0a54e2adff82d4c14dce7e66bc553ff1c8b78035ac5`.
- PR CI evidence digest: `sha256:848fe90691cd804951bfda59874de41b7d6cecb57b5da6d124f63971d2e0364e`.
- No live IdP is configured; the verifier has only been tested with synthetic locally generated signing keys and a mocked JWKS client. Token revocation and role-change propagation remain unverified.
## L06 serializer regression repair — 2026-12-14

- Corrected the REQ-006 traceability mapping so every referenced test function exists in the test suite.
- Corrected the verification finding fixture in the extended L06 serializer regression test: the finding now uses REQ-006, and is created before switching the test client into production-auth mode. This preserves the intended test split: demo-only write fixture first, then production-mode authenticated read verification.
- Code/test checkpoint `b6850e6c4cf55f9a63d8d39280e97aea9565c0da`: Actions #821 push and #822 PR completed successfully; dashboard JavaScript syntax passed; SQLite 94 passed (3 warnings); PostgreSQL 94 passed (3 warnings).
- Push CI artifact digest: `sha256:e4e0efba25981ca265b449c81b1fb4b645d77a7f743b22e3bfafc86c2ede0860`.
- PR CI artifact digest: `sha256:5bb94e02d0ef601484d252393613fe5f83584a01c7e2346d720448a887724474`.
- These are unsigned CI execution artifacts, not signed release attestations or independent reviewer evidence. PR remains Draft/open/unmerged; main and Render are unchanged.
## L04 OIDC JWKS client cache — 2026-12-14

- Production OIDC verification now reuses a bounded, process-local JWKS client per configured HTTPS JWKS URL (`lru_cache`, max four endpoints). This allows PyJWKClient's configured five-minute key cache to persist across API requests instead of constructing a new client for every bearer token.
- The cache does not cache user authentication decisions or bearer-token validity; every request still performs JWT signature and claim validation. Changing the configured JWKS URL selects a different cache entry.
- Regression coverage asserts that repeated valid/invalid token checks against one endpoint instantiate only one JWKS client.
- Code/test checkpoint `0286f53399f2fbc7513b40ae571fb580048e8abb`: Actions #827 push and #828 PR completed successfully; dashboard JavaScript syntax passed; SQLite 94 passed (3 warnings); PostgreSQL 94 passed (3 warnings).
- Push CI artifact digest: `sha256:2b881c0b91738b92c6c55ee9cb6214beca79310fc56b33939a0b73a006711333`.
- PR CI artifact digest: `sha256:7bc468108a2249533f741dfa6adfa0d7d80bf3e91be0ce493570555ea8fc114a`.
- This is a performance/reliability improvement to the OIDC key-discovery path, not independent validation of a real bank identity provider. Production writes remain disabled.
## L04/L06 production tenant isolation regression — CI verified

- Added a production-mode API test that seeds synthetic case records for two distinct tenants and uses separate OIDC-principal fixtures for each tenant.
- The test proves that each principal reads only its own tenant's case records, an `X-Tenant-ID` request header cannot override the verified tenant claim, and a case timeline from another tenant returns 404.
- Traceability now maps this test to REQ-004 and REQ-006; a duplicate REQ-006 test mapping was removed.
- Code/test checkpoint `926a2b130a680957463527244ab8e5302b62b1c0` (with unused-import cleanup in `2fd17a8fa9dc0acebf7a18da3f875c90ac01728d`): Actions #833 push and #834 PR passed; dashboard JavaScript syntax passed; SQLite 95 passed (3 warnings); PostgreSQL 95 passed (3 warnings).
- Push CI artifact digest: `sha256:dc23b264677ef3c97bc3a4ecc6e67accfb213c5df48592d4c968486978f7d2de`.
- PR CI artifact digest: `sha256:579cc52827117a95879ef8db16a55f22a3af27b0c2725cd5e0e072bb848f5e88`.
- The test uses a controlled verifier fixture; it validates API tenant binding and spoofed-header resistance, not a live external identity provider. CI artifacts remain unsigned.
## L04 OIDC negative-claim validation coverage — 2026-12-14

- Extended the signed-token regression test to reject a future `nbf`, malformed tenant claim, non-list roles claim and missing required `iat` claim.
- The same test also confirms the JWKS client instance is reused across repeated token checks for the same configured endpoint.
- Code/test checkpoint `1e298968993936b65f5b134298128854760782d0`: Actions #839 push and #840 PR completed successfully; dashboard JavaScript syntax passed; SQLite 95 passed (3 warnings); PostgreSQL 95 passed (3 warnings).
- Push CI artifact digest: `sha256:92317ade758104e2ba8d10d63df158350fbeb26b0bce4b39c94b5d3bb297daa8`.
- PR CI artifact digest: `sha256:1add9e9c7559c260e3d2199d0f399c58452d96414abe5faeb2b1f848096995ea`.
- OIDC verification still depends on operator-configured trusted issuer/audience/JWKS settings; no real bank identity provider or token revocation feed is configured. Production writes remain disabled.
## L06 explicit sensitive-field deny at serializer and policy layers — CI verified

- Production field filtering now removes sensitive keys even if a future or misconfigured role allowlist accidentally includes them.
- Sensitive field names are normalized before comparison, so snake_case and camelCase variants (for example `card_number`/`cardNumber`, `otp_value`/`otpValue`) are treated as the same prohibited field.
- `visible_fields` uses the same filtered allowlist as `filter_record_fields`; the policy catalogue therefore cannot advertise a sensitive field as visible while the serializer silently removes it.
- Regression coverage deliberately injects sensitive keys into the analyst allowlist and confirms both policy output and serialized records still deny them.
- Code/test checkpoint `600b3393e3e17f4684c3f66e3b2501649e784a89`: Actions #855 push and #856 PR passed; dashboard JavaScript syntax passed; SQLite 95 passed (3 warnings); PostgreSQL 95 passed (3 warnings).
- Push CI artifact digest: `sha256:83de5acca071ba4069e6688d8e41539a4894dfe1bffa42cadf9e78fbe5c06b54`.
- PR CI artifact digest: `sha256:f92814808334bae5fed75267de9799fa053c9f818fb072ec5d3fd77c8fafce81`.
- This hardens selected read serializers only. Export/download/external sharing remain disabled; complete ABAC and all-endpoint production authorisation remain open.
## L05 deterministic rule manifest and case provenance — CI verified

- Added `get_rule_manifest()` with a deterministic SHA-256 over the rule version and complete indicator definitions (descriptions, weights and families).
- The manifest explicitly reports `NOT_APPROVED`, `SYNTHETIC_PROTOTYPE_ONLY`, `NOT_CALIBRATED`, `source_authentication=not_verified`, `signed_release=false` and `rollback_available=false`.
- Every new synthetic risk evaluation carries `rule_manifest_sha256`; persisted Case records expose `rule_version`, `rule_manifest_sha256` and derived reason codes to analyst/reviewer views under the L06 allowlist.
- The `/api/rules` endpoint exposes the manifest digest and governance state. The dashboard now has a read-only L05 panel showing the hash, approval/activation/calibration state and indicator weights.
- L05 readiness and REQ-005 traceability updated. No rule approval, live activation, calibration, signed release or rollback was enabled.
- Code/test checkpoint `4078f77d9622c1e0b12602dfea8d19ce60cc51cb` and dashboard commit `3a7863595629c76c5c6fedfff362a88da2b63e8d`: Actions #881 push and #882 PR passed; dashboard JavaScript syntax passed; SQLite 95 passed (3 warnings); PostgreSQL 95 passed (3 warnings).
- Push CI artifact digest: `sha256:108a21a02eafe6110902fe01008f433fc787d156a1fce92dc3fbd6fd15f2054e`.
- PR CI artifact digest: `sha256:0bef10e5c56440e1f6cd5fc013109df8e9a75320971d7ee1839520d0ab7a2fcd`.
- The hash provides deterministic configuration identification, not a digital signature, approval or proof of calibration.
## API response security baseline — CI verified

- Added application-wide browser security response headers: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, strict-origin referrer policy, restrictive camera/microphone/geolocation Permissions-Policy, same-origin Cross-Origin-Resource-Policy and disabled legacy cross-domain policies.
- All `/api/` responses now send `Cache-Control: no-store, max-age=0` and `Pragma: no-cache` so authenticated/synthetic operational responses are not retained by browser or intermediary caches.
- Production authentication mode adds HSTS with a one-year max-age and includeSubDomains. No CSP was added because the existing dashboard uses inline scripts and needs a separate nonce/hash migration before a safe CSP can be enforced.
- Added regression test for the API security headers and no-store behavior.
- Code/test checkpoint `4e3184a0aacd1aa3cc0fdc7fc98bb2aa47577bbc`: Actions #? push run `49246716098` and PR run `49246724563` passed; dashboard JavaScript syntax passed; SQLite 96 passed (3 warnings); PostgreSQL 96 passed (3 warnings).
- Push CI artifact digest: `sha256:7d65c849cc906160764c7d44b1efe3eee60ba8492552ddeb56cbf956183da2cf`.
- PR CI artifact digest: `sha256:a13aab64a389d33407ec2117e7685e851229054dfa3818248e63fd3660f597ce`.
- These controls harden response transport/browser handling but do not replace CSP, WAF/rate limits, independent penetration testing, secret rotation, or production operational monitoring.