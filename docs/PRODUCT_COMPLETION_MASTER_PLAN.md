# FINZANJIR — Product Completion Master Plan
**Checkpoint:** 2026-12-14  
**Repository:** `qwerasdfzxc0311/Finzanjir-protatip`  
**Working base:** `implementation/research-validation-gate-v1`  
**Author:** Salamat Smaylov Tangrbergen uli

## 1. Product definition

FINZANJIR is a financial-safety and fraud-risk support platform for citizens, banks and payment-service providers. It links the following workflow without transferring decision authority away from the responsible institution:

`authorised source → provenance/quality → candidate signal → explainable risk & uncertainty → human review → Case/timeline/evidence/graph → citizen appeal/correction → recovery coordination → outcome/lessons learned`.

A signal is an investigation indicator, not proof. A risk score is not guilt or a fraud probability. A Case is not a final finding. A graph relationship or exact match is not proof of common control. AI may explain and retrieve governed knowledge; it is not a decision-maker. FINZANJIR does not block, freeze, reverse, close or recover transactions on a bank's behalf.

## 2. Source-of-truth documents

The implementation must preserve and reconcile, rather than silently replace, the following materials in the supplied archive:

- `FINZANJIR_KONSEPSIYA_V14.pdf` — 15-chapter product concept and module boundaries.
- `FINZANJIR_AI_VA_BILIM_TIZIMI_5_HUJJAT_BIRLASHTIRILGAN_2026.pdf` — AI, knowledge, retrieval, answer reliability and source boundaries.
- `FINZANJIR_16_QATLAM_CHUQUR_TUSHUNTIRISH_V3_TUZATILGAN.docx` — architecture and cross-layer responsibilities.
- `FINZANJIR_16_QATLAM_TALABLAR_VA_SINOVLAR_REYESTRI.pdf` — REQ/TEST/EVIDENCE acceptance traceability.
- `FINZANJIR_BANK_INTEGRATSIYA_XAVFSIZLIK_AVTOMATLASHTIRISH_TEXNIK_ARXITEKTURA_.pdf` — bank, security and automation architecture.
- `FINZANJIR_QOSHIMCHA_AMALIY_TALABLAR.pdf` — operational requirements and acceptance checks.
- `FINZANJIR_EKSPERTIZA_TUZATISH_FALSE_POSITIVE_V2.docx` — common-mode false-positive, shadow mode, canary, quarantine, kill switch and rollback requirements.
- Signal register, small-signal and advanced-signal documents — source signal descriptions; no source threshold or weight becomes active without approval.

Where a document describes a future capability, the implementation must label it planned/blocked until code and evidence exist. Conflicting or missing detail is recorded as an open decision, not silently guessed.

## 3. Non-negotiable safety and privacy invariants

1. Synthetic/test data is the only accepted data until an authorised bank contract and approved environment exist.
2. Never collect or store CVV, OTP, PIN, passwords, bearer tokens as business data, or full PAN. Card display is limited to bank name and last four digits when legally authorised.
3. Tenant identity comes from a verified identity provider claim, never from a caller-supplied tenant header.
4. Every important record must retain source, timestamp, acquisition method, version, limitations and audit correlation.
5. Missing or incomplete history produces NOT_EVALUATED/unknown, not a negative finding.
6. Candidate signal generation cannot create a Case, change the score or execute a bank action unless a separately approved workflow explicitly permits the step. Current formal SIG detectors remain shadow-only.
7. High-impact decisions require authorised human review and separation of requester/reviewer duties.
8. A common-mode false-positive event must be detectable, bounded, quarantinable and reversible before any pilot signal is allowed to influence a bank decision.
9. Retention/deletion, exports, notifications and cross-bank sharing remain disabled until legal basis, recipient, purpose and field-level policy are verified.
10. No production, compliance, security certification, model accuracy or fraud-recovery claim without independent evidence and accountable approval.

## 4. Current engineering baseline

The active implementation branch contains a FastAPI service, browser dashboard, SQLite/PostgreSQL-compatible storage adapter, synthetic Risk Engine, signal registry and shadow detectors, Case/evidence/timeline/graph, appeal/outcome workflows, research validation, 16-layer governance catalogue, role-policy contracts, privacy disposition requests, synthetic incident register, governed knowledge records, verification evidence/finding ledger, bank readiness/data-contract metadata, bounded performance probes, synthetic impact metrics, automation action intents and a read-only release gate.

This is a meaningful engineering foundation, not a complete product. The README and API currently describe the system as synthetic-only. Production writes are fail-closed. The PR remains separate from `main` and Render.

## 5. Sixteen-layer completion matrix

| Layer | Product responsibility | Existing baseline | Completion work and acceptance evidence |
|---|---|---|---|
| L01 Evidence & Data Provenance | Source identity, timestamps, collection method, transformations and replay | Synthetic references and hash-linked records | Authenticated source adapters; immutable source-to-result lineage; replay test; signed evidence provenance |
| L02 Data Quality & Reliability | Completeness, freshness, duplicates, conflicts and propagation | Synthetic checks | Versioned bank schemas; event-time/freshness policy; quarantining invalid inputs; contract and property tests |
| L03 Risk & Uncertainty | Explainable score, uncertainty, reason codes and abstention | Demo score and shadow signals; uncalibrated | Approved formal SIG mapping; missing-evidence uncertainty; authorised labels; independent FP/FN/calibration report |
| L04 Human Oversight & Correction | Reviewer assignment, decision record, corrections and appeals | Synthetic review/appeal plus OIDC token validation scaffolding | Bank IdP/MFA; complete endpoint RBAC; reviewer identity and separation; append-only corrections with downstream propagation |
| L05 Rule & Model Governance | Version, approval, staged activation, rollback | Manifest hash; no approved activation/rollback | Signed rule/model releases; approval quorum; shadow/canary promotion; rollback drill and immutable change log |
| L06 Data Disclosure & Sharing Control | Purpose, recipient, lawful basis and field minimisation | Preview evaluator; external sharing disabled | Authenticated recipient registry; approved legal basis/consent; serializers and export controls on every endpoint; negative tests |
| L07 Automation Safety & Control | Safe intents, idempotency, timeouts, retries, stop controls | Synthetic action-intent registry; execution disabled | Durable transactional outbox; retry/timeout policy; operator kill switch; fault injection; prohibit bank actions from platform |
| L08 Transaction Chain & Case Correlation | Event chain, explicit Case links, graph and Cross-Match | Synthetic events, evidence graph, exact-reference matching | Authorised event contracts; temporal ordering; verified entity resolution; missing-link visibility; false-match review |
| L09 Citizen Transparency & Appeal | Citizen cabinet, cards, alerts, explanations, appeals and corrections | Synthetic appeal APIs and field policy; no citizen identity/portal | Citizen IdP, privacy-filtered APIs/UI, notifications, “Mening kartalarim” ownership states, lost/unrecognised-card routing, usability/accessibility tests |
| L10 Privacy & Data Lifecycle | Inventory, purpose, retention, archive/deletion and backup expiry | Synthetic policies and reviewed disposition requests | Approved retention schedule; enforceable lifecycle jobs; deletion/archive evidence; backup expiry and restore tests |
| L11 Security Incident Response | Detection, triage, evidence, containment and recovery | Synthetic incident register | Real monitoring/alert routes; approved playbooks; authorised containment/revocation; incident simulation and recovery evidence |
| L12 Knowledge Governance & AI Reliability | Versioned knowledge, source trust, retrieval, answer grounding and abstention | Synthetic knowledge entries and review workflow | Ingest supplied corpus with document/page/section provenance; authenticate approved sources; Uzbek/Qaraqalpaq retrieval evaluation; conflict and hallucination tests; no-answer fallback |
| L13 Testing & Independent Evaluation | REQ→TEST→EVIDENCE→DEFECT→CHANGE→RETEST | CI, SQLite/PostgreSQL suite, evidence/finding ledger | Authenticated CI/artifact attestations; test coverage and mutation/property tests; independent reviewer rerun; external security/model evaluation |
| L14 Bank Integration Readiness | Contracts, legal approval, sandbox, authentication and operational owner | Six-gate readiness checklist and synthetic data-contract registry | Written bank agreement; bank-owned sandbox; mTLS/OAuth; signed field-level contract; replay/idempotency; bank acceptance evidence |
| L15 Performance & Capacity Management | Latency, throughput, saturation, queues, resource limits and recovery | Bounded in-process and storage probes | HTTP/API + DB load tests; concurrency, p95/p99, CPU/RAM, queue and network; soak/failover/restore; approved SLO/RTO/RPO |
| L16 Impact & Harm Reduction | FP/FN, appeals, corrections, repeat error, privacy harm and recovery | Synthetic metrics and fixture digest | Approved metric dictionary and baseline; cohort sample governance; false-positive harm assessment; independent pilot impact review |

## 6. Cross-layer end-to-end workflows

### A. Signal-to-Case
Authorised event contract → provenance validation (L01) → quality gate (L02) → shadow detector and uncertainty (L03/L05) → explicit analyst action → Case link (L08) → evidence/timeline (L01/L08) → human review (L04) → audit and outcome (L13/L16).

### B. Citizen protection and appeal
Verified citizen identity → consent/purpose and tenant-safe access (L04/L06/L09/L10) → bank-authorised card metadata only → citizen-readable alert/explanation → citizen selects “O‘zimniki / Tanimayman / Yo‘qotilgan” → request routed to bank-owned process → status updates → correction/appeal review → audit and feedback. The platform never pretends to own or block a card.

### C. FIN-RECOVERY
Incident intake → evidence preservation → bank/PSP notification request → authorised institution case reference → status coordination → citizen updates → bank-confirmed outcome → closure review and lessons learned. Recovery/reversal is performed only by the responsible bank or competent authority.

### D. Common-mode false-positive protection
Synthetic legal-only regression set → batch signal-rate/FP evaluation → shadow mode → canary cohort → independent review → authorised approval → controlled expansion. Any threshold breach must quarantine the candidate stream, preserve evidence, notify the agreed operator, identify affected versions and require explicit authorised restart after rollback and regression tests. A synthetic batch evaluator is not a live kill switch.

## 7. Mobile and backend integration

The Android app in `qwerasdfzxc0311/finzanjir-app` branch `finzanjir-android-v1` is a separate native Kotlin/Jetpack Compose client. It must be preserved and connected to this backend through a versioned API client, not replaced by HTML or Streamlit.

Required mobile integration slices:
1. API base URL and environment configuration; no secrets embedded in APK.
2. Typed DTOs matching OpenAPI; API version and compatibility checks.
3. Auth/session abstraction backed by an approved identity provider; demo mode clearly separated.
4. Repository layer for dashboard, signal list/detail, Case/timeline/evidence, human review, citizen appeal and knowledge assistant.
5. Offline-first read cache with explicit stale/offline state; never queue a bank action.
6. Uzbek Latin/Cyrillic and Qaraqalpaq language resources; search normalisation and source-preserving answer display.
7. Privacy-safe local storage, Android Keystore for session material, no sensitive logs/screenshots, secure backup exclusions.
8. Network error, expiry, permission-denied, empty, loading and retry states; accessibility and small-screen tests.
9. Instrumented tests and APK build/signing provenance.

No real citizen sign-in, bank-linked card view or bank-side action is enabled until the relevant partner authorises it.

## 8. Durable platform and deployment

- Replace ephemeral SQLite production storage with managed PostgreSQL and reviewed migrations.
- Define and test backup/restore, point-in-time recovery, encryption, retention and disaster-recovery runbooks.
- Add separate liveness/readiness checks, structured redacted logs, metrics, tracing and alert ownership.
- Keep secrets in managed environment/secret storage; rotate and scope credentials.
- Use separate dev, test, bank-sandbox and production environments.
- Require protected branches, mandatory CI, independent review and release approval.
- Render deployment remains on `main` until the candidate branch is reviewed and a release window is explicitly approved. Do not auto-deploy unreviewed code.

## 9. Delivery sequence and exit criteria

1. **Foundation integrity:** inspect all existing modules/tests; reconcile source docs; remove contradictory claims; establish protected branch and reproducible local/CI test.
2. **Safety and domain workflows:** false-positive guard, signal provenance, Case correlation, Human Review, appeals, FIN-RECOVERY coordination and audit consistency.
3. **Persistence and identity:** migrations, managed PostgreSQL, OIDC/MFA integration contract, full endpoint RBAC, tenant isolation and data lifecycle.
4. **Knowledge and language:** ingest archive with provenance, retrieval pipeline, grounded answers, Uzbek/Qaraqalpaq evaluation and safe abstention.
5. **Android integration:** API client, typed models, citizen/analyst views, offline state, accessibility, instrumented tests and signed APK artifact.
6. **Independent verification:** security review, model/rule validation, load/fault/restore tests, usability, privacy and harm evaluation.
7. **Bank sandbox and pilot:** only with written agreement, approved data contract, legal basis, bank sandbox, shadow-mode acceptance and named operational owners.
8. **Production:** only after every release gate has verified evidence and formal approvals.

A stage is complete only when code, automated tests, manual/independent evidence, limitations and responsible owner are recorded. A checklist entry or passing CI alone is not acceptance.

## 10. Status semantics

Use only these evidence-aware states:
- `PLANNED`: not implemented.
- `IN_PROGRESS`: code/work exists but acceptance is incomplete.
- `SYNTHETIC_ONLY`: executable only with synthetic data.
- `BLOCKED_EXTERNAL_APPROVAL`: requires bank/legal/provider authorisation.
- `TESTED_IN_CI`: named tests passed on a named commit and environment.
- `INDEPENDENTLY_VERIFIED`: external reviewer evidence is recorded and authenticated.
- `PRODUCTION_APPROVED`: all relevant gates and formal approvals exist.

Never promote a layer or feature based on documentation alone.

## 11. Immediate next engineering slices

1. Validate the new synthetic false-positive batch guard against legal-only mass-signal, low-sample, duplicate and malformed-input cases.
2. Add persistent, shared-state kill-switch design only after a durable DB schema and authenticated operator policy are ready; do not claim the batch evaluator is a live control.
3. Reconcile the Android API surface and generate a versioned OpenAPI contract from actual backend endpoints.
4. Implement the first real cross-client workflow with synthetic fixtures: signal → explicit Case link → review → appeal/correction → audit.
5. Replace the Render ephemeral production data path with managed durable storage only after backup/restore and migration tests.

**Current release posture:** synthetic engineering foundation only. Pilot and production remain blocked pending the evidence listed above.
