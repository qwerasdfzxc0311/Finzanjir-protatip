# FINZANJIR — Bank Platform Foundation

**Author:** Salamat Smaylov Tangrbergen uli

FINZANJIR is a proposed supplementary fraud-risk, evidence-provenance and case-governance platform for banks and payment-service providers. This repository is a synthetic-data-only engineering foundation, not a production banking system.

## Current prototype capabilities

- Synthetic demo transactions and explainable 0–100 prioritisation score. The score is not a fraud probability, guilt finding or legal conclusion.
- Case review, timeline/evidence records and hash-chained audit events.
- Synthetic data-quality checks for missing, stale, duplicate and conflicting records, including blocking of sensitive raw-field names.
- Source-grounded read-only catalogue of 15 base SIG signals, 10 small-signal examples and 6 future v2.0 advanced signals.
- Deterministic event-level shadow detectors for the 15 SIG signals. They return candidate / not detected / not evaluated states only.
- Synthetic signal-event persistence with tenant-scoped idempotency and audit.
- Explicit reviewer linking of an existing signal event to an existing Case; no automatic Case creation from a candidate signal.
- Evidence-backed per-Case graph edges and tenant-scoped exact-reference Cross-Match.
- Synthetic appeal intake/review and synthetic Case outcome records.
- ATMOS/SINBAD research-hypothesis validation records that cannot activate Risk Engine rules.
- Read-only 24-item REQ-001…REQ-024 requirements/test register for the 16 architecture layers.
- Browser dashboard for Cases, validation, signal catalogue, requirements summary and synthetic signal-event testing.

## Important algorithm boundaries

- The formal 15 SIG catalogue is not activated in the Risk Engine.
- The current demo Risk Engine still uses six generic synthetic feature flags; they are not aligned to the formal SIG IDs and their weights are not calibrated.
- Source example scores and small-signal combinations are illustrative, not calibrated weights or probabilities.
- SIG-007 and SIG-009 use synthetic upstream travel/network flags; no source authentication or production geospatial/network reputation calculation is claimed.
- Missing or incomplete history returns NOT_EVALUATED, not a false negative.
- Candidate detections do not change Risk Score, create a Case, train a model or trigger a bank action.
- Synthetic outcome labels are not eligible for production calibration.
- A graph link or exact-reference match is not proof of common control, wrongdoing or fraud.

## Run locally

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[test]"
uvicorn finzanjir_app.main:app --reload
```

Open http://127.0.0.1:8000.

Run the test suite:

```bash
pytest -q
```

GitHub Actions runs the suite against both SQLite and PostgreSQL 16 and checks dashboard JavaScript syntax.

## Storage and authentication

- Without a database URL, local development/tests use SQLite at `FINZANJIR_DB_PATH` (default `finzanjir-demo.sqlite3`).
- `DATABASE_URL` or `FINZANJIR_DATABASE_URL` selects PostgreSQL.
- `FINZANJIR_AUTH_MODE=demo` pins requests to the synthetic `demo-bank` tenant and ignores caller-supplied tenant IDs.
- `FINZANJIR_AUTH_MODE=production` requires PostgreSQL and `FINZANJIR_TENANT_KEYS` for tenant-scoped API-key reads. Unknown or missing production credentials fail closed.
- Writes remain disabled outside demo mode until authenticated RBAC, source governance and bank approval are implemented.
- Health/readiness endpoints report the selected storage backend and unverified durability status.

## Main API groups

- Risk Engine v2 (stateless synthetic evaluation): `POST /api/risk-engine/evaluate`\n- Health/readiness: `GET /api/health`, `GET /api/readiness`
- Cases/evidence: `GET /api/cases`, `GET /api/cases/{case_id}/timeline`, `POST /api/cases/{case_id}/evidence`
- Data quality: `POST /api/data-quality/assess`
- Signal catalogue and shadow detection: `GET /api/signals/registry`, `POST /api/signals/shadow-evaluate`, `POST /api/signals/detect-synthetic`
- Signal event store: `POST /api/signal-events`, `GET /api/signal-events`, `GET /api/signal-events/{event_ref}`
- Case correlation: `POST /api/cases/{case_id}/signal-events/{event_ref}`, `GET /api/cases/{case_id}/signal-events`
- Case graph and Cross-Match: `GET /api/cases/{case_id}/graph`, `POST /api/cases/{case_id}/graph/edges`, `GET /api/cross-match`
- Citizen appeal and outcomes: `POST /api/cases/{case_id}/appeals`, `POST /api/appeals/{appeal_id}/review`, `POST /api/cases/{case_id}/outcomes`
- Research and requirements: `GET /api/requirements`, `GET /api/signals/registry`, `POST /api/research/validations`

Event-level detection and event-ingestion payloads are synthetic-only, require SYN-prefixed references and reject unknown nested fields. The separate shadow scenario matcher accepts only source SIG IDs and does not score.

## Production blockers

No bank API, bank sandbox, authenticated source evidence, RBAC, real citizen identity/appeal portal, production Fraud Graph, independent model evaluation, approved SIG weights, durable PostgreSQL database provisioning, backup/restore validation, load/fault testing or formal release gate is complete. No production claim should be made until these are independently verified and approved.

The current Render Free web service uses an ephemeral filesystem. Local SQLite data is lost on restart, spin-down or redeploy. Render Free Postgres expires after 30 days and has no backups; it is suitable only for short-lived tests, not long-term production storage. A durable managed database and tested backup/restore policy are required.

## Deployment state

The Render-connected repository is `qwerasdfzxc0311/Finzanjir-protatip`, branch `main`; service: `finzanjir-bank-platform`. The active implementation branch is `implementation/research-validation-gate-v1`, Draft PR #1. That branch is not merged or deployed. The live Render service remains on the last main-branch deployment until the PR is reviewed and approved.

## Design alignment

The project retains its 15-chapter concept and 16 architecture layers. The 24 source requirements remain marked TAKLIF / TASDIQLANMAGAN. The intended path is: synthetic foundation → source contracts and specialist validation → independent security/model evaluation → bank sandbox → limited pilot → production only after written approvals.
\n\n## Risk Engine v2\n\nThe branch includes a deterministic, explainable, synthetic-only Risk Engine v2. It deduplicates observations within behavioural families, exposes missing-data coverage, and returns a review recommendation only when threshold and independent-family conditions are met. Weights remain provisional and uncalibrated. It does not create Cases or trigger bank actions. See `docs/RISK_ENGINE_V2.md`.\n