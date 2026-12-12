# FINZANJIR — Bank Pilot Platform Foundation

**Author:** Salamat Smaylov Tangrbergen uli

FINZANJIR is a proposed supplementary financial-fraud intelligence and case-governance platform for banks and payment-service providers. This repository starts with a runnable, synthetic-data-only vertical slice.

## What this version does
- Accepts explicitly synthetic transaction-context scenarios.
- Evaluates explainable risk indicators and returns a 0–100 prioritisation score (not a probability or finding of guilt).
- Opens a review case when configurable evidence and threshold conditions are met.
- Supports human review decisions with an immutable, hash-chained audit history.
- Provides a compact browser dashboard and API health/readiness endpoints.
- Keeps bank actions, transaction blocking, live card data, cross-bank exchange and customer data disabled.

## Run locally
```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[test]"
uvicorn finzanjir_app.main:app --reload
```
Open http://127.0.0.1:8000.

Run tests:
```bash
pytest -q
```

## Demo API
- `GET /api/health`
- `GET /api/readiness`
- `GET /api/demo/scenarios`
- `POST /api/demo/run`
- `GET /api/cases`
- `POST /api/cases/{case_id}/review`
- `GET /api/audit/verify`

All write/demo requests are synthetic-only. The demo tenant is isolated as `demo-bank`. If `FINZANJIR_API_KEY` is configured, write endpoints additionally require `X-API-Key`.

## Risk and authority boundaries
- A signal is not proof of fraud.
- A risk score is not probability, guilt or a legal conclusion.
- A Fraud Graph link is not proof of common control or wrongdoing.
- A Case is a workflow record, not a final decision.
- Human review is required for any authoritative case outcome.
- FINZANJIR does not block, freeze, reverse or release transactions.
- Any future bank integration requires a written bank agreement, approved data contract, security review, lawful purpose, data minimisation, retention policy and bank-controlled decision/action interface.

## Current deployment limits
The Render deployment is an evaluation/demo environment. SQLite is suitable only for this synthetic prototype and is not a production multi-bank datastore. Production requires a bank-approved deployment topology, managed PostgreSQL, tenant isolation testing, KMS/HSM-backed secrets, backup/restore validation, observability, penetration testing, independent model evaluation and formal legal/security approval.

## Design alignment
The project retains its 15-chapter concept and 16 architecture layers. The implementation path is: synthetic vertical slice → independent security and model evaluation → bank sandbox → limited pilot → production only after written approvals.
