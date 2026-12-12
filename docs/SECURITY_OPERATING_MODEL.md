# Security and operating model — prototype

## Current deployment profile
- Service: Render web service, free tier.
- Runtime: Python/FastAPI.
- Storage: local SQLite file. On an ephemeral free instance, persistence across restarts/redeploys is not guaranteed.
- Demo authentication: the API pins all requests to the single synthetic tenant `demo-bank`; caller-supplied `X-Tenant-ID` is ignored.
- Production read authentication: set `FINZANJIR_AUTH_MODE=production` and configure `FINZANJIR_TENANT_KEYS` as a JSON object mapping opaque API keys to tenant IDs. Never commit this value. Read routes resolve the tenant from the key. Use a secret manager/environment variable, rotate keys, and do not share demo keys.
- Production writes are deliberately disabled with HTTP 503 until role-based authorisation, source verification, approved data contracts and bank data governance exist. A valid API key alone is not a reviewer/admin role.
- The demo does not accept real customer or card data. No bank connectivity, transaction authorisation, freezing, blocking, reversal, or recovery action is implemented.

## Evidence and audit semantics
Each synthetic evidence item records a unique evidence reference, source type, observation time, declared reliability, description and limitations. The platform marks source authentication as `not_verified`; a caller-provided reliability score is not independent validation. Each evidence insertion and human review is added to a tenant-scoped SHA-256 hash-linked audit chain. This is tamper-evident within the active database, not a digital signature, WORM archive, trusted timestamp, or independently certified audit store.

## Risk semantics
The current rule weights are transparent prototype parameters, not statistically calibrated probabilities or bank thresholds. The score is a prioritisation score only. A Case recommendation requires multiple indicators and at least two independent indicator families. Correlated indicators can still inflate a score; production use requires correlation analysis, missing-data handling, counter-evidence, explainability review, validation on representative authorised datasets, fairness/harm evaluation, and bank-approved thresholds.

## Release gates before any real bank pilot
1. Obtain written bank sponsorship, purpose limitation, data-sharing agreement, processor/controller role allocation and legal review.
2. Complete threat modelling, penetration test, secure code review, dependency/SBOM scan, secrets scan and incident-response runbook.
3. Replace ephemeral SQLite with managed PostgreSQL and tested backup/restore, retention, deletion and disaster recovery.
4. Implement strong identity (OIDC/mTLS), role-based access, least privilege, per-tenant key rotation, rate limits, request signing and security event monitoring.
5. Implement source adapters only against a bank sandbox and a signed data contract. Minimise data; never ingest CVV, PIN, OTP, passwords or full PAN.
6. Independently validate the model/rules, false-positive/false-negative rates, drift, subgroup impacts and operational thresholds.
7. Run shadow mode with bank analysts; no automatic account action. Obtain formal acceptance before controlled pilot.
8. Conduct capacity, latency, resilience, backup, restore and operational handover tests.

## 16-layer status discipline
The readiness endpoint is a status register, not a certification. `planned` and `partial` must not be represented as complete. A green CI run means only the checked tests passed for that commit.


## Database and durability
- Local development and synthetic tests use SQLite via FINZANJIR_DB_PATH.
- PostgreSQL is selected when DATABASE_URL or FINZANJIR_DATABASE_URL is configured. Store queries retain the same parameterised API; schema initialisation creates the tables/indexes.
- FINZANJIR_AUTH_MODE=production now fails startup if PostgreSQL is not configured. Production writes remain disabled until RBAC and source governance exist.
- Health reports the active backend and marks durability as unverified until backup/restore testing is completed.
- The current Render Free web service cannot use persistent disks; its local SQLite file is lost on restart, spin-down or redeploy. Render's Free Postgres also expires after 30 days and has no backups. It may be useful for short-lived tests, but it is not an acceptable long-term production store. A durable managed database and tested backup/restore policy are required before production.
