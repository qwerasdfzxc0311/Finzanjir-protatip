# API reference (synthetic prototype)

Base URL: the Render service URL. Interactive OpenAPI documentation is available at `/docs`.

## Read-only endpoints
- `GET /api/health` — service status, data mode and authentication mode.
- `GET /api/readiness` — current implementation status of all 16 architecture layers and production gates.
- `GET /api/requirements` — read-only 24-item requirements/test register from the 16-layer source document, with separate source status and prototype coverage.
- `GET /api/requirements/{req_id}` — retrieve one REQ-001…REQ-024 requirement.
- `GET /api/signals/registry` — read-only source catalogue: 15 base signals, 10 small-signal examples, 6 future advanced signals and illustrative rule scenarios.
- `GET /api/signals/{signal_id}` — read one catalogue item. Catalogue entries are not activated Risk Engine rules.
- `POST /api/signals/shadow-evaluate` — match synthetic SIG-ID combinations against the three source example scenarios only; returns no active score and never creates a Case.
- `POST /api/signals/detect-synthetic` — run deterministic candidate detectors for the 15 source SIG signals over an explicitly synthetic event/history payload. It returns detected/not-detected/not-evaluated states only; no score, Case or bank action.
- `POST /api/signal-events` — persist a synthetic event and detector result with tenant-scoped idempotency; identical replay returns the original result, changed payload under the same event reference returns HTTP 409.
- `GET /api/signal-events` and `GET /api/signal-events/{event_ref}` — list/retrieve stored synthetic signal events.
- `POST /api/cases/{case_id}/signal-events/{event_ref}` — explicitly link an existing synthetic signal event to an existing Case with a reviewer reason; it never creates a Case or changes score.
- `GET /api/cases/{case_id}/signal-events` — list signal events explicitly linked to the Case.
- `GET /api/rules` — active transparent prototype feature IDs, weights and calibration status; these generic features are not the formal SIG registry.

- `GET /api/research/validations` — list synthetic validation records for the current tenant.
- `POST /api/research/validations` — record a synthetic-only validation assessment for the two chapter-10 research hypotheses. Requires source description, collection method, sample/period, alternative explanations, lawful-use assessment, minimised fields, repeatability/data-quality results, FP/FN analysis, privacy/security review, reviewer role, decision and version.

Research validation decisions never activate Risk Engine rules. Even `ACCEPTED_PENDING_RULE_RELEASE` means only that the validation record is accepted for consideration; separate rule-governance approval, an approved validation dataset, release and monitoring remain necessary. Writes are disabled outside demo authentication until RBAC and source governance exist. No real bank/customer records may be submitted.

- `GET /api/demo/scenarios` — built-in synthetic test scenarios.
- `GET /api/cases` — cases visible in the current tenant.
- `GET /api/cases/{case_id}/timeline` — case-scoped audit events.
- `GET /api/cases/{case_id}/evidence` — recorded synthetic evidence and declared limitations.
- `GET /api/audit/verify` — verifies the tenant's current hash-linked audit chain.

## Synthetic write/test endpoints
- `POST /api/demo/run` — run a synthetic risk scenario; may open a Case.
- `POST /api/cases/{case_id}/review` — record a human review outcome; no bank action is executed.
- `POST /api/cases/{case_id}/evidence` — attach a synthetic evidence reference with source type, timezone-aware ISO observation time, declared reliability, description and limitations.
- `POST /api/data-quality/assess` — detect duplicate references, missing required fields, stale observations and conflicting values in synthetic records.

All write payloads reject unknown fields. The demo tenant is fixed server-side to `demo-bank`; the caller cannot switch tenants using `X-Tenant-ID`. Production read mode is opt-in and requires `FINZANJIR_AUTH_MODE=production` plus server-side `FINZANJIR_TENANT_KEYS` mapping API keys to tenant IDs. All write endpoints return HTTP 503 outside demo mode until RBAC, source verification and bank data governance are implemented.

## Data quality request example
```json
{
  "synthetic": true,
  "required_fields": ["amount", "currency", "device_ref"],
  "stale_after_hours": 24,
  "records": [
    {
      "record_ref": "SYN-REC-001",
      "entity_ref": "SYN-TXN-001",
      "observed_at": "2026-12-12T10:00:00Z",
      "fields": {"amount": 125000, "currency": "UZS", "device_ref": "SYN-DEVICE-1"}
    }
  ]
}
```

Sensitive keys such as PAN/card number, CVV/CVC, PIN, OTP, password and private key are prohibited. These endpoints are not bank integrations. A successful response is not a source-authenticity check, legal finding, calibrated fraud probability, or permission to block/hold/reverse a payment.


## Versioned native mobile bootstrap

### `GET /api/v1/mobile/bootstrap`

Read-only, versioned capability snapshot for native Android clients.

Response includes:
- `api_version`: contract version.
- `backend`: current health metadata, data mode, auth mode and storage durability.
- `readiness`: synthetic prototype stage and all 16 layer status details.
- `architecture`: governed layer catalogue and explicit implementation limits.
- `capabilities`: enabled read-only catalogues and explicit false values for citizen authentication, bank integration, production writes, blocking, freezing, reversal and automated recovery.
- `client_contract`: HTTPS-only transport, unknown-field handling and safety semantics.

The endpoint does not accept customer/card/transaction payloads and does not grant any authority. Case and knowledge reads remain role-gated in production. The citizen portal and citizen authentication are not implemented. A capability marked false must not be exposed as an actionable mobile control.
