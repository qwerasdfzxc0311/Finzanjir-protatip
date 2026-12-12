# API reference (synthetic prototype)

Base URL: the Render service URL. Interactive OpenAPI documentation is available at `/docs`.

## Read-only endpoints
- `GET /api/health` — service status, data mode and authentication mode.
- `GET /api/readiness` — current implementation status of all 16 architecture layers and production gates.
- `GET /api/rules` — active transparent rule IDs, weights and calibration status.
- `GET /api/demo/scenarios` — built-in synthetic test scenarios.
- `GET /api/cases` — cases visible in the current tenant.
- `GET /api/cases/{case_id}/timeline` — case-scoped audit events.
- `GET /api/cases/{case_id}/evidence` — recorded synthetic evidence and declared limitations.
- `GET /api/audit/verify` — verifies the tenant's current hash-linked audit chain.

## Synthetic write/test endpoints
- `POST /api/demo/run` — run a synthetic risk scenario; may open a Case.
- `POST /api/cases/{case_id}/review` — record a human review outcome; no bank action is executed.
- `POST /api/cases/{case_id}/evidence` — attach a synthetic evidence reference with source type, observation time, declared reliability, description and limitations.
- `POST /api/data-quality/assess` — detect duplicate references, missing required fields, stale observations and conflicting values in synthetic records.

All write payloads reject unknown fields. The demo tenant is fixed server-side to `demo-bank`; the caller cannot switch tenants using `X-Tenant-ID`. Production mode is opt-in and requires `FINZANJIR_AUTH_MODE=production` plus server-side `FINZANJIR_TENANT_KEYS` mapping API keys to tenant IDs.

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
