# FINZANJIR Risk Engine v2

## Status

Implemented as a deterministic, stateless, synthetic-only evaluation endpoint. It is an engineering prototype, not a calibrated bank fraud model.

## Endpoint

`POST /api/risk-engine/evaluate`

Example request:

```json
{
  "synthetic": true,
  "transaction_ref": "SYN-TX-0001",
  "history_complete": true,
  "threshold": 61,
  "features": {
    "amount_deviation": true,
    "new_device": true,
    "rapid_outflow": true
  },
  "signals": [
    {"signal_id": "SIG-004", "status": "DETECTED_CANDIDATE", "evidence_ref": "SYN-EV-0004"},
    {"signal_id": "SIG-011", "status": "NOT_EVALUATED_MISSING_DATA"}
  ]
}
```

## Scoring

The engine groups observations into independent behavioural families. Only the highest-weight candidate in each family contributes. This prevents a feature flag and a SIG signal describing the same family from being added twice. The sum is capped at 100 and mapped to LOW (0–30), MEDIUM (31–60), HIGH (61–80) and VERY_HIGH (81–100).

The current weights are provisional engineering parameters. They are not trained, calibrated, approved or validated against bank outcomes. The score is a prioritisation score, not a fraud probability.

A review recommendation requires the configured threshold, at least two independent families and at least two candidate observations. It does not create a Case or trigger a bank action.

## Missing data

Signals can be marked NOT_EVALUATED_MISSING_DATA or NOT_EVALUATED_DATA_QUALITY_ISSUE. These are not converted into NOT_DETECTED. The response exposes PARTIAL evaluation and LIMITED coverage when history is incomplete or signals could not be evaluated.

## Safety boundaries

- Only explicit synthetic requests and SYN/DEMO/TEST transaction references are accepted.
- Unknown request fields, feature names, signal IDs, duplicate signal IDs and malformed evidence references are rejected.
- No bank API, card credentials, CVV, OTP or raw personal identifiers are accepted by this endpoint.
- No automatic transaction blocking, card freezing, reversal, recovery, Case creation or legal finding occurs.
- Candidate signals are observations, not proof of fraud or wrongdoing.
- Production activation requires bank-approved source contracts, authentication, RBAC, independent validation, calibration, monitoring, rollback and formal approval.

## Tests

Run `pytest -q`. Dedicated tests cover empty input, independent families, same-family deduplication, missing-data treatment and invalid-input rejection.


## Dashboard and regression coverage

The dashboard includes a separate Risk Engine v2 panel. It submits only synthetic references and six boolean synthetic features to the v2 endpoint, then displays score band, coverage status, coverage confidence and family-level explanations. It does not create a Case.

The test suite includes a deterministic 1,000-scenario regression loop with all 15 SIG catalogue entries and six feature flags, plus malformed-input cases. This checks bounded scores, stable output shape and synthetic-only labels. It is not a substitute for a representative bank-labelled validation dataset, independent review or performance testing.
