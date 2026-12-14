# 16-layer requirements and test register

## Source
FINZANJIR_16_QATLAM_TALABLAR_VA_SINOVLAR_REYESTRI.pdf V1, included in the user-provided FINZANJIR source ZIP. It defines REQ-001…REQ-016 for L01…L16 and REQ-017…REQ-024 as cross-cutting tests.

## Status handling
The source document marks all 24 rows TAKLIF / TASDIQLANMAGAN. The API preserves that source status. `prototype_coverage` is a separate engineering estimate; it does not mean the requirement is approved or independently passed. A source requirement may have partial code coverage while still lacking acceptance approval and independent evidence.

## Traceability model
The source proposes the chain REQ → TEST → EVIDENCE. Failed tests open DEFECT; a repair is recorded as CHANGE and the test is repeated. The full linked registry is not yet implemented; the current API is a read-only catalogue of requirements, test methods, acceptance criteria, evidence expected and remaining engineering gates.

## Release interpretation
No requirement is marked DALIL BILAN TASDIQLANGAN by this API. CI success proves only that the current automated tests passed in the configured CI environments; it does not prove bank integration, legal approval, independent evaluation or production readiness.

## 2026-12-13 engineering reconciliation

The repository now maps REQ-001…REQ-024 to exact test function names. Direct mapping is not equivalent to full requirement acceptance. REQ-020 has a mapping-integrity test; REQ-024 has a CI-workflow configuration test. The GitHub branch currently has no branch protection, so these checks are not yet mandatory merge gates. REQ-010/011/012/015/022/023 catalogue coverage labels were corrected to reflect existing synthetic workflows while retaining their production limitations.


## L14 implementation increment

The branch adds an auditable, synthetic-only bank integration readiness checklist. Six explicit gates cover agreement, data contract, security review, sandbox, test evidence and operational owner. The checklist does not connect to a bank or grant authority; all entries remain operator-supplied/unverified, and the external connection flag is permanently false in this prototype. L14 is still blocked for live integration pending bank authorisation, approved field-level data contract, security review and independent evidence.


## 2026-12-13 implementation mapping update

- REQ-014 now maps to L14's audited six-gate integration readiness checklist and its synthetic-only / incomplete-gate rejection tests. It remains blocked for live integration: no bank agreement, verified data contract, sandbox connection, mTLS/OAuth setup or independent bank test has been supplied.
- REQ-016 now maps to synthetic appeal, correction-latency, repeat-error, privacy-incident and recovery indicator tests, including fixture digest reproducibility and denominator checks. It remains partial because no authorised pilot labels, baseline or real-world harm measurement exists.
- L15 p95 now uses nearest-rank percentile calculation. The bounded in-process benchmark still does not meet the source requirement for HTTP/database load, resource, saturation and recovery testing.
- These mappings document current code/test coverage, not approval of the source requirements. All source statuses remain TAKLIF / TASDIQLANMAGAN.
