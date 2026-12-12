# 16-layer requirements and test register

## Source
FINZANJIR_16_QATLAM_TALABLAR_VA_SINOVLAR_REYESTRI.pdf V1, included in the user-provided FINZANJIR source ZIP. It defines REQ-001…REQ-016 for L01…L16 and REQ-017…REQ-024 as cross-cutting tests.

## Status handling
The source document marks all 24 rows TAKLIF / TASDIQLANMAGAN. The API preserves that source status. `prototype_coverage` is a separate engineering estimate; it does not mean the requirement is approved or independently passed. A source requirement may have partial code coverage while still lacking acceptance approval and independent evidence.

## Traceability model
The source proposes the chain REQ → TEST → EVIDENCE. Failed tests open DEFECT; a repair is recorded as CHANGE and the test is repeated. The full linked registry is not yet implemented; the current API is a read-only catalogue of requirements, test methods, acceptance criteria, evidence expected and remaining engineering gates.

## Release interpretation
No requirement is marked DALIL BILAN TASDIQLANGAN by this API. CI success proves only that the current automated tests passed in the configured CI environments; it does not prove bank integration, legal approval, independent evaluation or production readiness.