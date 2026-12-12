# Source-grounded signal registry alignment

## Source documents inspected
- FINZANJIR_Signal_Reyestri.docx v1.0: 15 base signals across transaction/money movement, device/network, behaviour/session and graph/network tables.
- FINZANJIR_Kichik_Signallar.docx: 10 illustrative small-signal examples and combinations; its own next steps say these should be added to the registry after bank data availability and weights are clarified.
- FINZANJIR_Ilg'or_Signallar.docx v1.0: six advanced ideas explicitly marked as future FINZANJIR 2.0 items, not fully working in the current APK.

## Implemented catalogue
The read-only API exposes all 15 base signal rows with the source name, logic, required data, source tier and scenario. Each is marked source_registry_not_activated and has weight=null. The 10 small-signal examples are kept separate and are not silently converted into new SIG IDs. The six advanced signals remain future_v2_0 and are not active.

## Important source conflicts preserved
- The source register says each signal weight must be agreed with specialists, while its three illustrative rules include example scores 85, 30 and 90. These are stored as scenario examples, not per-signal weights or calibrated thresholds.
- The source rule labels score 85 as HIGH and score 90 as CRITICAL, while the main project risk bands place 81–100 in VERY_HIGH. The API flags these as band conflicts instead of silently normalising them.
- Small-signal examples include values such as 80, 95 and 100. These remain illustrative and are not activated or treated as probability estimates.
- The 6 advanced signals require device permissions, privacy/legal review, device-level testing or bank integration as described in the future-v2.0 document.

## Current engine boundary
The current prototype still scores six generic synthetic feature flags (amount_deviation, new_device, new_recipient, rapid_outflow, location_anomaly, authentication_failures). It is explicitly marked aligned_to_formal_registry=false. The formal 15 SIG IDs, small-signal examples and advanced ideas do not enter scoring.

## Next implementation gate
Before formal signals can enter scoring, define each signal's exact source contract, field semantics, time window, baseline, missing-data behavior, alternatives, reliability/provenance, data quality, tenant scope and test scenarios. Resolve band conflicts and specialist-approved weights. Run synthetic regression tests, then independent shadow evaluation and human review. Only a separate versioned governance release may activate a signal. A registry entry alone never activates a rule.