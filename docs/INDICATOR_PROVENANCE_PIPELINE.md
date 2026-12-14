# Indicator provenance in the synthetic Risk Engine

## Why this exists
The concept requires a Risk Score explanation to show contributing indicators, source, timestamp and rule/model version. It also distinguishes signal presence, signal reliability and overall risk. The current prototype has six generic synthetic features; they are not the formal SIG-001…SIG-015 registry and their weights are not calibrated.

## Implemented behavior
- Each active synthetic feature may carry an evidence reference, synthetic source type, timezone-aware observation timestamp, optional declared reliability and explicit limitations.
- The result shows whether a synthetic reference was attached, the reference, source type, observation time, declared reliability, source-authentication state and limitations.
- Missing reference metadata remains visible as `synthetic_feature_only`; the system does not invent an evidence ID.
- Evidence attached to a feature that is not active is rejected.
- The score still uses the existing transparent demo weights. Declared reliability does not change score because it is caller-supplied and has not been independently validated.
- Source authentication is always `not_verified` in this synthetic endpoint.
- Rule version is returned with every result and copied into a Case summary.

## Explicit limitations
This is provenance metadata for synthetic tests, not authenticated bank evidence, source signature verification, immutable evidence storage, or a validated production Risk Engine. The generic demo feature set must not be presented as the formal signal registry. Production scoring remains blocked until the source-specific rules, data contract, evidence authenticity, validation dataset, FP/FN evaluation, governance approval and bank acceptance exist.

## Next required implementation
Build a versioned formal signal registry from the exact source documents; reconcile duplicate/overlapping candidate lists and differing thresholds; define source fields, windows and alternatives for each signal; then implement event-level Cross-Match and transaction-chain correlation only for fields with an authorised data contract. Do not activate research hypotheses or candidate rules by default.