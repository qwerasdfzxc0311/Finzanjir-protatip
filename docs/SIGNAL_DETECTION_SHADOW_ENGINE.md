# Event-level signal detector — synthetic shadow mode

## Output contract
The detector evaluates all 15 source SIG IDs against an explicitly synthetic current event and supplied history. Each item returns DETECTED_CANDIDATE, NOT_DETECTED or NOT_EVALUATED_* with a reason. Missing or incomplete history is not treated as a negative result. The response always has risk_score=null, risk_score_effect=false, case_creation=false and bank_action=false.

## Current deterministic checks
- SIG-001: current amount / supplied average; 5x is used only as an illustrative lower bound from the source's 5–10x wording. Baseline window and exact threshold need approval.
- SIG-002: 3+ card events in the preceding 60 seconds.
- SIG-003: incoming then outgoing on the same account within 60–120 seconds.
- SIG-004: recipient absent from a complete supplied prior-recipient history.
- SIG-005: 3+ outgoing transfers below a supplied limit in 60 minutes. This exact count/window comes from a small-signal example, not an approved base-signal weight.
- SIG-006: device absent from a complete supplied known-device history.
- SIG-007: requires pseudonymous IP and geo references plus a synthetic upstream travel-anomaly flag. It does not calculate or invent a geospatial speed threshold.
- SIG-008: 3+ distinct card references associated with one device.
- SIG-009: requires a pseudonymous IP reference and consumes a synthetic VPN/Proxy/Tor classification only; no network source is authenticated.
- SIG-010: flags exactly 03:00 in the timezone offset carried by the event timestamp; it does not assume a broader night window.
- SIG-011: session-to-transfer interval of 10–15 seconds.
- SIG-012: password reset within 120 seconds; the 120-second window is from a small-signal example.
- SIG-013: checks only a supplied synthetic test receiver list, never a real blacklist.
- SIG-014: checks shared phone/device references across 2+ distinct account references. The source does not set a numeric threshold; this is a provisional test condition.
- SIG-015: checks for an explicit directed three-edge cycle A→B→C→A.

## Safety and data requirements
All event/entity references must use SYN-prefixed identifiers. Timestamps must be timezone-aware ISO-8601. History completeness flags are required for history-dependent signals. Source authentication is always not_verified. The detector is not an active bank rule, calibrated fraud model, proof of fraud or substitute for human review.

## Remaining gates
Define bank-approved source contracts, field semantics, local-time policy, baseline windows, exact thresholds, alternative explanations, missing-data behavior and data-quality rules for each signal. Then run expert-reviewed synthetic regression cases, authorised shadow evaluation, false-positive/false-negative analysis and a versioned governance release before any signal can influence scoring.