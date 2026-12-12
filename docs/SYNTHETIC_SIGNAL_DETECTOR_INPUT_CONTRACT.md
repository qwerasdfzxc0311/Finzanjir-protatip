# Synthetic signal detector input contract

Endpoint: POST /api/signals/detect-synthetic. This contract is for test fixtures only; every identifier must be SYN-prefixed.

## Current event
- transaction_ref: SYN reference, required.
- occurred_at: timezone-aware ISO-8601 timestamp, required.
- event_type: incoming/outgoing where relevant.
- amount: positive numeric amount where relevant.
- account_ref, sender_account_ref, recipient_ref, card_ref, device_ref, phone_ref, ip_ref and geo_ref: optional SYN references used by relevant detectors. SIG-007 requires IP and geo references plus a synthetic upstream travel flag; SIG-009 requires an IP reference plus a synthetic network classification.
- network_type: normal/vpn/proxy/tor/unknown; this is only a synthetic upstream classification.
- session_started_at and password_reset_at: timezone-aware timestamps for SIG-011/SIG-012.

## History fields and completeness flags
- average_amount + baseline_history_complete: SIG-001. The baseline time window is not specified by the source and remains a specialist decision.
- recent_transactions + transaction_history_complete: SIG-002, SIG-003 and SIG-005. Each event should include event_ref, event_type, occurred_at, amount, sender_account_ref, recipient_account_ref, card_ref and device_ref.
- prior_recipient_refs + recipient_history_complete: SIG-004.
- known_device_refs + device_history_complete: SIG-006.
- travel_anomaly + travel_source='synthetic_test_fixture': SIG-007. This is an upstream synthetic flag, not a geospatial calculation.
- device_card_links + device_card_history_complete: SIG-008.
- network_reputation_source='synthetic_test_fixture': SIG-009.
- auth_history_complete: SIG-012; absence of password_reset_at in complete history is treated as no reset event.
- receiver_blacklist_refs + receiver_list_source='synthetic_test_fixture': SIG-013.
- shared_attribute_links + shared_attribute_history_complete: SIG-014. Each link contains attribute_type (phone/device), attribute_ref and account_ref.
- transfer_edges + transfer_history_complete: SIG-015. Each edge contains sender_ref and recipient_ref.
- transaction_limit: SIG-005. Its 3-in-60-minute example is illustrative only.

## Status meanings
- DETECTED_CANDIDATE: the supplied synthetic inputs match the current test condition.
- NOT_DETECTED: the relevant supplied history is complete and the test condition did not match.
- NOT_EVALUATED_MISSING_DATA: required data or a completeness flag was not supplied.
- NOT_EVALUATED_DATA_QUALITY_ISSUE: matching history contains invalid/missing timestamps or amounts.
- NOT_EVALUATED_APPROVED_SOURCE_REQUIRED: a source contract, legal basis or threshold is not available; no proxy assumption is made.

All outputs remain unverified synthetic candidates. No score, Case, bank action or model feedback is generated.

Unknown event/history fields and unknown fields inside nested history records are rejected. This prevents the detector/event store from accepting arbitrary identifiers or secrets such as raw card numbers, CVV, OTP, phone numbers or account numbers. Only the documented synthetic reference fields are accepted; pseudonymous SYN-prefixed references are required.
