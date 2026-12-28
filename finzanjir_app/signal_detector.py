"""Deterministic synthetic shadow detectors for the source SIG catalogue.

These detectors emit candidate observations only. They never score, create a Case,
activate a rule or make a bank decision. Several source thresholds remain ambiguous
and are explicitly marked as examples requiring specialist approval.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any



def _ts(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed


def _number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if value <= 0:
        return None
    return float(value)


def _is_ref(value: Any) -> bool:
    return isinstance(value, str) and value.startswith("SYN-") and len(value) >= 7


def _refs(values: Any) -> list[str]:
    if values is None:
        return []
    if not isinstance(values, list) or any(not _is_ref(x) for x in values):
        raise ValueError("all entity references in lists must use SYN- identifiers")
    return values


def _result(signal_id: str, status: str, reason: str, **extra: Any) -> dict[str, Any]:
    return {
        "signal_id": signal_id,
        "status": status,
        "reason": reason,
        "activation": False,
        "risk_score_effect": False,
        "case_creation": False,
        "source_authentication": "not_verified",
        **extra,
    }


def _reject_unknown_fields(value: dict[str, Any], allowed: set[str], label: str) -> None:
    unknown = set(value) - allowed
    if unknown:
        raise ValueError(f"{label} contains unsupported fields: " + ", ".join(sorted(unknown)))


def detect_synthetic_signals(payload: dict[str, Any]) -> dict[str, Any]:
    if payload.get("synthetic") is not True:
        raise ValueError("only synthetic signal detection is supported")
    event = payload.get("event")
    history = payload.get("history", {})
    if not isinstance(event, dict) or not isinstance(history, dict):
        raise ValueError("event and history must be objects")
    _reject_unknown_fields(event, {
        "transaction_ref", "occurred_at", "event_type", "amount",
        "account_ref", "sender_account_ref", "recipient_ref", "card_ref",
        "device_ref", "phone_ref", "ip_ref", "geo_ref", "network_type", "session_started_at",
        "password_reset_at",
    }, "event")
    _reject_unknown_fields(history, {
        "average_amount", "baseline_history_complete", "transaction_limit",
        "transaction_history_complete", "recent_transactions",
        "recipient_history_complete", "prior_recipient_refs",
        "device_history_complete", "known_device_refs",
        "travel_anomaly", "travel_source", "device_card_history_complete",
        "device_card_links", "network_reputation_source",
        "auth_history_complete", "receiver_list_source",
        "receiver_blacklist_refs", "shared_attribute_history_complete",
        "shared_attribute_links", "transfer_history_complete", "transfer_edges",
    }, "history")
    for list_name, allowed_fields in (
        ("recent_transactions", {"event_ref","event_type","occurred_at","amount","sender_account_ref","recipient_account_ref","card_ref","device_ref"}),
        ("device_card_links", {"device_ref","card_ref"}),
        ("shared_attribute_links", {"attribute_type","attribute_ref","account_ref"}),
        ("transfer_edges", {"sender_ref","recipient_ref"}),
    ):
        records = history.get(list_name, [])
        if records is not None:
            if not isinstance(records, list):
                raise ValueError(f"history.{list_name} must be a list")
            for item in records:
                if not isinstance(item, dict):
                    raise ValueError(f"every history.{list_name} item must be an object")
                _reject_unknown_fields(item, allowed_fields, f"history.{list_name}")

    transaction_ref = event.get("transaction_ref")
    if not _is_ref(transaction_ref):
        raise ValueError("event.transaction_ref must use a SYN- reference")
    occurred_at = _ts(event.get("occurred_at"))
    if occurred_at is None:
        raise ValueError("event.occurred_at must be a timezone-aware ISO-8601 timestamp")

    amount = _number(event.get("amount"))
    account_ref = event.get("account_ref")
    sender_ref = event.get("sender_account_ref") or account_ref
    recipient_ref = event.get("recipient_ref")
    card_ref = event.get("card_ref")
    device_ref = event.get("device_ref")
    phone_ref = event.get("phone_ref")
    event_type = event.get("event_type")

    for name, value in (
        ("account_ref", account_ref), ("sender_account_ref", sender_ref),
        ("recipient_ref", recipient_ref), ("card_ref", card_ref),
        ("device_ref", device_ref), ("phone_ref", phone_ref),
        ("ip_ref", event.get("ip_ref")), ("geo_ref", event.get("geo_ref")),
    ):
        if value is not None and not _is_ref(value):
            raise ValueError(f"event.{name} must use a SYN- reference")

    recent_history_present = "recent_transactions" in history
    recent_raw = history.get("recent_transactions", [])
    recent_is_list = isinstance(recent_raw, list)
    recent = recent_raw if recent_is_list else []

    for list_name in ("prior_recipient_refs", "known_device_refs", "receiver_blacklist_refs"):
        _refs(history.get(list_name))
    for list_name, ref_fields in (
        ("recent_transactions", ("event_ref", "card_ref", "sender_account_ref", "recipient_account_ref", "device_ref")),
        ("device_card_links", ("device_ref", "card_ref")),
        ("shared_attribute_links", ("attribute_ref", "account_ref")),
        ("transfer_edges", ("sender_ref", "recipient_ref")),
    ):
        records = history.get(list_name, [])
        if records is None:
            continue
        if not isinstance(records, list):
            raise ValueError(f"history.{list_name} must be a list")
        for item in records:
            if not isinstance(item, dict):
                raise ValueError(f"every history.{list_name} item must be an object")
            for field in ref_fields:
                value = item.get(field)
                if value is not None and not _is_ref(value):
                    raise ValueError(f"history.{list_name}.{field} must use a SYN- reference")

    recent_history_valid = recent_history_present and recent_is_list and all(
        isinstance(item, dict)
        and _is_ref(item.get("event_ref"))
        and _ts(item.get("occurred_at")) is not None
        and item.get("event_type") in {"incoming", "outgoing"}
        and _number(item.get("amount")) is not None
        and all(_is_ref(item.get(field)) for field in (
            "sender_account_ref", "recipient_account_ref", "card_ref", "device_ref"
        ))
        for item in recent
    )
    device_card_links_present = "device_card_links" in history
    device_card_links = history.get("device_card_links", [])
    device_card_links_valid = device_card_links_present and isinstance(device_card_links, list) and all(
        isinstance(item, dict) and _is_ref(item.get("device_ref")) and _is_ref(item.get("card_ref"))
        for item in device_card_links
    )
    shared_attribute_links_present = "shared_attribute_links" in history
    shared_attribute_links = history.get("shared_attribute_links", [])
    shared_attribute_links_valid = shared_attribute_links_present and isinstance(shared_attribute_links, list) and all(
        isinstance(item, dict)
        and item.get("attribute_type") in {"phone", "device"}
        and _is_ref(item.get("attribute_ref")) and _is_ref(item.get("account_ref"))
        for item in shared_attribute_links
    )
    transfer_edges_present = "transfer_edges" in history
    transfer_edges = history.get("transfer_edges", [])
    transfer_edges_valid = transfer_edges_present and isinstance(transfer_edges, list) and all(
        isinstance(item, dict) and _is_ref(item.get("sender_ref")) and _is_ref(item.get("recipient_ref"))
        for item in transfer_edges
    )

    results: list[dict[str, Any]] = []

    # SIG-001 — the source describes an amount 5–10 times above the baseline.
    baseline = _number(history.get("average_amount"))
    if amount is None or baseline is None or history.get("baseline_history_complete") is not True:
        results.append(_result("SIG-001", "NOT_EVALUATED_MISSING_DATA", "Current amount, positive historical average and complete baseline history are required."))
    else:
        ratio = amount / baseline
        results.append(_result(
            "SIG-001", "DETECTED_CANDIDATE" if ratio >= 5 else "NOT_DETECTED",
            f"Current amount is {ratio:.2f}x the supplied synthetic average; source range is 5–10x.",
            amount_ratio=round(ratio, 2),
            threshold_note="Candidate lower bound 5x only; exact threshold and baseline window require specialist approval.",
            source_scope="base_signal",
        ))

    # SIG-002 — 3 or more card transactions within one minute.
    if not _is_ref(card_ref) or history.get("transaction_history_complete") is not True:
        results.append(_result("SIG-002", "NOT_EVALUATED_MISSING_DATA", "Card reference and complete recent transaction history are required."))
    elif not recent_history_valid:
        results.append(_result("SIG-002", "NOT_EVALUATED_DATA_QUALITY_ISSUE", "Recent transaction history contains missing or invalid required fields."))
    else:
        matching = [item for item in recent if item.get("card_ref") == card_ref]
        invalid_time = any(_ts(item.get("occurred_at")) is None for item in matching)
        if invalid_time:
            results.append(_result("SIG-002", "NOT_EVALUATED_DATA_QUALITY_ISSUE", "A matching card-history event has a missing or invalid timestamp."))
        else:
            times = [occurred_at] + [_ts(item.get("occurred_at")) for item in matching]
            count = sum(1 for t in times if 0 <= (occurred_at - t).total_seconds() <= 60)
            results.append(_result("SIG-002", "DETECTED_CANDIDATE" if count >= 3 else "NOT_DETECTED",
                                   f"{count} matching card events in the preceding 60 seconds; source threshold is 3+.",
                                   observed_count=count, window_seconds=60))

    # SIG-003 — incoming funds followed by outgoing transfer in 1–2 minutes.
    if event_type != "outgoing" or not _is_ref(sender_ref) or history.get("transaction_history_complete") is not True:
        results.append(_result("SIG-003", "NOT_EVALUATED_MISSING_DATA", "Outgoing event, sender account and complete transaction history are required."))
    elif not recent_history_valid:
        results.append(_result("SIG-003", "NOT_EVALUATED_DATA_QUALITY_ISSUE", "Recent transaction history contains missing or invalid required fields."))
    else:
        incoming_matches = [item for item in recent
                            if item.get("event_type") == "incoming"
                            and item.get("recipient_account_ref") == sender_ref]
        if any(_ts(item.get("occurred_at")) is None for item in incoming_matches):
            results.append(_result("SIG-003", "NOT_EVALUATED_DATA_QUALITY_ISSUE", "A matching incoming event has a missing or invalid timestamp."))
        else:
            gaps = []
            for item in incoming_matches:
                seconds = (occurred_at - _ts(item.get("occurred_at"))).total_seconds()
                if 60 <= seconds <= 120:
                    gaps.append(int(seconds))
            results.append(_result("SIG-003", "DETECTED_CANDIDATE" if gaps else "NOT_DETECTED",
                                   "Incoming funds were followed by an outgoing event within the source 1–2 minute example window." if gaps else "No matching incoming-to-outgoing event was found in the supplied synthetic history.",
                                   matching_gaps_seconds=gaps, source_scope="base_signal"))

    # SIG-004 — first-time recipient.
    prior_recipients_present = "prior_recipient_refs" in history
    prior_recipients = _refs(history.get("prior_recipient_refs"))
    if not _is_ref(recipient_ref) or not prior_recipients_present or history.get("recipient_history_complete") is not True:
        results.append(_result("SIG-004", "NOT_EVALUATED_MISSING_DATA", "Recipient reference and complete recipient history are required."))
    else:
        detected = recipient_ref not in prior_recipients
        results.append(_result("SIG-004", "DETECTED_CANDIDATE" if detected else "NOT_DETECTED",
                               "Recipient is absent from the supplied complete synthetic prior-recipient list." if detected else "Recipient exists in the supplied prior-recipient list."))

    # SIG-005 — repeated below-limit transfers; 3 in 1 hour is a small-signal example.
    limit = _number(history.get("transaction_limit"))
    if limit is None or amount is None or event_type != "outgoing" or not _is_ref(sender_ref) or history.get("transaction_history_complete") is not True:
        results.append(_result("SIG-005", "NOT_EVALUATED_MISSING_DATA", "Outgoing amount, transaction limit, sender and complete transaction history are required."))
    elif not recent_history_valid:
        results.append(_result("SIG-005", "NOT_EVALUATED_DATA_QUALITY_ISSUE", "Recent transaction history contains missing or invalid required fields."))
    else:
        outgoing_matches = [item for item in recent
                            if item.get("event_type") == "outgoing"
                            and item.get("sender_account_ref") == sender_ref]
        if any(_ts(item.get("occurred_at")) is None or _number(item.get("amount")) is None
               for item in outgoing_matches):
            results.append(_result("SIG-005", "NOT_EVALUATED_DATA_QUALITY_ISSUE", "A matching outgoing event has a missing/invalid timestamp or amount."))
        else:
            count = 1 if amount < limit else 0
            for item in outgoing_matches:
                t = _ts(item.get("occurred_at"))
                a = _number(item.get("amount"))
                if 0 <= (occurred_at - t).total_seconds() <= 3600 and a < limit:
                    count += 1
            results.append(_result("SIG-005", "DETECTED_CANDIDATE" if count >= 3 else "NOT_DETECTED",
                                   "Three or more below-limit outgoing transfers in one hour; this exact count/window comes from a small-signal example.",
                                   observed_count=count, source_scope="small_signal_example_not_calibrated"))

    # SIG-006 — device absent from complete known-device history.
    known_devices_present = "known_device_refs" in history
    known_devices = _refs(history.get("known_device_refs"))
    if not _is_ref(device_ref) or not known_devices_present or history.get("device_history_complete") is not True:
        results.append(_result("SIG-006", "NOT_EVALUATED_MISSING_DATA", "Device reference and complete known-device history are required."))
    else:
        detected = device_ref not in known_devices
        results.append(_result("SIG-006", "DETECTED_CANDIDATE" if detected else "NOT_DETECTED",
                               "Device is absent from the supplied complete synthetic device history." if detected else "Device exists in the supplied known-device history."))

    # SIG-007 — impossible travel is only accepted as a synthetic upstream flag; no speed threshold is invented.
    if (not _is_ref(event.get("ip_ref")) or not _is_ref(event.get("geo_ref"))
        or not isinstance(history.get("travel_anomaly"), bool)
        or history.get("travel_source") != "synthetic_test_fixture"):
        results.append(_result("SIG-007", "NOT_EVALUATED_APPROVED_SOURCE_REQUIRED", "Requires IP, geo, time and an approved travel-speed policy; this prototype only accepts synthetic upstream flags and invents no speed threshold."))
    else:
        results.append(_result("SIG-007", "DETECTED_CANDIDATE" if history["travel_anomaly"] else "NOT_DETECTED",
                               "Synthetic upstream travel-anomaly flag; not independently calculated or authenticated."))

    # SIG-008 — one device associated with 3+ distinct cards.
    links = history.get("device_card_links", [])
    if not _is_ref(device_ref) or not _is_ref(card_ref) or not device_card_links_present or history.get("device_card_history_complete") is not True or not isinstance(links, list):
        results.append(_result("SIG-008", "NOT_EVALUATED_MISSING_DATA", "Device/card references and complete device-card history are required."))
    elif not device_card_links_valid:
        results.append(_result("SIG-008", "NOT_EVALUATED_DATA_QUALITY_ISSUE", "Device-card history contains missing or invalid references."))
    else:
        cards = {card_ref}
        for item in links:
            if isinstance(item, dict) and item.get("device_ref") == device_ref and _is_ref(item.get("card_ref")):
                cards.add(item["card_ref"])
        results.append(_result("SIG-008", "DETECTED_CANDIDATE" if len(cards) >= 3 else "NOT_DETECTED",
                               f"{len(cards)} distinct synthetic cards are associated with this device; source threshold is 3+.",
                               distinct_card_count=len(cards)))

    # SIG-009 — VPN/Proxy/Tor classification is a synthetic upstream reputation input.
    network_type = event.get("network_type")
    if (not _is_ref(event.get("ip_ref"))
        or network_type not in {"normal", "vpn", "proxy", "tor", "unknown"}
        or history.get("network_reputation_source") != "synthetic_test_fixture"):
        results.append(_result("SIG-009", "NOT_EVALUATED_APPROVED_SOURCE_REQUIRED", "Requires a pseudonymous IP reference and an approved IP/network reputation source; synthetic input is not authentication."))
    else:
        detected = network_type in {"vpn", "proxy", "tor"}
        results.append(_result("SIG-009", "DETECTED_CANDIDATE" if detected else "NOT_DETECTED",
                               f"Synthetic network classification: {network_type}."))

    # SIG-010 — source example names 03:00; no broader night window is assumed.
    results.append(_result("SIG-010", "DETECTED_CANDIDATE" if occurred_at.hour == 3 else "NOT_DETECTED",
                           "Event timestamp is at local-offset hour 03:00." if occurred_at.hour == 3 else "Event timestamp is not at hour 03:00.",
                           local_hour=occurred_at.hour, threshold_note="The source example names 03:00; broader night-time windows require approval."))

    # SIG-011 — session-to-transfer duration of 10–15 seconds.
    session_started = _ts(event.get("session_started_at"))
    if session_started is None:
        results.append(_result("SIG-011", "NOT_EVALUATED_MISSING_DATA", "A timezone-aware session start timestamp is required."))
    else:
        duration = (occurred_at - session_started).total_seconds()
        detected = 10 <= duration <= 15
        results.append(_result("SIG-011", "DETECTED_CANDIDATE" if detected else "NOT_DETECTED",
                               f"Session-to-transfer duration is {duration:.1f} seconds; source example range is 10–15 seconds.",
                               duration_seconds=round(duration, 1)))

    # SIG-012 — password reset followed by transfer; 2 minutes is from a small-signal example.
    reset_at = _ts(event.get("password_reset_at"))
    if history.get("auth_history_complete") is not True:
        results.append(_result("SIG-012", "NOT_EVALUATED_MISSING_DATA", "Complete authentication history is required."))
    elif event.get("password_reset_at") is None:
        results.append(_result("SIG-012", "NOT_DETECTED", "No password-reset event is recorded in the supplied complete synthetic authentication history."))
    elif reset_at is None:
        results.append(_result("SIG-012", "NOT_EVALUATED_MISSING_DATA", "Password-reset timestamp must be timezone-aware ISO-8601."))
    else:
        gap = (occurred_at - reset_at).total_seconds()
        detected = 0 <= gap <= 120
        results.append(_result("SIG-012", "DETECTED_CANDIDATE" if detected else "NOT_DETECTED",
                               f"Password reset to transaction gap is {gap:.1f} seconds; 120 seconds is the small-signal example window.",
                               gap_seconds=round(gap, 1), source_scope="base_signal_plus_small_signal_window"))

    # SIG-013 — only a synthetic test receiver list is allowed in this endpoint.
    blacklist_present = "receiver_blacklist_refs" in history
    blacklist = _refs(history.get("receiver_blacklist_refs"))
    if not _is_ref(recipient_ref) or not blacklist_present or history.get("receiver_list_source") != "synthetic_test_fixture":
        results.append(_result("SIG-013", "NOT_EVALUATED_APPROVED_SOURCE_REQUIRED", "Requires an authorised receiver list and legal/source governance; only synthetic test lists are accepted here."))
    else:
        detected = recipient_ref in blacklist
        results.append(_result("SIG-013", "DETECTED_CANDIDATE" if detected else "NOT_DETECTED",
                               "Recipient appears in the supplied synthetic test list." if detected else "Recipient does not appear in the supplied synthetic test list."))

    # SIG-014 — shared phone/device attribute across 2+ account references.
    shared_links = history.get("shared_attribute_links", [])
    if not _is_ref(account_ref) or not shared_attribute_links_present or not isinstance(shared_links, list) or history.get("shared_attribute_history_complete") is not True:
        results.append(_result("SIG-014", "NOT_EVALUATED_MISSING_DATA", "Account reference and complete shared-attribute history are required."))
    elif not shared_attribute_links_valid:
        results.append(_result("SIG-014", "NOT_EVALUATED_DATA_QUALITY_ISSUE", "Shared-attribute history contains missing or invalid fields."))
    else:
        shared_accounts = {account_ref}
        for item in shared_links:
            same_phone = _is_ref(phone_ref) and item.get("attribute_type") == "phone" and item.get("attribute_ref") == phone_ref
            same_device = _is_ref(device_ref) and item.get("attribute_type") == "device" and item.get("attribute_ref") == device_ref
            if (same_phone or same_device) and _is_ref(item.get("account_ref")):
                shared_accounts.add(item["account_ref"])
        shared_count = len(shared_accounts)
        results.append(_result("SIG-014", "DETECTED_CANDIDATE" if shared_count >= 2 else "NOT_DETECTED",
                               f"{shared_count} distinct account references share a supplied phone/device reference; exact policy threshold requires specialist approval.",
                               shared_account_count=shared_count, threshold_note="Prototype checks 2+ distinct references; source says shared attributes but does not specify a numeric threshold."))

    # SIG-015 — exact directed 3-edge cycle A→B→C→A.
    edges = history.get("transfer_edges", [])
    if not transfer_edges_present or not isinstance(edges, list) or history.get("transfer_history_complete") is not True or not _is_ref(sender_ref) or not _is_ref(recipient_ref):
        results.append(_result("SIG-015", "NOT_EVALUATED_MISSING_DATA", "Current sender/recipient and complete transfer-edge history are required."))
    elif not transfer_edges_valid:
        results.append(_result("SIG-015", "NOT_EVALUATED_DATA_QUALITY_ISSUE", "Transfer-edge history contains missing or invalid references."))
    else:
        pairs = set()
        for item in edges:
            if isinstance(item, dict) and _is_ref(item.get("sender_ref")) and _is_ref(item.get("recipient_ref")):
                pairs.add((item["sender_ref"], item["recipient_ref"]))
        pairs.add((sender_ref, recipient_ref))
        cycle = None
        for a, b in pairs:
            for b2, c in pairs:
                if b == b2 and c != a and (c, a) in pairs:
                    cycle = [a, b, c, a]
                    break
            if cycle:
                break
        results.append(_result("SIG-015", "DETECTED_CANDIDATE" if cycle else "NOT_DETECTED",
                               "A directed three-node circular transfer path is present." if cycle else "No directed three-node circular transfer path was found.",
                               cycle=cycle))

    detected_count = sum(1 for item in results if item["status"] == "DETECTED_CANDIDATE")
    not_evaluated_count = sum(1 for item in results if item["status"].startswith("NOT_EVALUATED"))
    return {
        "transaction_ref": transaction_ref,
        "signals": results,
        "signal_count": len(results),
        "detected_candidate_count": detected_count,
        "not_evaluated_count": not_evaluated_count,
        "mode": "synthetic_shadow_detection",
        "formal_rules_active": False,
        "risk_score": None,
        "risk_score_effect": False,
        "case_creation": False,
        "bank_action": False,
        "data_mode": "synthetic",
        "source_registry_version": "source-register-v1.0",
        "note": "Candidate detections only. A detection is not proof, guilt, a calibrated risk score or a bank decision.",
    }
