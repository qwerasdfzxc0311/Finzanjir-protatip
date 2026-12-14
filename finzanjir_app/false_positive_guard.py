"""Batch-level false-positive and signal-volume guard for FINZANJIR.

This is a deterministic, synthetic-only evaluation aid. It does not pause a live
bank stream, persist a kill-switch state, release signals, or execute bank actions.
A production circuit breaker must be backed by durable shared state, authenticated
operator controls, monitoring, incident routing and bank-approved thresholds.
"""
from __future__ import annotations

from collections import Counter
from typing import Any

ALLOWED_DETECTION_STATES = {"candidate", "not_detected", "not_evaluated"}
ALLOWED_LABELS = {"safe", "fraud", "unknown"}


def _rate(numerator: int, denominator: int) -> float | None:
    return round(numerator / denominator, 6) if denominator else None


def evaluate_synthetic_signal_batch(payload: dict[str, Any]) -> dict[str, Any]:
    """Evaluate a labelled synthetic batch against explicit safety thresholds."""
    if payload.get("synthetic") is not True:
        raise ValueError("only explicitly synthetic batches are accepted")

    rows = payload.get("records")
    if not isinstance(rows, list) or not rows or len(rows) > 100_000:
        raise ValueError("records must be a non-empty list with at most 100000 rows")

    max_signal_rate = payload.get("max_signal_rate")
    max_false_positive_rate = payload.get("max_false_positive_rate")
    baseline_signal_rate = payload.get("baseline_signal_rate")
    max_baseline_multiple = payload.get("max_baseline_multiple", 2.0)
    minimum_labelled_safe = payload.get("minimum_labelled_safe", 20)

    for name, value in (
        ("max_signal_rate", max_signal_rate),
        ("max_false_positive_rate", max_false_positive_rate),
        ("baseline_signal_rate", baseline_signal_rate),
        ("max_baseline_multiple", max_baseline_multiple),
    ):
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"{name} must be numeric")
    if not 0 <= max_signal_rate <= 1:
        raise ValueError("max_signal_rate must be between 0 and 1")
    if not 0 <= max_false_positive_rate <= 1:
        raise ValueError("max_false_positive_rate must be between 0 and 1")
    if not 0 <= baseline_signal_rate <= 1:
        raise ValueError("baseline_signal_rate must be between 0 and 1")
    if not 1 <= max_baseline_multiple <= 20:
        raise ValueError("max_baseline_multiple must be between 1 and 20")
    if isinstance(minimum_labelled_safe, bool) or not isinstance(minimum_labelled_safe, int):
        raise ValueError("minimum_labelled_safe must be an integer")
    if not 1 <= minimum_labelled_safe <= 100_000:
        raise ValueError("minimum_labelled_safe must be between 1 and 100000")

    counts = Counter()
    by_signal: dict[str, Counter] = {}
    seen_refs: set[str] = set()

    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            raise ValueError(f"records[{index}] must be an object")
        if set(row) != {"record_ref", "signal_id", "detection_state", "ground_truth"}:
            raise ValueError(f"records[{index}] must contain exactly record_ref, signal_id, detection_state and ground_truth")
        ref = row["record_ref"]
        signal_id = row["signal_id"]
        state = row["detection_state"]
        label = row["ground_truth"]
        if not isinstance(ref, str) or not ref.startswith("SYN-") or len(ref) < 7:
            raise ValueError(f"records[{index}].record_ref must be a SYN- reference")
        if ref in seen_refs:
            raise ValueError(f"duplicate synthetic record_ref: {ref}")
        seen_refs.add(ref)
        if not isinstance(signal_id, str) or not signal_id.startswith("SIG-") or len(signal_id) > 40:
            raise ValueError(f"records[{index}].signal_id must be a SIG- identifier")
        if not isinstance(state, str) or state not in ALLOWED_DETECTION_STATES:
            raise ValueError(f"records[{index}].detection_state is unsupported")
        if not isinstance(label, str) or label not in ALLOWED_LABELS:
            raise ValueError(f"records[{index}].ground_truth is unsupported")

        counts["total"] += 1
        counts[f"state:{state}"] += 1
        counts[f"label:{label}"] += 1
        signal_counts = by_signal.setdefault(signal_id, Counter())
        signal_counts["total"] += 1
        signal_counts[f"state:{state}"] += 1
        signal_counts[f"label:{label}"] += 1

        if state == "candidate":
            counts["candidate"] += 1
            signal_counts["candidate"] += 1
            if label == "safe":
                counts["false_positive"] += 1
                signal_counts["false_positive"] += 1
            elif label == "fraud":
                counts["true_positive"] += 1
                signal_counts["true_positive"] += 1
        elif state == "not_detected" and label == "fraud":
            counts["false_negative"] += 1
            signal_counts["false_negative"] += 1
        elif state == "not_detected" and label == "safe":
            counts["true_negative"] += 1
            signal_counts["true_negative"] += 1

    labelled = counts["label:safe"] + counts["label:fraud"]
    safe_denominator = counts["label:safe"]
    candidate_rate = _rate(counts["candidate"], counts["total"])
    false_positive_rate = _rate(counts["false_positive"], safe_denominator)
    observed_baseline_ceiling = min(1.0, baseline_signal_rate * max_baseline_multiple)
    volume_limit = min(max_signal_rate, observed_baseline_ceiling)
    reasons: list[str] = []

    if candidate_rate is not None and candidate_rate > volume_limit:
        reasons.append("candidate_signal_volume_exceeded_configured_limit")
    if false_positive_rate is not None and false_positive_rate > max_false_positive_rate:
        reasons.append("false_positive_rate_exceeded_configured_limit")

    evidence_sufficient = safe_denominator >= minimum_labelled_safe and labelled > 0
    if not evidence_sufficient:
        reasons.append("minimum_labelled_safe_sample_not_met")

    threshold_breached = any(
        reason in {
            "candidate_signal_volume_exceeded_configured_limit",
            "false_positive_rate_exceeded_configured_limit",
        }
        for reason in reasons
    )
    if threshold_breached:
        # A threshold breach remains a quarantine recommendation even when
        # the labelled sample is too small for a reliable FP-rate estimate.
        status = "QUARANTINE_RECOMMENDED"
    elif not evidence_sufficient:
        status = "INSUFFICIENT_LABELLED_EVIDENCE"
    else:
        status = "WITHIN_SYNTHETIC_LIMITS"

    per_signal = {}
    for signal_id, values in sorted(by_signal.items()):
        safe_n = values["label:safe"]
        per_signal[signal_id] = {
            "records": values["total"],
            "candidate_count": values["candidate"],
            "false_positive_count": values["false_positive"],
            "false_positive_rate": _rate(values["false_positive"], safe_n),
            "true_positive_count": values["true_positive"],
            "false_negative_count": values["false_negative"],
            "true_negative_count": values["true_negative"],
            "labelled_safe_denominator": safe_n,
        }

    return {
        "product": "FINZANJIR",
        "layer": "L03/L05/L11/L13/L16",
        "evaluation_type": "synthetic_batch_false_positive_guard",
        "status": status,
        "labelled_evidence_sufficient": evidence_sufficient,
        "automatic_pause_executed": False,
        "quarantine_recommended": status == "QUARANTINE_RECOMMENDED",
        "signal_release_authorised": False,
        "bank_action_allowed": False,
        "transaction_blocking_allowed": False,
        "counts": {
            "total": counts["total"],
            "candidate": counts["candidate"],
            "not_detected": counts["state:not_detected"],
            "not_evaluated": counts["state:not_evaluated"],
            "labelled_safe": safe_denominator,
            "labelled_fraud": counts["label:fraud"],
            "labelled_unknown": counts["label:unknown"],
            "true_positive": counts["true_positive"],
            "false_positive": counts["false_positive"],
            "true_negative": counts["true_negative"],
            "false_negative": counts["false_negative"],
        },
        "rates": {
            "candidate_signal_rate": candidate_rate,
            "false_positive_rate": false_positive_rate,
            "false_negative_rate": _rate(counts["false_negative"], counts["label:fraud"]),
        },
        "thresholds": {
            "max_signal_rate": max_signal_rate,
            "baseline_signal_rate": baseline_signal_rate,
            "max_baseline_multiple": max_baseline_multiple,
            "effective_signal_rate_limit": round(volume_limit, 6),
            "max_false_positive_rate": max_false_positive_rate,
            "minimum_labelled_safe": minimum_labelled_safe,
        },
        "reasons": reasons,
        "by_signal": per_signal,
        "limitations": [
            "Synthetic labelled batch only; no real bank/customer data is accepted.",
            "This endpoint does not pause a live stream, persist a kill switch or quarantine external events.",
            "Thresholds are caller-supplied test parameters, not bank-approved operating limits.",
            "Ground-truth labels are supplied with the test batch and are not independently authenticated.",
            "A candidate signal is not proof, a risk score is not guilt, and a Case is not a final decision.",
        ],
    }
