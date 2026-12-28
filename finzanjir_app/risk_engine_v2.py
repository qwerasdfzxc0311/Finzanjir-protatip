"""FINZANJIR Risk Engine v2: deterministic, explainable synthetic prioritisation.

All weights are provisional engineering parameters. This module does not estimate
fraud probability, establish guilt, or authorise payment blocking or recovery.
"""
from __future__ import annotations

from typing import Any

RULE_VERSION = "fz-risk-engine-v2.0.0"

FEATURES = {
    "amount_deviation": ("transaction", 22, "Amount deviates from synthetic baseline"),
    "new_device": ("device", 18, "Device is new in synthetic profile"),
    "new_recipient": ("recipient", 16, "Recipient is new in synthetic profile"),
    "rapid_outflow": ("velocity", 20, "Rapid outgoing activity"),
    "location_anomaly": ("session", 14, "Location differs from synthetic profile"),
    "authentication_failures": ("authentication", 10, "Repeated authentication failures"),
}

# Source catalogue IDs are candidate observations, not approved live rules.
SIGNALS = {
    "SIG-001": ("transaction", 22, "Amount materially above baseline"),
    "SIG-002": ("velocity", 20, "High transaction frequency"),
    "SIG-003": ("flow", 20, "Incoming funds followed by outgoing transfer"),
    "SIG-004": ("recipient", 16, "First-time recipient"),
    "SIG-005": ("velocity", 18, "Repeated below-limit transfers"),
    "SIG-006": ("device", 18, "Unusual device/card relationship"),
    "SIG-007": ("session", 14, "Travel or location inconsistency"),
    "SIG-008": ("network", 12, "Network reputation concern"),
    "SIG-009": ("network", 12, "Unusual network context"),
    "SIG-010": ("authentication", 14, "Authentication anomaly"),
    "SIG-011": ("recipient", 18, "Recipient risk-list match"),
    "SIG-012": ("graph", 20, "Shared entity relationship"),
    "SIG-013": ("graph", 20, "Suspicious transfer-chain relationship"),
    "SIG-014": ("account", 16, "Account behaviour anomaly"),
    "SIG-015": ("account", 16, "Additional account-level anomaly"),
}


def _band(score: int) -> str:
    if score <= 30:
        return "LOW"
    if score <= 60:
        return "MEDIUM"
    if score <= 80:
        return "HIGH"
    return "VERY_HIGH"


def evaluate_risk(payload: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError("request must be an object")
    allowed = {"synthetic", "transaction_ref", "features", "signals", "history_complete", "threshold"}
    unknown = set(payload) - allowed
    if unknown:
        raise ValueError("unsupported field(s): " + ", ".join(sorted(unknown)))
    if payload.get("synthetic") is not True:
        raise ValueError("only explicitly synthetic data is accepted")
    ref = payload.get("transaction_ref")
    if not isinstance(ref, str) or not ref.startswith(("SYN-", "DEMO-", "TEST-")) or len(ref) < 8:
        raise ValueError("transaction_ref must be a synthetic reference")
    threshold = payload.get("threshold", 61)
    if isinstance(threshold, bool) or not isinstance(threshold, int) or not 1 <= threshold <= 100:
        raise ValueError("threshold must be an integer from 1 to 100")
    history_complete = payload.get("history_complete", False)
    if not isinstance(history_complete, bool):
        raise ValueError("history_complete must be boolean")

    features = payload.get("features", {})
    if not isinstance(features, dict):
        raise ValueError("features must be an object")
    if set(features) - set(FEATURES):
        raise ValueError("unsupported feature(s): " + ", ".join(sorted(set(features) - set(FEATURES))))
    family_candidates: dict[str, dict[str, Any]] = {}
    observations: list[dict[str, Any]] = []

    for key, active in features.items():
        if not isinstance(active, bool):
            raise ValueError(f"features.{key} must be boolean")
        if active:
            family, weight, description = FEATURES[key]
            candidate = {"source": "feature", "id": key, "family": family,
                         "weight": weight, "description": description}
            if family not in family_candidates or weight > family_candidates[family]["weight"]:
                family_candidates[family] = candidate
            observations.append({**candidate, "status": "CANDIDATE"})

    signals = payload.get("signals", [])
    if not isinstance(signals, list) or len(signals) > 100:
        raise ValueError("signals must be a list with at most 100 items")
    seen: set[str] = set()
    for item in signals:
        if not isinstance(item, dict) or set(item) - {"signal_id", "status", "evidence_ref"}:
            raise ValueError("each signal must contain only signal_id, status and evidence_ref")
        signal_id, status = item.get("signal_id"), item.get("status")
        if not isinstance(signal_id, str) or signal_id not in SIGNALS:
            raise ValueError("unknown signal_id")
        if signal_id in seen:
            raise ValueError("duplicate signal_id")
        seen.add(signal_id)
        allowed_statuses = {"DETECTED_CANDIDATE", "NOT_DETECTED", "NOT_EVALUATED_MISSING_DATA",
                            "NOT_EVALUATED_DATA_QUALITY_ISSUE"}
        if not isinstance(status, str) or status not in allowed_statuses:
            raise ValueError("unsupported signal status")
        evidence_ref = item.get("evidence_ref")
        if evidence_ref is not None and (not isinstance(evidence_ref, str) or not evidence_ref.startswith("SYN-")):
            raise ValueError("evidence_ref must be a SYN- reference")
        family, weight, description = SIGNALS[signal_id]
        observations.append({"source": "signal", "id": signal_id, "family": family,
                             "weight": weight, "description": description, "status": status,
                             "evidence_ref": evidence_ref})
        if status == "DETECTED_CANDIDATE":
            candidate = {"source": "signal", "id": signal_id, "family": family,
                         "weight": weight, "description": description}
            if family not in family_candidates or weight > family_candidates[family]["weight"]:
                family_candidates[family] = candidate

    # Only the strongest candidate within each family contributes. This reduces
    # double counting when a feature and a SIG describe the same underlying event.
    contributions = [
        {**candidate, "contribution": candidate["weight"]}
        for _, candidate in sorted(family_candidates.items())
    ]
    score = min(100, sum(item["contribution"] for item in contributions))
    detected = sum(1 for item in observations if item["status"] == "CANDIDATE"
                   or item["status"] == "DETECTED_CANDIDATE")
    not_evaluated = sum(1 for item in observations if item["status"].startswith("NOT_EVALUATED"))
    families = len(family_candidates)
    status = "COMPLETE" if history_complete and not_evaluated == 0 else "PARTIAL"
    confidence = "LIMITED" if not history_complete or not_evaluated else ("MODERATE" if families < 3 else "BETTER_COVERAGE")
    recommended = score >= threshold and families >= 2 and detected >= 2
    return {
        "transaction_ref": ref,
        "score": score,
        "band": _band(score),
        "score_meaning": "Explainable prioritisation score only; not a fraud probability or proof.",
        "evaluation_status": status,
        "coverage": {"history_complete": history_complete, "observations": len(observations),
                     "detected_candidates": detected, "not_evaluated": not_evaluated,
                     "independent_families": families, "confidence": confidence},
        "contributions": contributions,
        "observations": observations,
        "case_recommended": recommended,
        "rule_version": RULE_VERSION,
        "calibration_status": "NOT_CALIBRATED",
        "approval_status": "NOT_APPROVED",
        "data_mode": "synthetic",
        "authority_boundary": "No automatic blocking, freezing, reversal, recovery or legal finding.",
    }
