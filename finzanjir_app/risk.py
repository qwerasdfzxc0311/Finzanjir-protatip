from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from typing import Any

RULE_VERSION = "fz-risk-rules-0.1.0"

# Transparent prototype weights. These are test parameters, not calibrated bank thresholds.
INDICATORS = {
    "amount_deviation": ("Amount differs materially from the customer's synthetic baseline", 22, "transaction"),
    "new_device": ("Device is new in the synthetic profile", 18, "device"),
    "new_recipient": ("Recipient is new in the synthetic profile", 16, "recipient"),
    "rapid_outflow": ("Several outgoing transfers occur in a short synthetic window", 20, "velocity"),
    "location_anomaly": ("Location differs from the synthetic profile", 14, "session"),
    "authentication_failures": ("Repeated authentication failures precede the event", 10, "authentication"),
}


def get_rule_manifest() -> dict[str, Any]:
    indicator_definitions = {
        key: {"description": value[0], "weight": value[1], "family": value[2]}
        for key, value in INDICATORS.items()
    }
    canonical = json.dumps(
        {"rule_version": RULE_VERSION, "indicators": indicator_definitions},
        ensure_ascii=False, sort_keys=True, separators=(",", ":"),
    )
    return {
        "rule_version": RULE_VERSION,
        "manifest_sha256": hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
        "indicator_definitions": indicator_definitions,
        "approval_status": "NOT_APPROVED",
        "activation_status": "SYNTHETIC_PROTOTYPE_ONLY",
        "calibration_status": "NOT_CALIBRATED",
        "source_authentication": "not_verified",
        "signed_release": False,
        "rollback_available": False,
    }


@dataclass(frozen=True)
class RiskResult:
    score: int
    band: str
    score_meaning: str
    indicators: list[dict[str, Any]]
    evidence_count: int
    evidence_reference_count: int
    independent_families: int
    case_recommended: bool
    rule_version: str
    rule_manifest_sha256: str
    data_mode: str = "synthetic"


def evaluate(
    features: dict[str, Any],
    *,
    threshold: int = 61,
    evidence: dict[str, dict[str, Any]] | None = None,
) -> RiskResult:
    if not isinstance(features, dict):
        raise ValueError("features must be an object")
    if isinstance(threshold, bool) or not isinstance(threshold, int) or not 1 <= threshold <= 100:
        raise ValueError("threshold must be an integer from 1 to 100")
    unknown = set(features) - set(INDICATORS)
    if unknown:
        raise ValueError("unsupported feature(s): " + ", ".join(sorted(unknown)))
    if evidence is None:
        evidence = {}
    if not isinstance(evidence, dict):
        raise ValueError("indicator_evidence must be an object")
    unsupported_evidence = set(evidence) - set(INDICATORS)
    if unsupported_evidence:
        raise ValueError("unsupported evidence feature(s): " + ", ".join(sorted(unsupported_evidence)))

    active = {key for key, value in features.items() if value is True}
    unrelated_evidence = set(evidence) - active
    if unrelated_evidence:
        raise ValueError("evidence may only be attached to active features: " + ", ".join(sorted(unrelated_evidence)))

    items: list[dict[str, Any]] = []
    families: set[str] = set()
    score = 0
    for key, value in features.items():
        if not isinstance(value, bool):
            raise ValueError(f"{key} must be boolean")
        if value:
            label, weight, family = INDICATORS[key]
            context = evidence.get(key)
            if context is not None:
                if not isinstance(context, dict):
                    raise ValueError(f"{key} evidence must be an object")
                required = {"evidence_ref", "source_type", "observed_at", "limitations"}
                if not required.issubset(context):
                    raise ValueError(f"{key} evidence is missing required provenance fields")
                if context["source_type"] not in {
                    "synthetic_transaction", "synthetic_device", "synthetic_session",
                    "synthetic_recipient", "synthetic_authentication",
                }:
                    raise ValueError(f"{key} evidence source_type is unsupported")
                if not isinstance(context["evidence_ref"], str) or not context["evidence_ref"].strip():
                    raise ValueError(f"{key} evidence_ref must be non-empty")
                if not isinstance(context["observed_at"], str) or not context["observed_at"].strip():
                    raise ValueError(f"{key} observed_at must be non-empty")
                if not isinstance(context["limitations"], str) or len(context["limitations"].strip()) < 5:
                    raise ValueError(f"{key} limitations must contain at least 5 characters")
                declared_reliability = context.get("declared_reliability")
                if declared_reliability is not None and (
                    isinstance(declared_reliability, bool)
                    or not isinstance(declared_reliability, int)
                    or not 0 <= declared_reliability <= 100
                ):
                    raise ValueError(f"{key} declared_reliability must be an integer from 0 to 100")
            else:
                declared_reliability = None

            score += weight
            families.add(family)
            items.append({
                "indicator_id": key,
                "description": label,
                "weight": weight,
                "family": family,
                "evidence_status": "synthetic_reference_attached" if context else "synthetic_feature_only",
                "evidence_ref": context.get("evidence_ref") if context else None,
                "source_type": context.get("source_type") if context else None,
                "observed_at": context.get("observed_at") if context else None,
                "declared_reliability": declared_reliability,
                "source_authentication": "not_verified",
                "limitations": context.get("limitations") if context else "No independent source reference supplied.",
                "contribution": weight,
            })

    score = min(score, 100)
    if score <= 30:
        band = "LOW"
    elif score <= 60:
        band = "MEDIUM"
    elif score <= 80:
        band = "HIGH"
    else:
        band = "VERY_HIGH"

    # A case recommendation requires corroboration across independent families.
    # It never authorises a bank action or a final finding.
    recommended = score >= threshold and len(items) >= 2 and len(families) >= 2
    return RiskResult(
        score=score,
        band=band,
        score_meaning="Prioritisation score only; not a probability, proof, guilt finding or bank decision.",
        indicators=items,
        evidence_count=len(items),
        evidence_reference_count=sum(1 for item in items if item["evidence_ref"]),
        independent_families=len(families),
        case_recommended=recommended,
        rule_version=RULE_VERSION,
        rule_manifest_sha256=get_rule_manifest()["manifest_sha256"],
    )
