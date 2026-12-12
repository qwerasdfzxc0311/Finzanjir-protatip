from __future__ import annotations

from dataclasses import dataclass, asdict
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

@dataclass(frozen=True)
class RiskResult:
    score: int
    band: str
    score_meaning: str
    indicators: list[dict[str, Any]]
    evidence_count: int
    independent_families: int
    case_recommended: bool
    rule_version: str
    data_mode: str = "synthetic"

def evaluate(features: dict[str, Any], *, threshold: int = 61) -> RiskResult:
    if not isinstance(features, dict):
        raise ValueError("features must be an object")
    if isinstance(threshold, bool) or not isinstance(threshold, int) or not 1 <= threshold <= 100:
        raise ValueError("threshold must be an integer from 1 to 100")
    unknown = set(features) - set(INDICATORS)
    if unknown:
        raise ValueError("unsupported feature(s): " + ", ".join(sorted(unknown)))

    items: list[dict[str, Any]] = []
    families: set[str] = set()
    score = 0
    for key, value in features.items():
        if not isinstance(value, bool):
            raise ValueError(f"{key} must be boolean")
        if value:
            label, weight, family = INDICATORS[key]
            score += weight
            families.add(family)
            items.append({
                "indicator_id": key,
                "description": label,
                "weight": weight,
                "family": family,
                "evidence_status": "synthetic_observation",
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
        independent_families=len(families),
        case_recommended=recommended,
        rule_version=RULE_VERSION,
    )
