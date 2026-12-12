from __future__ import annotations
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any

SENSITIVE_KEYS = {
    "pan", "cardnumber", "primaryaccountnumber", "cvv", "cvc", "otp", "pin",
    "password", "secret", "privatekey", "accountnumber", "phone", "phonenumber",
    "mobile", "email", "fullname", "nationalid", "passport", "dateofbirth",
    "dob", "address",
}


def _is_sensitive_key(value: str) -> bool:
    normalised = "".join(ch for ch in value.lower() if ch.isalnum())
    # Pseudonymous references such as card_ref/device_ref are permitted;
    # raw identifiers and authentication secrets are not.
    if normalised.endswith("ref"):
        return False
    return any(
        normalised == token or normalised.startswith(token) or normalised.endswith(token)
        for token in SENSITIVE_KEYS
    )


def _contains_sensitive_keys(fields: dict[str, Any]) -> bool:
    return any(_is_sensitive_key(str(key)) for key in fields)

def _parse_time(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timestamps must include a timezone")
    return parsed.astimezone(timezone.utc)

def assess_quality(records: list[dict[str, Any]], required_fields: list[str], stale_after_hours: int = 24) -> dict[str, Any]:
    if not records:
        raise ValueError("at least one synthetic record is required")
    if len(records) > 100:
        raise ValueError("at most 100 records are accepted per assessment")
    if not 1 <= stale_after_hours <= 8760:
        raise ValueError("stale_after_hours must be from 1 to 8760")
    if any(_is_sensitive_key(x) for x in required_fields):
        raise ValueError("sensitive authentication or card fields are prohibited")
    now = datetime.now(timezone.utc)
    refs = [r["record_ref"] for r in records]
    counts = Counter(refs)
    duplicate_refs = sorted(k for k, n in counts.items() if n > 1)
    missing, stale = [], []
    values_by_entity: dict[tuple[str, str], set[str]] = defaultdict(set)
    for record in records:
        observed = _parse_time(record["observed_at"])
        if (now - observed).total_seconds() > stale_after_hours * 3600:
            stale.append(record["record_ref"])
        fields = record["fields"]
        if _contains_sensitive_keys(fields):
            raise ValueError("sensitive authentication or card fields are prohibited")
        absent = sorted(f for f in required_fields if fields.get(f) is None or fields.get(f) == "")
        if absent:
            missing.append({"record_ref": record["record_ref"], "missing_fields": absent})
        for key, value in fields.items():
            if value is not None:
                values_by_entity[(record["entity_ref"], key)].add(str(value))
    conflicts = [{"entity_ref": entity, "field": field, "distinct_values": len(values)}
                 for (entity, field), values in values_by_entity.items() if len(values) > 1]
    total_slots = max(1, len(records) * max(1, len(required_fields)))
    missing_slots = sum(len(x["missing_fields"]) for x in missing)
    completeness = max(0, round(100 * (1 - missing_slots / total_slots)))
    return {"data_mode": "synthetic", "records_received": len(records),
            "duplicate_record_refs": duplicate_refs, "missing_required_fields": missing,
            "stale_records": sorted(set(stale)), "conflicting_values": conflicts,
            "completeness_percent": completeness,
            "quality_status": "REVIEW_REQUIRED" if duplicate_refs or missing or stale or conflicts else "NO_ISSUES_DETECTED",
            "limitations": ["Structural checks only; source authenticity is not verified.",
                            "No statistical representativeness or bank data quality certification is implied."]}
