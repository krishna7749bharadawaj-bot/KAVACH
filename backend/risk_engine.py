def calculate_risk_priority(finding: dict) -> dict:
    """
    Calculate transparent investigation priority.

    This is a triage recommendation, not proof of exploitability.
    """

    severity = str(
        finding.get("severity") or "Unknown"
    ).strip().lower()

    confidence = str(
        finding.get("confidence") or "Unknown"
    ).strip().lower()

    # Collect evidence from the finding and its instances.
    evidence_parts = []

    for field in ("evidence", "attack"):
        value = finding.get(field)
        if value:
            evidence_parts.append(str(value))

    instances = finding.get("instances") or []

    if isinstance(instances, list):
        for instance in instances:
            if isinstance(instance, dict):
                for field in ("evidence", "attack"):
                    value = instance.get(field)
                    if value:
                        evidence_parts.append(str(value))

    combined_evidence = " ".join(evidence_parts).strip().lower()

    def needs_verification(reason, basis):
        return {
            "risk_priority": "Needs Verification",
            "priority_reason": reason,
            "priority_basis": basis,
        }

    # Missing evidence.
    if not combined_evidence:
        return needs_verification(
            "No usable scanner evidence was supplied.",
            "Evidence unavailable",
        )

    # Explicit contradictory evidence.
    contradictory_phrases = [
        "conflicting observations",
        "contradictory evidence",
        "conflicting evidence",
        "cannot be reliably determined",
    ]

    if any(
        phrase in combined_evidence
        for phrase in contradictory_phrases
    ):
        return needs_verification(
            "The supplied evidence contains conflicting observations.",
            "Contradictory evidence",
        )

    # Reject generic or uninformative evidence.
    generic_evidence = {
        "test",
        "testing",
        "sample",
        "example",
        "unknown",
        "none",
        "null",
        "n/a",
        "na",
        "no evidence",
        "no payload",
        "evidence not available",
        "not confirmed",
    }

    evidence_values = [
        value.strip().lower()
        for value in evidence_parts
        if value.strip()
    ]

    if not evidence_values or all(
        value in generic_evidence
        for value in evidence_values
    ):
        return needs_verification(
            "The supplied evidence is generic or uninformative.",
            "Insufficient evidence quality",
        )

    # Validate scanner severity.
    if severity not in {
        "high", "medium", "low", "informational"
    }:
        return needs_verification(
            "Scanner severity is missing or unrecognized.",
            "Unknown severity",
        )

    # Map common ZAP confidence values.
    confidence_map = {
        "3": "high",
        "2": "medium",
        "1": "low",
        "high": "high",
        "medium": "medium",
        "low": "low",
        "confirmed": "high",
        "strong": "high",
        "tentative": "low",
    }

    confidence_level = confidence_map.get(confidence)

    if confidence_level is None:
        return needs_verification(
            "Scanner confidence is missing or unrecognized.",
            "Unknown confidence",
        )

    if confidence_level == "low":
        return needs_verification(
            "Low scanner confidence requires further verification.",
            "Low confidence",
        )

    # Determine investigation priority.
    priority_map = {
        "high": "High Priority",
        "medium": "Medium Priority",
        "low": "Low Priority",
        "informational": "Informational Review",
    }

    priority = priority_map[severity]

    return {
        "risk_priority": priority,
        "priority_reason": (
            f"Based on {severity.title()} scanner severity "
            f"and {confidence_level.title()} scanner confidence. "
            "This is an investigation priority, not confirmed exploitability."
        ),
        "priority_basis": "Scanner severity and confidence",
    }