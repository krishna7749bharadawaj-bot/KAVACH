from risk_engine import calculate_risk_priority
from scan_history import (
    get_scan_history,
    get_scan_findings,
    compare_scans,
)


PRIORITY_CATEGORIES = [
    "High Priority",
    "Medium Priority",
    "Low Priority",
    "Needs Verification",
    "Informational Review",
    "Unknown",
]


def clean_text(value):
    """Return safe, readable text without inventing missing data."""
    if value is None:
        return ""

    if isinstance(value, (dict, list)):
        return ""

    return str(value).strip()


def get_finding_evidence(finding):
    """Collect available evidence from a finding and its instances."""
    evidence = []

    for field in ("evidence", "attack"):
        value = clean_text(finding.get(field))
        if value:
            evidence.append(value)

    instances = finding.get("instances") or []

    if isinstance(instances, list):
        for instance in instances:
            if not isinstance(instance, dict):
                continue

            for field in ("evidence", "attack"):
                value = clean_text(instance.get(field))
                if value:
                    evidence.append(value)

    return list(dict.fromkeys(evidence))

def build_recommendation(finding):
    """Build guidance only from information available in the report."""
    solution = clean_text(finding.get("solution"))
    severity = clean_text(finding.get("severity")).lower()

    # Informational findings do not require remediation verification.
    if severity == "informational":
        return {
            "recommendation": (
                solution
                or "This is an informational alert. Review it for context; "
                   "no remediation is indicated by the scanner."
            ),
            "source": (
                "ZAP scanner solution"
                if solution
                else "General informational guidance"
            ),
            "verification_required": False,
        }

    # Other findings require verification before remediation is considered complete.
    if solution:
        return {
            "recommendation": solution,
            "source": "ZAP scanner solution",
            "verification_required": True,
        }

    return {
        "recommendation": (
            "Review the finding details and available evidence. "
            "Verify the reported condition before selecting "
            "and applying a remediation."
        ),
        "source": "General verification guidance",
        "verification_required": True,
    }
def build_finding_insight(finding):
    """Create an evidence-grounded insight for one finding."""
    priority_data = calculate_risk_priority(finding)

    evidence = get_finding_evidence(finding)

    instances = finding.get("instances") or []

    return {
        "name": clean_text(finding.get("name")) or "Unnamed finding",
        "severity": clean_text(finding.get("severity")) or "Unknown",
        "risk_priority": priority_data.get(
            "risk_priority", "Unknown"
        ),
        "priority_reason": priority_data.get(
            "priority_reason", "Priority could not be determined."
        ),
        "priority_basis": priority_data.get(
            "priority_basis", "Not available"
        ),
        "evidence": evidence,
        "recommendation": build_recommendation(finding),
        "instances_count": (
            len(instances) if isinstance(instances, list) else 0
        ),
    }


def build_assessment_insights():
    """Build current and historical assessment insights."""
    scans = get_scan_history()

    if not scans:
        return {
            "status": "No Assessment Available",
            "message": (
                "Upload a ZAP JSON report to generate assessment insights."
            ),
            "current_assessment": None,
            "historical_insights": {
                "available": False,
                "message": "No saved scans are available for comparison.",
            },
            "assessment_summary": {
                "total_findings": 0,
                "priority_distribution": {
                    category: 0 for category in PRIORITY_CATEGORIES
                },
            },
        }

    # Latest scan comes first because history is ordered by descending ID.
    latest_scan = scans[0]

    current_findings = get_scan_findings(
        latest_scan["scan_id"]
    )

    insights = [
        build_finding_insight(finding)
        for finding in current_findings
        if isinstance(finding, dict)
    ]

    priority_counts = {
        category: 0 for category in PRIORITY_CATEGORIES
    }

    for insight in insights:
        priority = insight["risk_priority"]

        if priority not in priority_counts:
            priority = "Unknown"

        priority_counts[priority] += 1

    historical_insights = {
        "available": False,
        "message": (
            "At least two saved scans are required "
            "for historical comparison."
        ),
    }

    # Compare latest scan with the immediately previous scan.
    if len(scans) >= 2:
        previous_scan = scans[1]

        comparison = compare_scans(
            previous_scan["scan_id"],
            latest_scan["scan_id"],
        )

        new_items = comparison.get("new_findings", [])
        resolved_items = comparison.get("resolved_findings", [])
        still_present_items = comparison.get("still_present", [])

        historical_insights = {
            "available": True,
            "previous_scan": previous_scan,
            "current_scan": latest_scan,
            "comparison_type": "Finding instances",
            "new_count": len(new_items),
            "resolved_count": len(resolved_items),
            "still_present_count": len(still_present_items),
            "new_findings": new_items,
            "resolved_findings": resolved_items,
            "still_present": still_present_items,
            "message": (
                "Comparison is based on saved scanner finding "
                "instances and their stable fingerprints."
            ),
        }

    needs_verification = priority_counts["Needs Verification"]

    if needs_verification:
        status = "Verification Required"
    elif priority_counts["High Priority"]:
        status = "High-Priority Review Required"
    elif insights:
        status = "Assessment Available"
    else:
        status = "No Findings Available"

    return {
        "status": status,
        "current_assessment": {
            "scan_id": latest_scan["scan_id"],
            "filename": latest_scan.get("filename"),
            "scan_time": latest_scan.get("scan_time"),
            "total_findings": len(insights),
            "priority_distribution": priority_counts,
            "findings": insights,
        },
        "historical_insights": historical_insights,
        "assessment_summary": {
            "total_findings": len(insights),
            "priority_distribution": priority_counts,
            "needs_verification": needs_verification,
            "next_action": (
                "Verify findings that require additional evidence."
                if needs_verification
                else "Review the recommendations and validate remediation."
            ),
            "limitations": [
                "Investigation priority is not confirmed exploitability.",
                "Historical comparison tracks finding instances, "
                "not proof of vulnerability remediation.",
                "Recommendations depend on information available "
                "in the scanner report.",
            ],
        },
    }