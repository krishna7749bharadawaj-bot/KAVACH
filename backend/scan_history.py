import sqlite3
import json
import hashlib
from datetime import datetime, timezone


DB_NAME = "kavach_history.db"


def get_connection():
    return sqlite3.connect(DB_NAME)


def initialize_database():
    with get_connection() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                scan_id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT,
                scan_time TEXT NOT NULL,
                findings_json TEXT NOT NULL,
                coverage_json TEXT
            )
        """)


def get_stable_fingerprint(finding, instance):
    identity = {
        "plugin_id": str(finding.get("plugin_id") or ""),
        "name": " ".join(
            str(finding.get("name") or "").lower().split()
        ),
        "url": str(instance.get("url") or "").strip(),
        "method": str(instance.get("method") or "").upper().strip(),
        "parameter": str(instance.get("parameter") or "").strip(),
    }

    identity_json = json.dumps(
        identity,
        sort_keys=True,
        ensure_ascii=False
    )

    return hashlib.sha256(
        identity_json.encode("utf-8")
    ).hexdigest()


def save_scan(filename, findings, scan_coverage):
    initialize_database()

    findings_json = json.dumps(
        findings,
        ensure_ascii=False,
        default=str
    )

    coverage_json = json.dumps(
        scan_coverage,
        ensure_ascii=False,
        default=str
    )

    scan_time = datetime.now(timezone.utc).isoformat()

    with get_connection() as connection:
        cursor = connection.execute(
            """
            INSERT INTO scans (
                filename,
                scan_time,
                findings_json,
                coverage_json
            )
            VALUES (?, ?, ?, ?)
            """,
            (
                filename,
                scan_time,
                findings_json,
                coverage_json
            )
        )

        return cursor.lastrowid


def get_scan_history():
    initialize_database()

    with get_connection() as connection:
        rows = connection.execute(
            """
            SELECT scan_id, filename, scan_time
            FROM scans
            ORDER BY scan_id DESC
            """
        ).fetchall()

    return [
        {
            "scan_id": row[0],
            "filename": row[1],
            "scan_time": row[2]
        }
        for row in rows
    ]


def get_scan_findings(scan_id):
    initialize_database()

    with get_connection() as connection:
        row = connection.execute(
            """
            SELECT findings_json
            FROM scans
            WHERE scan_id = ?
            """,
            (scan_id,)
        ).fetchone()

    if row is None:
        raise ValueError("Scan ID not found")

    return json.loads(row[0])


def get_scan_instances(findings):
    instances = {}

    for finding in findings:
        finding_instances = finding.get("instances") or [{}]

        for instance in finding_instances:
            fingerprint = get_stable_fingerprint(
                finding,
                instance
            )

            if fingerprint not in instances:
                instances[fingerprint] = {
                    "name": finding.get("name"),
                    "severity": finding.get("severity"),
                    "plugin_id": finding.get("plugin_id"),
                    "url": instance.get("url", ""),
                    "method": instance.get("method", ""),
                    "parameter": instance.get("parameter", "")
                }

    return instances


def compare_scans(old_scan_id, new_scan_id):
    old_findings = get_scan_findings(old_scan_id)
    new_findings = get_scan_findings(new_scan_id)

    old_instances = get_scan_instances(old_findings)
    new_instances = get_scan_instances(new_findings)

    old_keys = set(old_instances.keys())
    new_keys = set(new_instances.keys())

    new_keys_found = new_keys - old_keys
    resolved_keys = old_keys - new_keys
    existing_keys = old_keys & new_keys

    return {
        "old_scan_id": old_scan_id,
        "new_scan_id": new_scan_id,
        "new_findings": [
            new_instances[key] for key in sorted(new_keys_found)
        ],
        "resolved_findings": [
            old_instances[key] for key in sorted(resolved_keys)
        ],
        "still_present": [
            new_instances[key] for key in sorted(existing_keys)
        ],
        "summary": {
            "new": len(new_keys_found),
            "resolved": len(resolved_keys),
            "still_present": len(existing_keys)
        }
    }
import sqlite3
import json
import hashlib
from datetime import datetime, timezone


DB_NAME = "kavach_history.db"


def get_connection():
    return sqlite3.connect(DB_NAME)


def initialize_database():
    with get_connection() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                scan_id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT,
                scan_time TEXT NOT NULL,
                findings_json TEXT NOT NULL,
                coverage_json TEXT
            )
        """)


def get_stable_fingerprint(finding, instance):
    identity = {
        "plugin_id": str(finding.get("plugin_id") or ""),
        "name": " ".join(
            str(finding.get("name") or "").lower().split()
        ),
        "url": str(instance.get("url") or "").strip(),
        "method": str(instance.get("method") or "").upper().strip(),
        "parameter": str(instance.get("parameter") or "").strip(),
    }

    identity_json = json.dumps(
        identity,
        sort_keys=True,
        ensure_ascii=False
    )

    return hashlib.sha256(
        identity_json.encode("utf-8")
    ).hexdigest()


def save_scan(filename, findings, scan_coverage):
    initialize_database()

    findings_json = json.dumps(
        findings,
        ensure_ascii=False,
        default=str
    )

    coverage_json = json.dumps(
        scan_coverage,
        ensure_ascii=False,
        default=str
    )

    scan_time = datetime.now(timezone.utc).isoformat()

    with get_connection() as connection:
        cursor = connection.execute(
            """
            INSERT INTO scans (
                filename,
                scan_time,
                findings_json,
                coverage_json
            )
            VALUES (?, ?, ?, ?)
            """,
            (
                filename,
                scan_time,
                findings_json,
                coverage_json
            )
        )

        return cursor.lastrowid


def get_scan_history():
    initialize_database()

    with get_connection() as connection:
        rows = connection.execute(
            """
            SELECT scan_id, filename, scan_time
            FROM scans
            ORDER BY scan_id DESC
            """
        ).fetchall()

    return [
        {
            "scan_id": row[0],
            "filename": row[1],
            "scan_time": row[2]
        }
        for row in rows
    ]


def get_scan_findings(scan_id):
    initialize_database()

    with get_connection() as connection:
        row = connection.execute(
            """
            SELECT findings_json
            FROM scans
            WHERE scan_id = ?
            """,
            (scan_id,)
        ).fetchone()

    if row is None:
        raise ValueError("Scan ID not found")

    return json.loads(row[0])


def get_scan_instances(findings):
    instances = {}

    for finding in findings:
        finding_instances = finding.get("instances") or [{}]

        for instance in finding_instances:
            fingerprint = get_stable_fingerprint(
                finding,
                instance
            )

            if fingerprint not in instances:
                instances[fingerprint] = {
                    "name": finding.get("name"),
                    "severity": finding.get("severity"),
                    "plugin_id": finding.get("plugin_id"),
                    "url": instance.get("url", ""),
                    "method": instance.get("method", ""),
                    "parameter": instance.get("parameter", "")
                }

    return instances


def compare_scans(old_scan_id, new_scan_id):
    old_findings = get_scan_findings(old_scan_id)
    new_findings = get_scan_findings(new_scan_id)

    old_instances = get_scan_instances(old_findings)
    new_instances = get_scan_instances(new_findings)

    old_keys = set(old_instances.keys())
    new_keys = set(new_instances.keys())

    new_keys_found = new_keys - old_keys
    resolved_keys = old_keys - new_keys
    existing_keys = old_keys & new_keys

    return {
        "old_scan_id": old_scan_id,
        "new_scan_id": new_scan_id,
        "new_findings": [
            new_instances[key] for key in sorted(new_keys_found)
        ],
        "resolved_findings": [
            old_instances[key] for key in sorted(resolved_keys)
        ],
        "still_present": [
            new_instances[key] for key in sorted(existing_keys)
        ],
        "summary": {
            "new": len(new_keys_found),
            "resolved": len(resolved_keys),
            "still_present": len(existing_keys)
        }
    }
def get_security_trends():
    initialize_database()

    with get_connection() as connection:
        rows = connection.execute(
            """
            SELECT scan_id, filename, scan_time, findings_json
            FROM scans
            ORDER BY scan_id ASC
            """
        ).fetchall()

    trends = []

    previous_high_priority = None

    for row in rows:
        scan_id, filename, scan_time, findings_json = row
        findings = json.loads(findings_json)

        severity_counts = {
            "high": 0,
            "medium": 0,
            "low": 0,
            "informational": 0,
            "unknown": 0
        }

        priority_counts = {
            "high_priority": 0,
            "medium_priority": 0,
            "low_priority": 0,
            "needs_verification": 0,
            "informational_review": 0,
            "unknown": 0
        }

        for finding in findings:
            severity = str(
                finding.get("severity") or ""
            ).strip().lower()

            if severity in severity_counts:
                severity_counts[severity] += 1
            else:
                severity_counts["unknown"] += 1

            priority = str(
                finding.get("risk_priority") or ""
            ).strip().lower()

            priority_key_map = {
                "high priority": "high_priority",
                "medium priority": "medium_priority",
                "low priority": "low_priority",
                "needs verification": "needs_verification",
                "informational review": "informational_review"
            }

            priority_key = priority_key_map.get(priority)

            if priority_key:
                priority_counts[priority_key] += 1
            else:
                priority_counts["unknown"] += 1

        current_high_priority = priority_counts["high_priority"]

        high_priority_change = None
        high_priority_change_percent = None

        if previous_high_priority is not None:
            high_priority_change = (
                current_high_priority - previous_high_priority
            )

            if previous_high_priority > 0:
                high_priority_change_percent = round(
                    (
                        high_priority_change
                        / previous_high_priority
                    ) * 100,
                    2
                )

        trends.append({
            "scan_id": scan_id,
            "filename": filename,
            "scan_time": scan_time,
            "total_findings": len(findings),
            "severity_counts": severity_counts,
            "priority_counts": priority_counts,
            "high_priority_change": high_priority_change,
            "high_priority_change_percent": high_priority_change_percent
        })

        previous_high_priority = current_high_priority

    return trends