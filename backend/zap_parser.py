import json


def get_severity(risk_code):
    severity_map = {
        "3": "High",
        "2": "Medium",
        "1": "Low",
        "0": "Informational",
    }
    return severity_map.get(str(risk_code), "Unknown")


def get_security_mapping(name):
    name_lower = name.lower()

    if "cross site scripting" in name_lower or "xss" in name_lower:
        return {
            "cwe": "CWE-79",
            "cwe_name": "Improper Neutralization of Input During Web Page Generation",
            "owasp": "A03:2021 - Injection",
        }

    if "sql injection" in name_lower:
        return {
            "cwe": "CWE-89",
            "cwe_name": "Improper Neutralization of Special Elements used in an SQL Command",
            "owasp": "A03:2021 - Injection",
        }

    if "content security policy" in name_lower:
        return {
            "cwe": "Not Mapped",
            "cwe_name": "No direct CWE mapping assigned",
            "owasp": "Security Misconfiguration",
        }

    return {
        "cwe": "Not Mapped",
        "cwe_name": "Unknown",
        "owasp": "Not Mapped",
    }

def extract_scan_coverage(file_path):
    with open(file_path, "r", encoding="utf-8") as file:
        data = json.load(file)

    stats = data.get("statistics", {})
    insights = data.get("insights", [])

    if not isinstance(stats, dict):
        stats = {}

    if not isinstance(insights, list):
        insights = []

    # Extract endpoint count from ZAP insights.
    endpoint_count = None

    for insight in insights:
        if insight.get("key") == "insight.endpoint.total":
            try:
                endpoint_count = int(insight.get("statistic"))
            except (TypeError, ValueError):
                endpoint_count = None
            break

    # Keep raw ZAP statistics separate from insight values.
    insight_errors = None
    insight_warnings = None

    for insight in insights:
        if insight.get("key") == "insight.log.error":
            insight_errors = insight.get("statistic")

        elif insight.get("key") == "insight.log.warn":
            insight_warnings = insight.get("statistic")

    return {
        "report_version": data.get("@version"),
        "report_generated": data.get("@generated"),

        "discovery": {
            "spider_urls_discovered": stats.get(
                "stats.spider.url.found"
            ),
            "spider_started": stats.get("stats.spider.started"),
            "spider_time_ms": stats.get("stats.spider.time"),
            "endpoint_count": endpoint_count,
        },

        "active_scan": {
            "urls_scanned": stats.get("stats.ascan.urls"),
            "started": stats.get("stats.ascan.started"),
            "time_ms": stats.get("stats.ascan.time"),
        },

        "client_spider": {
            "nodes": stats.get("stats.client.spider.nodes"),
            "urls": stats.get("stats.client.spider.urls"),
            "failed_tasks": stats.get(
                "stats.client.spider.task.failed"
            ),
            "started": stats.get("stats.client.spider.started"),
            "time_ms": stats.get("stats.client.spider.time"),
        },

        "zap_diagnostics": {
            "errors": stats.get("stats.log.error"),
            "warnings": stats.get("stats.log.warn"),
            "insight_errors": insight_errors,
            "insight_warnings": insight_warnings,
            "uncaught_errors": stats.get(
                "stats.error.core.uncaught"
            ),
        },
    }
def get_instance_fingerprint(instance):
    fingerprint_fields = (
        "url",
        "evidence",
        "attack",
        "parameter",
        "method",
        "request",
        "response",
    )

    fingerprint = {
        field: instance.get(field, "")
        for field in fingerprint_fields
    }

    return json.dumps(
        fingerprint,
        sort_keys=True,
        ensure_ascii=False,
        default=str
    )
def parse_zap_report(file_path):
    with open(file_path, "r", encoding="utf-8") as file:
        data = json.load(file)

    grouped = {}

    for site in data.get("site", []):
        site_url = site.get("@name", "")

        for alert in site.get("alerts", []):
            name = alert.get("name") or alert.get("alert", "")
            plugin_id = alert.get("pluginid")
            risk_code = alert.get("riskcode")
            mapping = get_security_mapping(name)

            instances = alert.get("instances", []) or [{}]

            # Group instances belonging to the same ZAP alert.
            key = (
                site_url,
                str(plugin_id or ""),
                name,
                str(risk_code or ""),
            )

            if key not in grouped:
                grouped[key] = {
                    "name": name,
                    "plugin_id": plugin_id,
                    "alert_ref": alert.get("alertRef"),
                    "risk": risk_code,
                    "risk_description": alert.get("riskdesc"),
                    "severity": get_severity(risk_code),
                    "confidence": alert.get("confidence"),
                    "description": alert.get("desc"),
                    "solution": alert.get("solution"),
                    "reference": alert.get("reference"),
                    "cwe": mapping["cwe"],
                    "cwe_name": mapping["cwe_name"],
                    "owasp": mapping["owasp"],
                    "instances": [],
                }

            for instance in instances:
                grouped[key]["instances"].append({
                    "url": instance.get("uri", site_url),
                    "evidence": instance.get("evidence", ""),
                    "attack": instance.get("attack", ""),
                    "parameter": instance.get("param", ""),
                    "method": instance.get("method", ""),
                    "request": (
                        instance.get("request-header", "")
                        + instance.get("request-body", "")
                    ),
                    "response": (
                        instance.get("response-header", "")
                        + instance.get("response-body", "")
                    ),
                    "raw_instance": instance,
                })

    findings = []

    for alert in grouped.values():
        instances = alert.pop("instances")
        unique_instance_count = len({
            get_instance_fingerprint(instance)
            for instance in instances
        })

        duplicate_count = len(instances) - unique_instance_count

        # Keep the old top-level fields for frontend compatibility.
        first_instance = instances[0] if instances else {}

        finding = {
            **alert,
            "url": first_instance.get("url", ""),
            "evidence": first_instance.get("evidence", ""),
            "attack": first_instance.get("attack", ""),
            "parameter": first_instance.get("parameter", ""),
            "method": first_instance.get("method", ""),
            "request": first_instance.get("request", ""),
            "response": first_instance.get("response", ""),
            "instance_count": len(instances),
            "unique_instance_count": unique_instance_count,
            "duplicate_count": duplicate_count,
            "instances": instances,
        }

        findings.append(finding)

    return findings