"""Evidence-based, conservative analysis of DMARC aggregate reports."""

from __future__ import annotations

import ipaddress
from collections import Counter, defaultdict
from typing import Any

from .models import DmarcReport, Finding


def _weighted_outcomes(records: list, field: str) -> dict[str, int]:
    outcomes: Counter[str] = Counter()
    for record in records:
        # Authentication results can contain multiple evaluated identifiers.
        for outcome in getattr(record, field).split(","):
            outcomes[outcome] += record.count
    return dict(sorted(outcomes.items()))


def analyze_report(
    report: DmarcReport,
    authorized_ips: set[str] | None = None,
    source_inventory: dict[str, dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Aggregate rows by IP and produce deterministic, evidence-backed findings."""
    inventory = source_inventory or {}
    authorized = set()
    for value in authorized_ips or ():
        try:
            authorized.add(str(ipaddress.ip_address(value)))
        except ValueError as exc:
            raise ValueError(f"Invalid authorized IP address: {value}") from exc
    authorized.update(inventory)
    totals = {
        "messages": 0,
        "dmarc_pass": 0,
        "dmarc_fail": 0,
        "unknown_source_messages": 0,
        "source_count": len({record.source_ip for record in report.records}),
    }
    grouped: dict[str, list] = defaultdict(list)
    for record in report.records:
        grouped[record.source_ip].append(record)
        totals["messages"] += record.count
        passed = record.dmarc_result == "pass"
        totals["dmarc_pass" if passed else "dmarc_fail"] += record.count
        if record.source_ip not in authorized:
            totals["unknown_source_messages"] += record.count

    sources = []
    findings: list[Finding] = []
    for source_ip in sorted(grouped, key=lambda value: (":" in value, value)):
        records = grouped[source_ip]
        messages = sum(record.count for record in records)
        passes = sum(record.count for record in records if record.dmarc_result == "pass")
        failures = messages - passes
        known = source_ip in authorized
        status = "authorized" if known else "unclassified"
        metadata = inventory.get(source_ip, {})
        dispositions = Counter()
        spf_alignment = Counter()
        dkim_alignment = Counter()
        for record in records:
            dispositions[record.disposition] += record.count
            spf_alignment[record.spf_aligned] += record.count
            dkim_alignment[record.dkim_aligned] += record.count

        source = {
            "source_ip": source_ip,
            "messages": messages,
            "record_count": len(records),
            "dmarc_pass": passes,
            "dmarc_fail": failures,
            "source_status": status,
            "spf_authentication": _weighted_outcomes(records, "spf_result"),
            "dkim_authentication": _weighted_outcomes(records, "dkim_result"),
            "spf_alignment": dict(sorted(spf_alignment.items())),
            "dkim_alignment": dict(sorted(dkim_alignment.items())),
            "disposition": dict(sorted(dispositions.items())),
        }
        if metadata.get("owner"):
            source["owner"] = metadata["owner"]
        if metadata.get("service"):
            source["service"] = metadata["service"]
        sources.append(source)

        # Zero-count rows are retained for traceability but cannot support a finding.
        if messages == 0:
            continue
        if not known and failures:
            code = "UNCLASSIFIED_SOURCE_DMARC_FAIL" if not passes else "UNCLASSIFIED_SOURCE_MIXED_DMARC"
            title = "Unclassified source with DMARC failures" if not passes else "Unclassified source with mixed DMARC results"
            findings.append(Finding(
                code, "medium", title,
                f"{source_ip} reported {messages} message(s): {passes} passed and {failures} failed DMARC across {len(records)} report row(s). Authentication and alignment outcomes are reported separately.",
                "Identify the sending service and validate ownership before classifying it as malicious. If unauthorized, investigate the sender and review DMARC enforcement."))
        elif not known:
            findings.append(Finding(
                "UNCLASSIFIED_SOURCE_DMARC_PASS", "medium", "Unclassified source passed DMARC",
                f"{source_ip} reported {messages} message(s) that passed DMARC; it is absent from the supplied authorized-source inventory.",
                "Verify the source with the service owner; DMARC pass does not establish that the source is business-approved."))
        elif failures:
            findings.append(Finding(
                "AUTHORIZED_SOURCE_DMARC_FAIL", "medium", "Listed source has DMARC failures",
                f"Authorized source {source_ip} reported {failures} DMARC-failing message(s) out of {messages} across {len(records)} report row(s).",
                "Inspect sender configuration, forwarding behavior and identifier alignment."))

    if totals["messages"] and totals["dmarc_fail"] / totals["messages"] >= 0.25:
        findings.append(Finding(
            "HIGH_DMARC_FAILURE_RATIO", "high", "High DMARC failure ratio",
            f"{totals['dmarc_fail']} of {totals['messages']} messages failed DMARC (at least 25% in this report; interpret in light of sample size).",
            "Investigate sending sources and alignment before changing enforcement policy. This is a single-report threshold, not historical anomaly detection."))

    return {
        "report": {"organization": report.organization, "report_id": report.report_id,
                   "domain": report.policy_domain, "published_policy": report.policy_p},
        "totals": totals,
        "sources": sources,
        "findings": [finding.to_dict() for finding in findings],
        "classification_note": "Unclassified means absent from the supplied inventory, not confirmed malicious. DMARC pass/fail is based on SPF or DKIM alignment; raw authentication results and receiver disposition are separate. Authentication-result counts are per reported authentication evaluation and can overlap when a row contains multiple identifiers. The 25% failure threshold is a single-report triage rule, not anomaly detection. Aggregate reports are periodic telemetry, not real-time alerts.",
    }
