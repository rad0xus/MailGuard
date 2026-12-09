"""Conservative DNS posture checks for SPF, DMARC and known DKIM selectors.

This module performs static record inspection. It deliberately does not claim to
implement recursive SPF evaluation or cryptographic DKIM message verification.
"""

from __future__ import annotations

import base64
import binascii
import re
from typing import Callable

from .dns import safe_mx, safe_txt
from .models import Finding

TxtLookup = Callable[[str], tuple[list[str], str | None]]
MxLookup = Callable[[str], tuple[list[str], str | None]]


_POLICY_VALUES = {"none", "quarantine", "reject"}
_DKIM_SELECTOR_RE = re.compile(r"^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*$")


def _parse_tag_list(record: str) -> tuple[dict[str, str], list[str]]:
    """Parse semicolon-delimited tag=value data, retaining structural errors."""
    tags: dict[str, str] = {}
    errors: list[str] = []
    for raw_part in record.split(";"):
        part = raw_part.strip()
        if not part:
            continue
        if "=" not in part:
            errors.append(f"Malformed tag component: {part!r}")
            continue
        key, value = part.split("=", 1)
        key = key.strip().lower()
        value = value.strip()
        if not key or not re.fullmatch(r"[a-z][a-z0-9_]*", key):
            errors.append(f"Invalid tag name: {key!r}")
            continue
        if key in tags:
            errors.append(f"Duplicate tag: {key}")
            continue
        tags[key] = value
    return tags, errors


def _finding(code: str, severity: str, title: str, evidence: str, recommendation: str) -> Finding:
    return Finding(code, severity, title, evidence, recommendation)


def inspect_spf(domain: str, records: list[str]) -> tuple[dict, list[Finding]]:
    """Inspect SPF syntax and obvious posture issues without DNS recursion."""
    spf_records = [
        record.strip() for record in records
        if re.match(r"^v=spf1(?:\s|$)", record.strip(), flags=re.IGNORECASE)
    ]
    findings: list[Finding] = []
    details: dict = {
        "records": spf_records,
        "dns_lookup_terms": None,
        "evaluation_mode": "static_top_level_inspection",
    }

    if not spf_records:
        findings.append(_finding(
            "SPF_MISSING", "high", "No SPF record found",
            f"No TXT record beginning with v=spf1 was found for {domain}.",
            "Inventory every legitimate sending service, then publish one validated SPF record.",
        ))
        return details, findings

    if len(spf_records) > 1:
        findings.append(_finding(
            "SPF_MULTIPLE_RECORDS", "high", "Multiple SPF records",
            f"Found {len(spf_records)} SPF records. SPF evaluation can return permerror.",
            "Consolidate mechanisms into a single SPF record.",
        ))

    record = spf_records[0]
    tokens = record.split()
    if not tokens or tokens[0].lower() != "v=spf1":
        findings.append(_finding(
            "SPF_VERSION_INVALID", "high", "Invalid SPF version token",
            "The SPF version token must be v=spf1 with the defined spelling.",
            "Correct the version token and validate the complete record.",
        ))
        return details, findings

    mechanisms: list[tuple[str, str]] = []
    modifiers: dict[str, str] = {}
    syntax_errors: list[str] = []
    lookup_terms = 0
    all_positions: list[int] = []

    for index, token in enumerate(tokens[1:]):
        if "=" in token and not token.startswith(("=", "+", "-", "~", "?")):
            name, value = token.split("=", 1)
            name = name.lower()
            if name in {"redirect", "exp"}:
                if name in modifiers:
                    syntax_errors.append(f"Duplicate {name} modifier")
                modifiers[name] = value
                if name == "redirect":
                    lookup_terms += 1
            # Unknown modifiers are permitted by SPF's extensible syntax.
            continue

        qualifier = "+"
        mechanism_token = token
        if token[:1] in {"+", "-", "~", "?"}:
            qualifier, mechanism_token = token[0], token[1:]
        mechanism_token = mechanism_token.lower()
        mechanism_name = re.split(r"[:/]|=", mechanism_token, maxsplit=1)[0]
        if mechanism_name not in {"all", "ip4", "ip6", "a", "mx", "ptr", "exists", "include"}:
            syntax_errors.append(f"Unrecognized or malformed mechanism: {token}")
            continue
        if mechanism_name in {"include", "exists"} and ":" not in mechanism_token:
            syntax_errors.append(f"{mechanism_name} mechanism requires a domain-spec")
        if mechanism_name in {"a", "mx", "ptr"} and ":" not in mechanism_token and "/" in mechanism_token:
            # Address-length suffixes are valid for a/mx; this is still a DNS term.
            pass
        if mechanism_name in {"include", "a", "mx", "ptr", "exists"}:
            lookup_terms += 1
        if mechanism_name == "all":
            all_positions.append(index)
        mechanisms.append((mechanism_name, qualifier))

    details["dns_lookup_terms"] = lookup_terms
    details["modifiers"] = modifiers
    details["mechanisms"] = [name for name, _ in mechanisms]
    all_mechanisms = [(name, qualifier) for name, qualifier in mechanisms if name == "all"]
    details["all_qualifier"] = (
        f"{all_mechanisms[0][1]}all" if all_mechanisms else None
    )

    if syntax_errors:
        findings.append(_finding(
            "SPF_SYNTAX_ISSUE", "high", "Potential SPF syntax issue",
            "; ".join(syntax_errors),
            "Review the record against RFC 7208 and verify the resulting SPF evaluation with a standards-aware implementation.",
        ))

    if len(all_mechanisms) > 1:
        findings.append(_finding(
            "SPF_MULTIPLE_ALL", "high", "Multiple all mechanisms",
            f"Found {len(all_mechanisms)} all mechanisms in the published record.",
            "Keep one terminal all mechanism after the intended authorization mechanisms.",
        ))
    elif all_positions and all_positions[0] != len(tokens[1:]) - 1:
        findings.append(_finding(
            "SPF_ALL_NOT_LAST", "medium", "all mechanism is not terminal",
            "Tokens appear after an all mechanism; those later mechanisms are unreachable during evaluation.",
            "Move the all mechanism to the end after reviewing the intended policy.",
        ))

    if any(name == "ptr" for name, _ in mechanisms):
        findings.append(_finding(
            "SPF_PTR_MECHANISM", "low", "SPF uses the ptr mechanism",
            "The ptr mechanism is discouraged by RFC 7208 because of its operational cost and reliability concerns.",
            "Prefer explicit IP ranges or provider-maintained include mechanisms where appropriate.",
        ))

    if all_mechanisms:
        qualifier = all_mechanisms[0][1]
        if qualifier == "+":
            findings.append(_finding(
                "SPF_PERMISSIVE_ALL", "critical", "SPF authorizes all senders",
                "The all mechanism has the default or explicit + qualifier.",
                "Replace the permissive policy only after identifying and authorizing legitimate senders.",
            ))
        elif qualifier == "~":
            findings.append(_finding(
                "SPF_SOFTFAIL", "medium", "SPF uses softfail",
                "The record uses ~all; softfail is not equivalent to an explicit fail result.",
                "After validating all legitimate senders, assess whether -all is appropriate.",
            ))
        elif qualifier == "?":
            findings.append(_finding(
                "SPF_NEUTRAL_ALL", "low", "SPF uses neutral all",
                "The record uses ?all and therefore does not assert authorization or failure for unmatched senders.",
                "Review whether a more explicit sender authorization policy is appropriate.",
            ))
    elif "redirect" not in modifiers:
        findings.append(_finding(
            "SPF_NO_TERMINAL_POLICY", "low", "No explicit SPF terminal policy",
            "No all mechanism or redirect modifier was identified.",
            "Review the intended default result and define an explicit terminal policy where appropriate.",
        ))

    if lookup_terms > 10:
        findings.append(_finding(
            "SPF_LOOKUP_LIMIT_EXCEEDED_STATIC", "high", "Top-level SPF lookup terms exceed ten",
            f"Static inspection counted {lookup_terms} DNS-lookup-causing terms before expanding nested records.",
            "Evaluate the complete recursive SPF tree; nested includes and redirect targets affect the RFC 7208 limit.",
        ))
    elif lookup_terms >= 8:
        findings.append(_finding(
            "SPF_LOOKUP_BUDGET_HIGH", "medium", "SPF lookup budget may be constrained",
            f"Static inspection counted {lookup_terms} top-level DNS-lookup-causing terms; nested records can increase the total.",
            "Review all included and redirected policies with a recursive evaluator before making changes.",
        ))

    details["evaluation_note"] = (
        "Static top-level inspection only. Nested include/redirect expansion, macros, MX address expansion, "
        "void lookups and runtime SPF results are not evaluated."
    )
    return details, findings


def inspect_dmarc(domain: str, records: list[str]) -> tuple[dict, list[Finding]]:
    """Inspect a DMARC policy record using current RFC 9989 tag semantics."""
    candidates = [record.strip() for record in records if record.strip().lower().startswith("v=dmarc1")]
    findings: list[Finding] = []
    if not candidates:
        findings.append(_finding(
            "DMARC_MISSING", "high", "No DMARC record found",
            f"No DMARC TXT record was found at _dmarc.{domain}.",
            "Publish a DMARC record, initially with reporting enabled, then progress policy after validating legitimate sources.",
        ))
        return {"records": [], "tags": {}, "valid": False}, findings

    if len(candidates) > 1:
        findings.append(_finding(
            "DMARC_MULTIPLE_RECORDS", "high", "Multiple DMARC records",
            f"Found {len(candidates)} DMARC records at _dmarc.{domain}; policy discovery discards multiple records.",
            "Ensure exactly one applicable DMARC policy record is published.",
        ))
        return {"records": candidates, "tags": {}, "valid": False}, findings

    record = candidates[0]
    first_component = record.split(";", 1)[0].strip()
    first_pair = first_component.split("=", 1)
    tags, errors = _parse_tag_list(record)
    if (len(first_pair) != 2 or first_pair[0].strip().lower() != "v"
            or first_pair[1].strip() != "DMARC1"):
        errors.append("The v=DMARC1 tag (case-sensitive value) must be first")
    if tags.get("v") != "DMARC1":
        errors.append("Missing or invalid case-sensitive v=DMARC1 tag")

    for tag in ("p", "sp", "np"):
        if tag in tags and tags[tag].lower() not in _POLICY_VALUES:
            errors.append(f"Invalid {tag} policy value: {tags[tag]!r}")
    for tag in ("adkim", "aspf"):
        if tag in tags and tags[tag].lower() not in {"r", "s"}:
            errors.append(f"Invalid {tag} alignment value: {tags[tag]!r}")
    if "t" in tags and tags["t"].lower() not in {"y", "n"}:
        errors.append(f"Invalid t test-mode value: {tags['t']!r}")
    if "rua" in tags and not tags["rua"]:
        errors.append("rua must contain at least one reporting URI")
    if "psd" in tags and tags["psd"].lower() not in {"y", "n", "u"}:
        errors.append(f"Invalid psd value: {tags['psd']!r}")

    # RFC 9989 treats an otherwise valid record without p as p=none.
    policy = tags.get("p", "none").lower()
    valid = not errors and policy in _POLICY_VALUES
    details = {
        "records": [record], "tags": tags, "policy": policy,
        "valid": valid,
        "alignment": {"aspf": tags.get("aspf", "r").lower(), "adkim": tags.get("adkim", "r").lower()},
        "test_mode": tags.get("t", "n").lower(),
        "subdomain_policy": tags.get("sp", policy).lower(),
        "nonexistent_subdomain_policy": tags.get("np", tags.get("sp", policy)).lower(),
    }

    if errors:
        findings.append(_finding(
            "DMARC_SYNTAX_INVALID", "high", "DMARC record has structural or tag-value errors",
            "; ".join(errors),
            "Correct the record using RFC 9989 syntax. Receivers may ignore an invalid policy record.",
        ))
    if valid and policy == "none":
        findings.append(_finding(
            "DMARC_MONITOR_ONLY", "medium", "DMARC is monitoring only",
            "The published policy is p=none, which requests no quarantine or rejection action.",
            "Review aggregate reports and fix legitimate sender alignment before considering enforcement.",
        ))
    elif valid and policy in {"quarantine", "reject"}:
        if details["test_mode"] == "y":
            findings.append(_finding(
                "DMARC_TEST_MODE", "info", "DMARC policy test mode is enabled",
                "The t=y tag requests that receivers not apply the declared policy as normal enforcement.",
                "Confirm the testing objective and monitor reports before changing test mode.",
            ))

    if valid and "rua" not in tags:
        findings.append(_finding(
            "DMARC_RUA_MISSING", "low", "No aggregate reporting destination",
            "The DMARC record has no rua tag.",
            "Configure an authorized aggregate-report destination if reporting is required.",
        ))
    if "pct" in tags:
        findings.append(_finding(
            "DMARC_HISTORIC_PCT", "info", "Historic DMARC pct tag detected",
            "pct is listed as historic in the current IANA DMARC tag registry; RFC 9989 defines t for test mode.",
            "Do not rely on pct for current policy behavior; review whether the RFC 9989 t tag is appropriate.",
        ))
    return details, findings


def inspect_dkim_record(selector: str, record: str) -> tuple[dict, list[Finding]]:
    """Validate the structure of a published DKIM key record, not a signature."""
    tags, errors = _parse_tag_list(record)
    findings: list[Finding] = []
    key_type = tags.get("k", "rsa").lower()
    public_key = tags.get("p", "")
    version = tags.get("v")
    if version is not None and record.split(";", 1)[0].strip() != "v=DKIM1":
        errors.append("DKIM v tag, when present, must be first")
    if version is not None and version != "DKIM1":
        errors.append("DKIM v tag, when present, must be DKIM1")
    if key_type not in {"rsa", "ed25519"}:
        errors.append(f"Unsupported or unrecognized DKIM key type: {key_type}")
    if "p" not in tags:
        errors.append("Missing required p public-key tag")
    elif public_key:
        try:
            padded_key = public_key + ("=" * (-len(public_key) % 4))
            decoded = base64.b64decode(padded_key, validate=True)
            if not decoded:
                errors.append("Public key decodes to an empty value")
            if key_type == "ed25519" and len(decoded) != 32:
                errors.append("Ed25519 public keys must decode to 32 bytes")
        except (binascii.Error, ValueError):
            errors.append("Public key is not valid Base64")

    if errors:
        findings.append(_finding(
            "DKIM_KEY_RECORD_INVALID", "high", "DKIM key record has validation errors",
            "; ".join(errors),
            "Verify the selector and republish a valid DKIM key record using the mail provider's documented configuration.",
        ))
    elif not public_key:
        findings.append(_finding(
            "DKIM_KEY_REVOKED", "medium", "DKIM public key is revoked",
            "The DKIM p tag is empty, which indicates a revoked key.",
            "Confirm whether the selector is intentionally retired; publish a new selector if signing should continue.",
        ))

    return {
        "selector": selector, "key_type": key_type,
        "key_present": bool(public_key), "record_valid": not errors,
        "revoked": "p" in tags and not public_key,
        "tags": {key: value for key, value in tags.items() if key != "p"},
    }, findings


def inspect_domain(domain: str, selectors: list[str] | None = None,
                   txt_lookup: TxtLookup = safe_txt, mx_lookup: MxLookup = safe_mx) -> dict:
    domain = domain.rstrip(".").lower()
    findings: list[Finding] = []
    root_txt, txt_error = txt_lookup(domain)
    spf, spf_findings = inspect_spf(domain, root_txt)
    findings.extend(spf_findings)

    dmarc_txt, dmarc_error = txt_lookup(f"_dmarc.{domain}")
    dmarc, dmarc_findings = inspect_dmarc(domain, dmarc_txt)
    findings.extend(dmarc_findings)

    mx, mx_error = mx_lookup(domain)
    dkim_results: dict[str, dict] = {}
    for selector in selectors or []:
        if not _DKIM_SELECTOR_RE.fullmatch(selector):
            dkim_results[selector] = {"record_name": None, "records": [], "lookup_error": "invalid_selector"}
            findings.append(_finding(
                "DKIM_SELECTOR_INVALID", "medium", "Invalid DKIM selector input",
                f"Selector {selector!r} contains unsupported characters.",
                "Supply the selector label from an authorized message's DKIM-Signature header or DNS inventory.",
            ))
            continue
        name = f"{selector}._domainkey.{domain}"
        values, error = txt_lookup(name)
        candidates = [value for value in values if "p=" in value.lower()]
        dkim_results[selector] = {"record_name": name, "records": [], "lookup_error": error}
        if not candidates and error in {None, "nxdomain", "no_answer"}:
            findings.append(_finding(
                "DKIM_SELECTOR_NOT_FOUND", "medium", "DKIM selector not found",
                f"No recognizable DKIM TXT key was found for explicitly supplied selector {selector}.",
                "Confirm the selector from a legitimate message's DKIM-Signature header and verify its DNS publication.",
            ))
            continue
        if not candidates:
            continue
        parsed, dkim_findings = inspect_dkim_record(selector, candidates[0])
        dkim_results[selector].update(parsed)
        dkim_results[selector]["records"] = candidates
        findings.extend(dkim_findings)

    errors = {"domain_txt": txt_error, "dmarc_txt": dmarc_error, "mx": mx_error}
    if any(value and value not in {"nxdomain", "no_answer"} for value in errors.values()):
        findings.append(_finding(
            "DNS_LOOKUP_PROBLEM", "low", "One or more DNS lookups failed",
            str(errors),
            "Retry the assessment and verify DNS reachability and authoritative DNS health.",
        ))

    return {
        "domain": domain, "mx": mx, "spf": spf, "dmarc": dmarc, "dkim": dkim_results,
        "findings": [finding.to_dict() for finding in findings],
        "scope_note": "DNS posture assessment only; no email is sent and no private DKIM key is accessed.",
    }
