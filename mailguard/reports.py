"""Safe parser for DMARC aggregate XML reports (RFC 9990)."""

from __future__ import annotations

import gzip
import ipaddress
import zlib
from pathlib import Path

from defusedxml import ElementTree as SafeET

from .models import DmarcRecord, DmarcReport


class ReportParseError(ValueError):
    """Raised when a DMARC aggregate report is malformed or incomplete."""


def _text(node, path: str, default: str = "") -> str:
    found = node.find(path)
    return default if found is None or found.text is None else found.text.strip()


def parse_report_bytes(data: bytes, max_bytes: int = 10_000_000) -> DmarcReport:
    if max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer")
    if len(data) > max_bytes:
        raise ReportParseError(f"Input exceeds {max_bytes} byte safety limit")
    try:
        root = SafeET.fromstring(data)
    except Exception as exc:
        raise ReportParseError(f"Invalid or unsafe XML: {exc}") from exc

    if root.tag != "feedback":
        raise ReportParseError("Root XML element must be feedback")

    metadata = root.find("report_metadata")
    policy = root.find("policy_published")
    if metadata is None or policy is None:
        raise ReportParseError("Missing report_metadata or policy_published")

    date_range = metadata.find("date_range")
    try:
        begin = int(_text(date_range, "begin")) if date_range is not None and _text(date_range, "begin") else None
        end = int(_text(date_range, "end")) if date_range is not None and _text(date_range, "end") else None
    except ValueError as exc:
        raise ReportParseError("Report date_range values must be Unix timestamps") from exc
    if begin is not None and end is not None and end < begin:
        raise ReportParseError("Report date_range end precedes begin")

    records: list[DmarcRecord] = []
    for item in root.findall("record"):
        row = item.find("row")
        evaluated = row.find("policy_evaluated") if row is not None else None
        if row is None or evaluated is None:
            raise ReportParseError("Each record must contain row and policy_evaluated")
        source_ip = _text(row, "source_ip")
        count_text = _text(row, "count")
        if not count_text:
            raise ReportParseError("Record requires a message count")
        try:
            count = int(count_text)
        except ValueError as exc:
            raise ReportParseError("Record count must be an integer") from exc
        if not source_ip or count < 0:
            raise ReportParseError("Record requires source_ip and non-negative count")
        try:
            source_ip = str(ipaddress.ip_address(source_ip))
        except ValueError as exc:
            raise ReportParseError(f"Invalid source IP address: {source_ip}") from exc

        spf_eval = _text(evaluated, "spf", "none").lower()
        dkim_eval = _text(evaluated, "dkim", "none").lower()
        auth = item.find("auth_results")
        spf_auth = "none"
        dkim_auth = "none"
        if auth is not None:
            spf_nodes = auth.findall("spf")
            dkim_nodes = auth.findall("dkim")
            if spf_nodes:
                spf_auth = ",".join(_text(node, "result", "none").lower() for node in spf_nodes)
            if dkim_nodes:
                dkim_auth = ",".join(_text(node, "result", "none").lower() for node in dkim_nodes)

        records.append(DmarcRecord(
            source_ip=source_ip,
            count=count,
            disposition=_text(evaluated, "disposition", "none").lower(),
            dmarc_result="pass" if spf_eval == "pass" or dkim_eval == "pass" else "fail",
            spf_result=spf_auth,
            dkim_result=dkim_auth,
            spf_aligned=spf_eval,
            dkim_aligned=dkim_eval,
            envelope_to=_text(row, "identifiers/envelope_to") or None,
        ))

    return DmarcReport(
        organization=_text(metadata, "org_name", "unknown"),
        report_id=_text(metadata, "report_id", "unknown"),
        begin=begin,
        end=end,
        policy_domain=_text(policy, "domain"),
        policy_p=_text(policy, "p", "none").lower(),
        records=records,
    )


def parse_report_file(path: str | Path, max_bytes: int = 10_000_000) -> DmarcReport:
    if max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer")
    file_path = Path(path)
    # Enforce the limit during the read itself; stat()+read_bytes() has a TOCTOU gap.
    with file_path.open("rb") as stream:
        raw = stream.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ReportParseError(f"Input exceeds {max_bytes} byte safety limit")
    if file_path.suffix.lower() == ".gz":
        try:
            # Stream decompression with a hard output cap to resist gzip bombs.
            import io
            with gzip.GzipFile(fileobj=io.BytesIO(raw), mode="rb") as stream:
                raw = stream.read(max_bytes + 1)
        except (OSError, EOFError, zlib.error) as exc:
            raise ReportParseError("Invalid gzip-compressed report") from exc
        if len(raw) > max_bytes:
            raise ReportParseError(f"Decompressed report exceeds {max_bytes} byte safety limit")
    return parse_report_bytes(raw, max_bytes=max_bytes)
