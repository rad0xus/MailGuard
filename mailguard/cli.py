"""Command-line interface for MAILGUARD."""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys

from . import __version__
from .analyze import analyze_report
from .auth import inspect_domain
from .inventory import InventoryError, load_source_inventory
from .reports import ReportParseError, parse_report_file
from .snapshots import SnapshotError, build_snapshot, compare_snapshots, load_snapshot, write_json


def _print(data: dict, as_json: bool) -> None:
    if as_json:
        print(json.dumps(data, indent=2, sort_keys=True))
        return
    print(f"MAILGUARD {__version__} | {data.get('domain', data.get('report', {}).get('domain', 'report'))}")
    if "totals" in data:
        totals = data["totals"]
        print(f"Messages: {totals['messages']} | DMARC pass: {totals['dmarc_pass']} | DMARC fail: {totals['dmarc_fail']}")
        for source in data["sources"]:
            result = f"{source['dmarc_pass']} pass / {source['dmarc_fail']} fail"
            print(f"  {source['source_ip']:<39} {source['messages']:>7}  {result:<20} {source['source_status']}")
    else:
        print(f"MX: {', '.join(data.get('mx', [])) or 'not found'}")
        print(f"SPF: {data.get('spf', {}).get('records') or 'not found'}")
        print(f"DMARC: {data.get('dmarc', {}).get('records') or 'not found'}")
        if data.get("dkim"):
            for selector, result in data["dkim"].items():
                print(f"DKIM {selector}: {result['records'] or 'not found'}")
    print("\nFindings:")
    if not data.get("findings"):
        print("  No findings from implemented checks.")
    for finding in data.get("findings", []):
        print(f"  [{finding['severity'].upper()}] {finding['code']}: {finding['title']}")
        print(f"    Evidence: {finding['evidence']}")
        print(f"    Action:   {finding['recommendation']}")
    if data.get("classification_note"):
        print(f"\nNote: {data['classification_note']}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="mailguard", description="Defensive email authentication assessment and DMARC report analysis")
    parser.add_argument("--version", action="version", version=f"MAILGUARD {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Assess public DNS email-authentication posture")
    scan.add_argument("domain")
    scan.add_argument("--selector", action="append", default=[], help="Known DKIM selector; may be repeated")
    scan.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    scan.add_argument("--output", help="Write the assessment result as JSON to this path")

    report = sub.add_parser("analyze-report", help="Parse and analyze a DMARC aggregate XML or .gz report")
    report.add_argument("file")
    report.add_argument("--allow-ip", action="append", default=[], help="IP address known to be authorized; may be repeated")
    report.add_argument("--inventory", help="JSON file containing authorized sending sources")
    report.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    report.add_argument("--output", help="Write the analysis result as JSON to this path")

    snapshot = sub.add_parser("snapshot", help="Save a DNS posture snapshot as JSON")
    snapshot.add_argument("domain")
    snapshot.add_argument("--selector", action="append", default=[], help="Known DKIM selector; may be repeated")
    snapshot.add_argument("--output", required=True, help="Destination JSON snapshot path")

    diff = sub.add_parser("diff", help="Compare two saved DNS posture snapshots")
    diff.add_argument("before", help="Earlier snapshot JSON")
    diff.add_argument("after", help="Later snapshot JSON")
    diff.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    return parser


def main() -> None:
    args = build_parser().parse_args()
    try:
        if args.command == "scan":
            result = inspect_domain(args.domain, selectors=args.selector)
            if args.output:
                write_json(args.output, result)
                print(f"JSON assessment written to {args.output}")
            else:
                _print(result, args.json)
        elif args.command == "snapshot":
            selectors = sorted(set(args.selector))
            assessment = inspect_domain(args.domain, selectors=selectors)
            snapshot_data = build_snapshot(args.domain, selectors, assessment)
            write_json(args.output, snapshot_data)
            print(f"DNS posture snapshot saved to {args.output}")
        elif args.command == "diff":
            result = compare_snapshots(load_snapshot(args.before), load_snapshot(args.after))
            if args.json:
                print(json.dumps(result, indent=2, sort_keys=True))
            elif result["changed"]:
                print(f"MAILGUARD snapshot diff | {result['domain']}: {result['change_count']} change(s)")
                for change in result["changes"]:
                    print(f"  [{change['change'].upper()}] {change['path']}")
                    if "before" in change:
                        print(f"    Before: {change['before']}")
                    if "after" in change:
                        print(f"    After:  {change['after']}")
                print(result["note"])
            else:
                print(f"MAILGUARD snapshot diff | {result['domain']}: no posture changes detected")
            if result["changed"]:
                raise SystemExit(1)
        else:
            allowed_ips = set()
            for value in args.allow_ip:
                try:
                    allowed_ips.add(str(ipaddress.ip_address(value)))
                except ValueError as exc:
                    raise ValueError(f"Invalid --allow-ip address: {value}") from exc
            inventory = load_source_inventory(args.inventory) if args.inventory else {}
            result = analyze_report(
                parse_report_file(args.file),
                authorized_ips=allowed_ips,
                source_inventory=inventory,
            )
            if args.output:
                write_json(args.output, result)
                print(f"JSON analysis written to {args.output}")
            else:
                _print(result, args.json)
    except (ReportParseError, InventoryError, SnapshotError, OSError, ValueError) as exc:
        print(f"mailguard: error: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc


if __name__ == "__main__":
    main()
