"""Portable DNS posture snapshots and deterministic comparisons."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

from . import __version__

SNAPSHOT_SCHEMA_VERSION = 1


class SnapshotError(ValueError):
    """Raised when a posture snapshot is malformed or unsupported."""


def build_snapshot(
    domain: str,
    selectors: list[str],
    assessment: dict[str, Any],
    captured_at: str | None = None,
) -> dict[str, Any]:
    """Wrap a scan result with stable metadata for later comparison."""
    timestamp = captured_at or datetime.now(timezone.utc).isoformat(timespec="seconds")
    return {
        "schema_version": SNAPSHOT_SCHEMA_VERSION,
        "tool": "MAILGUARD",
        "tool_version": __version__,
        "captured_at": timestamp,
        "domain": domain.rstrip(".").lower(),
        "selectors": sorted(set(selectors)),
        "assessment": assessment,
    }


def validate_snapshot(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise SnapshotError("Snapshot root must be a JSON object")
    if data.get("schema_version") != SNAPSHOT_SCHEMA_VERSION:
        raise SnapshotError(
            f"Unsupported snapshot schema_version: {data.get('schema_version')!r}"
        )
    if not isinstance(data.get("domain"), str) or not data["domain"]:
        raise SnapshotError("Snapshot is missing a valid domain")
    if not isinstance(data.get("assessment"), dict):
        raise SnapshotError("Snapshot assessment must be a JSON object")
    if data["assessment"].get("domain") != data["domain"]:
        raise SnapshotError("Snapshot domain does not match assessment domain")
    if not isinstance(data.get("selectors"), list) or not all(
        isinstance(item, str) for item in data["selectors"]
    ):
        raise SnapshotError("Snapshot selectors must be an array of strings")
    return data


def load_snapshot(path: str | Path) -> dict[str, Any]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SnapshotError(f"Invalid snapshot JSON: {exc}") from exc
    return validate_snapshot(data)


def _flatten(value: Any, prefix: str = "") -> dict[str, Any]:
    """Flatten objects; treat arrays/scalars as atomic values."""
    if isinstance(value, dict):
        flattened: dict[str, Any] = {}
        for key in sorted(value):
            path = f"{prefix}.{key}" if prefix else key
            flattened.update(_flatten(value[key], path))
        return flattened
    return {prefix: value}


def compare_snapshots(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    """Compare assessment content, deliberately ignoring capture timestamps."""
    old = validate_snapshot(before)
    new = validate_snapshot(after)
    if old["domain"] != new["domain"]:
        raise SnapshotError("Cannot compare snapshots for different domains")
    if sorted(set(old["selectors"])) != sorted(set(new["selectors"])):
        raise SnapshotError("Cannot compare snapshots with different DKIM selector scopes")

    old_values = _flatten(old["assessment"])
    new_values = _flatten(new["assessment"])
    changes = []
    for path in sorted(set(old_values) | set(new_values)):
        if path not in old_values:
            changes.append({"path": path, "change": "added", "after": new_values[path]})
        elif path not in new_values:
            changes.append({"path": path, "change": "removed", "before": old_values[path]})
        elif old_values[path] != new_values[path]:
            changes.append({
                "path": path,
                "change": "changed",
                "before": old_values[path],
                "after": new_values[path],
            })

    return {
        "domain": old["domain"],
        "before_captured_at": old.get("captured_at"),
        "after_captured_at": new.get("captured_at"),
        "changed": bool(changes),
        "change_count": len(changes),
        "changes": changes,
        "note": "A DNS posture difference is evidence of configuration drift, not proof of compromise.",
    }


def write_json(path: str | Path, data: dict[str, Any]) -> None:
    """Write JSON with stable key ordering and a trailing newline."""
    Path(path).write_text(
        json.dumps(data, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
