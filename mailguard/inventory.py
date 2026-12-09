"""Load an operator-maintained JSON inventory of authorized sending IPs."""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path
from typing import Any


class InventoryError(ValueError):
    """Raised when a source inventory is malformed or ambiguous."""


def load_source_inventory(path: str | Path) -> dict[str, dict[str, str]]:
    """Return canonical IP -> metadata mappings from a small JSON inventory.

    Expected shape::

        {"authorized_sources": [
            {"ip": "192.0.2.10", "owner": "IT", "service": "Corporate mail"}
        ]}
    """
    try:
        data: Any = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError:
        raise
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise InventoryError(f"Invalid source inventory JSON: {exc}") from exc

    if not isinstance(data, dict) or set(data) != {"authorized_sources"}:
        raise InventoryError("Inventory must contain only an 'authorized_sources' list")
    entries = data["authorized_sources"]
    if not isinstance(entries, list):
        raise InventoryError("'authorized_sources' must be a list")

    inventory: dict[str, dict[str, str]] = {}
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict) or "ip" not in entry:
            raise InventoryError(f"authorized_sources[{index}] must be an object with an 'ip'")
        if set(entry) - {"ip", "owner", "service"}:
            raise InventoryError(f"authorized_sources[{index}] has unsupported fields")
        try:
            address = str(ipaddress.ip_address(entry["ip"]))
        except (ValueError, TypeError) as exc:
            raise InventoryError(f"authorized_sources[{index}] has an invalid IP address") from exc
        if address in inventory:
            raise InventoryError(f"Duplicate authorized IP address: {address}")
        metadata: dict[str, str] = {}
        for field in ("owner", "service"):
            value = entry.get(field, "")
            if not isinstance(value, str):
                raise InventoryError(f"authorized_sources[{index}].{field} must be a string")
            if value:
                metadata[field] = value.strip()
        inventory[address] = metadata
    return inventory
