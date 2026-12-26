#!/usr/bin/env python3
"""
Merges a Ghidra symbol export JSON (produced by tools/ghidra/export_s3al.py)
or a CSV match table into database/addresses.json while preserving all permanent
numeric IDs and assigning sequential new IDs to newly discovered symbols.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from build_db import parse_u32, sanitize_cpp_identifier


def merge_ghidra_export(addresses_path: Path, export_path: Path, bump_revision: bool) -> None:
    db = json.loads(addresses_path.read_text(encoding="utf-8"))
    export_doc = json.loads(export_path.read_text(encoding="utf-8"))

    version_key = export_doc["version_key"]
    incoming_symbols = export_doc.get("symbols", [])

    addresses: list[dict] = db.get("addresses", [])
    by_name: dict[str, dict] = {
        entry["name"]: entry for entry in addresses if entry.get("name")
    }
    known_count = len(addresses)
    max_id = max((int(entry["id"]) for entry in addresses), default=0)

    # Symbols are matched by name, so one name at two addresses (e.g. overloads) is ambiguous.
    rvas_by_name: dict[str, set[int]] = {}
    for sym in incoming_symbols:
        name = sym["name"].strip()
        rvas_by_name.setdefault(name, set()).add(parse_u32(sym["rva"], f"{name}.rva"))
    ambiguous = [
        f"  {name}: {', '.join(f'0x{rva:08X}' for rva in sorted(rvas))}"
        for name, rvas in rvas_by_name.items()
        if len(rvas) > 1
    ]
    if ambiguous:
        raise ValueError(
            "Same name at more than one address; give each symbol a unique name:\n"
            + "\n".join(ambiguous)
        )

    added = 0
    updated = 0

    for sym in incoming_symbols:
        name = sym["name"].strip()
        rva_int = parse_u32(sym["rva"], f"{name}.rva")
        rva_hex = f"0x{rva_int:08X}"

        existing = by_name.get(name)
        if existing is not None:
            rvas = existing.setdefault("rvas", {})
            if rvas.get(version_key) != rva_hex:
                rvas[version_key] = rva_hex
                updated += 1
            if sym.get("signature") and not existing.get("signature"):
                existing["signature"] = sym["signature"]
            if sym.get("comment") and not existing.get("comment"):
                existing["comment"] = sym["comment"]
        else:
            max_id += 1
            new_entry = {
                "id": max_id,
                "name": name,
                "cpp_identifier": sanitize_cpp_identifier(name),
                "kind": sym.get("kind", "function"),
                "signature": sym.get("signature", ""),
                "comment": sym.get("comment", ""),
                "rvas": {
                    "retail_167": None,
                    "steam_167": None,
                    "ea_169": None,
                    "origin_169": None,
                },
            }
            new_entry["rvas"][version_key] = rva_hex
            addresses.append(new_entry)
            by_name[name] = new_entry
            added += 1

    # A new name at an address that already has an ID is most likely a rename, not a new symbol.
    owners = {
        parse_u32(entry.get("rvas", {}).get(version_key), f"id[{entry['id']}].rvas"): entry
        for entry in addresses[:known_count]
    }
    owners.pop(0, None)  # unmapped
    renamed = []
    for entry in addresses[known_count:]:
        rva_hex = entry["rvas"][version_key]
        owner = owners.get(int(rva_hex, 16))
        if owner is not None:
            renamed.append(
                f"  {rva_hex}: ID {owner['id']} {owner.get('name', '')!r} -> {entry['name']!r}"
            )
    if renamed:
        raise ValueError(
            f"Address already has an ID for {version_key}; if the symbol was renamed, "
            "change its name in addresses.json first:\n" + "\n".join(renamed)
        )

    if (added > 0 or updated > 0) and bump_revision:
        db["db_revision"] = int(db.get("db_revision", 1)) + 1

    addresses.sort(key=lambda e: int(e["id"]))
    db["addresses"] = addresses
    addresses_path.write_text(json.dumps(db, indent=2) + "\n", encoding="utf-8")
    print(
        f"[s3al] Merged {export_path.name} ({version_key}): "
        f"+{added} new, ~{updated} updated (total={len(addresses)}, rev={db.get('db_revision', 1)})"
    )


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(
        description="Merge Ghidra export JSON into database/addresses.json."
    )
    parser.add_argument("export_json", type=Path, help="Path to Ghidra export JSON")
    parser.add_argument(
        "--addresses",
        type=Path,
        default=repo_root / "database" / "addresses.json",
        help="Path to database/addresses.json",
    )
    parser.add_argument(
        "--no-bump",
        action="store_true",
        help="Do not increment db_revision when changes occur",
    )
    args = parser.parse_args()

    merge_ghidra_export(args.addresses, args.export_json, bump_revision=not args.no_bump)
    return 0


if __name__ == "__main__":
    sys.exit(main())
