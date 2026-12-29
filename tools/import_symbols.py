#!/usr/bin/env python3
"""
Merges a Ghidra symbol export JSON (produced by tools/ghidra/export_s3al.py)
into database/addresses.json while preserving all permanent numeric IDs.

When a newly named function matches an already-indexed unnamed function in
`database/functions.csv`, its permanent numeric ID and pre-matched cross-build RVAs
are automatically promoted from `functions.csv` into `addresses.json`!
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

from build_db import parse_u32, sanitize_cpp_identifier


def merge_ghidra_export(
    addresses_path: Path,
    export_path: Path,
    bump_revision: bool,
    functions_path: Path | None = None,
) -> None:
    if functions_path is None:
        candidate = addresses_path.parent / "functions.csv"
        if candidate.exists():
            functions_path = candidate

    db = json.loads(addresses_path.read_text(encoding="utf-8"))
    export_doc = json.loads(export_path.read_text(encoding="utf-8"))

    version_key = export_doc["version_key"]
    incoming_symbols = export_doc.get("symbols", [])

    addresses: list[dict] = db.get("addresses", [])
    by_name: dict[str, dict] = {
        entry["name"]: entry for entry in addresses if entry.get("name")
    }
    known_count = len(addresses)

    unnamed_rows: list[dict] = []
    unnamed_fieldnames = ["id", "retail_167", "steam_167", "ea_169", "origin_169", "tsm_ea_20113"]
    unnamed_by_rva: dict[int, dict] = {}
    if functions_path is not None and functions_path.exists():
        with functions_path.open("r", encoding="utf-8", newline="") as fp:
            reader = csv.DictReader(fp)
            if reader.fieldnames:
                unnamed_fieldnames = list(reader.fieldnames)
            unnamed_rows = list(reader)
        for row in unnamed_rows:
            r = parse_u32(row.get(version_key), f"functions.csv[{row['id']}].{version_key}")
            if r != 0:
                unnamed_by_rva[r] = row

    max_id = max(
        [int(entry["id"]) for entry in addresses] + [int(r["id"]) for r in unnamed_rows],
        default=0,
    )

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
    promoted = 0
    updated = 0
    promoted_ids: set[int] = set()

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
            unnamed_match = unnamed_by_rva.get(rva_int)
            if unnamed_match is not None and int(unnamed_match["id"]) not in promoted_ids:
                entry_id = int(unnamed_match["id"])
                promoted_ids.add(entry_id)
                promoted += 1
                carried_rvas = {
                    k: (unnamed_match.get(k) or "").strip() or None
                    for k in ("retail_167", "steam_167", "ea_169", "origin_169", "tsm_ea_20113")
                }
                carried_rvas[version_key] = rva_hex
            else:
                max_id += 1
                entry_id = max_id
                carried_rvas = {
                    "retail_167": None,
                    "steam_167": None,
                    "ea_169": None,
                    "origin_169": None,
                    "tsm_ea_20113": None,
                }
                carried_rvas[version_key] = rva_hex

            new_entry = {
                "id": entry_id,
                "name": name,
                "cpp_identifier": sanitize_cpp_identifier(name),
                "kind": sym.get("kind", "function"),
                "signature": sym.get("signature", ""),
                "comment": sym.get("comment", ""),
                "rvas": carried_rvas,
            }
            addresses.append(new_entry)
            by_name[name] = new_entry
            added += 1

    # A new name at an address that already has a NAMED ID in addresses.json is most likely a rename.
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

    if promoted_ids and functions_path is not None:
        remaining_rows = [r for r in unnamed_rows if int(r["id"]) not in promoted_ids]
        with functions_path.open("w", encoding="utf-8", newline="") as fp:
            writer = csv.DictWriter(fp, fieldnames=unnamed_fieldnames, lineterminator="\n")
            writer.writeheader()
            writer.writerows(remaining_rows)

    if (added > 0 or updated > 0) and bump_revision:
        db["db_revision"] = int(db.get("db_revision", 1)) + 1

    addresses.sort(key=lambda e: int(e["id"]))
    db["addresses"] = addresses
    addresses_path.write_text(json.dumps(db, indent=2) + "\n", encoding="utf-8")
    print(
        f"[s3al] Merged {export_path.name} ({version_key}): "
        f"+{added} named ({promoted} promoted from functions.csv), ~{updated} updated "
        f"(named={len(addresses)}, rev={db.get('db_revision', 1)})"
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
        "--functions",
        type=Path,
        default=None,
        help="Optional path to database/functions.csv",
    )
    parser.add_argument(
        "--no-bump",
        action="store_true",
        help="Do not increment db_revision when changes occur",
    )
    args = parser.parse_args()

    merge_ghidra_export(
        args.addresses,
        args.export_json,
        bump_revision=not args.no_bump,
        functions_path=args.functions,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
