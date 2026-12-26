#!/usr/bin/env python3
"""
Search, inspect, and symbolize Sims 3 addresses against database/addresses.json.

Examples:
  # Look up a raw VA (0x00400000-based, e.g. from Ghidra or a crash log) or an RVA:
  python tools/query_db.py 0x00F7FD51
  python tools/query_db.py 0x00B7FD51

  # Look up by permanent s3al numeric ID:
  python tools/query_db.py --id 1

  # Search symbols by name, signature, or comment:
  python tools/query_db.py --search entry

  # Show database coverage statistics across all 4 Sims 3 Windows builds:
  python tools/query_db.py --stats
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from build_db import load_unnamed_functions_csv, parse_u32, sanitize_cpp_identifier

DEFAULT_IMAGE_BASE = 0x00400000


def load_db(
    versions_path: Path,
    addresses_path: Path,
    functions_path: Path | None = None,
) -> tuple[list[dict], dict]:
    versions_doc = json.loads(versions_path.read_text(encoding="utf-8"))
    addresses_doc = json.loads(addresses_path.read_text(encoding="utf-8"))
    if functions_path is None:
        default_csv = addresses_path.parent / "functions.csv"
        if default_csv.exists():
            functions_path = default_csv
    unnamed = load_unnamed_functions_csv(functions_path)
    if unnamed:
        combined = list(addresses_doc.get("addresses", [])) + unnamed
        combined.sort(key=lambda e: int(e["id"]))
        addresses_doc = dict(addresses_doc)
        addresses_doc["named_count"] = len(addresses_doc.get("addresses", []))
        addresses_doc["unnamed_count"] = len(unnamed)
        addresses_doc["addresses"] = combined
    else:
        addresses_doc["named_count"] = len(addresses_doc.get("addresses", []))
        addresses_doc["unnamed_count"] = 0
    return versions_doc.get("versions", []), addresses_doc


def compute_stats(versions: list[dict], addresses_doc: dict) -> dict:
    entries = addresses_doc.get("addresses", [])
    total = len(entries)
    by_kind: dict[str, int] = {}
    per_version: dict[str, dict] = {}

    for v in versions:
        key = v["key"]
        per_version[key] = {
            "display_name": v.get("display_name", key),
            "fingerprinted": parse_u32(v.get("time_date_stamp", 0), "tds") != 0,
            "mapped_count": 0,
            "coverage_pct": 0.0,
        }

    for entry in entries:
        kind = (entry.get("kind") or "unknown").lower()
        by_kind[kind] = by_kind.get(kind, 0) + 1
        rvas = entry.get("rvas") or {}
        for v in versions:
            key = v["key"]
            if parse_u32(rvas.get(key), f"{key}.rva") != 0:
                per_version[key]["mapped_count"] += 1

    for key, info in per_version.items():
        info["coverage_pct"] = round((info["mapped_count"] / total * 100.0), 2) if total else 0.0

    return {
        "db_revision": int(addresses_doc.get("db_revision", 1)),
        "total_entries": total,
        "named_entries": int(addresses_doc.get("named_count", total)),
        "unnamed_entries": int(addresses_doc.get("unnamed_count", 0)),
        "by_kind": by_kind,
        "versions": per_version,
    }


def lookup_by_id(entries: list[dict], target_id: int) -> list[dict]:
    return [e for e in entries if int(e["id"]) == target_id]


def search_entries(entries: list[dict], query: str) -> list[dict]:
    needle = query.strip().lower()
    results = []
    for e in entries:
        haystack = " ".join(
            [
                str(e.get("id", "")),
                e.get("name") or "",
                e.get("cpp_identifier") or "",
                e.get("kind") or "",
                e.get("signature") or "",
                e.get("comment") or "",
            ]
        ).lower()
        if needle in haystack:
            results.append(e)
    return results


def lookup_by_address(
    versions: list[dict],
    entries: list[dict],
    raw_value: int,
) -> tuple[list[dict], dict[str, dict]]:
    """
    Matches `raw_value` as either an RVA or a VA (`raw_value - image_base`) across all builds.
    Returns `(exact_matches, nearest_preceding_per_version)`.
    """
    version_bases = {
        v["key"]: parse_u32(v.get("default_image_base", DEFAULT_IMAGE_BASE), "base")
        for v in versions
    }

    exact: list[dict] = []
    seen_ids: set[int] = set()
    nearest: dict[str, dict] = {}

    for v in versions:
        vkey = v["key"]
        base = version_bases[vkey]
        size_img = parse_u32(v.get("size_of_image", 0), "size")

        # Candidate RVAs for this build: raw_value directly (if within image), and raw_value - base
        candidate_rvas: list[int] = []
        if raw_value >= base:
            rva_from_va = raw_value - base
            if size_img == 0 or rva_from_va < size_img:
                candidate_rvas.append(rva_from_va)
        if 0 < raw_value and (size_img == 0 or raw_value < size_img):
            if raw_value not in candidate_rvas:
                candidate_rvas.append(raw_value)

        best_prev_delta: int | None = None
        best_prev_info: dict | None = None

        for entry in entries:
            entry_rva = parse_u32((entry.get("rvas") or {}).get(vkey), "rva")
            if entry_rva == 0:
                continue

            if entry_rva in candidate_rvas:
                eid = int(entry["id"])
                if eid not in seen_ids:
                    seen_ids.add(eid)
                    exact.append(entry)

            for cand_rva in candidate_rvas:
                if entry_rva <= cand_rva:
                    delta = cand_rva - entry_rva
                    if best_prev_delta is None or delta < best_prev_delta:
                        best_prev_delta = delta
                        best_prev_info = {
                            "entry": entry,
                            "symbol_rva": entry_rva,
                            "symbol_va": base + entry_rva,
                            "offset": delta,
                        }

        if best_prev_info is not None:
            nearest[vkey] = best_prev_info

    return exact, nearest


def format_entry(entry: dict, versions: list[dict]) -> str:
    eid = int(entry["id"])
    raw_name = (entry.get("name") or "").strip()
    name = raw_name or f"<unnamed function #{eid}>"
    cpp_ident = entry.get("cpp_identifier") or sanitize_cpp_identifier(raw_name)
    kind = entry.get("kind") or "unknown"
    sig = entry.get("signature") or ""
    comment = entry.get("comment") or ""
    rvas = entry.get("rvas") or {}

    lines = [f"#{eid}  {name}  [{kind}]"]
    if cpp_ident:
        lines.append(f"  C++ ID   : s3al::id::{cpp_ident} ({eid}u)")
    else:
        lines.append(f"  C++ SDK  : s3al::resolve({eid}u)")
    if sig:
        lines.append(f"  Signature: {sig}")
    if comment:
        for cline in comment.splitlines():
            lines.append(f"  Note     : {cline}")
    lines.append("  Addresses:")
    for v in versions:
        vkey = v["key"]
        base = parse_u32(v.get("default_image_base", DEFAULT_IMAGE_BASE), "base")
        rva = parse_u32(rvas.get(vkey), "rva")
        if rva:
            lines.append(f"    {vkey:<12} RVA=0x{rva:08X}  VA=0x{base + rva:08X}")
        else:
            lines.append(f"    {vkey:<12} (unmapped)")
    return "\n".join(lines)


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(
        description="Query Sims 3 Address Library symbols by VA/RVA, ID, or keyword."
    )
    parser.add_argument(
        "query",
        nargs="?",
        default=None,
        help="Hex address (VA like 0x00F7FD51 or RVA like 0x00B7FD51), numeric ID, or search text",
    )
    parser.add_argument("--id", type=int, default=None, help="Look up exact permanent numeric ID")
    parser.add_argument("--search", type=str, default=None, help="Substring search across symbols")
    parser.add_argument("--stats", action="store_true", help="Show per-version database coverage")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    parser.add_argument(
        "--versions",
        type=Path,
        default=repo_root / "database" / "versions.json",
        help="Path to versions.json",
    )
    parser.add_argument(
        "--addresses",
        type=Path,
        default=repo_root / "database" / "addresses.json",
        help="Path to addresses.json",
    )
    args = parser.parse_args()

    versions, addresses_doc = load_db(args.versions, args.addresses)
    entries = addresses_doc.get("addresses", [])

    if args.stats or (args.query is None and args.id is None and args.search is None):
        stats = compute_stats(versions, addresses_doc)
        if args.json:
            print(json.dumps(stats, indent=2))
            return 0
        print(
            f"s3al Database Revision {stats['db_revision']} | "
            f"Total Indexed: {stats['total_entries']:,} "
            f"({stats['named_entries']:,} named, {stats['unnamed_entries']:,} unnamed functions)"
        )
        if stats["by_kind"]:
            kinds_str = ", ".join(f"{k}={c}" for k, c in sorted(stats["by_kind"].items()))
            print(f"Kinds: {kinds_str}")
        print("\nPer-Build Coverage:")
        for vkey, vinfo in stats["versions"].items():
            fp_tag = "verified PE" if vinfo["fingerprinted"] else "pending PE"
            print(
                f"  {vkey:<12} {vinfo['mapped_count']:>5} / {stats['total_entries']:<5} "
                f"({vinfo['coverage_pct']:>6.2f}%)  [{fp_tag}]  {vinfo['display_name']}"
            )
        return 0

    if args.id is not None:
        matches = lookup_by_id(entries, args.id)
        if args.json:
            print(json.dumps(matches, indent=2))
            return 0 if matches else 1
        if not matches:
            print(f"No symbol found with ID #{args.id}.")
            return 1
        print(format_entry(matches[0], versions))
        return 0

    if args.search is not None:
        matches = search_entries(entries, args.search)
        if args.json:
            print(json.dumps(matches, indent=2))
            return 0
        print(f"Found {len(matches)} symbol(s) matching {args.search!r}:")
        for m in matches:
            print()
            print(format_entry(m, versions))
        return 0

    q = args.query.strip()
    # Hex address -> VA/RVA lookup with nearest-symbol crash symbolization
    if q.lower().startswith("0x"):
        addr_val = int(q, 16)
        exact, nearest = lookup_by_address(versions, entries, addr_val)
        if args.json:
            print(
                json.dumps(
                    {
                        "query": f"0x{addr_val:08X}",
                        "exact_matches": exact,
                        "nearest_preceding": {
                            k: {
                                "id": v["entry"]["id"],
                                "name": v["entry"].get("name"),
                                "symbol_rva": f"0x{v['symbol_rva']:08X}",
                                "symbol_va": f"0x{v['symbol_va']:08X}",
                                "offset": f"+0x{v['offset']:X}",
                            }
                            for k, v in nearest.items()
                        },
                    },
                    indent=2,
                )
            )
            return 0 if (exact or nearest) else 1

        if exact:
            print(f"Exact match(es) for 0x{addr_val:08X}:")
            for e in exact:
                print()
                print(format_entry(e, versions))
            return 0

        print(f"No exact symbol at 0x{addr_val:08X}.")
        if nearest:
            print("Nearest preceding symbol per build (useful for callstack / patch offsets):")
            for vkey, info in nearest.items():
                e = info["entry"]
                print(
                    f"  {vkey:<12} #{e['id']} {e.get('name')} + 0x{info['offset']:X} "
                    f"(symbol VA=0x{info['symbol_va']:08X}, RVA=0x{info['symbol_rva']:08X})"
                )
            return 0
        return 1

    # Plain integer -> ID lookup
    if q.isdigit():
        matches = lookup_by_id(entries, int(q, 10))
        if matches:
            if args.json:
                print(json.dumps(matches, indent=2))
            else:
                print(format_entry(matches[0], versions))
            return 0

    # Otherwise treat as keyword search
    matches = search_entries(entries, q)
    if args.json:
        print(json.dumps(matches, indent=2))
        return 0 if matches else 1
    if not matches:
        print(f"No symbols matching {q!r}.")
        return 1
    print(f"Found {len(matches)} symbol(s) matching {q!r}:")
    for m in matches:
        print()
        print(format_entry(m, versions))
    return 0


if __name__ == "__main__":
    sys.exit(main())
