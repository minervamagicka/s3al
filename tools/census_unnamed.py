#!/usr/bin/env python3
"""
Structural census and prioritized workpack generator for unnamed s3al functions.

Modes:
  1. Database-only summary (no binary required):
       python tools/census_unnamed.py
  2. Full Retail 1.67 PE structural census + optional prioritized workpacks:
       python tools/census_unnamed.py --exe path/to/TS3W.exe
       python tools/census_unnamed.py --exe path/to/TS3W.exe --export-workpacks out_dir
"""

from __future__ import annotations

import argparse
import bisect
import csv
import json
import re
import struct
import sys
from collections import Counter, defaultdict
from pathlib import Path

from build_db import parse_u32
from match_retail_167 import PeImage

ADDRESS_BANDS: list[tuple[str, int, int]] = [
    ("Low Engine / EACOM / UTFFoundation", 0x00001000, 0x00019000),
    ("Static Media & Compression (JPEG/Gimex/zlib/libpng)", 0x00019000, 0x00046000),
    ("Core Engine / EAIO / EAText / UTFXml / DDF", 0x00046000, 0x00100000),
    ("UTFWin / UI Core", 0x00100000, 0x00170000),
    ("Animation / CAS / Renderer", 0x00170000, 0x00340000),
    ("Scripting / SACS / Routing / Audio", 0x00340000, 0x00530000),
    ("Objects / World / Lot / Gameplay", 0x00530000, 0x00A44000),
    ("Embedded Mono VM / eglib / Boehm GC", 0x00A44000, 0x00AC2000),
    ("Audio DSP / SND / Codecs", 0x00AC2000, 0x00B4A600),
    ("Lua 5.1.4 / LuaXML / LuaSocket", 0x00B4A600, 0x00B6A500),
    ("CRT / STL / High Libraries", 0x00B6A500, 0x00C00000),
]


def load_database_state(addresses_path: Path, functions_path: Path) -> dict:
    db = json.loads(addresses_path.read_text(encoding="utf-8"))
    named_entries: list[dict] = db.get("addresses", [])
    named_fns: dict[int, str] = {}
    named_vts: dict[int, str] = {}
    named_data: dict[int, str] = {}
    kind_counts: Counter[str] = Counter()

    for entry in named_entries:
        kind = entry.get("kind", "function")
        kind_counts[kind] += 1
        rva_s = entry.get("rvas", {}).get("retail_167")
        rva = parse_u32(rva_s, f"addresses[{entry['id']}].retail_167") if rva_s else 0
        if rva == 0:
            continue
        if kind == "function":
            named_fns[rva] = entry["name"]
        elif kind == "vtable":
            named_vts[rva] = entry["name"]
        elif kind == "data":
            named_data[rva] = entry["name"]

    unnamed_fns: dict[int, int] = {}
    if functions_path.exists():
        with functions_path.open("r", encoding="utf-8", newline="") as fp:
            for row in csv.DictReader(fp):
                rva = parse_u32(row.get("retail_167"), f"functions.csv[{row['id']}]")
                if rva != 0:
                    unnamed_fns[rva] = int(row["id"])

    return {
        "db_revision": int(db.get("db_revision", 1)),
        "named_total": len(named_entries),
        "kind_counts": dict(kind_counts),
        "named_fns": named_fns,
        "named_vts": named_vts,
        "named_data": named_data,
        "unnamed_fns": unnamed_fns,
    }


def classify_band_counts(state: dict) -> list[dict]:
    named_fns: dict[int, str] = state["named_fns"]
    unnamed_fns: dict[int, int] = state["unnamed_fns"]
    rows = []
    for label, lo, hi in ADDRESS_BANDS:
        n = sum(1 for r in named_fns if lo <= r < hi)
        u = sum(1 for r in unnamed_fns if lo <= r < hi)
        tot = n + u
        pct = (100.0 * n / tot) if tot else 0.0
        rows.append(
            {
                "label": label,
                "lo": f"0x{lo:08X}",
                "hi": f"0x{hi:08X}",
                "named": n,
                "unnamed": u,
                "pct_named": round(pct, 2),
            }
        )
    return rows


def run_binary_census(pe: PeImage, state: dict) -> dict:
    base = pe.image_base
    raw = pe.data
    text_va = pe.text_va
    text_end = pe.text_va + min(pe.text_vs, pe.text_rs)
    rdata_s = pe.rdata_va
    rdata_e = pe.rdata_va + pe.rdata_rs
    data_s = pe.data_va
    data_e = pe.data_va + min(pe.data_vs, pe.data_rs)

    def is_text(rva: int) -> bool:
        return text_va <= rva < text_end

    named_fns: dict[int, str] = state["named_fns"]
    named_vts: dict[int, str] = state["named_vts"]
    unnamed_fns: dict[int, int] = state["unnamed_fns"]
    all_fn_set = set(named_fns) | set(unnamed_fns)
    sorted_fns = sorted(all_fn_set)
    fn_next = {sorted_fns[i]: sorted_fns[i + 1] for i in range(len(sorted_fns) - 1)}
    fn_size = {r: min(fn_next.get(r, text_end) - r, 0x10000) for r in sorted_fns}

    def site_to_fn(site: int) -> int | None:
        idx = bisect.bisect_right(sorted_fns, site) - 1
        if idx >= 0 and site - sorted_fns[idx] < 0x8000:
            return sorted_fns[idx]
        return None

    # 1. .CRT$XCU static initializers (NULL-bounded arrays near start of .rdata)
    # Detect these FIRST so they are excluded from unnamed C++ vtable counts!
    crt_inits: set[int] = set()
    crt_table_ranges: list[tuple[int, int]] = []
    p = rdata_s
    while p + 16 <= min(rdata_e, rdata_s + 0x5000):
        v = struct.unpack_from("<I", raw, p)[0] - base
        if v in all_fn_set:
            st = p
            run: list[int] = []
            while p + 4 <= rdata_e:
                w = struct.unpack_from("<I", raw, p)[0] - base
                if w in all_fn_set:
                    run.append(w)
                    p += 4
                else:
                    break
            if len(run) >= 30:
                prev_dw = struct.unpack_from("<I", raw, st - 4)[0] if st >= rdata_s + 4 else -1
                next_dw = struct.unpack_from("<I", raw, p)[0] if p + 4 <= rdata_e else -1
                if prev_dw == 0 and next_dw == 0:
                    crt_table_ranges.append((st, p))
                    crt_inits.update(r for r in run if r in unnamed_fns)
        else:
            p += 4

    def in_crt_range(addr: int) -> bool:
        return any(lo <= addr < hi for lo, hi in crt_table_ranges)

    # 1b. Opcode-validated .text immediate-VA vtable-start boundary detection
    # Splits back-to-back MSVC 8.0 (-GR-) packed .rdata vtables with no NULL separator.
    pe_data_va_re = re.compile(rb"[\x00-\xff]{2}(?:[\xf0-\xff]\x00|[\x00-\x3f]\x01)")

    def has_valid_imm32_opcode(pos: int) -> bool:
        if pos >= 1:
            b1 = raw[pos - 1]
            if b1 == 0x68 or (0xB8 <= b1 <= 0xBF) or b1 in (0x3D, 0xA1, 0xA3):
                return True
        if pos >= 2:
            b2, modrm = raw[pos - 2], raw[pos - 1]
            if b2 in (0x8B, 0x8D, 0x89, 0x39, 0x3B) and (modrm & 0xC7) == 0x05:
                return True
            if b2 in (0xC7, 0x81):
                reg_op, mod, rm = (modrm >> 3) & 7, (modrm >> 6) & 3, modrm & 7
                if ((b2 == 0xC7 and reg_op == 0) or (b2 == 0x81 and reg_op == 7)) and mod == 0 and rm not in (4, 5):
                    return True
        if pos >= 3:
            b3, b2, b1 = raw[pos - 3], raw[pos - 2], raw[pos - 1]
            if b3 == 0x0F and b2 in (0xB6, 0xB7, 0xBE, 0xBF) and (b1 & 0xC7) == 0x05:
                return True
            if b3 in (0xC7, 0x81):
                reg_op, mod, rm = (b2 >> 3) & 7, (b2 >> 6) & 3, b2 & 7
                if (b3 == 0xC7 and reg_op == 0) or (b3 == 0x81 and reg_op == 7):
                    if (mod == 0 and rm == 4 and (b1 & 7) != 5) or (mod == 1 and rm != 4):
                        return True
        if pos >= 4:
            b4, b3 = raw[pos - 4], raw[pos - 3]
            if b4 in (0xC7, 0x81):
                reg_op, mod, rm = (b3 >> 3) & 7, (b3 >> 6) & 3, b3 & 7
                if ((b4 == 0xC7 and reg_op == 0) or (b4 == 0x81 and reg_op == 7)) and mod == 1 and rm == 4:
                    return True
        if pos >= 6:
            b6, b5 = raw[pos - 6], raw[pos - 5]
            if b6 in (0xC7, 0x81):
                reg_op, mod, rm = (b5 >> 3) & 7, (b5 >> 6) & 3, b5 & 7
                if (b6 == 0xC7 and reg_op == 0) or (b6 == 0x81 and reg_op == 7):
                    if (mod == 2 and rm != 4) or (mod == 0 and rm == 5):
                        return True
        if pos >= 7:
            b7, b6 = raw[pos - 7], raw[pos - 6]
            if b7 in (0xC7, 0x81):
                reg_op, mod, rm = (b6 >> 3) & 7, (b6 >> 6) & 3, b6 & 7
                if ((b7 == 0xC7 and reg_op == 0) or (b7 == 0x81 and reg_op == 7)) and mod == 2 and rm == 4:
                    return True
        return False

    vt_boundary_set: set[int] = set(named_vts.keys())
    for m in pe_data_va_re.finditer(raw, text_va, text_end):
        pos = m.start()
        if not has_valid_imm32_opcode(pos):
            continue
        rv = struct.unpack_from("<I", raw, pos)[0] - base
        if rdata_s <= rv <= rdata_e - 8 and (rv % 4 == 0) and not in_crt_range(rv):
            s0 = struct.unpack_from("<I", raw, rv)[0] - base
            s1 = struct.unpack_from("<I", raw, rv + 4)[0] - base
            if s0 in all_fn_set and is_text(s1):
                vt_boundary_set.add(rv)

    # 2. Named vtables in .rdata (stop at packed vtable boundaries)
    named_vt_slots: dict[int, list[str]] = defaultdict(list)
    for vt_rva, vt_name in named_vts.items():
        p = vt_rva
        while p + 4 <= rdata_e:
            if p > vt_rva and p in vt_boundary_set:
                break
            tgt = struct.unpack_from("<I", raw, p)[0] - base
            if not is_text(tgt):
                break
            if tgt in unnamed_fns:
                named_vt_slots[tgt].append(vt_name)
            p += 4

    # 2b. Unnamed C++ vtables in .rdata (>= 4 slots, excluding .CRT$XCU arrays, split on boundaries)
    unnamed_vts: list[tuple[int, list[int]]] = []
    unnamed_vt_slots: set[int] = set()
    p = rdata_s
    while p + 16 <= rdata_e:
        v = struct.unpack_from("<I", raw, p)[0] - base
        if is_text(v):
            st = p
            run_slots: list[int] = []
            while p + 4 <= rdata_e:
                w = struct.unpack_from("<I", raw, p)[0] - base
                if is_text(w):
                    run_slots.append(w)
                    p += 4
                else:
                    break
            seg_st = st
            seg_slots: list[int] = []
            for idx_s, s in enumerate(run_slots):
                addr = st + idx_s * 4
                if idx_s > 0 and addr in vt_boundary_set:
                    if len(seg_slots) >= 4 and seg_slots[0] in all_fn_set and seg_st not in named_vts and not in_crt_range(seg_st):
                        unnamed_vts.append((seg_st, seg_slots))
                        for ss in seg_slots:
                            if ss in unnamed_fns:
                                unnamed_vt_slots.add(ss)
                    seg_st = addr
                    seg_slots = []
                seg_slots.append(s)
            if len(seg_slots) >= 4 and seg_slots[0] in all_fn_set and seg_st not in named_vts and not in_crt_range(seg_st):
                unnamed_vts.append((seg_st, seg_slots))
                for ss in seg_slots:
                    if ss in unnamed_fns:
                        unnamed_vt_slots.add(ss)
        else:
            p += 4

    data_callbacks: set[int] = set()
    for off in range(data_s, data_e - 3, 4):
        v = struct.unpack_from("<I", raw, off)[0] - base
        if v in unnamed_fns:
            data_callbacks.add(v)

    # 3. ASCII & UTF-16LE string xrefs (fast opcode scan)
    str_vas: set[int] = set()
    pos = rdata_s
    while pos < rdata_e:
        z = raw.find(b"\x00", pos, rdata_e)
        if z == -1:
            break
        if 4 <= z - pos <= 200 and all(32 <= b < 127 for b in raw[pos:z]):
            str_vas.add(base + pos)
        pos = z + 1
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){4,90}\x00\x00", raw[rdata_s:rdata_e]):
        str_vas.add(base + rdata_s + m.start())

    str_anchored: set[int] = set()
    for m in re.finditer(rb"[\x68\xB8\xB9\xBA\xBB\xBE\xBF]", raw[text_va : text_end - 4]):
        off = text_va + m.start()
        val = struct.unpack_from("<I", raw, off + 1)[0]
        if val in str_vas:
            fn = site_to_fn(off)
            if fn in unnamed_fns:
                str_anchored.add(fn)

    # 4. Direct E8 call graph
    callers_of: dict[int, set[int]] = defaultdict(set)
    callees_of: dict[int, set[int]] = defaultdict(set)
    for fn in sorted_fns:
        end = min(fn + fn_size[fn], text_end - 5)
        q = raw.find(b"\xE8", fn, end)
        while q != -1:
            tgt = q + 5 + struct.unpack_from("<i", raw, q + 1)[0]
            if tgt in all_fn_set:
                callees_of[fn].add(tgt)
                callers_of[tgt].add(fn)
            q = raw.find(b"\xE8", q + 1, end)

    # 5. Mutually exclusive priority tier assignment across ALL unnamed functions
    tiers: Counter[str] = Counter()
    tier_members: dict[str, list[int]] = defaultdict(list)

    for r in sorted(unnamed_fns):
        if r in named_vt_slots:
            t = "tier1_named_vtable_slots"
        elif r in unnamed_vt_slots:
            t = "tier2_unnamed_vtable_slots"
        elif r in str_anchored:
            t = "tier3_string_or_tag_anchored"
        elif callers_of[r] and all(c in named_fns for c in callers_of[r]):
            t = "tier4_exclusive_callee_of_named"
        elif any(c in named_fns for c in callers_of[r]) or any(c in named_fns for c in callees_of[r]):
            t = "tier5_one_hop_neighbor_of_named"
        elif r in crt_inits or r in data_callbacks:
            t = "tier6_crt_init_or_data_callback"
        elif fn_size[r] <= 32:
            t = "tier7a_micro_leaf_le_32b"
        else:
            t = "tier7b_deep_internal_gt_32b"
        tiers[t] += 1
        tier_members[t].append(r)

    top_unnamed_vts = sorted(
        (
            {
                "vt_rva": f"0x{vt:08X}",
                "slot_count": len(slots),
                "unnamed_slots": sum(1 for s in slots if s in unnamed_fns),
                "slot0_rva": f"0x{slots[0]:08X}",
            }
            for vt, slots in unnamed_vts
        ),
        key=lambda x: (-x["unnamed_slots"], -x["slot_count"], x["vt_rva"]),
    )

    return {
        "total_unnamed": len(unnamed_fns),
        "unnamed_vtable_count": len(unnamed_vts),
        "crt_init_count": len(crt_inits),
        "data_callback_count": len(data_callbacks),
        "tier_counts": {k: int(tiers[k]) for k in sorted(tiers)},
        "tier_members": tier_members,
        "top_unnamed_vts": top_unnamed_vts[:200],
    }


def export_workpacks(out_dir: Path, state: dict, census: dict) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    unnamed_fns: dict[int, int] = state["unnamed_fns"]

    summary = {
        "db_revision": state["db_revision"],
        "named_total": state["named_total"],
        "unnamed_total": census["total_unnamed"],
        "unnamed_vtable_count": census["unnamed_vtable_count"],
        "tier_counts": census["tier_counts"],
    }
    (out_dir / "census_summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    (out_dir / "top_unnamed_vtables.json").write_text(
        json.dumps(census["top_unnamed_vts"], indent=2) + "\n",
        encoding="utf-8",
    )

    for tier_name in (
        "tier1_named_vtable_slots",
        "tier3_string_or_tag_anchored",
        "tier4_exclusive_callee_of_named",
        "tier6_crt_init_or_data_callback",
    ):
        rvas = census["tier_members"].get(tier_name, [])[:2000]
        payload = [
            {"id": unnamed_fns[r], "retail_167": f"0x{r:08X}"}
            for r in rvas
        ]
        (out_dir / f"{tier_name}.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def print_report(state: dict, bands: list[dict], census: dict | None) -> None:
    total = state["named_total"] + len(state["unnamed_fns"])
    pct = (100.0 * state["named_total"] / total) if total else 0.0
    print(f"s3al Symbol Recovery Census (rev={state['db_revision']})")
    print(f"  Total entries : {total:,} ({state['named_total']:,} named [{pct:.2f}%], {len(state['unnamed_fns']):,} unnamed)")
    print(f"  Named kinds   : {state['kind_counts']}")
    print("\nAddress-Band Coverage:")
    for b in bands:
        print(f"  {b['label']:52s}  named={b['named']:5d}  unnamed={b['unnamed']:5d}  ({b['pct_named']:5.1f}%)")
    if census is not None:
        print("\nMutually Exclusive Unnamed-Function Tiers:")
        check_sum = 0
        for tier, cnt in sorted(census["tier_counts"].items()):
            check_sum += cnt
            pct_u = (100.0 * cnt / census["total_unnamed"]) if census["total_unnamed"] else 0.0
            print(f"  {tier:36s}: {cnt:6d}  ({pct_u:5.1f}%)")
        print(f"  {'SUM CHECK':36s}: {check_sum:6d} / {census['total_unnamed']}")
        print(f"\nUnnamed .rdata vtables (>=4 slots): {census['unnamed_vtable_count']}")
        print("Top 10 largest unnamed vtables:")
        for vt in census["top_unnamed_vts"][:10]:
            print(f"  {vt['vt_rva']}  slots={vt['slot_count']:3d}  unnamed={vt['unnamed_slots']:3d}  slot0={vt['slot0_rva']}")


def main(argv: list[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="Structural census and workpack generator for unnamed s3al functions.")
    parser.add_argument("--addresses", type=Path, default=repo_root / "database" / "addresses.json")
    parser.add_argument("--functions", type=Path, default=repo_root / "database" / "functions.csv")
    parser.add_argument("--exe", type=Path, default=None, help="Optional path to Retail 1.67 TS3W.exe for full binary tier census")
    parser.add_argument("--export-workpacks", type=Path, default=None, help="Optional directory to emit prioritized JSON workpacks")
    args = parser.parse_args(argv)

    state = load_database_state(args.addresses, args.functions)
    bands = classify_band_counts(state)
    census = None
    if args.exe is not None:
        pe = PeImage(args.exe)
        census = run_binary_census(pe, state)
        if args.export_workpacks is not None:
            export_workpacks(args.export_workpacks, state, census)
            print(f"[s3al] Exported prioritized workpacks to {args.export_workpacks}\n")

    print_report(state, bands, census)
    return 0


if __name__ == "__main__":
    sys.exit(main())
