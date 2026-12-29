#!/usr/bin/env python3
"""
Discovers all CFG-validated native functions across Steam 1.67 and DVD/Retail 1.67 TS3W.exe,
verifies a strict 1-to-1 bijection between the two builds, and writes unnamed function pairs
to `database/functions.csv` (preserving all existing IDs in `addresses.json` and `functions.csv`).

Invariants enforced:
  1. Inline switch jump tables (+ byte-index tables) in `.text` are blacklisted.
  2. Multi-block CFG traversal marks interior basic blocks so mid-function `else` blocks
     after early `ret` instructions are never mistaken for separate function entry points.
  3. Every emitted row in `database/functions.csv` is an independently discovered function
     entry point in BOTH Steam 1.67 and Retail 1.67 with a verified 1-to-1 instruction/CFG/vtable match.
  4. Zero RVA overlap with `database/addresses.json` (on either build) and zero duplicate RVAs.
"""

from __future__ import annotations

import argparse
import bisect
import collections
import csv
import json
import struct
import sys
import time
from pathlib import Path

from build_db import parse_u32
import match_retail_167 as mr

BAD_FIRST_OPCODES = {
    0x00, 0x06, 0x07, 0x0E, 0x16, 0x17, 0x1E, 0x1F,
    0x27, 0x2F, 0x37, 0x3F, 0x60, 0x61, 0x62, 0x63,
    0x6C, 0x6D, 0x6E, 0x6F, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F,
    0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF,
    0xC4, 0xC5, 0xC8, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF,
    0xD4, 0xD5, 0xD6, 0xD7,
    0xE4, 0xE5, 0xE6, 0xE7, 0xEC, 0xED, 0xEE, 0xEF,
    0xF1, 0xF4, 0xF5, 0xF8, 0xF9, 0xFA, 0xFB, 0xFC, 0xFD,
}


def find_jump_tables(pe: mr.PeImage) -> tuple[bytearray, dict[int, list[int]]]:
    data = pe.data
    t_lo = pe.text_va
    t_hi = pe.text_va + pe.text_vs
    base = pe.image_base
    jt_mask = bytearray(len(data))
    jt_targets: dict[int, list[int]] = {}

    pos = t_lo
    while pos < t_hi - 7:
        hit = data.find(b"\xFF\x24", pos, t_hi - 7)
        if hit == -1:
            break
        pos = hit + 1
        sib = data[hit + 2]
        if (sib & 0xC7) == 0x85:
            tbl_va = struct.unpack_from("<I", data, hit + 3)[0]
            tbl_rva = tbl_va - base
            if t_lo <= tbl_rva < t_hi:
                cases: list[int] = []
                cur = tbl_rva
                while cur + 4 <= t_hi:
                    entry_va = struct.unpack_from("<I", data, cur)[0]
                    entry_rva = entry_va - base
                    if t_lo <= entry_rva < t_hi and abs(entry_rva - hit) < 0x20000:
                        cases.append(entry_rva)
                        jt_mask[cur : cur + 4] = b"\x01\x01\x01\x01"
                        cur += 4
                    else:
                        break
                if cases:
                    jt_targets[hit] = cases
                    max_case_idx = len(cases) - 1
                    idx_cur = cur
                    while idx_cur < t_hi and (idx_cur % 16 != 0) and data[idx_cur] <= max_case_idx:
                        jt_mask[idx_cur] = 1
                        idx_cur += 1
    return jt_mask, jt_targets


def is_plausible_entry(pe: mr.PeImage, rva: int, jt_mask: bytearray) -> bool:
    t_hi = pe.text_va + pe.text_vs
    if rva < pe.text_va or rva >= t_hi - 2 or jt_mask[rva]:
        return False
    if pe.data[rva] in BAD_FIRST_OPCODES:
        return False

    pos = rva
    limit = min(t_hi, rva + 160)
    insns = 0
    while pos < limit and insns < 20:
        if jt_mask[pos]:
            return False
        b = pe.data[pos]
        if b in (0xCC, 0xF4, 0xE4, 0xE5, 0xE6, 0xE7, 0xEC, 0xED, 0xEE, 0xEF, 0xCF, 0x6C, 0x6D, 0x6E, 0x6F):
            return False
        ilen, _ = mr.decode_insn32(pe.data, pos, limit)
        if ilen <= 0:
            return False
        insns += 1
        if b in (0xC3, 0xC2, 0xE9, 0xEB) or (
            b == 0xFF and pos + 1 < limit and ((pe.data[pos + 1] >> 3) & 7) == 4
        ):
            return True
        pos += ilen
    return insns >= 4


def discover_cfg_functions(
    pe: mr.PeImage, seed_rvas: set[int]
) -> tuple[dict[int, set[str]], list[tuple[int, list[int]]]]:
    jt_mask, jt_targets = find_jump_tables(pe)
    data = pe.data
    base = pe.image_base
    t_lo = pe.text_va
    t_hi = pe.text_va + pe.text_vs

    evidence: dict[int, set[str]] = collections.defaultdict(set)
    rdata_vtables: list[tuple[int, list[int]]] = []

    for r in seed_rvas:
        if t_lo <= r < t_hi:
            evidence[r].add("known")
    evidence[pe.entry_rva].add("entry")
    for r in pe.ic_name_to_rva.values():
        evidence[r].add("mono_ic")

    # 1. Harvest .rdata vtables & function-pointer arrays
    r_lo = pe.rdata_va
    r_hi = pe.rdata_va + min(pe.rdata_vs, pe.rdata_rs) - 4
    off = r_lo
    while off <= r_hi:
        rva = struct.unpack_from("<I", data, off)[0] - base
        if t_lo <= rva < t_hi and not jt_mask[rva]:
            run = []
            cur = off
            while cur <= r_hi:
                v2 = struct.unpack_from("<I", data, cur)[0] - base
                if t_lo <= v2 < t_hi and not jt_mask[v2]:
                    run.append(v2)
                    cur += 4
                else:
                    break
            if len(run) >= 2 and all(is_plausible_entry(pe, x, jt_mask) for x in run[:4]):
                rdata_vtables.append((off, run))
                for fn_rva in run:
                    if is_plausible_entry(pe, fn_rva, jt_mask):
                        evidence[fn_rva].add("rdata_table")
                off = cur
                continue
        off += 4

    # 2. Harvest .data function pointer slots
    for off in range(pe.data_rp, pe.data_rp + pe.data_rs - 4, 4):
        rva = struct.unpack_from("<I", data, off)[0] - base
        if t_lo <= rva < t_hi and (rva % 16 == 0) and is_plausible_entry(pe, rva, jt_mask):
            evidence[rva].add("data_ptr")

    interior_mask = bytearray(len(data))

    def is_post_padding_boundary(addr: int) -> bool:
        return (addr % 16 == 0) and (
            addr == t_lo or data[addr - 1] == 0xCC or jt_mask[addr - 1] == 1
        )

    def walk_function_cfg(fn_entry: int) -> list[tuple[int, str]]:
        new_targets: list[tuple[int, str]] = []
        block_queue = [fn_entry]
        seen_blocks: set[int] = set()
        blocks_walked = 0

        while block_queue and blocks_walked < 256:
            blk = block_queue.pop()
            if blk in seen_blocks or not (t_lo <= blk < t_hi) or jt_mask[blk]:
                continue
            if blk != fn_entry and abs(blk - fn_entry) > 0x10000:
                continue
            seen_blocks.add(blk)
            blocks_walked += 1

            pos = blk
            limit = min(t_hi, blk + 2048)
            while pos < limit:
                if jt_mask[pos]:
                    break
                b = data[pos]
                if b == 0xCC:
                    break
                ilen, fields = mr.decode_insn32(data, pos, limit)
                if ilen <= 0:
                    break

                start_mark = max(pos, fn_entry + 1)
                if start_mark < pos + ilen:
                    for k in range(start_mark, pos + ilen):
                        interior_mask[k] = 1

                insn_end = pos + ilen
                if pos in jt_targets:
                    for case_rva in jt_targets[pos]:
                        if case_rva not in seen_blocks:
                            block_queue.append(case_rva)
                    break

                for f_off, f_kind in fields:
                    if f_kind == "rel32":
                        rel = struct.unpack_from("<i", data, f_off)[0]
                        targ = insn_end + rel
                        if t_lo <= targ < t_hi and not jt_mask[targ]:
                            if b == 0xE8:
                                new_targets.append((targ, "e8_target"))
                            elif b == 0x0F:
                                if targ not in seen_blocks:
                                    block_queue.append(targ)
                            elif b == 0xE9:
                                # Tail jump to a separate post-0xCC 16-byte-aligned function!
                                if targ != fn_entry and is_post_padding_boundary(targ):
                                    new_targets.append((targ, "tail_jmp"))
                                elif (targ % 16 == 0) and (targ < fn_entry or targ > pos + 0x400):
                                    new_targets.append((targ, "tail_jmp"))
                                elif targ not in seen_blocks:
                                    block_queue.append(targ)
                    elif f_kind == "rel8":
                        disp = struct.unpack_from("<b", data, f_off)[0]
                        targ = insn_end + disp
                        if t_lo <= targ < t_hi and not jt_mask[targ]:
                            if b == 0xEB and targ != fn_entry and is_post_padding_boundary(targ):
                                new_targets.append((targ, "tail_jmp"))
                            elif targ not in seen_blocks:
                                block_queue.append(targ)
                    elif f_kind == "va_cand":
                        va = struct.unpack_from("<I", data, f_off)[0]
                        targ = va - base
                        if t_lo <= targ < t_hi and (targ % 16 == 0) and not jt_mask[targ]:
                            is_seh_push = (
                                b == 0x68
                                and insn_end + 6 <= limit
                                and data[insn_end : insn_end + 6] == b"\x64\xA1\x00\x00\x00\x00"
                            )
                            if not is_seh_push:
                                new_targets.append((targ, "code_fn_ptr"))

                if b in (0xC3, 0xC2, 0xE9, 0xEB) or (
                    b == 0xFF and pos + 1 < limit and ((data[pos + 1] >> 3) & 7) == 4
                ):
                    break
                pos = insn_end
        return new_targets

    work = collections.deque(sorted(evidence.keys()))
    walked_fns: set[int] = set()

    def drain_work() -> None:
        while work:
            fn = work.popleft()
            if fn in walked_fns:
                continue
            walked_fns.add(fn)
            for targ, tag in walk_function_cfg(fn):
                if targ in evidence:
                    evidence[targ].add(tag)
                elif is_plausible_entry(pe, targ, jt_mask):
                    evidence[targ].add(tag)
                    work.append(targ)

    drain_work()

    for rva in range(t_lo, t_hi - 16, 16):
        if rva in evidence or interior_mask[rva] or jt_mask[rva]:
            continue
        if is_post_padding_boundary(rva) and is_plausible_entry(pe, rva, jt_mask):
            evidence[rva].add("aligned16")
            work.append(rva)
            drain_work()

    return evidence, rdata_vtables


def compute_bijection(
    steam: mr.PeImage,
    retail: mr.PeImage,
    s_funcs: dict[int, set[str]],
    r_funcs: dict[int, set[str]],
    s_vtables: list[tuple[int, list[int]]],
    r_vtables: list[tuple[int, list[int]]],
    seed_pairs: list[tuple[int, int]],
) -> dict[int, int]:
    s2r: dict[int, int] = {}
    r2s: dict[int, int] = {}

    for sr, rr in seed_pairs:
        if sr not in s2r and rr not in r2s:
            s2r[sr] = rr
            r2s[rr] = sr

    # Also seed exact Mono IC bindings by C# signature name!
    s_ic_rev: dict[int, list[str]] = collections.defaultdict(list)
    for name, sr in steam.ic_name_to_rva.items():
        s_ic_rev[sr].append(name)
    for sr, names in s_ic_rev.items():
        if sr in s2r:
            continue
        r_cands = {retail.ic_name_to_rva[n] for n in names if n in retail.ic_name_to_rva}
        if len(r_cands) == 1:
            rr = next(iter(r_cands))
            if rr not in r2s:
                s2r[sr] = rr
                r2s[rr] = sr

    sig_cache_s: dict[tuple[int, int], tuple[tuple[int, bytes, tuple], list]] = {}
    sig_cache_r: dict[tuple[int, int], tuple[tuple[int, bytes, tuple], list]] = {}

    def sig_at(pe: mr.PeImage, cache: dict, rva: int, w: int):
        ck = (rva, w)
        res = cache.get(ck)
        if res is None:
            sm, _, stags, srel, sdec = mr.analyze_decoded_window(pe, rva, w)
            res = ((sdec, sm, stags), srel)
            cache[ck] = res
        return res

    # 1. Unique hash-joins across decreasing window sizes
    for w in (128, 96, 64, 32, 16):
        s_buckets: dict[tuple, list[int]] = collections.defaultdict(list)
        r_buckets: dict[tuple, list[int]] = collections.defaultdict(list)
        min_dec = min(w // 2, 8)
        for sr in s_funcs:
            if sr not in s2r:
                key, _ = sig_at(steam, sig_cache_s, sr, w)
                if key[0] >= min_dec:
                    s_buckets[key].append(sr)
        for rr in r_funcs:
            if rr not in r2s:
                key, _ = sig_at(retail, sig_cache_r, rr, w)
                if key[0] >= min_dec:
                    r_buckets[key].append(rr)
        for key, s_list in s_buckets.items():
            if len(s_list) == 1:
                r_list = r_buckets.get(key)
                if r_list and len(r_list) == 1:
                    sr, rr = s_list[0], r_list[0]
                    s2r[sr] = rr
                    r2s[rr] = sr

    # Pre-index Retail vtables by length for fast 1-to-1 vtable matching!
    r_vt_by_len: dict[int, list[tuple[int, str, list[int]]]] = collections.defaultdict(list)
    for vt_rva, slots in r_vtables:
        r_vt_by_len[len(slots)].append((vt_rva, retail.rtti_class_name_for_vtable(vt_rva), slots))
    s_vt_info = [(vt_rva, steam.rtti_class_name_for_vtable(vt_rva), slots) for vt_rva, slots in s_vtables]

    # 2. Fixed-point propagation: Callees + VTable slots + Exact-delta .obj sandwiches
    for _ in range(5):
        before = len(s2r)

        # 2a. Outgoing E8 callees from matched functions with byte-identical masked bodies
        cand_map: dict[int, set[int]] = collections.defaultdict(set)
        rev_cand: dict[int, set[int]] = collections.defaultdict(set)
        for sr, rr in list(s2r.items()):
            (sdec, sm, stags), srel = sig_at(steam, sig_cache_s, sr, 256)
            (rdec, rm, rtags), rrel = sig_at(retail, sig_cache_r, rr, 256)
            if sdec == rdec and sdec >= 12 and sm == rm and stags == rtags and len(srel) == len(rrel):
                for (so, sk, starg), (ro, rk, rtarg) in zip(srel, rrel):
                    if so == ro and sk == rk == "rel32" and starg in s_funcs and rtarg in r_funcs:
                        if starg not in s2r and rtarg not in r2s:
                            cand_map[starg].add(rtarg)
                            rev_cand[rtarg].add(starg)

        for starg, rset in cand_map.items():
            if len(rset) == 1:
                rtarg = next(iter(rset))
                if len(rev_cand[rtarg]) == 1 and starg not in s2r and rtarg not in r2s:
                    (sd2, sm2, _), _ = sig_at(steam, sig_cache_s, starg, 16)
                    (rd2, rm2, _), _ = sig_at(retail, sig_cache_r, rtarg, 16)
                    if sd2 >= 3 and sm2[: min(8, sd2)] == rm2[: min(8, rd2)]:
                        s2r[starg] = rtarg
                        r2s[rtarg] = starg

        # 2b. VTable virtual-slot propagation across .rdata vtables!
        vt_s2r: dict[int, set[int]] = collections.defaultdict(set)
        vt_r2s: dict[int, set[int]] = collections.defaultdict(set)
        for _, s_rtti, s_slots in s_vt_info:
            if not any(s not in s2r for s in s_slots):
                continue
            known = [(idx, s2r[s]) for idx, s in enumerate(s_slots) if s in s2r]
            if len(known) < 2 and not (len(known) == 1 and s_rtti):
                continue
            matches_r = []
            for _, r_rtti, r_slots in r_vt_by_len.get(len(s_slots), ()):
                if s_rtti and r_rtti != s_rtti:
                    continue
                if all(r_slots[idx] == exp_rr for idx, exp_rr in known):
                    matches_r.append(r_slots)
                    if len(matches_r) > 1:
                        break
            if len(matches_r) == 1:
                r_slots = matches_r[0]
                for s_fn, r_fn in zip(s_slots, r_slots):
                    if s_fn in s_funcs and r_fn in r_funcs and s_fn not in s2r and r_fn not in r2s:
                        vt_s2r[s_fn].add(r_fn)
                        vt_r2s[r_fn].add(s_fn)

        for s_fn, rset in vt_s2r.items():
            if len(rset) == 1:
                r_fn = next(iter(rset))
                if len(vt_r2s[r_fn]) == 1 and s_fn not in s2r and r_fn not in r2s:
                    (sd2, sm2, _), _ = sig_at(steam, sig_cache_s, s_fn, 16)
                    (rd2, rm2, _), _ = sig_at(retail, sig_cache_r, r_fn, 16)
                    if sd2 >= 3 and sm2[: min(8, sd2)] == rm2[: min(8, rd2)]:
                        s2r[s_fn] = r_fn
                        r2s[r_fn] = s_fn

        # 2c. Exact-delta .obj neighbor sandwiches with matching decoded bodies!
        sorted_s = sorted(s2r.keys())
        for sr in sorted(x for x in s_funcs if x not in s2r):
            idx = bisect.bisect_left(sorted_s, sr)
            if 0 < idx < len(sorted_s):
                ps, ns = sorted_s[idx - 1], sorted_s[idx]
                pr, nr = s2r[ps], s2r[ns]
                if (pr - ps) == (nr - ns) and (ns - ps) <= 0x1000:
                    cand_rr = sr + (pr - ps)
                    if cand_rr in r_funcs and cand_rr not in r2s:
                        (sd2, sm2, st2), _ = sig_at(steam, sig_cache_s, sr, 48)
                        (rd2, rm2, rt2), _ = sig_at(retail, sig_cache_r, cand_rr, 48)
                        if sd2 == rd2 and sd2 >= 3 and sm2 == rm2 and st2 == rt2:
                            s2r[sr] = cand_rr
                            r2s[cand_rr] = sr

        if len(s2r) == before:
            break

    return s2r


def load_existing_functions_csv(csv_path: Path) -> list[dict]:
    if not csv_path.exists():
        return []
    with csv_path.open("r", encoding="utf-8", newline="") as fp:
        return list(csv.DictReader(fp))


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(
        description="Index all 1-to-1 verified functions across Steam 1.67 and Retail 1.67 into database/functions.csv."
    )
    parser.add_argument("--steam-exe", type=Path, required=True, help="Path to Steam 1.67 TS3W.exe")
    parser.add_argument("--retail-exe", type=Path, required=True, help="Path to Retail 1.67 TS3W.exe")
    parser.add_argument(
        "--addresses",
        type=Path,
        default=repo_root / "database" / "addresses.json",
    )
    parser.add_argument(
        "--functions-csv",
        type=Path,
        default=repo_root / "database" / "functions.csv",
    )
    parser.add_argument(
        "--write",
        action="store_true",
        help="Write database/functions.csv and increment db_revision in database/addresses.json",
    )
    args = parser.parse_args()

    t_start = time.perf_counter()
    db = json.loads(args.addresses.read_text(encoding="utf-8"))
    addr_entries = db.get("addresses", [])

    # Collect all RVAs already owned by named entries in addresses.json so no address gets two IDs
    owned_steam_rvas: set[int] = set()
    owned_retail_rvas: set[int] = set()
    seed_pairs: list[tuple[int, int]] = []
    steam_fn_seeds: set[int] = set()
    retail_fn_seeds: set[int] = set()

    for e in addr_entries:
        rvas = e.get("rvas") or {}
        sr = parse_u32(rvas.get("steam_167"), "steam_167")
        rr = parse_u32(rvas.get("retail_167"), "retail_167")
        if sr:
            owned_steam_rvas.add(sr)
        if rr:
            owned_retail_rvas.add(rr)
        if e.get("kind") == "function":
            if sr:
                steam_fn_seeds.add(sr)
            if rr:
                retail_fn_seeds.add(rr)
            if sr and rr:
                seed_pairs.append((sr, rr))

    steam = mr.PeImage(args.steam_exe)
    retail = mr.PeImage(args.retail_exe)

    s_funcs, s_vtables = discover_cfg_functions(steam, steam_fn_seeds)
    r_funcs, r_vtables = discover_cfg_functions(retail, retail_fn_seeds)
    print(f"[s3al] CFG discovery: Steam={len(s_funcs):,} fns, Retail={len(r_funcs):,} fns")

    s2r = compute_bijection(steam, retail, s_funcs, r_funcs, s_vtables, r_vtables, seed_pairs)
    print(f"[s3al] Verified 1-to-1 function bijection: {len(s2r):,} total functions")

    # Preserve existing IDs from functions.csv if re-running!
    existing_rows = load_existing_functions_csv(args.functions_csv)
    existing_by_steam: dict[int, dict] = {}
    max_id = max((int(e["id"]) for e in addr_entries), default=0)
    for row in existing_rows:
        rid = int(row["id"])
        if rid > max_id:
            max_id = rid
        sr = parse_u32(row.get("steam_167"), "csv.steam_167")
        if sr:
            existing_by_steam[sr] = row

    new_csv_rows: list[dict] = []
    used_ids = {int(e["id"]) for e in addr_entries}

    for sr in sorted(s2r.keys()):
        rr = s2r[sr]
        if sr in owned_steam_rvas or rr in owned_retail_rvas:
            continue

        prev = existing_by_steam.get(sr)
        if prev is not None and int(prev["id"]) not in used_ids:
            row_id = int(prev["id"])
            ea_val = prev.get("ea_169") or ""
            orig_val = prev.get("origin_169") or ""
            tsm_val = prev.get("tsm_ea_20113") or ""
        else:
            max_id += 1
            row_id = max_id
            ea_val = ""
            orig_val = ""
            tsm_val = ""

        used_ids.add(row_id)
        new_csv_rows.append(
            {
                "id": row_id,
                "retail_167": f"0x{rr:08X}",
                "steam_167": f"0x{sr:08X}",
                "ea_169": ea_val,
                "origin_169": orig_val,
                "tsm_ea_20113": tsm_val,
            }
        )

    new_csv_rows.sort(key=lambda r: int(r["id"]))
    print(
        f"[s3al] Unnamed functions ready for functions.csv: {len(new_csv_rows):,} "
        f"(named in addresses.json: {len(addr_entries):,}, grand total: {len(addr_entries) + len(new_csv_rows):,}) "
        f"in {time.perf_counter() - t_start:.1f}s"
    )

    if args.write:
        args.functions_csv.parent.mkdir(parents=True, exist_ok=True)
        with args.functions_csv.open("w", encoding="utf-8", newline="") as fp:
            writer = csv.DictWriter(
                fp, fieldnames=["id", "retail_167", "steam_167", "ea_169", "origin_169", "tsm_ea_20113"], lineterminator="\n"
            )
            writer.writeheader()
            writer.writerows(new_csv_rows)

        db["db_revision"] = int(db.get("db_revision", 1)) + 1
        args.addresses.write_text(json.dumps(db, indent=2) + "\n", encoding="utf-8")
        print(
            f"[s3al] Wrote {len(new_csv_rows):,} rows to {args.functions_csv} "
            f"(db_revision={db['db_revision']})"
        )

    return 0


if __name__ == "__main__":
    sys.exit(main())
