#!/usr/bin/env python3
"""
Uniqueness-verified binary symbol matcher from Steam 1.67 TS3W.exe -> DVD/Retail 1.67 TS3W.exe.

Uses:
  1. Exact Mono `[DllImport("Sims3Common.dll")]` `{fn_va, cstr_va}` binding table in `.data`
  2. Real x86-32 instruction-level decoding (ModR/M, SIB, disp32, imm32, moffs32, rel32)
  3. Whole-binary uniqueness checks + call-graph / data-xref / RTTI vtable fixed-point propagation
  4. Verified base+offset array globals (`[verified: 0xBASE + N * STRIDE]`)

Only populates `retail_167` when an address is uniquely proven across the entire Retail 1.67 image,
and validates 100% agreement against all pre-existing `retail_167` entries in `addresses.json`.
"""

from __future__ import annotations

import argparse
import collections
import json
import re
import struct
import sys
from pathlib import Path

SEH_BOILERPLATE = bytes.fromhex("64a1000000005064892500000000")

# x86-32 legacy prefixes
PREFIX_BYTES = {0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF0, 0xF2, 0xF3}

# 1-byte opcodes with NO ModR/M and fixed immediate sizes:
#   0 bytes extra:
NO_MODRM_0 = (
    set(range(0x40, 0x60))  # inc/dec/push/pop reg
    | set(range(0x90, 0x98))  # nop / xchg eax, reg
    | {
        0x06, 0x07, 0x0E, 0x16, 0x17, 0x1E, 0x1F,
        0x27, 0x2F, 0x37, 0x3F,
        0x60, 0x61, 0x6C, 0x6D, 0x6E, 0x6F,
        0x98, 0x99, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F,
        0xA4, 0xA5, 0xA6, 0xA7, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF,
        0xC3, 0xC9, 0xCB, 0xCC, 0xCE, 0xCF,
        0xD6, 0xD7, 0xF4, 0xF5, 0xF8, 0xF9, 0xFA, 0xFB, 0xFC, 0xFD,
    }
)
#   1 byte extra (imm8 / rel8):
NO_MODRM_1 = (
    set(range(0x70, 0x80))  # Jcc rel8
    | set(range(0xB0, 0xB8))  # mov reg8, imm8
    | {
        0x04, 0x0C, 0x14, 0x1C, 0x24, 0x2C, 0x34, 0x3C,
        0x6A, 0xA8, 0xCD, 0xD4, 0xD5,
        0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xEB,
    }
)
#   2 bytes extra (imm16):
NO_MODRM_2 = {0xC2, 0xCA}
#   immv (4 bytes normally, 2 bytes with 0x66 prefix):
NO_MODRM_IMMV = set(range(0xB8, 0xC0)) | {0x05, 0x0D, 0x15, 0x1D, 0x25, 0x2D, 0x35, 0x3D, 0x68, 0xA9}

# 1-byte opcodes WITH ModR/M:
MODRM_0 = (
    {
        0x00, 0x01, 0x02, 0x03, 0x08, 0x09, 0x0A, 0x0B,
        0x10, 0x11, 0x12, 0x13, 0x18, 0x19, 0x1A, 0x1B,
        0x20, 0x21, 0x22, 0x23, 0x28, 0x29, 0x2A, 0x2B,
        0x30, 0x31, 0x32, 0x33, 0x38, 0x39, 0x3A, 0x3B,
        0x62, 0x63,
        0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8B, 0x8C, 0x8D, 0x8E, 0x8F,
        0xC4, 0xC5, 0xD0, 0xD1, 0xD2, 0xD3,
        0xFE, 0xFF,
    }
    | set(range(0xD8, 0xE0))  # x87 FPU
)
MODRM_IMM8 = {0x6B, 0x80, 0x82, 0x83, 0xC0, 0xC1, 0xC6}
MODRM_IMMV = {0x69, 0x81, 0xC7}

# 2-byte (0F xx) opcodes without ModR/M:
OP0F_NO_MODRM_0 = {
    0x06, 0x08, 0x09, 0x0B, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35,
    0x77, 0xA0, 0xA1, 0xA2, 0xA8, 0xA9, 0xAA,
} | set(range(0xC8, 0xD0))  # bswap
OP0F_IMM8 = {0x70, 0x71, 0x72, 0x73, 0xA4, 0xAC, 0xBA, 0xC2, 0xC4, 0xC5, 0xC6}


def decode_modrm32(buf: bytes | bytearray, pos: int, limit: int) -> tuple[int, int | None]:
    """
    Decodes 32-bit ModR/M (+ optional SIB + disp8/disp32) starting at `pos`.
    Returns `(end_pos, disp32_offset_or_None)`. Returns `(-1, None)` if truncated.
    """
    if pos >= limit:
        return -1, None
    modrm = buf[pos]
    mod = (modrm >> 6) & 3
    rm = modrm & 7
    p = pos + 1
    disp32_off: int | None = None

    if mod == 3:
        return p, None

    if rm == 4:  # SIB present
        if p >= limit:
            return -1, None
        sib = buf[p]
        base = sib & 7
        p += 1
        if mod == 0 and base == 5:
            if p + 4 > limit:
                return -1, None
            disp32_off = p
            p += 4
            return p, disp32_off
    elif mod == 0 and rm == 5:
        if p + 4 > limit:
            return -1, None
        disp32_off = p
        p += 4
        return p, disp32_off

    if mod == 1:
        if p + 1 > limit:
            return -1, None
        p += 1
    elif mod == 2:
        if p + 4 > limit:
            return -1, None
        disp32_off = p
        p += 4

    return p, disp32_off


def decode_insn32(
    buf: bytes | bytearray, start: int, limit: int
) -> tuple[int, list[tuple[int, str]]]:
    """
    Decodes one x86-32 instruction at `buf[start:limit]`.
    Returns `(insn_len, fields)` where each item in `fields` is `(rel_offset_in_buf, kind)`
    with `kind` in `('rel32', 'rel8', 'va_cand')`.
    Returns `(0, [])` if instruction extends past `limit` or is unrecognized.
    """
    p = start
    has_66 = False
    has_67 = False
    while p < limit and buf[p] in PREFIX_BYTES:
        if buf[p] == 0x66:
            has_66 = True
        elif buf[p] == 0x67:
            has_67 = True
        p += 1
        if p - start > 4:
            break
    if p >= limit or has_67:
        return 0, []

    op = buf[p]
    p += 1
    immv_sz = 2 if has_66 else 4
    fields: list[tuple[int, str]] = []

    if op in NO_MODRM_0:
        return p - start, fields
    if op in NO_MODRM_1:
        if p + 1 > limit:
            return 0, []
        if 0x70 <= op <= 0x7F or op in (0xEB, 0xE0, 0xE1, 0xE2, 0xE3):
            fields.append((p, "rel8"))
        return (p + 1) - start, fields
    if op in NO_MODRM_2:
        return ((p + 2) - start, fields) if p + 2 <= limit else (0, [])
    if op == 0xC8:  # enter imm16, imm8
        return ((p + 3) - start, fields) if p + 3 <= limit else (0, [])
    if op in (0xE8, 0xE9):  # call / jmp rel32
        if p + 4 > limit:
            return 0, []
        fields.append((p, "rel32"))
        return (p + 4) - start, fields
    if op in (0xA0, 0xA1, 0xA2, 0xA3):  # mov al/eax, [moffs32]
        if p + 4 > limit:
            return 0, []
        fields.append((p, "va_cand"))
        return (p + 4) - start, fields
    if op in NO_MODRM_IMMV:
        if p + immv_sz > limit:
            return 0, []
        if immv_sz == 4:
            fields.append((p, "va_cand"))
        return (p + immv_sz) - start, fields

    if op in MODRM_0 or op in MODRM_IMM8 or op in MODRM_IMMV or op in (0xF6, 0xF7):
        modrm_byte = buf[p] if p < limit else 0
        reg_op = (modrm_byte >> 3) & 7
        end_p, disp32_off = decode_modrm32(buf, p, limit)
        if end_p < 0:
            return 0, []
        if disp32_off is not None:
            fields.append((disp32_off, "va_cand"))
        if op in MODRM_IMM8 or (op == 0xF6 and reg_op in (0, 1)):
            if end_p + 1 > limit:
                return 0, []
            end_p += 1
        elif op in MODRM_IMMV or (op == 0xF7 and reg_op in (0, 1)):
            if end_p + immv_sz > limit:
                return 0, []
            if immv_sz == 4:
                fields.append((end_p, "va_cand"))
            end_p += immv_sz
        return end_p - start, fields

    if op == 0x0F:
        if p >= limit:
            return 0, []
        op2 = buf[p]
        p += 1
        if op2 in OP0F_NO_MODRM_0:
            return p - start, fields
        if 0x80 <= op2 <= 0x8F:  # Jcc rel32
            if p + 4 > limit:
                return 0, []
            fields.append((p, "rel32"))
            return (p + 4) - start, fields
        if op2 == 0x38:  # 0F 38 xx + ModR/M
            if p >= limit:
                return 0, []
            end_p, disp32_off = decode_modrm32(buf, p + 1, limit)
            if end_p < 0:
                return 0, []
            if disp32_off is not None:
                fields.append((disp32_off, "va_cand"))
            return end_p - start, fields
        if op2 == 0x3A:  # 0F 3A xx + ModR/M + imm8
            if p >= limit:
                return 0, []
            end_p, disp32_off = decode_modrm32(buf, p + 1, limit)
            if end_p < 0 or end_p + 1 > limit:
                return 0, []
            if disp32_off is not None:
                fields.append((disp32_off, "va_cand"))
            return (end_p + 1) - start, fields

        # Almost all remaining 0F xx instructions (SSE/MMX/CMOV/SETcc/MOVZX/IMUL/BT*) take ModR/M!
        end_p, disp32_off = decode_modrm32(buf, p, limit)
        if end_p < 0:
            return 0, []
        if disp32_off is not None:
            fields.append((disp32_off, "va_cand"))
        if op2 in OP0F_IMM8:
            if end_p + 1 > limit:
                return 0, []
            end_p += 1
        return end_p - start, fields

    return 0, []


class PeImage:
    def __init__(self, path: Path) -> None:
        self.data = path.read_bytes()
        e_lfanew = struct.unpack_from("<I", self.data, 0x3C)[0]
        num_sec = struct.unpack_from("<H", self.data, e_lfanew + 6)[0]
        opt_size = struct.unpack_from("<H", self.data, e_lfanew + 20)[0]
        opt_off = e_lfanew + 24
        self.image_base = struct.unpack_from("<I", self.data, opt_off + 28)[0]
        self.size_of_image = struct.unpack_from("<I", self.data, opt_off + 56)[0]
        self.entry_rva = struct.unpack_from("<I", self.data, opt_off + 16)[0]

        sec_off = opt_off + opt_size
        self.sections: dict[str, tuple[int, int, int, int]] = {}
        for i in range(num_sec):
            name, vsize, vaddr, rawsize, rawptr = struct.unpack_from(
                "<8sIIII", self.data, sec_off + i * 40
            )
            sname = name.rstrip(b"\x00").decode("ascii", "replace")
            self.sections[sname] = (vaddr, vsize, rawptr, rawsize)

        self.text_va, self.text_vs, self.text_rp, self.text_rs = self.sections[".text"]
        self.rdata_va, self.rdata_vs, self.rdata_rp, self.rdata_rs = self.sections[".rdata"]
        self.data_va, self.data_vs, self.data_rp, self.data_rs = self.sections[".data"]

        self.iat_va_to_name = self._parse_iat()
        self.ic_name_to_rva = self._parse_mono_ic_table()

    def section_of_rva(self, rva: int) -> str:
        for sname, (va, vs, _, _) in self.sections.items():
            if va <= rva < va + vs:
                return sname
        return ""

    def _parse_iat(self) -> dict[int, str]:
        e_lfanew = struct.unpack_from("<I", self.data, 0x3C)[0]
        imp_rva, _ = struct.unpack_from("<II", self.data, e_lfanew + 24 + 96 + 1 * 8)
        iat_map: dict[int, str] = {}
        off = imp_rva
        while True:
            oft, _, _, name_rva, ft = struct.unpack_from("<IIIII", self.data, off)
            if oft == 0 and name_rva == 0 and ft == 0:
                break
            off += 20
            dll_end = self.data.index(0, name_rva)
            dll_name = self.data[name_rva:dll_end].decode("ascii", "replace").lower()
            thunk_rva = oft if oft != 0 else ft
            iat_rva = ft
            while True:
                val = struct.unpack_from("<I", self.data, thunk_rva)[0]
                if val == 0:
                    break
                if val & 0x80000000:
                    sym = f"{dll_name}!#{val & 0xFFFF}"
                else:
                    end = self.data.index(0, val + 2)
                    sym = f"{dll_name}!{self.data[val + 2 : end].decode('ascii', 'replace')}"
                iat_map[self.image_base + iat_rva] = sym
                thunk_rva += 4
                iat_rva += 4
        return iat_map

    def _parse_mono_ic_table(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for off in range(self.data_rp, self.data_rp + self.data_rs - 8, 4):
            fn_va, str_va = struct.unpack_from("<II", self.data, off)
            fn_rva = fn_va - self.image_base
            str_rva = str_va - self.image_base
            if not (self.text_va <= fn_rva < self.text_va + self.text_vs):
                continue
            if not (self.rdata_va <= str_rva < self.rdata_va + min(self.rdata_vs, self.rdata_rs)):
                continue
            end = self.data.find(0, str_rva, str_rva + 256)
            if end == -1 or end - str_rva < 5:
                continue
            chunk = self.data[str_rva:end]
            if b"::" in chunk and all(33 <= b < 127 for b in chunk):
                s = chunk.decode("ascii")
                if "." in s.split("::", 1)[0] and " " not in s:
                    out[s] = fn_rva
        return out

    def rtti_class_name_for_vtable(self, vtable_rva: int) -> str:
        if not (self.rdata_va + 4 <= vtable_rva < self.rdata_va + self.rdata_rs):
            return ""
        col_va = struct.unpack_from("<I", self.data, vtable_rva - 4)[0]
        col_rva = col_va - self.image_base
        if not (self.rdata_va <= col_rva <= self.rdata_va + self.rdata_rs - 20):
            return ""
        sig, _, _, td_va = struct.unpack_from("<IIII", self.data, col_rva)
        if sig != 0:
            return ""
        td_rva = td_va - self.image_base
        if not (self.data_va <= td_rva < self.data_va + self.data_rs - 16):
            return ""
        name_off = td_rva + 8
        end = self.data.find(0, name_off, name_off + 256)
        if end == -1:
            return ""
        raw_name = self.data[name_off:end]
        if raw_name.startswith(b".?A"):
            return raw_name.decode("ascii", "replace")
        return ""

    def read_iat_tag(self, va: int) -> bytes | None:
        if va in self.iat_va_to_name:
            return b"IAT:" + self.iat_va_to_name[va].encode("ascii")
        return None


def analyze_decoded_window(
    pe: PeImage, rva: int, length: int, mask_rel8: bool = False
) -> tuple[bytes, bytes, tuple[tuple[int, bytes], ...], list[tuple[int, str, int]], int]:
    """
    Instruction-accurate x86-32 window normalization over `pe.data[rva : rva + length]`.
    Stops cleanly at the last complete instruction <= `length` (or `0xCC` padding after `ret`).
    Returns `(masked_bytes, fixed_mask, iat_tags, relocs, decoded_len)`.
    """
    raw = bytearray(pe.data[rva : rva + length])
    fixed = bytearray(b"\x01" * length)
    tags: list[tuple[int, bytes]] = []
    relocs: list[tuple[int, str, int]] = []

    img_lo = pe.image_base + 0x1000
    img_hi = pe.image_base + pe.size_of_image

    pos = 0
    while pos < length:
        if raw[pos] == 0xCC and pos > 0:
            # Reached int3 inter-function alignment padding
            break
        ilen, fields = decode_insn32(raw, pos, length)
        if ilen <= 0:
            break
        insn_end = pos + ilen
        for f_off, f_kind in fields:
            if f_kind == "rel32":
                rel = struct.unpack_from("<i", raw, f_off)[0]
                target_rva = rva + insn_end + rel
                if pe.text_va <= target_rva < pe.text_va + pe.text_vs:
                    if not (rva <= target_rva < rva + length) or mask_rel8:
                        raw[f_off : f_off + 4] = b"\x00\x00\x00\x00"
                        fixed[f_off : f_off + 4] = b"\x00\x00\x00\x00"
                        relocs.append((f_off, "rel32", target_rva))
            elif f_kind == "rel8" and mask_rel8:
                raw[f_off] = 0
                fixed[f_off] = 0
            elif f_kind == "va_cand":
                va = struct.unpack_from("<I", raw, f_off)[0]
                if img_lo <= va < img_hi:
                    tag = pe.read_iat_tag(va)
                    if tag is not None:
                        tags.append((f_off, tag))
                    relocs.append((f_off, "va32", va - pe.image_base))
                    raw[f_off : f_off + 4] = b"\x00\x00\x00\x00"
                    fixed[f_off : f_off + 4] = b"\x00\x00\x00\x00"
        pos = insn_end

    return bytes(raw[:pos]), bytes(fixed[:pos]), tuple(tags), relocs, pos


def choose_anchor(raw_slice: bytes, fixed: bytes) -> tuple[int, bytes]:
    runs: list[tuple[int, bytes]] = []
    cur_off = 0
    cur_len = 0
    for idx, f in enumerate(fixed):
        if f:
            if cur_len == 0:
                cur_off = idx
            cur_len += 1
        else:
            if cur_len >= 4:
                runs.append((cur_off, raw_slice[cur_off : cur_off + cur_len]))
            cur_len = 0
    if cur_len >= 4:
        runs.append((cur_off, raw_slice[cur_off : cur_off + cur_len]))
    if not runs:
        return 0, b""

    def score(item: tuple[int, bytes]) -> tuple[int, int]:
        _, b = item
        is_non_seh = 0 if SEH_BOILERPLATE in b and len(b) <= 22 else 1
        return (is_non_seh, len(b))

    return max(runs, key=score)


def find_code_candidates(
    steam: PeImage,
    retail: PeImage,
    srva: int,
    win_len: int,
    rva_map_s2r: dict[int, int],
    mask_rel8: bool = False,
) -> list[int]:
    if srva < steam.text_va or srva + win_len > steam.text_va + steam.text_vs:
        return []
    s_masked, s_fixed, s_tags, s_relocs, dec_len = analyze_decoded_window(
        steam, srva, win_len, mask_rel8=mask_rel8
    )
    if dec_len < 5:
        return []
    anchor_off, anchor_bytes = choose_anchor(steam.data[srva : srva + dec_len], s_fixed)
    if anchor_bytes and len(anchor_bytes) >= 4:
        lo = retail.text_va
        hi = retail.text_va + retail.text_vs - dec_len
        search_lo = lo + anchor_off
        search_hi = hi + anchor_off + len(anchor_bytes)

        cands: list[int] = []
        pos = search_lo
        while True:
            hit = retail.data.find(anchor_bytes, pos, search_hi)
            if hit == -1:
                break
            pos = hit + 1
            rrva = hit - anchor_off
            r_masked, _, r_tags, _, r_dec = analyze_decoded_window(
                retail, rrva, dec_len, mask_rel8=mask_rel8
            )
            if r_dec == dec_len and r_masked == s_masked and r_tags == s_tags:
                cands.append(rrva)
                if len(cands) > 1024:
                    return []
    else:
        # Tiny thunk/accessor (<4 fixed bytes, e.g. `mov eax, [global]; ret`):
        # search via an already-mapped VA32 global target if present!
        cands = []
        for off, kind, target_srva in s_relocs:
            if kind == "va32" and target_srva in rva_map_s2r:
                va_needle = struct.pack("<I", retail.image_base + rva_map_s2r[target_srva])
                pos = retail.text_va + off
                hi = retail.text_va + retail.text_vs - dec_len + off + 4
                while True:
                    hit = retail.data.find(va_needle, pos, hi)
                    if hit == -1:
                        break
                    pos = hit + 1
                    rrva = hit - off
                    r_masked, _, r_tags, _, r_dec = analyze_decoded_window(
                        retail, rrva, dec_len, mask_rel8=mask_rel8
                    )
                    if r_dec == dec_len and r_masked == s_masked and r_tags == s_tags:
                        cands.append(rrva)
                break

    if len(cands) <= 1:
        return cands

    # Disambiguate multiple opcode-identical candidates using ALL already-proven callees & globals
    # (and resolve unmapped rel32 callees on demand when needed, e.g. placement-new ctor wrappers!)
    known_checks: list[tuple[int, str, int]] = []
    for off, kind, target_srva in s_relocs:
        if target_srva in rva_map_s2r:
            known_checks.append((off, kind, rva_map_s2r[target_srva]))
        elif kind == "rel32" and len(cands) <= 32 and not mask_rel8:
            sub_cands = find_code_candidates(steam, retail, target_srva, 64, rva_map_s2r, mask_rel8=True)
            if len(sub_cands) == 1:
                rva_map_s2r[target_srva] = sub_cands[0]
                known_checks.append((off, kind, sub_cands[0]))

    if not known_checks:
        return cands

    filtered = []
    for rrva in cands:
        _, _, _, r_relocs, _ = analyze_decoded_window(
            retail, rrva, dec_len, mask_rel8=mask_rel8
        )
        r_dict = {(off, kind): target_rrva for (off, kind, target_rrva) in r_relocs}
        if all(r_dict.get((off, kind)) == exp_rrva for (off, kind, exp_rrva) in known_checks):
            filtered.append(rrva)
    return filtered


def match_vtable_in_rdata(
    steam: PeImage,
    retail: PeImage,
    srva: int,
    rva_s2r: dict[int, int],
) -> int | None:
    s_rtti = steam.rtti_class_name_for_vtable(srva)
    s_slots: list[int] = []
    for k in range(48):
        if srva + k * 4 + 4 > steam.rdata_va + steam.rdata_rs:
            break
        va = struct.unpack_from("<I", steam.data, srva + k * 4)[0]
        rva = va - steam.image_base
        if steam.text_va <= rva < steam.text_va + steam.text_vs:
            s_slots.append(rva)
        else:
            break
    if not s_slots:
        return None

    # Resolve any virtual slot functions that aren't in rva_s2r yet via unique code window
    known_pairs: list[tuple[int, int]] = []
    for idx, s_fn in enumerate(s_slots):
        if s_fn in rva_s2r:
            known_pairs.append((idx, rva_s2r[s_fn]))
        elif idx < 16:
            for w in (48, 24, 12):
                cands = find_code_candidates(steam, retail, s_fn, w, rva_s2r)
                if len(cands) == 1:
                    known_pairs.append((idx, cands[0]))
                    break

    if len(known_pairs) < 2 and not (len(known_pairs) == 1 and s_rtti):
        return None

    # Search Retail .rdata using the rarest slot (prefer a later slot over IUnknown slot 0!)
    anchor_idx, anchor_rrva = known_pairs[-1]
    needle = struct.pack("<I", retail.image_base + anchor_rrva)
    pos = retail.rdata_va + anchor_idx * 4
    hi = retail.rdata_va + retail.rdata_rs
    cands_vt: list[int] = []
    while True:
        hit = retail.data.find(needle, pos, hi)
        if hit == -1:
            break
        pos = hit + 4
        cand_vt = hit - anchor_idx * 4
        if (cand_vt - retail.rdata_va) % 4 != 0:
            continue
        if cand_vt + len(s_slots) * 4 > hi:
            continue
        if s_rtti and retail.rtti_class_name_for_vtable(cand_vt) != s_rtti:
            continue
        if all(
            struct.unpack_from("<I", retail.data, cand_vt + idx * 4)[0]
            == retail.image_base + exp_r
            for idx, exp_r in known_pairs
        ):
            cands_vt.append(cand_vt)
    return cands_vt[0] if len(cands_vt) == 1 else None


def propagate_all_rdata_vtables(
    steam: PeImage,
    retail: PeImage,
    rva_s2r: dict[int, int],
    needed_fn_srvas: set[int],
) -> dict[int, int]:
    discovered: dict[int, int] = {}
    for fn_srva in list(needed_fn_srvas):
        needle = struct.pack("<I", steam.image_base + fn_srva)
        pos = steam.rdata_va
        hi = steam.rdata_va + steam.rdata_rs
        votes: set[int] = set()
        while True:
            hit = steam.data.find(needle, pos, hi)
            if hit == -1:
                break
            pos = hit + 4
            if (hit - steam.rdata_va) % 4 != 0:
                continue
            vt_start = hit
            steps = 0
            while vt_start - 4 >= steam.rdata_va and steps < 128:
                prev_va = struct.unpack_from("<I", steam.data, vt_start - 4)[0]
                prev_rva = prev_va - steam.image_base
                if steam.text_va <= prev_rva < steam.text_va + steam.text_vs:
                    vt_start -= 4
                    steps += 1
                else:
                    break
            slot_idx = (hit - vt_start) // 4
            r_vt = match_vtable_in_rdata(steam, retail, vt_start, rva_s2r)
            if r_vt is not None:
                cand_fn_va = struct.unpack_from("<I", retail.data, r_vt + slot_idx * 4)[0]
                cand_fn_rva = cand_fn_va - retail.image_base
                if retail.text_va <= cand_fn_rva < retail.text_va + retail.text_vs:
                    sm, _, _, _, sdec = analyze_decoded_window(steam, fn_srva, 16)
                    rm, _, _, _, rdec = analyze_decoded_window(retail, cand_fn_rva, max(sdec, 6))
                    if sdec >= 4 and sm[: min(8, sdec)] == rm[: min(8, rdec)]:
                        votes.add(cand_fn_rva)
        if len(votes) == 1:
            discovered[fn_srva] = next(iter(votes))
    return discovered


def match_retail_from_steam(
    steam: PeImage,
    retail: PeImage,
    entries: list[dict],
) -> tuple[dict[int, tuple[int, str]], dict[int, int]]:
    existing_retail = {
        e["id"]: int(e["rvas"]["retail_167"], 16)
        for e in entries
        if e["rvas"].get("retail_167")
    }

    matched: dict[int, tuple[int, str]] = {}
    rva_s2r: dict[int, int] = {}

    def record(eid: int, srva: int, rrva: int, how: str) -> None:
        matched[eid] = (rrva, how)
        rva_s2r[srva] = rrva

    # Pass 1: PE EntryPoint + Mono Script Binding Table
    record(1, int(entries[0]["rvas"]["steam_167"], 16), retail.entry_rva, "pe_entry_point")
    steam_rva_to_ic: dict[int, list[str]] = collections.defaultdict(list)
    for k, v in steam.ic_name_to_rva.items():
        steam_rva_to_ic[v].append(k)

    for e in entries:
        eid = e["id"]
        if eid in matched:
            continue
        srva = int(e["rvas"]["steam_167"], 16)
        c = e.get("comment") or ""
        if "[verified: script binding table] " in c:
            ic_name = c.split("[verified: script binding table] ", 1)[1].splitlines()[0].strip()
            names = [ic_name] if ic_name in steam.ic_name_to_rva else steam_rva_to_ic.get(srva, [])
            r_targets = {retail.ic_name_to_rva[n] for n in names if n in retail.ic_name_to_rva}
            if len(r_targets) == 1:
                record(eid, srva, next(iter(r_targets)), "mono_ic_table")

    # Iterative fixed-point loop
    for outer in range(4):
        before_outer = len(matched)

        # A. Instruction-decoded code & patch-site windows
        for win_len in (128, 96, 64, 48, 32, 20, 12):
            for e in entries:
                eid = e["id"]
                if eid in matched or e["kind"] not in ("function", "patch_site"):
                    continue
                srva = int(e["rvas"]["steam_167"], 16)
                if e["kind"] == "patch_site":
                    # Start ON the exact patch-site instruction, or relative to enclosing matched function!
                    matched_site = False
                    for site_len in (win_len, 36, 24):
                        cands = find_code_candidates(steam, retail, srva, site_len, rva_s2r)
                        if len(cands) == 1:
                            record(eid, srva, cands[0], f"site_w{site_len}_r{outer}")
                            matched_site = True
                            break
                    if not matched_site and outer >= 1:
                        preceding = [fn_s for fn_s in rva_s2r if fn_s <= srva < fn_s + 0x1000]
                        if preceding:
                            fn_s = max(preceding)
                            fn_r = rva_s2r[fn_s]
                            delta_in_fn = srva - fn_s
                            sm, _, stags, _, sdec = analyze_decoded_window(steam, fn_s, delta_in_fn + 8)
                            rm, _, rtags, _, rdec = analyze_decoded_window(retail, fn_r, delta_in_fn + 8)
                            if sdec == rdec and sdec >= delta_in_fn + 5 and sm == rm and stags == rtags:
                                record(eid, srva, fn_r + delta_in_fn, f"site_via_enclosing_fn_r{outer}")
                else:
                    cands = find_code_candidates(steam, retail, srva, win_len, rva_s2r)
                    if len(cands) == 1:
                        record(eid, srva, cands[0], f"code_w{win_len}_r{outer}")

        # B. Propagate callees & globals from already-matched functions
        target_by_srva: dict[int, list[dict]] = collections.defaultdict(list)
        for e in entries:
            if e["id"] not in matched:
                target_by_srva[int(e["rvas"]["steam_167"], 16)].append(e)

        if target_by_srva:
            votes: dict[int, set[int]] = collections.defaultdict(set)
            for s_fn, r_fn in list(rva_s2r.items()):
                if not (steam.text_va <= s_fn < steam.text_va + steam.text_vs - 24):
                    continue
                for check_len in (512, 384, 256, 128, 64, 32):
                    if (
                        s_fn + check_len > steam.text_va + steam.text_vs
                        or r_fn + check_len > retail.text_va + retail.text_vs
                    ):
                        continue
                    sm, _, stags, srel, sdec = analyze_decoded_window(steam, s_fn, check_len)
                    rm, _, rtags, rrel, rdec = analyze_decoded_window(retail, r_fn, check_len)
                    if sdec == rdec and sdec >= 16 and sm == rm and stags == rtags and len(srel) == len(rrel):
                        for (so, sk, starg), (ro, rk, rtarg) in zip(srel, rrel):
                            if so == ro and sk == rk and starg in target_by_srva:
                                if steam.section_of_rva(starg) == retail.section_of_rva(rtarg):
                                    votes[starg].add(rtarg)
                        break
            for srva, elist in list(target_by_srva.items()):
                if len(votes.get(srva, ())) == 1:
                    rrva = next(iter(votes[srva]))
                    for e in elist:
                        record(e["id"], srva, rrva, f"callee_or_global_xref_r{outer}")

        # C. Named VTables (plus .rdata function-pointer tables!) + VTable virtual-slot propagation
        for e in entries:
            if e["id"] in matched:
                continue
            srva = int(e["rvas"]["steam_167"], 16)
            if e["kind"] == "vtable" or (
                e["kind"] == "data" and steam.rdata_va <= srva < steam.rdata_va + steam.rdata_rs - 16
            ):
                r_vt = match_vtable_in_rdata(steam, retail, srva, rva_s2r)
                if r_vt is not None:
                    record(e["id"], srva, r_vt, f"vtable_or_fptable_r{outer}")

        need_fns = {
            int(e["rvas"]["steam_167"], 16)
            for e in entries
            if e["id"] not in matched and e["kind"] == "function"
        }
        if need_fns:
            vt_fn_map = propagate_all_rdata_vtables(steam, retail, rva_s2r, need_fns)
            for e in entries:
                if e["id"] not in matched and e["kind"] == "function":
                    srva = int(e["rvas"]["steam_167"], 16)
                    if srva in vt_fn_map:
                        record(e["id"], srva, vt_fn_map[srva], f"vtable_slot_r{outer}")

        # D. Incoming E8 call-site XRefs + VA32 XRefs across all .text!
        rem_entries = [e for e in entries if e["id"] not in matched]
        for e in rem_entries:
            srva = int(e["rvas"]["steam_167"], 16)
            votes_d: set[int] = set()

            # 1) Direct 4-byte VA32 references in Steam .text
            va_bytes = struct.pack("<I", steam.image_base + srva)
            pos = steam.text_va
            hi = steam.text_va + steam.text_vs
            while len(votes_d) <= 1:
                hit = steam.data.find(va_bytes, pos, hi)
                if hit == -1:
                    break
                pos = hit + 4
                # Try instruction-aligned start offsets before `hit`
                matched_here = False
                for back in (1, 2, 3):
                    insn_start = hit - back
                    ilen, fields = decode_insn32(steam.data, insn_start, insn_start + 15)
                    if ilen > 0 and any(fo == hit and fk == "va_cand" for fo, fk in fields):
                        cands = find_code_candidates(steam, retail, insn_start, 48, rva_s2r)
                        if len(cands) == 1:
                            got_va = struct.unpack_from("<I", retail.data, cands[0] + back)[0]
                            got_rva = got_va - retail.image_base
                            if steam.section_of_rva(srva) == retail.section_of_rva(got_rva):
                                votes_d.add(got_rva)
                                matched_here = True
                        break
                # Fallback: exact literal bytes [hit-4 : hit] and [hit+4 : hit+12] surrounding the VA32
                if not matched_here and hit >= steam.text_va + 4 and hit + 12 <= hi:
                    pre = steam.data[hit - 4 : hit]
                    post = steam.data[hit + 4 : hit + 12]
                    r_hits = []
                    rpos = retail.text_va
                    rhi = retail.text_va + retail.text_vs - 16
                    while len(r_hits) <= 2:
                        rh = retail.data.find(pre, rpos, rhi)
                        if rh == -1:
                            break
                        rpos = rh + 1
                        if retail.data[rh + 8 : rh + 16] == post:
                            r_hits.append(rh + 4)
                    if len(r_hits) == 1:
                        got_va = struct.unpack_from("<I", retail.data, r_hits[0])[0]
                        got_rva = got_va - retail.image_base
                        if steam.section_of_rva(srva) == retail.section_of_rva(got_rva):
                            votes_d.add(got_rva)

            # 2) Direct E8 call rel32 callers in Steam .text (for functions!)
            if not votes_d and e["kind"] == "function":
                pos = steam.text_va
                while len(votes_d) <= 1:
                    hit = steam.data.find(b"\xE8", pos, hi - 5)
                    if hit == -1:
                        break
                    pos = hit + 1
                    rel = struct.unpack_from("<i", steam.data, hit + 1)[0]
                    if hit + 5 + rel != srva:
                        continue
                    cands = find_code_candidates(steam, retail, hit, 48, rva_s2r)
                    if len(cands) == 1 and retail.data[cands[0]] == 0xE8:
                        r_rel = struct.unpack_from("<i", retail.data, cands[0] + 1)[0]
                        got_rva = cands[0] + 5 + r_rel
                        if retail.text_va <= got_rva < retail.text_va + retail.text_vs:
                            # Also check first 8 masked bytes of callee agree!
                            sm, _, _, _, sdec = analyze_decoded_window(steam, srva, 16)
                            rm, _, _, _, rdec = analyze_decoded_window(retail, got_rva, 16)
                            if sdec >= 4 and sm[: min(8, sdec)] == rm[: min(8, rdec)]:
                                votes_d.add(got_rva)

            if len(votes_d) == 1:
                record(e["id"], srva, next(iter(votes_d)), f"incoming_xref_r{outer}")

        # E. Fallback rel8-normalized 64-byte match (handles 1-byte NOP padding shifts inside loops)
        if outer >= 1:
            for e in entries:
                eid = e["id"]
                if eid in matched or e["kind"] != "function":
                    continue
                srva = int(e["rvas"]["steam_167"], 16)
                cands = find_code_candidates(
                    steam, retail, srva, 64, rva_s2r, mask_rel8=True
                )
                if len(cands) == 1:
                    record(eid, srva, cands[0], f"code_rel8norm_w64_r{outer}")

        if len(matched) == before_outer:
            break

    # Pass 6: Array-indexed global data symbols (`[verified: 0xBASE + N * STRIDE]`)
    array_pat = re.compile(r"\[verified:\s*(0x[0-9A-Fa-f]+)\s*\+\s*(\d+)\s*\*\s*(0x[0-9A-Fa-f]+|\d+)\]")
    for e in entries:
        eid = e["id"]
        if eid in matched or e["kind"] != "data":
            continue
        m = array_pat.search(e.get("comment") or "")
        if not m:
            continue
        base_va = int(m.group(1), 16)
        idx_n = int(m.group(2), 10)
        stride = int(m.group(3), 16) if m.group(3).lower().startswith("0x") else int(m.group(3), 10)
        srva = int(e["rvas"]["steam_167"], 16)
        if (base_va - steam.image_base) + idx_n * stride != srva:
            continue
        # Uniquely resolve `base_va` via instruction-aligned VA32 xrefs in Steam .text!
        va_bytes = struct.pack("<I", base_va)
        pos = steam.text_va
        hi = steam.text_va + steam.text_vs
        base_votes: set[int] = set()
        while len(base_votes) <= 1:
            hit = steam.data.find(va_bytes, pos, hi)
            if hit == -1:
                break
            pos = hit + 4
            for back in (1, 2, 3):
                insn_start = hit - back
                ilen, fields = decode_insn32(steam.data, insn_start, insn_start + 15)
                if ilen > 0 and any(fo == hit and fk == "va_cand" for fo, fk in fields):
                    cands = find_code_candidates(steam, retail, insn_start, 48, rva_s2r)
                    if len(cands) == 1:
                        r_base_va = struct.unpack_from("<I", retail.data, cands[0] + back)[0]
                        r_base_rva = r_base_va - retail.image_base
                        if steam.section_of_rva(base_va - steam.image_base) == retail.section_of_rva(r_base_rva):
                            base_votes.add(r_base_rva + idx_n * stride)
                    break
        if len(base_votes) == 1:
            record(eid, srva, next(iter(base_votes)), "verified_array_base_plus_stride")

    # Pass 7: Translation-unit neighbor & exact-delta sandwich verification
    sorted_matched_s = sorted(rva_s2r.keys())
    for e in entries:
        eid = e["id"]
        if eid in matched:
            continue
        srva = int(e["rvas"]["steam_167"], 16)
        sec_name = steam.section_of_rva(srva)

        # Find immediate matched neighbors in the same section
        prev_s = max((s for s in sorted_matched_s if s < srva and steam.section_of_rva(s) == sec_name), default=None)
        next_s = min((s for s in sorted_matched_s if s > srva and steam.section_of_rva(s) == sec_name), default=None)

        if e["kind"] == "function":
            # 7a. Adjacent sibling function in same .obj (spanning across 0xCC alignment padding)
            sm1, sf1, st1, _, sdec1 = analyze_decoded_window(steam, srva, 48)
            next_fn_off = sdec1
            while srva + next_fn_off < steam.text_va + steam.text_vs and steam.data[srva + next_fn_off] == 0xCC:
                next_fn_off += 1
            sm2, sf2, st2, _, sdec2 = analyze_decoded_window(steam, srva + next_fn_off, 32)
            if sdec1 >= 5 and sdec2 >= 6:
                a_off, a_bytes = choose_anchor(steam.data[srva + next_fn_off : srva + next_fn_off + sdec2], sf2)
                if len(a_bytes) >= 5:
                    pos = retail.text_va + next_fn_off + a_off
                    hi = retail.text_va + retail.text_vs - sdec2
                    tu_cands = []
                    while len(tu_cands) <= 2:
                        h = retail.data.find(a_bytes, pos, hi)
                        if h == -1:
                            break
                        pos = h + 1
                        cand_r = h - a_off - next_fn_off
                        rm1, _, rt1, _, rdec1 = analyze_decoded_window(retail, cand_r, 48)
                        rm2, _, rt2, _, rdec2 = analyze_decoded_window(retail, cand_r + next_fn_off, 32)
                        if (
                            rdec1 == sdec1
                            and rdec2 == sdec2
                            and rm1 == sm1
                            and rm2 == sm2
                            and rt1 == st1
                            and rt2 == st2
                            and all(b == 0xCC for b in retail.data[cand_r + rdec1 : cand_r + next_fn_off])
                        ):
                            tu_cands.append(cand_r)
                    if len(tu_cands) == 1:
                        record(eid, srva, tu_cands[0], "translation_unit_pair")
                        continue

            # 7b. Exact neighbor delta with decoded body + data-section shift agreement
            neighbor_cands = set()
            for ns in (prev_s, next_s):
                if ns is not None and abs(srva - ns) <= 0x200:
                    cand_r = rva_s2r[ns] + (srva - ns)
                    if retail.text_va <= cand_r < retail.text_va + retail.text_vs - 32:
                        sm, _, stags, srel, sdec = analyze_decoded_window(steam, srva, 48)
                        rm, _, rtags, rrel, rdec = analyze_decoded_window(retail, cand_r, 48)
                        if sdec == rdec and sdec >= 5 and sm == rm and stags == rtags and len(srel) == len(rrel):
                            # Check all VA32 data operands shift by exact .data base delta (+0x1000)
                            data_delta = retail.data_va - steam.data_va
                            if all(
                                sk == rk == "va32"
                                and steam.section_of_rva(st_rva) == ".data"
                                and rt_rva - st_rva == data_delta
                                for (_, sk, st_rva), (_, rk, rt_rva) in zip(srel, rrel)
                            ):
                                neighbor_cands.add(cand_r)
            if len(neighbor_cands) == 1:
                record(eid, srva, next(iter(neighbor_cands)), "neighbor_delta_and_data_reloc")

        elif e["kind"] == "vtable" and prev_s is not None and next_s is not None:
            prev_delta = rva_s2r[prev_s] - prev_s
            next_delta = rva_s2r[next_s] - next_s
            if prev_delta == next_delta and (next_s - prev_s) <= 0x1000:
                cand_vt = srva + prev_delta
                # Verify first 4 virtual thunk/method slots have identical decoded instructions
                slots_ok = True
                for k in range(4):
                    sva = struct.unpack_from("<I", steam.data, srva + k * 4)[0] - steam.image_base
                    rva = struct.unpack_from("<I", retail.data, cand_vt + k * 4)[0] - retail.image_base
                    if not (
                        steam.text_va <= sva < steam.text_va + steam.text_vs
                        and retail.text_va <= rva < retail.text_va + retail.text_vs
                    ):
                        slots_ok = False
                        break
                    sm, _, _, _, sdec = analyze_decoded_window(steam, sva, 16)
                    rm, _, _, _, rdec = analyze_decoded_window(retail, rva, 16)
                    if sdec != rdec or sdec < 5 or sm != rm:
                        slots_ok = False
                        break
                if slots_ok:
                    record(eid, srva, cand_vt, "vtable_sandwich_and_slot_bodies")

    return matched, existing_retail


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(
        description="Verify and populate DVD/Retail 1.67 RVAs from Steam 1.67 TS3W.exe."
    )
    parser.add_argument("--steam-exe", type=Path, required=True, help="Path to Steam 1.67 TS3W.exe")
    parser.add_argument("--retail-exe", type=Path, required=True, help="Path to Retail 1.67 TS3W.exe")
    parser.add_argument(
        "--addresses",
        type=Path,
        default=repo_root / "database" / "addresses.json",
        help="Path to database/addresses.json",
    )
    parser.add_argument(
        "--write",
        action="store_true",
        help="Write newly verified retail_167 RVAs into database/addresses.json",
    )
    args = parser.parse_args()

    steam = PeImage(args.steam_exe)
    retail = PeImage(args.retail_exe)
    db = json.loads(args.addresses.read_text(encoding="utf-8"))
    entries = db["addresses"]

    matched, existing_retail = match_retail_from_steam(steam, retail, entries)

    # 1. Strict agreement check against ALL pre-existing retail_167 entries!
    mismatches = []
    verified_existing = 0
    for eid, exp_rva in sorted(existing_retail.items()):
        if eid in matched:
            got_rva, how = matched[eid]
            if got_rva != exp_rva:
                mismatches.append((eid, exp_rva, got_rva, how))
            else:
                verified_existing += 1

    print(
        f"[s3al] Pre-existing retail_167 validation: "
        f"{verified_existing}/{len(existing_retail)} exact matches, {len(mismatches)} mismatches."
    )
    if mismatches:
        for eid, exp_rva, got_rva, how in mismatches:
            print(
                f"  MISMATCH #{eid}: existing=0x{exp_rva:08X} vs computed=0x{got_rva:08X} ({how})"
            )
        return 1

    # 2. Check duplicate Retail RVAs (report any /OPT:ICF shared stubs)
    rva_owners: dict[int, list[int]] = collections.defaultdict(list)
    for e in entries:
        eid = e["id"]
        rrva = existing_retail.get(eid) or (matched[eid][0] if eid in matched else 0)
        if rrva:
            rva_owners[rrva].append(eid)
    shared = {r: ids for r, ids in rva_owners.items() if len(ids) > 1}
    if shared:
        print(f"[s3al] Note: {len(shared)} Retail RVA(s) shared by multiple IDs (e.g. COMDAT folding):")
        for r, ids in list(shared.items())[:10]:
            print(f"  0x{r:08X}: IDs {ids}")
            # Refuse any non-IC duplicate RVA to uphold strict 1-to-1 invariant!
            id_map = {e["id"]: e for e in entries}
            if not all("[verified: script binding table]" in (id_map[i].get("comment") or "") for i in ids):
                for i in ids:
                    if i not in existing_retail and i in matched:
                        del matched[i]
                print(f"    -> Dropped ambiguous non-IC duplicate at 0x{r:08X}")

    by_method = collections.Counter(how for _, how in matched.values())
    total_covered = len(set(matched.keys()) | set(existing_retail.keys()))
    unmatched = [e for e in entries if e["id"] not in matched and e["id"] not in existing_retail]

    print(f"[s3al] Verified Retail 1.67 coverage: {total_covered} / {len(entries)} ({total_covered / len(entries) * 100:.2f}%)")
    print("[s3al] Breakdown by verification method:")
    for how, cnt in by_method.most_common():
        print(f"  {how:<36} {cnt:>5}")

    if unmatched:
        print(f"[s3al] Unmatched entries left null ({len(unmatched)}):")
        for e in unmatched[:25]:
            print(f"  #{e['id']:<4} [{e['kind']:<10}] {e['name']} (steam={e['rvas']['steam_167']})")

    if args.write:
        newly_populated = 0
        for e in entries:
            eid = e["id"]
            if not e["rvas"].get("retail_167") and eid in matched:
                rrva, _ = matched[eid]
                e["rvas"]["retail_167"] = f"0x{rrva:08X}"
                newly_populated += 1
        if newly_populated > 0:
            db["db_revision"] = int(db.get("db_revision", 1)) + 1
            args.addresses.write_text(json.dumps(db, indent=2) + "\n", encoding="utf-8")
            print(
                f"[s3al] Wrote +{newly_populated} newly verified retail_167 RVAs to {args.addresses} "
                f"(db_revision={db['db_revision']})"
            )

    return 0


if __name__ == "__main__":
    sys.exit(main())
