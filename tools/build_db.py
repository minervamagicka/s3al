#!/usr/bin/env python3
"""
Compiles database/versions.json and database/addresses.json into:
  1. s3al.bin            - compact binary offset database loaded at runtime by s3al.asi
  2. include/s3al_ids.hpp - auto-generated C++ header of named ID constants for modders

 Can also inspect/verify an existing s3al.bin with `--dump <path>`.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import struct
import sys
from pathlib import Path

MAGIC = 0x4C413353  # "S3AL" little-endian
FORMAT_VERSION = 1

KIND_MAP = {
    "unknown": 0,
    "function": 1,
    "data": 2,
    "global": 2,
    "vtable": 3,
    "patch_site": 4,
}

KIND_NAMES = {0: "unknown", 1: "function", 2: "data", 3: "vtable", 4: "patch_site"}


def fnv1a_32(data: bytes) -> int:
    h = 0x811C9DC5
    for b in data:
        h ^= b
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h


def parse_u32(val: int | str | None, field_name: str) -> int:
    if val is None:
        return 0
    if isinstance(val, int):
        if not (0 <= val <= 0xFFFFFFFF):
            raise ValueError(f"{field_name} out of uint32 range: {val}")
        return val
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return 0
        parsed = int(s, 16) if s.lower().startswith("0x") else int(s, 10)
        if not (0 <= parsed <= 0xFFFFFFFF):
            raise ValueError(f"{field_name} out of uint32 range: {val}")
        return parsed
    raise ValueError(f"Unsupported value for {field_name}: {val!r}")


def sanitize_cpp_identifier(name: str) -> str:
    # Convert namespaces/punctuation like "cSimulator::Update" -> "cSimulator_Update"
    ident = re.sub(r"::+", "_", name.strip())
    ident = re.sub(r"[^A-Za-z0-9_]", "_", ident)
    ident = re.sub(r"_+", "_", ident).strip("_")
    if not ident:
        return ""
    if ident[0].isdigit():
        ident = f"_{ident}"
    return ident


class StringTableBuilder:
    def __init__(self) -> None:
        self._buf = bytearray(b"\x00")  # offset 0 is always empty string
        self._offsets: dict[str, int] = {"": 0}

    def add(self, text: str) -> int:
        if not text:
            return 0
        existing = self._offsets.get(text)
        if existing is not None:
            return existing
        encoded = text.encode("utf-8")
        if b"\x00" in encoded:
            raise ValueError(f"String contains embedded NUL byte: {text!r}")
        offset = len(self._buf)
        self._buf.extend(encoded)
        self._buf.append(0)
        self._offsets[text] = offset
        return offset

    def to_bytes(self) -> bytes:
        return bytes(self._buf)


def load_unnamed_functions_csv(functions_path: Path | None) -> list[dict]:
    if functions_path is None or not functions_path.exists():
        return []
    entries: list[dict] = []
    with functions_path.open("r", encoding="utf-8", newline="") as fp:
        reader = csv.DictReader(fp)
        for row in reader:
            row_id = int(row["id"])
            rvas = {
                k: (v.strip() or None)
                for k, v in row.items()
                if k != "id" and k is not None and v is not None
            }
            entries.append(
                {
                    "id": row_id,
                    "name": "",
                    "cpp_identifier": "",
                    "kind": "function",
                    "signature": "",
                    "comment": "",
                    "rvas": rvas,
                }
            )
    return entries


def build_database(
    versions_path: Path,
    addresses_path: Path,
    out_bin_path: Path,
    out_header_path: Path | None,
    functions_path: Path | None = None,
) -> None:
    versions_doc = json.loads(versions_path.read_text(encoding="utf-8"))
    addresses_doc = json.loads(addresses_path.read_text(encoding="utf-8"))

    if functions_path is None:
        default_csv = addresses_path.parent / "functions.csv"
        if default_csv.exists():
            functions_path = default_csv

    versions = versions_doc.get("versions", [])
    if not versions:
        raise ValueError("versions.json must define at least one game version.")

    db_revision = int(addresses_doc.get("db_revision", 1))
    unnamed_entries = load_unnamed_functions_csv(functions_path)
    raw_entries = list(addresses_doc.get("addresses", [])) + unnamed_entries

    strings = StringTableBuilder()

    # 1. Build VersionRecords
    version_keys: list[str] = []
    image_sizes: list[int] = []
    seen_version_ids: set[int] = set()
    version_records_bytes = bytearray()

    for v in versions:
        key = v["key"].strip()
        if key in version_keys:
            raise ValueError(f"Duplicate version key: {key}")
        vid = int(v["version_id"])
        if vid <= 0 or vid in seen_version_ids:
            raise ValueError(f"Invalid or duplicate version_id: {vid}")
        seen_version_ids.add(vid)
        version_keys.append(key)

        tds = parse_u32(v.get("time_date_stamp", 0), f"{key}.time_date_stamp")
        size_img = parse_u32(v.get("size_of_image", 0), f"{key}.size_of_image")
        image_sizes.append(size_img)
        ep_rva = parse_u32(v.get("entry_point_rva", 0), f"{key}.entry_point_rva")
        img_base = parse_u32(v.get("default_image_base", "0x00400000"), f"{key}.default_image_base")
        key_off = strings.add(key)
        disp_off = strings.add(v.get("display_name", key))

        version_records_bytes.extend(
            struct.pack("<IIIIIIII", vid, tds, size_img, ep_rva, img_base, key_off, disp_off, 0)
        )

    # 2. Validate & sort address entries strictly by permanent ID
    seen_ids: set[int] = set()
    seen_names: set[str] = set()
    normalized_entries: list[dict] = []

    for item in raw_entries:
        entry_id = int(item["id"])
        if entry_id <= 0:
            raise ValueError(f"Address ID must be > 0, got {entry_id}")
        if entry_id in seen_ids:
            raise ValueError(f"Duplicate address ID: {entry_id}")
        seen_ids.add(entry_id)

        name = (item.get("name") or "").strip()
        if name:
            if name in seen_names:
                raise ValueError(f"Duplicate canonical symbol name: {name!r}")
            seen_names.add(name)

        kind_str = (item.get("kind") or "unknown").strip().lower()
        if kind_str not in KIND_MAP:
            raise ValueError(f"Unknown kind {kind_str!r} on ID {entry_id}; expected one of {list(KIND_MAP)}")
        kind_val = KIND_MAP[kind_str]

        rvas_dict = item.get("rvas") or {}
        unknown_keys = set(rvas_dict.keys()) - set(version_keys)
        if unknown_keys:
            raise ValueError(f"ID {entry_id} references unknown version keys: {sorted(unknown_keys)}")

        rva_row = [
            parse_u32(rvas_dict.get(vkey), f"id[{entry_id}].rvas.{vkey}")
            for vkey in version_keys
        ]
        for vkey, rva, size_img in zip(version_keys, rva_row, image_sizes):
            if 0 < rva < 0x1000:
                raise ValueError(
                    f"id[{entry_id}].rvas.{vkey} 0x{rva:08X} lies inside the PE header (< 0x1000)"
                )
            if size_img and rva >= size_img:  # size is 0 until the build is fingerprinted
                raise ValueError(
                    f"id[{entry_id}].rvas.{vkey} 0x{rva:08X} is outside the image "
                    f"(size 0x{size_img:08X}); expected an RVA, not an absolute address"
                )

        normalized_entries.append(
            {
                "id": entry_id,
                "name": name,
                "cpp_identifier": (item.get("cpp_identifier") or sanitize_cpp_identifier(name)),
                "kind": kind_val,
                "kind_str": kind_str,
                "signature": (item.get("signature") or "").strip(),
                "comment": (item.get("comment") or "").strip(),
                "rvas": rva_row,
            }
        )

    normalized_entries.sort(key=lambda e: e["id"])

    # 3. Pack EntryRecords, RVA matrix, and NameIndexRecords
    entry_records_bytes = bytearray()
    rva_table_bytes = bytearray()
    name_index_items: list[tuple[int, int]] = []

    for idx, entry in enumerate(normalized_entries):
        name = entry["name"]
        if name:
            name_off = strings.add(name)
            name_hash = fnv1a_32(name.encode("utf-8"))
            name_index_items.append((name_hash, idx))
        else:
            name_off = 0
            name_hash = 0

        entry_records_bytes.extend(
            struct.pack("<IIIHH", entry["id"], name_off, name_hash, entry["kind"], 0)
        )
        for rva in entry["rvas"]:
            rva_table_bytes.extend(struct.pack("<I", rva))

    name_index_items.sort(key=lambda pair: (pair[0], pair[1]))
    name_index_bytes = bytearray()
    for nhash, eidx in name_index_items:
        name_index_bytes.extend(struct.pack("<II", nhash, eidx))

    string_table_bytes = strings.to_bytes()

    payload = (
        bytes(version_records_bytes)
        + bytes(entry_records_bytes)
        + bytes(rva_table_bytes)
        + bytes(name_index_bytes)
        + string_table_bytes
    )
    checksum = fnv1a_32(payload)

    header = struct.pack(
        "<IHHIIIIII",
        MAGIC,
        FORMAT_VERSION,
        0,
        db_revision,
        len(version_keys),
        len(normalized_entries),
        len(name_index_items),
        len(string_table_bytes),
        checksum,
    )

    out_bin_path.parent.mkdir(parents=True, exist_ok=True)
    out_bin_path.write_bytes(header + payload)
    print(
        f"[s3al] Built {out_bin_path} ({len(header) + len(payload):,} bytes | "
        f"rev={db_revision}, versions={len(version_keys)}, entries={len(normalized_entries)}, "
        f"checksum=0x{checksum:08X})"
    )

    if out_header_path is not None:
        generate_ids_header(out_header_path, db_revision, version_keys, normalized_entries)


def generate_ids_header(
    out_header_path: Path,
    db_revision: int,
    version_keys: list[str],
    entries: list[dict],
) -> None:
    lines: list[str] = [
        "// AUTO-GENERATED BY tools/build_db.py -- DO NOT EDIT BY HAND.",
        "// Regenerate with: python tools/build_db.py",
        "#pragma once",
        "",
        "#include <stdint.h>",
        "",
        "namespace s3al::id {",
        "",
        f"inline constexpr uint32_t kDatabaseRevision = {db_revision}u;",
        "",
    ]

    used_idents: set[str] = set()
    for entry in entries:
        ident = entry["cpp_identifier"]
        if not ident:
            continue
        if ident in used_idents:
            ident = f"{ident}_{entry['id']}"
        used_idents.add(ident)

        doc_parts: list[str] = [f"[{entry['kind_str']}]"]
        if entry["name"]:
            doc_parts.append(entry["name"])
        if entry["signature"]:
            doc_parts.append(f"| {entry['signature']}")
        lines.append(f"// {' '.join(doc_parts)}")
        for comment_line in entry["comment"].splitlines():
            lines.append(f"// {comment_line}".rstrip())
        coverage = ", ".join(
            f"{vkey}={'0x' + format(rva, '08X') if rva else 'unmapped'}"
            for vkey, rva in zip(version_keys, entry["rvas"])
        )
        lines.append(f"// RVAs: {coverage}")
        lines.append(f"inline constexpr uint32_t {ident} = {entry['id']}u;")
        lines.append("")

    lines.append("}  // namespace s3al::id")
    lines.append("")

    out_header_path.parent.mkdir(parents=True, exist_ok=True)
    out_header_path.write_text("\n".join(lines), encoding="utf-8")
    print(f"[s3al] Generated {out_header_path} ({len(used_idents)} named IDs)")


def read_cstr(blob: bytes, offset: int) -> str:
    if offset == 0 or offset >= len(blob):
        return ""
    end = blob.index(0, offset)
    return blob[offset:end].decode("utf-8", errors="replace")


def dump_database(bin_path: Path) -> None:
    data = bin_path.read_bytes()
    if len(data) < 32:
        raise ValueError("File too small to be a valid s3al.bin")

    (
        magic,
        fmt_ver,
        flags,
        db_rev,
        ver_count,
        entry_count,
        name_idx_count,
        str_size,
        checksum,
    ) = struct.unpack_from("<IHHIIIIII", data, 0)

    if magic != MAGIC:
        raise ValueError(f"Bad magic 0x{magic:08X} (expected 0x{MAGIC:08X})")

    actual_checksum = fnv1a_32(data[32:])
    if actual_checksum != checksum:
        raise ValueError(
            f"Checksum mismatch: header=0x{checksum:08X}, computed=0x{actual_checksum:08X}"
        )

    off = 32
    ver_table_end = off + ver_count * 32
    entry_table_end = ver_table_end + entry_count * 16
    rva_table_end = entry_table_end + entry_count * ver_count * 4
    name_idx_end = rva_table_end + name_idx_count * 8
    str_blob = data[name_idx_end : name_idx_end + str_size]

    print(f"s3al.bin: {bin_path} ({len(data):,} bytes)")
    print(f"  Format Version : {fmt_ver} (flags=0x{flags:04X})")
    print(f"  DB Revision    : {db_rev}")
    print(f"  Checksum       : 0x{checksum:08X} (OK)")
    print(f"  Game Versions  : {ver_count}")

    ver_keys: list[str] = []
    for i in range(ver_count):
        vid, tds, simg, ep, ibase, koff, doff, _ = struct.unpack_from(
            "<IIIIIIII", data, off + i * 32
        )
        kname = read_cstr(str_blob, koff)
        dname = read_cstr(str_blob, doff)
        ver_keys.append(kname)
        print(
            f"    [{i}] id={vid} key={kname:<12} tds=0x{tds:08X} "
            f"size=0x{simg:08X} ep=0x{ep:08X} base=0x{ibase:08X} ({dname})"
        )

    print(f"  Entries        : {entry_count}")
    for i in range(min(entry_count, 50)):
        eid, noff, nhash, kind, _ = struct.unpack_from(
            "<IIIHH", data, ver_table_end + i * 16
        )
        ename = read_cstr(str_blob, noff)
        rvas = struct.unpack_from(
            f"<{ver_count}I", data, entry_table_end + i * ver_count * 4
        )
        rva_desc = ", ".join(
            f"{k}=0x{r:08X}" if r else f"{k}=---" for k, r in zip(ver_keys, rvas)
        )
        print(
            f"    #{eid:<5} {KIND_NAMES.get(kind, str(kind)):<10} "
            f"{ename or '<unnamed>':<30} hash=0x{nhash:08X} [{rva_desc}]"
        )
    if entry_count > 50:
        print(f"    ... ({entry_count - 50} more entries)")


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="Build or inspect s3al.bin address database.")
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
    parser.add_argument(
        "--functions",
        type=Path,
        default=None,
        help="Optional path to functions.csv (defaults to functions.csv next to addresses.json if present)",
    )
    parser.add_argument(
        "--out-bin",
        type=Path,
        default=repo_root / "dist" / "s3al.bin",
        help="Output path for compiled s3al.bin",
    )
    parser.add_argument(
        "--out-header",
        type=Path,
        default=repo_root / "include" / "s3al_ids.hpp",
        help="Output path for generated C++ IDs header",
    )
    parser.add_argument(
        "--no-header",
        action="store_true",
        help="Skip generating include/s3al_ids.hpp",
    )
    parser.add_argument(
        "--dump",
        type=Path,
        default=None,
        help="Inspect and verify an existing s3al.bin file instead of building",
    )

    args = parser.parse_args()
    if args.dump is not None:
        dump_database(args.dump)
        return 0

    build_database(
        versions_path=args.versions,
        addresses_path=args.addresses,
        out_bin_path=args.out_bin,
        out_header_path=None if args.no_header else args.out_header,
        functions_path=args.functions,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
