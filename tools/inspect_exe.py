#!/usr/bin/env python3
"""
Inspects a Sims 3 executable (TS3W.exe or TS3.exe) and prints its PE fingerprint
for s3al (TimeDateStamp, SizeOfImage, AddressOfEntryPoint, ImageBase, sections).

Optionally updates an entry in database/versions.json directly with `--update-key <key>`.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import struct
import sys
from pathlib import Path


def inspect_pe(exe_path: Path) -> dict:
    data = exe_path.read_bytes()
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError(f"{exe_path} is not a valid DOS/PE executable (missing MZ header).")

    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError(f"{exe_path} is missing a valid PE\\0\\0 signature.")

    (
        machine,
        num_sections,
        time_date_stamp,
        _sym_ptr,
        _num_syms,
        opt_size,
        characteristics,
    ) = struct.unpack_from("<HHIIIHH", data, e_lfanew + 4)

    opt_off = e_lfanew + 24
    (
        magic,
        maj_link,
        min_link,
        size_of_code,
        _size_init,
        _size_uninit,
        entry_point_rva,
        base_of_code,
        base_of_data,
        image_base,
    ) = struct.unpack_from("<HBBIIIIIII", data, opt_off)
    size_of_image, _size_hdr, pe_checksum = struct.unpack_from("<III", data, opt_off + 56)

    sec_off = opt_off + opt_size
    sections = []
    for i in range(num_sections):
        name_raw, vsize, vaddr, rawsize, rawptr, _, _, _, _, schars = struct.unpack_from(
            "<8sIIIIIIHHI", data, sec_off + i * 40
        )
        sname = name_raw.rstrip(b"\x00").decode("latin1", errors="replace")
        sec_slice = data[rawptr : rawptr + rawsize]
        sections.append(
            {
                "name": sname,
                "virtual_address": f"0x{vaddr:08X}",
                "virtual_size": f"0x{vsize:08X}",
                "raw_size": f"0x{rawsize:08X}",
                "characteristics": f"0x{schars:08X}",
                "sha256_prefix": hashlib.sha256(sec_slice).hexdigest()[:16] if rawsize else "empty",
            }
        )

    build_dt = datetime.datetime.fromtimestamp(time_date_stamp, datetime.timezone.utc)
    return {
        "file_name": exe_path.name,
        "file_size": len(data),
        "file_sha256": hashlib.sha256(data).hexdigest(),
        "machine": f"0x{machine:04X}",
        "pe_magic": f"0x{magic:04X}",
        "linker_version": f"{maj_link}.{min_link}",
        "large_address_aware": bool(characteristics & 0x0020),
        "characteristics": f"0x{characteristics:04X}",
        "time_date_stamp": f"0x{time_date_stamp:08X}",
        "build_timestamp_utc": build_dt.isoformat(),
        "default_image_base": f"0x{image_base:08X}",
        "size_of_image": f"0x{size_of_image:08X}",
        "size_of_code": f"0x{size_of_code:08X}",
        "base_of_code": f"0x{base_of_code:08X}",
        "base_of_data": f"0x{base_of_data:08X}",
        "entry_point_rva": f"0x{entry_point_rva:08X}",
        "pe_checksum": f"0x{pe_checksum:08X}",
        "sections": sections,
    }


def update_versions_json(versions_path: Path, key: str, info: dict) -> None:
    doc = json.loads(versions_path.read_text(encoding="utf-8"))
    matched = False
    for v in doc.get("versions", []):
        if v.get("key") == key:
            v["executable_name"] = info["file_name"]
            v["default_image_base"] = info["default_image_base"]
            v["time_date_stamp"] = info["time_date_stamp"]
            v["size_of_image"] = info["size_of_image"]
            v["entry_point_rva"] = info["entry_point_rva"]
            v["notes"] = (
                f"Captured from {info['file_name']} built {info['build_timestamp_utc']} "
                f"(LAA={info['large_address_aware']}, sections={len(info['sections'])})."
            )
            matched = True
            break

    if not matched:
        raise ValueError(f"Version key {key!r} not found in {versions_path}")

    versions_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    print(f"[s3al] Updated {key!r} fingerprint in {versions_path}")


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="Inspect a Sims 3 executable PE fingerprint.")
    parser.add_argument("exe", type=Path, help="Path to TS3W.exe or TS3.exe")
    parser.add_argument(
        "--update-key",
        choices=["retail_167", "steam_167", "ea_169", "origin_169", "tsm_ea_20113"],
        default=None,
        help="Update the specified version entry in database/versions.json",
    )
    parser.add_argument(
        "--versions",
        type=Path,
        default=repo_root / "database" / "versions.json",
        help="Path to database/versions.json",
    )
    args = parser.parse_args()

    info = inspect_pe(args.exe)
    print(json.dumps(info, indent=2))

    if args.update_key:
        update_versions_json(args.versions, args.update_key, info)
    return 0


if __name__ == "__main__":
    sys.exit(main())
