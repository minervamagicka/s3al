#!/usr/bin/env python3
"""Unit tests for s3al database builder, symbol importer, and PE inspector."""

from __future__ import annotations

import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "tools"))

import build_db  # noqa: E402
import build_site  # noqa: E402
import census_unnamed  # noqa: E402
import import_symbols  # noqa: E402
import match_retail_167  # noqa: E402
import query_db  # noqa: E402


class S3alToolingTests(unittest.TestCase):
    def test_build_and_dump_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            versions_path = tmp_path / "versions.json"
            addresses_path = tmp_path / "addresses.json"
            out_bin = tmp_path / "s3al.bin"
            out_hdr = tmp_path / "s3al_ids.hpp"

            versions_path.write_text(
                (REPO_ROOT / "database" / "versions.json").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            addresses_path.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "db_revision": 3,
                        "addresses": [
                            {
                                "id": 10,
                                "name": "cSimulator::Update",
                                "kind": "function",
                                "rvas": {
                                    "retail_167": "0x00123450",
                                    "steam_167": "0x00123600",
                                    "ea_169": "0x00124010",
                                },
                            },
                            {
                                "id": 2,
                                "name": "g_pSimulator",
                                "kind": "data",
                                "rvas": {
                                    "retail_167": "0x00998877",
                                    "steam_167": None,
                                    "ea_169": "0x0099AA00",
                                },
                            },
                        ],
                    }
                ),
                encoding="utf-8",
            )

            build_db.build_database(versions_path, addresses_path, out_bin, out_hdr)
            self.assertTrue(out_bin.exists())
            self.assertTrue(out_hdr.exists())

            # Verify header contains sorted entries & sanitized C++ identifiers
            hdr_text = out_hdr.read_text(encoding="utf-8")
            self.assertIn("kDatabaseRevision = 3u;", hdr_text)
            self.assertIn("g_pSimulator = 2u;", hdr_text)
            self.assertIn("cSimulator_Update = 10u;", hdr_text)

            # Verify binary layout & checksum
            blob = out_bin.read_bytes()
            magic, fmt_ver, _, db_rev, ver_cnt, entry_cnt, name_cnt, _, csum = struct.unpack_from(
                "<IHHIIIIII", blob, 0
            )
            self.assertEqual(magic, build_db.MAGIC)
            self.assertEqual(fmt_ver, 1)
            self.assertEqual(db_rev, 3)
            self.assertEqual(ver_cnt, 5)
            self.assertEqual(entry_cnt, 2)
            self.assertEqual(name_cnt, 2)
            self.assertEqual(csum, build_db.fnv1a_32(blob[32:]))

            # Entries must be sorted strictly ascending by ID (2 then 10)
            first_id = struct.unpack_from("<I", blob, 32 + ver_cnt * 32)[0]
            second_id = struct.unpack_from("<I", blob, 32 + ver_cnt * 32 + 16)[0]
            self.assertEqual((first_id, second_id), (2, 10))

    def test_duplicate_id_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            versions_path = REPO_ROOT / "database" / "versions.json"
            addresses_path = tmp_path / "bad_addresses.json"
            addresses_path.write_text(
                json.dumps(
                    {
                        "db_revision": 1,
                        "addresses": [
                            {"id": 5, "name": "SymA", "kind": "function", "rvas": {}},
                            {"id": 5, "name": "SymB", "kind": "function", "rvas": {}},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                build_db.build_database(versions_path, addresses_path, tmp_path / "out.bin", None)

    def test_ghidra_symbol_merge_preserves_ids(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            addresses_path = tmp_path / "addresses.json"
            export_steam = tmp_path / "steam_export.json"

            addresses_path.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "db_revision": 1,
                        "addresses": [
                            {
                                "id": 1,
                                "name": "ExeEntryPoint",
                                "cpp_identifier": "ExeEntryPoint",
                                "kind": "function",
                                "rvas": {"retail_167": "0x00B7FD51", "steam_167": None, "ea_169": None},
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            export_steam.write_text(
                json.dumps(
                    {
                        "version_key": "steam_167",
                        "symbols": [
                            {"name": "ExeEntryPoint", "kind": "function", "rva": "0x00B80120"},
                            {"name": "Sim::AgeUp", "kind": "function", "rva": "0x00451230"},
                        ],
                    }
                ),
                encoding="utf-8",
            )

            import_symbols.merge_ghidra_export(addresses_path, export_steam, bump_revision=True)
            merged = json.loads(addresses_path.read_text(encoding="utf-8"))

            self.assertEqual(merged["db_revision"], 2)
            self.assertEqual(len(merged["addresses"]), 2)
            # Existing ID 1 preserved & steam_167 populated
            self.assertEqual(merged["addresses"][0]["id"], 1)
            self.assertEqual(merged["addresses"][0]["rvas"]["retail_167"], "0x00B7FD51")
            self.assertEqual(merged["addresses"][0]["rvas"]["steam_167"], "0x00B80120")
            # New symbol assigned next ID (2)
            self.assertEqual(merged["addresses"][1]["id"], 2)
            self.assertEqual(merged["addresses"][1]["cpp_identifier"], "Sim_AgeUp")
            self.assertEqual(merged["addresses"][1]["rvas"]["steam_167"], "0x00451230")

    def _merge(self, tmp_path: Path, addresses: list[dict], symbols: list[dict]) -> list[dict]:
        addresses_path = tmp_path / "addresses.json"
        export_path = tmp_path / "export.json"
        addresses_path.write_text(
            json.dumps({"db_revision": 1, "addresses": addresses}), encoding="utf-8"
        )
        export_path.write_text(
            json.dumps({"version_key": "steam_167", "symbols": symbols}), encoding="utf-8"
        )
        import_symbols.merge_ghidra_export(addresses_path, export_path, bump_revision=True)
        return json.loads(addresses_path.read_text(encoding="utf-8"))["addresses"]

    def test_import_rejects_same_name_at_two_addresses(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            with self.assertRaisesRegex(ValueError, "Sim::Foo: 0x00001000, 0x00002000"):
                self._merge(
                    tmp_path,
                    [],
                    [
                        {"name": "Sim::Foo", "rva": "0x00001000"},
                        {"name": "Sim::Foo", "rva": "0x00002000"},
                    ],
                )
            # Nothing is written when the import is refused
            db = json.loads((tmp_path / "addresses.json").read_text(encoding="utf-8"))
            self.assertEqual(db, {"db_revision": 1, "addresses": []})

    def test_import_rejects_second_id_for_renamed_symbol(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, "0x00001000: ID 1 'OldName' -> 'NewName'"):
                self._merge(
                    Path(tmp),
                    [{"id": 1, "name": "OldName", "rvas": {"steam_167": "0x1000"}}],
                    [{"name": "NewName", "rva": "0x00001000"}],
                )

    def test_import_allows_new_symbol_at_corrected_address(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            merged = self._merge(
                Path(tmp),
                [{"id": 1, "name": "SymA", "rvas": {"steam_167": "0x00001000"}}],
                [
                    {"name": "SymB", "rva": "0x00001000"},
                    {"name": "SymA", "rva": "0x00002000"},
                ],
            )
            self.assertEqual(
                [(e["id"], e["name"], e["rvas"]["steam_167"]) for e in merged],
                [(1, "SymA", "0x00002000"), (2, "SymB", "0x00001000")],
            )

    def _build_header(self, tmp_path: Path, entry: dict) -> str:
        addresses_path = tmp_path / "addresses.json"
        out_hdr = tmp_path / "s3al_ids.hpp"
        addresses_path.write_text(json.dumps({"addresses": [entry]}), encoding="utf-8")
        build_db.build_database(
            REPO_ROOT / "database" / "versions.json", addresses_path, tmp_path / "out.bin", out_hdr
        )
        return out_hdr.read_text(encoding="utf-8")

    def test_multiline_comment_stays_commented(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            hdr_text = self._build_header(
                Path(tmp), {"id": 1, "name": "SymA", "comment": "first\n\nsecond"}
            )
            self.assertIn("// first\n//\n// second\n// RVAs:", hdr_text)

    def test_rva_outside_image_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # steam_167 SizeOfImage is 0x00E5A000
            last = {"id": 1, "name": "SymA", "rvas": {"steam_167": "0x00E59FFF"}}
            self._build_header(Path(tmp), last)
            past_end = {"id": 1, "name": "SymA", "rvas": {"steam_167": "0x00E5A000"}}
            with self.assertRaisesRegex(ValueError, "steam_167.*outside the image"):
                self._build_header(Path(tmp), past_end)
            in_pe_header = {"id": 1, "name": "SymA", "rvas": {"steam_167": "0x00000400"}}
            with self.assertRaisesRegex(ValueError, "steam_167.*inside the PE header"):
                self._build_header(Path(tmp), in_pe_header)

    def test_query_db_va_rva_and_nearest_lookup(self) -> None:
        versions, addresses_doc = query_db.load_db(
            REPO_ROOT / "database" / "versions.json",
            REPO_ROOT / "database" / "addresses.json",
        )
        entries = addresses_doc["addresses"]

        # Exact lookup via Ghidra 0x00400000-based VA on Retail 1.67 (0x00400000 + 0x00B7FD51)
        exact_va, _ = query_db.lookup_by_address(versions, entries, 0x00F7FD51)
        self.assertEqual([e["id"] for e in exact_va], [1])

        # Exact lookup via raw RVA on Steam 1.67 (0x00B7F371) and TSM EA 2.0.113 (0x00841B20)
        exact_rva, _ = query_db.lookup_by_address(versions, entries, 0x00B7F371)
        self.assertEqual([e["id"] for e in exact_rva], [1])
        exact_tsm, _ = query_db.lookup_by_address(versions, entries, 0x00841B20)
        self.assertIn(1, [e["id"] for e in exact_tsm])

        # Nearest preceding symbol lookup (+0x05 inside 10-byte Retail 1.67 ExeEntryPoint)
        exact_none, nearest = query_db.lookup_by_address(versions, entries, 0x00F7FD51 + 0x05)
        self.assertEqual(exact_none, [])
        self.assertEqual(nearest["retail_167"]["entry"]["id"], 1)
        self.assertEqual(nearest["retail_167"]["offset"], 0x05)

        stats = query_db.compute_stats(versions, addresses_doc)
        self.assertGreaterEqual(stats["total_entries"], 1)
        self.assertGreaterEqual(stats["versions"]["retail_167"]["mapped_count"], 1)
        self.assertGreaterEqual(stats["versions"]["tsm_ea_20113"]["mapped_count"], 1)

    def test_build_site_generates_static_explorer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "site"
            index_path = build_site.build_site(
                REPO_ROOT / "database" / "versions.json",
                REPO_ROOT / "database" / "addresses.json",
                REPO_ROOT / "assets" / "seal_logo.png",
                out_dir,
            )
            self.assertTrue(index_path.exists())
            self.assertTrue((out_dir / "seal_logo.png").exists())
            html = index_path.read_text(encoding="utf-8")
            self.assertIn("ExeEntryPoint", html)
            self.assertIn("retail_167", html)
            self.assertIn("VER_LABELS", html)

            # Verify balanced-bracket [verified: ...] badge extraction
            tier, detail, clean, docs = build_site.parse_comment_metadata(
                10, "[verified: owner [this+0xC] check] Handler body <docs/55>"
            )
            self.assertEqual(tier, "structural")
            self.assertEqual(detail, "owner [this+0xC] check")
            self.assertEqual(clean, "Handler body")
            self.assertEqual(docs, ["docs/55"])

    def test_unnamed_functions_csv_build_and_promotion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            addresses_path = tmp_path / "addresses.json"
            functions_path = tmp_path / "functions.csv"
            export_path = tmp_path / "retail_export.json"
            out_bin = tmp_path / "s3al.bin"
            out_hdr = tmp_path / "s3al_ids.hpp"

            addresses_path.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "db_revision": 1,
                        "addresses": [
                            {
                                "id": 1,
                                "name": "ExeEntryPoint",
                                "cpp_identifier": "ExeEntryPoint",
                                "kind": "function",
                                "rvas": {
                                    "retail_167": "0x00B7FD51",
                                    "steam_167": "0x00B7F371",
                                    "ea_169": None,
                                    "origin_169": None,
                                },
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            functions_path.write_text(
                "id,retail_167,steam_167,ea_169,origin_169\n"
                "500,0x00123450,0x00123000,,\n"
                "501,0x00234560,0x00234000,,\n",
                encoding="utf-8",
            )

            # 1. Unnamed functions compile into s3al.bin (3 entries) but stay out of s3al_ids.hpp (1 named)
            build_db.build_database(
                REPO_ROOT / "database" / "versions.json",
                addresses_path,
                out_bin,
                out_hdr,
                functions_path,
            )
            blob = out_bin.read_bytes()
            _, _, _, _, _, entry_cnt, name_cnt, _, _ = struct.unpack_from("<IHHIIIIII", blob, 0)
            self.assertEqual(entry_cnt, 3)
            self.assertEqual(name_cnt, 1)
            hdr_text = out_hdr.read_text(encoding="utf-8")
            self.assertIn("ExeEntryPoint = 1u;", hdr_text)
            self.assertNotIn("500u", hdr_text)

            # 2. Naming retail_167 0x00123450 promotes permanent ID #500 (carrying steam_167 0x00123000!)
            export_path.write_text(
                json.dumps(
                    {
                        "version_key": "retail_167",
                        "symbols": [
                            {"name": "CAS_RebuildThumbnails", "kind": "function", "rva": "0x00123450"}
                        ],
                    }
                ),
                encoding="utf-8",
            )
            import_symbols.merge_ghidra_export(
                addresses_path, export_path, bump_revision=True, functions_path=functions_path
            )
            merged_db = json.loads(addresses_path.read_text(encoding="utf-8"))
            self.assertEqual(len(merged_db["addresses"]), 2)
            promoted = merged_db["addresses"][1]
            self.assertEqual(promoted["id"], 500)
            self.assertEqual(promoted["name"], "CAS_RebuildThumbnails")
            self.assertEqual(promoted["rvas"]["retail_167"], "0x00123450")
            self.assertEqual(promoted["rvas"]["steam_167"], "0x00123000")

            # And #500 is removed from functions.csv while #501 remains
            remaining_csv = functions_path.read_text(encoding="utf-8")
            self.assertNotIn("500,", remaining_csv)
            self.assertIn("501,", remaining_csv)

    def test_x86_decoder_handles_va_and_rel32_boundaries(self) -> None:
        # push 0x01011234 (68 34 12 01 01) + call rel32 (E8 11 22 33 44) + ret 4 (C2 04 00)
        code = bytes.fromhex("6834120101e811223344c20400")
        l1, f1 = match_retail_167.decode_insn32(code, 0, len(code))
        self.assertEqual((l1, f1), (5, [(1, "va_cand")]))
        l2, f2 = match_retail_167.decode_insn32(code, 5, len(code))
        self.assertEqual((l2, f2), (5, [(6, "rel32")]))
        l3, f3 = match_retail_167.decode_insn32(code, 10, len(code))
        self.assertEqual((l3, f3), (3, []))

    def test_census_unnamed_database_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            addresses_path = tmp_path / "addresses.json"
            functions_path = tmp_path / "functions.csv"
            addresses_path.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "db_revision": 4,
                        "addresses": [
                            {
                                "id": 1,
                                "name": "Foo_Init",
                                "kind": "function",
                                "rvas": {"retail_167": "0x00105000", "steam_167": "0x00105100"},
                            },
                            {
                                "id": 2,
                                "name": "vt_Foo",
                                "kind": "vtable",
                                "rvas": {"retail_167": "0x00BC0000", "steam_167": "0x00BC0100"},
                            },
                        ],
                    }
                ),
                encoding="utf-8",
            )
            functions_path.write_text(
                "id,retail_167,steam_167,ea_169,origin_169\n"
                "3,0x00106000,0x00106100,,\n"
                "4,0x00B50000,0x00B50100,,\n",
                encoding="utf-8",
            )
            state = census_unnamed.load_database_state(addresses_path, functions_path)
            self.assertEqual(state["db_revision"], 4)
            self.assertEqual(state["named_total"], 2)
            self.assertEqual(len(state["unnamed_fns"]), 2)
            bands = census_unnamed.classify_band_counts(state)
            ui_band = next(b for b in bands if "UTFWin" in b["label"])
            lua_band = next(b for b in bands if "Lua" in b["label"])
            self.assertEqual((ui_band["named"], ui_band["unnamed"]), (1, 1))
            self.assertEqual((lua_band["named"], lua_band["unnamed"]), (0, 1))





if __name__ == "__main__":
    unittest.main()
