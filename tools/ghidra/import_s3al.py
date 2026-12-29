# -*- coding: utf-8 -*-
# Imports symbols, function definitions, and comments from database/addresses.json
# into the currently open Ghidra program (Retail 1.67, Steam 1.67, unpacked EA 1.69,
# or Origin 1.69).
#
# By default, preserves any custom user-defined names you already created in Ghidra
# and prints a diff report so you can merge new discoveries back into s3al cleanly.
#
# Usage inside Ghidra:
#   1. Open your analyzed TS3W.exe / unpacked TS3.exe in CodeBrowser.
#   2. Window -> Script Manager -> Add script directory `<repo>/tools/ghidra`.
#   3. Run `import_s3al.py`, choose the matching build key and `database/addresses.json`.
#
# @category Sims3.s3al
# @author s3al contributors

import io
import json

from ghidra.program.model.listing import CodeUnit
from ghidra.program.model.symbol import SourceType


def parse_rva(val):
    if val is None:
        return 0
    if isinstance(val, (int, long)):  # noqa: F821 (Jython 2.7 compatibility)
        return int(val)
    s = str(val).strip()
    if not s:
        return 0
    if s.lower().startswith("0x"):
        return int(s, 16)
    return int(s, 10)


def apply_symbol_name(prog, st, addr, full_name):
    # Support optional Namespace::Symbol names as well as flat C identifiers
    parts = [p for p in full_name.split("::") if p]
    sym_name = parts[-1]
    parent_ns = prog.getGlobalNamespace()
    if len(parts) > 1:
        for ns_part in parts[:-1]:
            existing_ns = st.getNamespace(ns_part, parent_ns)
            if existing_ns is None:
                existing_ns = st.createNameSpace(parent_ns, ns_part, SourceType.USER_DEFINED)
            parent_ns = existing_ns

    primary = st.getPrimarySymbol(addr)
    if primary is not None:
        primary.setNameAndNamespace(sym_name, parent_ns, SourceType.USER_DEFINED)
    else:
        st.createLabel(addr, sym_name, parent_ns, SourceType.USER_DEFINED)


def get_existing_full_name(sym):
    if sym is None:
        return ""
    ns = sym.getParentNamespace()
    if ns is not None and not ns.isGlobal():
        return "%s::%s" % (ns.getName(True), sym.getName())
    return sym.getName()


def run():
    prog = currentProgram
    image_base = prog.getImageBase()
    mem = prog.getMemory()
    fm = prog.getFunctionManager()
    st = prog.getSymbolTable()
    listing = prog.getListing()

    version_choices = ["retail_167", "steam_167", "ea_169", "origin_169", "tsm_ea_20113"]
    version_key = askChoice(
        "s3al Import",
        "Which Sims 3 build is currently open in Ghidra?",
        version_choices,
        version_choices[0],
    )

    policy_keep = "Keep my existing Ghidra names (log diffs)"
    policy_overwrite = "Overwrite existing names with s3al canonical names"
    policy = askChoice(
        "s3al Conflict Policy",
        "How should existing user-defined names in this Ghidra project be handled?",
        [policy_keep, policy_overwrite],
        policy_keep,
    )
    overwrite_user_names = (policy == policy_overwrite)

    addr_file = askFile("Select s3al database/addresses.json", "Import")
    with io.open(addr_file.getAbsolutePath(), "r", encoding="utf-8") as fp:
        doc = json.load(fp)

    entries = doc.get("addresses", [])
    applied = 0
    created_funcs = 0
    unchanged = 0
    out_of_mem = 0
    diffs = []

    tx_id = prog.startTransaction("Import s3al symbols (%s)" % version_key)
    try:
        for entry in entries:
            if monitor.isCancelled():
                break

            entry_id = int(entry.get("id", 0))
            name = (entry.get("name") or "").strip()
            if not name:
                continue

            rvas = entry.get("rvas") or {}
            rva = parse_rva(rvas.get(version_key))
            if rva <= 0:
                continue

            addr = image_base.add(rva)
            if not mem.contains(addr):
                out_of_mem += 1
                continue

            kind = (entry.get("kind") or "unknown").strip().lower()
            fn = fm.getFunctionAt(addr)
            if kind == "function" and fn is None:
                try:
                    fn = createFunction(addr, None)
                    if fn is not None:
                        created_funcs += 1
                except Exception:
                    fn = None

            primary = fn.getSymbol() if fn is not None else st.getPrimarySymbol(addr)
            existing_name = get_existing_full_name(primary)
            has_user_name = (
                primary is not None
                and primary.getSource() != SourceType.DEFAULT
                and existing_name != ""
            )

            if has_user_name and existing_name == name:
                unchanged += 1
            elif has_user_name and not overwrite_user_names:
                diffs.append(
                    "  RVA 0x%08X (VA 0x%08X): local='%s' vs s3al #%d '%s'"
                    % (rva, addr.getOffset(), existing_name, entry_id, name)
                )
            else:
                apply_symbol_name(prog, st, addr, name)
                applied += 1

            # Populate plate comment if none exists yet
            cu = listing.getCodeUnitAt(addr)
            if cu is not None and not cu.getComment(CodeUnit.PLATE_COMMENT):
                note_lines = ["[s3al #%d] %s" % (entry_id, name)]
                sig = (entry.get("signature") or "").strip()
                if sig:
                    note_lines.append("Signature: %s" % sig)
                comment = (entry.get("comment") or "").strip()
                if comment:
                    note_lines.append(comment)
                cu.setComment(CodeUnit.PLATE_COMMENT, "\n".join(note_lines))
    finally:
        prog.endTransaction(tx_id, True)

    println(
        "[s3al] Import summary for %s: applied=%d, created_functions=%d, already_matching=%d, "
        "preserved_local_diffs=%d, out_of_memory_map=%d"
        % (version_key, applied, created_funcs, unchanged, len(diffs), out_of_mem)
    )
    if diffs:
        println("[s3al] Local Ghidra names that differ from s3al:")
        for d in diffs[:100]:
            println(d)
        if len(diffs) > 100:
            println("  ... (%d more diffs)" % (len(diffs) - 100))


if __name__ == "__main__":
    run()
