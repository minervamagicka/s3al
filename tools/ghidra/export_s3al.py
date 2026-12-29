# -*- coding: utf-8 -*-
# Exports user-named functions and global data symbols from the active Ghidra program
# into a JSON manifest ready to merge into database/addresses.json via tools/import_symbols.py.
#
# Usage inside Ghidra:
#   1. Open your analyzed TS3W.exe / TS3.exe in CodeBrowser.
#   2. Window -> Script Manager -> Add script directory `<repo>/tools/ghidra`.
#   3. Run `export_s3al.py` and select the game version key (retail_167, steam_167, ea_169)
#      and output JSON path.
#
# @category Sims3.s3al
# @author s3al contributors

import json

from ghidra.program.model.symbol import SourceType, SymbolType

AUTO_PREFIXES = (
    "FUN_",
    "LAB_",
    "DAT_",
    "BYTE_",
    "WORD_",
    "DWORD_",
    "QWORD_",
    "UNK_",
    "PTR_",
    "ADDR_",
    "thunk_FUN_",
    "switchD_",
    "caseD_",
)


def is_meaningful_name(name):
    if not name:
        return False
    for prefix in AUTO_PREFIXES:
        if name.startswith(prefix):
            return False
    if name.startswith("_") and "@" in name:
        # Skip raw compiler CRT decoration noise unless explicitly user-defined
        return False
    return True


def get_full_symbol_name(sym):
    ns = sym.getParentNamespace()
    if ns is not None and not ns.isGlobal():
        return "%s::%s" % (ns.getName(True), sym.getName())
    return sym.getName()


def run():
    prog = currentProgram
    image_base = prog.getImageBase().getOffset()

    choices = ["retail_167", "steam_167", "ea_169", "origin_169", "tsm_ea_20113"]
    version_key = askChoice(
        "s3al Export",
        "Which Sims 3 build is currently open in Ghidra?",
        choices,
        choices[0],
    )
    out_file = askFile("Save s3al Symbol Export JSON", "Export")

    exported = []
    seen_rvas = set()

    # 1. Export user-defined / imported functions
    fm = prog.getFunctionManager()
    funcs = fm.getFunctions(True)
    while funcs.hasNext() and not monitor.isCancelled():
        fn = funcs.next()
        if fn.isExternal():
            continue
        sym = fn.getSymbol()
        if sym.getSource() == SourceType.DEFAULT:
            continue
        full_name = get_full_symbol_name(sym)
        if not is_meaningful_name(sym.getName()):
            continue

        rva = fn.getEntryPoint().getOffset() - image_base
        if rva <= 0 or rva in seen_rvas:
            continue
        seen_rvas.add(rva)

        exported.append(
            {
                "name": full_name,
                "kind": "function",
                "rva": "0x%08X" % rva,
                "signature": fn.getPrototypeString(False, False),
                "comment": fn.getComment() or "",
            }
        )

    # 2. Export user-named global labels / vtables
    st = prog.getSymbolTable()
    syms = st.getAllSymbols(True)
    while syms.hasNext() and not monitor.isCancelled():
        sym = syms.next()
        if sym.isExternal() or sym.getSource() == SourceType.DEFAULT:
            continue
        stype = sym.getSymbolType()
        if stype == SymbolType.FUNCTION:
            continue
        if stype not in (SymbolType.LABEL, SymbolType.GLOBAL_VAR, SymbolType.GLOBAL):
            continue
        if not is_meaningful_name(sym.getName()):
            continue

        rva = sym.getAddress().getOffset() - image_base
        if rva <= 0 or rva in seen_rvas:
            continue
        seen_rvas.add(rva)

        full_name = get_full_symbol_name(sym)
        lower_name = full_name.lower()
        kind = "vtable" if ("vftable" in lower_name or "vtable" in lower_name) else "data"

        exported.append(
            {
                "name": full_name,
                "kind": kind,
                "rva": "0x%08X" % rva,
                "signature": "",
                "comment": "",
            }
        )

    exported.sort(key=lambda item: int(item["rva"], 16))
    payload = {
        "program_name": prog.getName(),
        "image_base": "0x%08X" % image_base,
        "version_key": version_key,
        "symbol_count": len(exported),
        "symbols": exported,
    }

    with open(out_file.getAbsolutePath(), "w") as fp:
        json.dump(payload, fp, indent=2)

    println(
        "[s3al] Exported %d symbols for %s to %s"
        % (len(exported), version_key, out_file.getAbsolutePath())
    )


if __name__ == "__main__":
    run()
