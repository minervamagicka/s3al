#!/usr/bin/env python3
"""
Generates a zero-dependency static HTML Symbol Browser from database/versions.json,
database/addresses.json, and optional database/functions.csv for GitHub Pages.

Named entries carry full metadata and verification-evidence badges; unnamed indexed
functions from `database/functions.csv` are packed as compact integer tuples so the
entire ~50,000+ function index loads and filters instantaneously in the browser.

Usage:
  python tools/build_site.py --out-dir site
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
from pathlib import Path

from build_db import load_unnamed_functions_csv, parse_u32, sanitize_cpp_identifier

GENERIC_VER_DETAILS = {
    "verified",
    "script binding table",
    "function entry in our ghidra database",
    "decompiled",
    "decompile",
    "decompiled in our ghidra database",
    "decompile in our ghidra database",
    "decompile + disassembly",
    "disassembly",
    "disassembly; not in functions.csv",
    "disassembly + emulator",
    "capstone",
    "bytes",
    "bytes match the steam 1.67 exe",
    "address and xrefs in our ghidra database",
    "referenced in our ghidra database",
    "decompiled references",
    "body, callers and pointers read",
    "callers",
    "ghidra decompile (retail 1.67); steam 1.67 1-to-1 cfg bijection",
    "ghidra disassembly (retail 1.67); steam 1.67 1-to-1 cfg bijection",
}


def parse_comment_metadata(eid: int, comment: str) -> tuple[str, str, str, list[str]]:
    """
    Extracts `(ver_tier, ver_detail, clean_comment, doc_refs)` from an entry's comment.
    Safely parses balanced `[...]` brackets (e.g. `[verified: owner [this+0xC] ...]`).
    """
    text = (comment or "").strip()
    ver_detail = ""

    if text.lower().startswith("[verified"):
        depth = 0
        end_idx = -1
        for i, ch in enumerate(text):
            if ch == "[":
                depth += 1
            elif ch == "]":
                depth -= 1
                if depth == 0:
                    end_idx = i
                    break
        if end_idx != -1:
            inner = text[1:end_idx].strip()
            text = text[end_idx + 1 :].strip()
        else:
            inner = text[1:].strip()
            text = ""

        if ":" in inner:
            ver_detail = inner.split(":", 1)[1].strip()
        else:
            ver_detail = "verified"
    elif eid == 1:
        ver_detail = "PE OptionalHeader.AddressOfEntryPoint"

    doc_refs = re.findall(r"<(docs/[^>]+)>", text)
    text = re.sub(r"\s*<docs/[^>]+>", "", text).strip()

    low = ver_detail.lower()
    if not low:
        tier = "unverified"
    elif "script binding table" in low:
        tier = "ic_table"
    elif "offline run" in low or "emulator" in low:
        tier = "runtime"
    elif "decompil" in low or "body, callers" in low or low.startswith("every "):
        tier = "decompiled"
    elif "disassembl" in low or "capstone" in low:
        tier = "disasm"
    elif "bytes" in low:
        tier = "bytes"
    elif "function entry" in low:
        tier = "fn_entry"
    else:
        tier = "structural"

    if not text and ver_detail and low not in GENERIC_VER_DETAILS:
        text = ver_detail

    return tier, ver_detail, text, doc_refs


HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>s3al Symbol Browser — Sims 3 Address Library</title>
  <link rel="icon" type="image/png" href="seal_logo.png" />
  <style>
    :root {
      --bg: #0d131f;
      --panel: #151e30;
      --panel-hover: #1c2840;
      --border: #263552;
      --text: #e6eef8;
      --muted: #8ea3c3;
      --accent: #32d74b;
      --accent-soft: rgba(50, 215, 75, 0.14);
      --blue: #58a6ff;
      --blue-soft: rgba(88, 166, 255, 0.14);
      --teal: #39d2c0;
      --teal-soft: rgba(57, 210, 192, 0.14);
      --purple: #bc8cff;
      --purple-soft: rgba(188, 140, 255, 0.14);
      --warn: #f2cc60;
      --warn-soft: rgba(242, 204, 96, 0.14);
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
      --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: radial-gradient(circle at 50% -10%, #182947 0%, var(--bg) 55%);
      color: var(--text);
      font-family: var(--sans);
      line-height: 1.5;
      min-height: 100vh;
    }
    a { color: var(--blue); text-decoration: none; }
    a:hover { text-decoration: underline; }
    .container { max-width: 1340px; margin: 0 auto; padding: 28px 20px 64px; }
    .hero {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 24px;
      flex-wrap: wrap;
      padding-bottom: 22px;
      border-bottom: 1px solid var(--border);
    }
    .hero-brand { display: flex; align-items: center; gap: 18px; }
    .hero-brand img { width: 76px; height: 76px; object-fit: contain; filter: drop-shadow(0 4px 12px rgba(0,0,0,0.35)); }
    .hero h1 { margin: 0; font-size: 1.65rem; letter-spacing: -0.02em; }
    .hero p { margin: 4px 0 0; color: var(--muted); font-size: 0.95rem; }
    .badges { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; }
    .badge {
      padding: 5px 11px;
      border-radius: 999px;
      font-size: 0.8rem;
      font-weight: 600;
      background: var(--panel);
      border: 1px solid var(--border);
      color: var(--text);
    }
    .badge.green { background: var(--accent-soft); border-color: rgba(50, 215, 75, 0.35); color: #63e878; }
    .cards {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(235px, 1fr));
      gap: 12px;
      margin-top: 20px;
    }
    .card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 14px 16px;
    }
    .card-title { font-weight: 600; font-size: 0.92rem; display: flex; justify-content: space-between; gap: 8px; }
    .card-meta { font-family: var(--mono); font-size: 0.78rem; color: var(--muted); margin-top: 4px; }
    .bar { height: 6px; background: #0b101b; border-radius: 999px; overflow: hidden; margin-top: 10px; }
    .bar > div { height: 100%; background: linear-gradient(90deg, var(--blue), var(--accent)); }
    .controls {
      display: flex;
      gap: 10px;
      flex-wrap: wrap;
      margin-top: 22px;
      align-items: center;
    }
    .search-box { flex: 1 1 340px; }
    .search-box input, .ver-select {
      padding: 10px 14px;
      border-radius: 10px;
      border: 1px solid var(--border);
      background: var(--panel);
      color: var(--text);
      font-size: 0.92rem;
      outline: none;
    }
    .search-box input { width: 100%; }
    .search-box input:focus, .ver-select:focus {
      border-color: var(--blue);
      box-shadow: 0 0 0 3px rgba(88, 166, 255, 0.18);
    }
    .pill-group { display: flex; gap: 6px; flex-wrap: wrap; }
    .pill {
      padding: 8px 12px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--panel);
      color: var(--muted);
      font-size: 0.83rem;
      font-weight: 600;
      cursor: pointer;
      user-select: none;
    }
    .pill:hover { color: var(--text); background: var(--panel-hover); }
    .pill.active { background: var(--blue-soft); border-color: var(--blue); color: var(--text); }
    .legend {
      margin-top: 12px;
      padding: 9px 14px;
      border-radius: 9px;
      background: rgba(21, 30, 48, 0.65);
      border: 1px solid rgba(38, 53, 82, 0.7);
      font-size: 0.8rem;
      color: var(--muted);
      display: flex;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
    }
    .nearest-banner {
      display: none;
      margin-top: 14px;
      padding: 14px 16px;
      border-radius: 10px;
      background: rgba(242, 204, 96, 0.09);
      border: 1px solid rgba(242, 204, 96, 0.35);
      font-size: 0.88rem;
    }
    .nearest-banner strong { color: var(--warn); }
    .nearest-list { margin: 8px 0 0; padding-left: 18px; font-family: var(--mono); font-size: 0.82rem; }
    .status-row {
      margin-top: 14px;
      display: flex;
      justify-content: space-between;
      align-items: center;
      color: var(--muted);
      font-size: 0.84rem;
      flex-wrap: wrap;
      gap: 8px;
    }
    .table-wrap {
      margin-top: 10px;
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 12px;
      overflow-x: auto;
    }
    table { width: 100%; border-collapse: collapse; text-align: left; font-size: 0.87rem; }
    th {
      padding: 11px 13px;
      background: rgba(11, 16, 27, 0.55);
      color: var(--muted);
      font-weight: 600;
      font-size: 0.76rem;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      border-bottom: 1px solid var(--border);
      white-space: nowrap;
    }
    td { padding: 11px 13px; border-bottom: 1px solid rgba(38, 53, 82, 0.55); vertical-align: top; }
    tr:last-child td { border-bottom: none; }
    tr:hover td { background: rgba(255, 255, 255, 0.02); }
    .id-cell { font-family: var(--mono); color: var(--muted); white-space: nowrap; }
    .sym-header { display: flex; align-items: center; gap: 7px; flex-wrap: wrap; }
    .sym-name { font-family: var(--mono); font-weight: 600; color: var(--text); word-break: break-all; }
    .sym-name.unnamed { color: var(--muted); font-weight: 500; }
    .sym-sig { font-family: var(--mono); font-size: 0.76rem; color: var(--muted); margin-top: 3px; }
    .sym-note { font-size: 0.8rem; color: var(--muted); margin-top: 3px; }
    .tag-row { display: flex; gap: 6px; flex-wrap: wrap; align-items: center; }
    .kind-tag, .ver-badge, .doc-badge {
      display: inline-flex;
      align-items: center;
      gap: 4px;
      padding: 2px 8px;
      border-radius: 6px;
      font-size: 0.72rem;
      font-family: var(--mono);
      font-weight: 600;
      white-space: nowrap;
    }
    .kind-tag { background: rgba(255, 255, 255, 0.06); color: var(--muted); }
    .ver-badge { border: 1px solid transparent; cursor: help; }
    .ver-ic_table { background: var(--accent-soft); border-color: rgba(50, 215, 75, 0.35); color: #63e878; }
    .ver-runtime { background: var(--accent-soft); border-color: rgba(50, 215, 75, 0.45); color: #7ef291; }
    .ver-decompiled { background: var(--teal-soft); border-color: rgba(57, 210, 192, 0.35); color: var(--teal); }
    .ver-disasm { background: var(--blue-soft); border-color: rgba(88, 166, 255, 0.35); color: var(--blue); }
    .ver-bytes { background: var(--purple-soft); border-color: rgba(188, 140, 255, 0.35); color: var(--purple); }
    .ver-structural { background: var(--teal-soft); border-color: rgba(57, 210, 192, 0.3); color: #6ee7d8; }
    .ver-fn_entry { background: rgba(142, 163, 195, 0.12); border-color: rgba(142, 163, 195, 0.28); color: #b5c6df; }
    .ver-bijection { background: rgba(88, 166, 255, 0.1); border-color: rgba(88, 166, 255, 0.28); color: #8fc3ff; }
    .ver-unverified { background: var(--warn-soft); border-color: rgba(242, 204, 96, 0.3); color: var(--warn); }
    .doc-badge {
      background: rgba(88, 166, 255, 0.09);
      border: 1px solid rgba(88, 166, 255, 0.25);
      color: var(--muted);
      font-weight: 500;
    }
    a.doc-badge:hover { color: var(--text); border-color: var(--blue); text-decoration: none; }
    .addr {
      font-family: var(--mono);
      font-size: 0.81rem;
      white-space: nowrap;
      cursor: pointer;
    }
    .addr:hover { color: var(--blue); }
    .addr.unmapped { color: rgba(142, 163, 195, 0.38); cursor: default; }
    .copy-btn {
      padding: 4px 9px;
      border-radius: 6px;
      border: 1px solid var(--border);
      background: rgba(13, 19, 31, 0.7);
      color: var(--blue);
      font-family: var(--mono);
      font-size: 0.74rem;
      cursor: pointer;
      white-space: nowrap;
    }
    .copy-btn:hover { background: var(--blue-soft); border-color: var(--blue); }
    .load-more {
      display: none;
      margin: 16px auto 0;
      padding: 10px 20px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--panel);
      color: var(--text);
      font-weight: 600;
      cursor: pointer;
    }
    .load-more:hover { background: var(--panel-hover); }
  </style>
</head>
<body>
  <div class="container">
    <header class="hero">
      <div class="hero-brand">
        <img src="seal_logo.png" alt="s3al seal logo" />
        <div>
          <h1>Sims 3 Address Library (<code>s3al</code>)</h1>
          <p>Interactive cross-version symbol &amp; full-binary function explorer for Sims 3 <code>.asi</code> modders</p>
        </div>
      </div>
      <div class="badges">
        <span class="badge green" id="rev-badge">DB Rev —</span>
        <span class="badge" id="named-badge">0 Named</span>
        <span class="badge" id="total-badge" style="display:none">0 Total Indexed</span>
        <a class="badge" href="https://github.com/minervamagicka/s3al" target="_blank" rel="noopener">GitHub Repo &rarr;</a>
      </div>
    </header>

    <section class="cards" id="version-cards"></section>

    <section class="controls">
      <div class="search-box">
        <input id="search-input" type="search" placeholder="Search symbol, #ID, note, or paste ANY Ghidra hex VA/RVA (0x0059AF50 or 0059af50)..." autocomplete="off" autofocus />
      </div>
      <div class="pill-group" id="kind-filters">
        <button class="pill active" data-kind="all">All</button>
        <button class="pill" data-kind="function">Functions</button>
        <button class="pill" data-kind="data">Data</button>
        <button class="pill" data-kind="vtable">VTables</button>
        <button class="pill" data-kind="patch_site">Patch Sites</button>
      </div>
      <select class="ver-select" id="ver-filter" title="Filter by address verification evidence">
        <option value="all">All Verification Tiers</option>
        <option value="ic_table">&#10003; Mono IC Table</option>
        <option value="decompiled">&#10003; Decompiled</option>
        <option value="disasm">&#10003; Disassembly</option>
        <option value="structural">&#10003; Structural / XRef</option>
        <option value="bytes">&#10003; Exe Bytes</option>
        <option value="runtime">&#10003; Live / Emulator</option>
        <option value="fn_entry">&#10003; Ghidra Fn Entry</option>
        <option value="bijection">&#10003; 1-to-1 CFG Bijection (Unnamed)</option>
      </select>
      <button class="pill" id="unnamed-toggle" style="display:none" title="Browse unnamed CFG-indexed functions (hex & #ID searches always include them automatically)">Include Unnamed</button>
      <div class="pill-group">
        <button class="pill active" id="mode-va" title="Show Ghidra Virtual Addresses (0x00400000 + RVA)">VA (0x400000+)</button>
        <button class="pill" id="mode-rva" title="Show Relative Virtual Addresses (offset from ImageBase)">RVA</button>
      </div>
    </section>

    <div class="legend">
      <span><strong>About Verification Badges:</strong> Badges show how each <em>address</em> was proven (Mono <code>.data</code> binding table, decompile, exe bytes, Ghidra function start, or 1-to-1 Steam&harr;Retail CFG bijection). Paste <em>any</em> Ghidra hex address to find its permanent <code>s3al</code> ID!</span>
      <span>Hover any badge for exact proof details.</span>
    </div>

    <div class="nearest-banner" id="nearest-banner"></div>

    <div class="status-row">
      <span id="results-summary">Loading symbols...</span>
      <span>Click any hex address or C++ SDK snippet to copy</span>
    </div>

    <div class="table-wrap">
      <table>
        <thead>
          <tr id="table-head">
            <th>ID</th>
            <th>Symbol</th>
            <th>Verified / Kind</th>
          </tr>
        </thead>
        <tbody id="table-body"></tbody>
      </table>
    </div>
    <button class="load-more" id="load-more-btn">Show more results</button>
  </div>

  <script>
    const DB = __S3AL_JSON_PAYLOAD__;
    const PAGE_SIZE = 200;
    const DOCS_BASE = "https://github.com/rodneypantonial/sims3-modernization/tree/main/";

    const VER_LABELS = {
      ic_table: "\u2713 IC Table",
      runtime: "\u2713 Live / Emu",
      decompiled: "\u2713 Decompiled",
      disasm: "\u2713 Disasm",
      bytes: "\u2713 Exe Bytes",
      structural: "\u2713 Verified",
      fn_entry: "\u2713 Fn Entry",
      bijection: "\u2713 Bijection",
      unverified: "Unverified",
    };

    // Hydrate compact unnamed function tuples `[id, rva0, rva1, ...]`
    const UNNAMED_ENTRIES = (DB.unnamed || []).map((row) => {
      const id = row[0];
      const rvas = row.slice(1);
      const anchorRva = rvas[1] || rvas[0] || 0;
      const anchorBase = (DB.versions[1] ? DB.versions[1].base : 0x400000);
      const subLabel = anchorRva
        ? ("sub_" + ((anchorBase + anchorRva) >>> 0).toString(16).toUpperCase().padStart(8, "0"))
        : ("sub_id_" + id);
      return {
        id: id,
        name: subLabel,
        unnamed: true,
        cpp: "",
        kind: "function",
        vtier: "bijection",
        vdetail: "1-to-1 CFG & x86-32 instruction bijection across Steam 1.67 and DVD/Retail 1.67",
        sig: "",
        comment: "",
        rvas: rvas,
        search: id + " " + subLabel.toLowerCase(),
      };
    });

    const ALL_ENTRIES = DB.entries.concat(UNNAMED_ENTRIES);

    let showVA = true;
    let activeKind = "all";
    let activeVer = "all";
    let showUnnamed = false;
    let filtered = [];
    let renderedCount = 0;

    function hex32(n) {
      return "0x" + (n >>> 0).toString(16).toUpperCase().padStart(8, "0");
    }

    function escapeHtml(s) {
      return String(s)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;");
    }

    function parseHexQuery(raw) {
      if (/^0x[0-9a-fA-F]+$/.test(raw)) {
        return parseInt(raw, 16);
      }
      if (/^[0-9a-fA-F]{6,8}$/.test(raw)) {
        const hasHexLetter = /[a-fA-F]/.test(raw);
        const hasLeadingZero = raw.startsWith("0");
        if (hasHexLetter || hasLeadingZero) {
          return parseInt(raw, 16);
        }
      }
      return null;
    }

    function initHeader() {
      document.getElementById("rev-badge").textContent = "DB Rev " + DB.db_revision;
      document.getElementById("named-badge").textContent = DB.entries.length.toLocaleString() + " Named";

      if (UNNAMED_ENTRIES.length > 0) {
        const totalBadge = document.getElementById("total-badge");
        totalBadge.style.display = "inline-block";
        totalBadge.textContent = ALL_ENTRIES.length.toLocaleString() + " Total Indexed";

        const unBtn = document.getElementById("unnamed-toggle");
        unBtn.style.display = "inline-block";
        unBtn.textContent = "Include Unnamed (" + UNNAMED_ENTRIES.length.toLocaleString() + ")";
      }

      const cardsEl = document.getElementById("version-cards");
      const headEl = document.getElementById("table-head");

      DB.versions.forEach((v, idx) => {
        const mappedTotal = ALL_ENTRIES.reduce((acc, e) => acc + (e.rvas[idx] ? 1 : 0), 0);
        const pct = ALL_ENTRIES.length ? ((mappedTotal / ALL_ENTRIES.length) * 100).toFixed(1) : "0.0";
        const tdsText = v.tds ? ("PE " + hex32(v.tds)) : "Help Wanted (PE pending)";

        const card = document.createElement("div");
        card.className = "card";
        card.innerHTML =
          '<div class="card-title"><span>' + escapeHtml(v.display_name) + '</span><span>' + pct + '%</span></div>' +
          '<div class="card-meta">' + escapeHtml(v.exe) + ' &bull; ' + escapeHtml(tdsText) + ' &bull; ' + mappedTotal.toLocaleString() + ' mapped</div>' +
          '<div class="bar"><div style="width:' + pct + '%"></div></div>';
        cardsEl.appendChild(card);

        const th = document.createElement("th");
        th.textContent = v.key;
        headEl.appendChild(th);
      });

      const copyTh = document.createElement("th");
      copyTh.textContent = "C++ SDK";
      headEl.appendChild(copyTh);

      const params = new URLSearchParams(window.location.search);
      if (params.get("q")) {
        document.getElementById("search-input").value = params.get("q");
      }
    }

    function computeNearest(addrVal) {
      const lines = [];
      DB.versions.forEach((v, vIdx) => {
        const cands = [];
        if (addrVal >= v.base) {
          const r = addrVal - v.base;
          if (!v.size || r < v.size) cands.push(r);
        }
        if (addrVal > 0 && (!v.size || addrVal < v.size) && !cands.includes(addrVal)) {
          cands.push(addrVal);
        }
        let bestDelta = null;
        let bestEntry = null;
        let bestRva = 0;
        for (const e of ALL_ENTRIES) {
          const erva = e.rvas[vIdx];
          if (!erva) continue;
          for (const c of cands) {
            if (erva <= c && (bestDelta === null || (c - erva) < bestDelta)) {
              bestDelta = c - erva;
              bestEntry = e;
              bestRva = erva;
            }
          }
        }
        if (bestEntry !== null) {
          lines.push(
            "<li><strong>" + escapeHtml(v.key) + "</strong>: #" + bestEntry.id + " " +
            escapeHtml(bestEntry.name) + " + 0x" + bestDelta.toString(16).toUpperCase() +
            " (VA " + hex32(v.base + bestRva) + ", RVA " + hex32(bestRva) + ")</li>"
          );
        }
      });
      return lines;
    }

    function runFilter() {
      const raw = document.getElementById("search-input").value.trim();
      const nearestEl = document.getElementById("nearest-banner");
      nearestEl.style.display = "none";
      nearestEl.innerHTML = "";

      const url = new URL(window.location.href);
      if (raw) url.searchParams.set("q", raw);
      else url.searchParams.delete("q");
      window.history.replaceState(null, "", url);

      const exactHashId = /^#([0-9]+)$/.test(raw) ? parseInt(raw.slice(1), 10) : null;
      const hexVal = exactHashId === null ? parseHexQuery(raw) : null;
      const isPlainInt = exactHashId === null && hexVal === null && /^[0-9]+$/.test(raw);
      const plainIntVal = isPlainInt ? parseInt(raw, 10) : null;
      const needle = raw.toLowerCase();

      // Automatically include unnamed functions whenever searching by hex address, #ID, plain ID,
      // sub_XXXX, or when activeVer === 'bijection' or showUnnamed is enabled!
      const pool = (
        showUnnamed ||
        activeVer === "bijection" ||
        exactHashId !== null ||
        hexVal !== null ||
        isPlainInt ||
        needle.startsWith("sub_")
      ) ? ALL_ENTRIES : DB.entries;

      filtered = pool.filter((e) => {
        if (activeKind !== "all" && e.kind !== activeKind) return false;
        if (activeVer !== "all" && e.vtier !== activeVer) return false;
        if (!raw) return true;

        if (exactHashId !== null) return e.id === exactHashId;
        if (hexVal !== null) {
          for (let i = 0; i < DB.versions.length; i++) {
            const rva = e.rvas[i];
            if (!rva) continue;
            if (rva === hexVal || (DB.versions[i].base + rva) === hexVal) return true;
          }
          return false;
        }
        if (isPlainInt) {
          if (e.id === plainIntVal) return true;
          return !e.unnamed && e.search.includes(needle);
        }
        return e.search.includes(needle);
      });

      if (isPlainInt) {
        filtered.sort((a, b) => (a.id === plainIntVal ? -1 : b.id === plainIntVal ? 1 : a.id - b.id));
      }

      if (hexVal !== null && filtered.length === 0) {
        const nearestLines = computeNearest(hexVal);
        if (nearestLines.length > 0) {
          nearestEl.innerHTML =
            "<strong>No exact symbol at " + hex32(hexVal) + ".</strong> Nearest preceding indexed function/symbol per build:" +
            '<ul class="nearest-list">' + nearestLines.join("") + "</ul>";
          nearestEl.style.display = "block";
        }
      }

      renderedCount = 0;
      document.getElementById("table-body").innerHTML = "";
      renderNextPage();
    }

    function renderNextPage() {
      const tbody = document.getElementById("table-body");
      const end = Math.min(renderedCount + PAGE_SIZE, filtered.length);
      const frag = document.createDocumentFragment();

      for (let i = renderedCount; i < end; i++) {
        const e = filtered[i];
        const tr = document.createElement("tr");

        let docsHtml = "";
        if (e.docs && e.docs.length) {
          docsHtml = e.docs.map((d) => {
            return '<a class="doc-badge" href="' + DOCS_BASE + 'docs" target="_blank" rel="noopener" title="sims3-modernization reference: ' + escapeHtml(d) + '">' + escapeHtml(d) + "</a>";
          }).join("");
        }

        const verLabel = VER_LABELS[e.vtier] || VER_LABELS.structural;
        const verTooltip = e.vdetail
          ? ("Address verified via: " + e.vdetail + (e.unnamed ? "" : " (proves address; name is community/RE label)"))
          : "Unverified community address";

        const nameCls = e.unnamed ? "sym-name unnamed" : "sym-name";
        let html =
          '<td class="id-cell">#' + e.id + "</td>" +
          "<td>" +
            '<div class="sym-header"><span class="' + nameCls + '">' + escapeHtml(e.name) + "</span>" + docsHtml + "</div>" +
            (e.sig ? '<div class="sym-sig">' + escapeHtml(e.sig) + "</div>" : "") +
            (e.comment ? '<div class="sym-note">' + escapeHtml(e.comment) + "</div>" : "") +
          "</td>" +
          '<td><div class="tag-row">' +
            '<span class="ver-badge ver-' + escapeHtml(e.vtier) + '" title="' + escapeHtml(verTooltip) + '">' + escapeHtml(verLabel) + "</span>" +
            '<span class="kind-tag">' + escapeHtml(e.kind) + "</span>" +
          "</div></td>";

        for (let vIdx = 0; vIdx < DB.versions.length; vIdx++) {
          const rva = e.rvas[vIdx];
          if (rva) {
            const val = hex32(showVA ? (DB.versions[vIdx].base + rva) : rva);
            html += '<td class="addr" data-copy="' + val + '" title="Click to copy ' + val + '">' + val + "</td>";
          } else {
            html += '<td class="addr unmapped">&mdash;</td>';
          }
        }

        const cppToken = e.cpp ? ("s3al::id::" + e.cpp) : ("s3al::resolve(" + e.id + "u)");
        html +=
          '<td><button class="copy-btn" data-copy="' + escapeHtml(cppToken) + '">' +
          escapeHtml(cppToken) + "</button></td>";

        tr.innerHTML = html;
        frag.appendChild(tr);
      }

      tbody.appendChild(frag);
      renderedCount = end;

      document.getElementById("results-summary").textContent =
        "Showing " + renderedCount.toLocaleString() + " of " + filtered.length.toLocaleString() + " matching entry(s)";
      document.getElementById("load-more-btn").style.display =
        renderedCount < filtered.length ? "block" : "none";
    }

    document.addEventListener("click", (ev) => {
      const copyTarget = ev.target.closest("[data-copy]");
      if (!copyTarget) return;
      const text = copyTarget.getAttribute("data-copy");
      navigator.clipboard.writeText(text).then(() => {
        const prev = copyTarget.textContent;
        copyTarget.textContent = "Copied!";
        setTimeout(() => { copyTarget.textContent = prev; }, 800);
      });
    });

    document.getElementById("search-input").addEventListener("input", runFilter);
    document.getElementById("load-more-btn").addEventListener("click", renderNextPage);
    document.getElementById("ver-filter").addEventListener("change", (ev) => {
      activeVer = ev.target.value;
      runFilter();
    });

    document.getElementById("unnamed-toggle").addEventListener("click", (ev) => {
      showUnnamed = !showUnnamed;
      ev.currentTarget.classList.toggle("active", showUnnamed);
      runFilter();
    });

    document.getElementById("kind-filters").addEventListener("click", (ev) => {
      const pill = ev.target.closest(".pill");
      if (!pill) return;
      document.querySelectorAll("#kind-filters .pill").forEach((el) => el.classList.remove("active"));
      pill.classList.add("active");
      activeKind = pill.getAttribute("data-kind");
      runFilter();
    });

    document.getElementById("mode-va").addEventListener("click", () => {
      showVA = true;
      document.getElementById("mode-va").classList.add("active");
      document.getElementById("mode-rva").classList.remove("active");
      runFilter();
    });

    document.getElementById("mode-rva").addEventListener("click", () => {
      showVA = false;
      document.getElementById("mode-rva").classList.add("active");
      document.getElementById("mode-va").classList.remove("active");
      runFilter();
    });

    initHeader();
    runFilter();
  </script>
</body>
</html>
"""


def build_site(
    versions_path: Path,
    addresses_path: Path,
    logo_path: Path | None,
    out_dir: Path,
    functions_path: Path | None = None,
) -> Path:
    versions_doc = json.loads(versions_path.read_text(encoding="utf-8"))
    addresses_doc = json.loads(addresses_path.read_text(encoding="utf-8"))

    if functions_path is None:
        default_csv = addresses_path.parent / "functions.csv"
        if default_csv.exists():
            functions_path = default_csv

    versions = []
    version_keys = []
    for v in versions_doc.get("versions", []):
        key = v["key"]
        version_keys.append(key)
        versions.append(
            {
                "key": key,
                "display_name": v.get("display_name", key),
                "exe": v.get("executable_name", "TS3W.exe"),
                "base": parse_u32(v.get("default_image_base", "0x00400000"), f"{key}.base"),
                "size": parse_u32(v.get("size_of_image", 0), f"{key}.size"),
                "tds": parse_u32(v.get("time_date_stamp", 0), f"{key}.tds"),
            }
        )

    entries = []
    for item in sorted(addresses_doc.get("addresses", []), key=lambda e: int(e["id"])):
        eid = int(item["id"])
        name = (item.get("name") or "").strip()
        cpp = item.get("cpp_identifier") or sanitize_cpp_identifier(name)
        kind = (item.get("kind") or "unknown").strip().lower()
        sig = (item.get("signature") or "").strip()
        raw_comment = (item.get("comment") or "").strip()
        vtier, vdetail, clean_comment, doc_refs = parse_comment_metadata(eid, raw_comment)

        rvas_dict = item.get("rvas") or {}
        rvas = [parse_u32(rvas_dict.get(k), f"id[{eid}].{k}") for k in version_keys]
        search_blob = f"{eid} {name} {cpp} {kind} {sig} {raw_comment}".lower()

        row: dict = {
            "id": eid,
            "name": name or f"<unnamed_{eid}>",
            "cpp": cpp,
            "kind": kind,
            "vtier": vtier,
            "vdetail": vdetail,
            "sig": sig,
            "comment": clean_comment,
            "rvas": rvas,
            "search": search_blob,
        }
        if doc_refs:
            row["docs"] = doc_refs
        entries.append(row)

    unnamed_tuples: list[list[int]] = []
    for u in load_unnamed_functions_csv(functions_path):
        uid = int(u["id"])
        urvas = u.get("rvas") or {}
        tuple_row = [uid] + [parse_u32(urvas.get(k), f"csv[{uid}].{k}") for k in version_keys]
        unnamed_tuples.append(tuple_row)

    payload = {
        "db_revision": int(addresses_doc.get("db_revision", 1)),
        "versions": versions,
        "entries": entries,
        "unnamed": unnamed_tuples,
    }

    json_str = json.dumps(payload, separators=(",", ":")).replace("</", "<\\/")
    html = HTML_TEMPLATE.replace("__S3AL_JSON_PAYLOAD__", json_str)

    out_dir.mkdir(parents=True, exist_ok=True)
    index_path = out_dir / "index.html"
    index_path.write_text(html, encoding="utf-8")
    (out_dir / ".nojekyll").write_text("", encoding="utf-8")

    if logo_path and logo_path.exists():
        shutil.copy2(logo_path, out_dir / "seal_logo.png")

    print(
        f"[s3al] Built static Symbol Browser at {index_path} "
        f"({len(entries):,} named + {len(unnamed_tuples):,} unnamed = "
        f"{len(entries) + len(unnamed_tuples):,} total across {len(versions)} builds)"
    )
    return index_path


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="Build static GitHub Pages Symbol Browser.")
    parser.add_argument(
        "--versions",
        type=Path,
        default=repo_root / "database" / "versions.json",
    )
    parser.add_argument(
        "--addresses",
        type=Path,
        default=repo_root / "database" / "addresses.json",
    )
    parser.add_argument(
        "--functions",
        type=Path,
        default=None,
    )
    parser.add_argument(
        "--logo",
        type=Path,
        default=repo_root / "assets" / "seal_logo.png",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=repo_root / "site",
    )
    args = parser.parse_args()

    build_site(args.versions, args.addresses, args.logo, args.out_dir, args.functions)
    return 0


if __name__ == "__main__":
    sys.exit(main())
