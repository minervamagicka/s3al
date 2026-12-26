#!/usr/bin/env python3
"""
Generates a zero-dependency static HTML Symbol Browser from database/versions.json
and database/addresses.json for deployment to GitHub Pages.

Usage:
  python tools/build_site.py --out-dir site
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

from build_db import parse_u32, sanitize_cpp_identifier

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
      --warn: #f2cc60;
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
    .container { max-width: 1280px; margin: 0 auto; padding: 28px 20px 64px; }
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
      gap: 12px;
      flex-wrap: wrap;
      margin-top: 22px;
      align-items: center;
    }
    .search-box {
      flex: 1 1 360px;
      position: relative;
    }
    .search-box input {
      width: 100%;
      padding: 11px 14px;
      border-radius: 10px;
      border: 1px solid var(--border);
      background: var(--panel);
      color: var(--text);
      font-size: 0.95rem;
      outline: none;
    }
    .search-box input:focus { border-color: var(--blue); box-shadow: 0 0 0 3px rgba(88, 166, 255, 0.18); }
    .pill-group { display: flex; gap: 6px; flex-wrap: wrap; }
    .pill {
      padding: 8px 12px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--panel);
      color: var(--muted);
      font-size: 0.84rem;
      font-weight: 600;
      cursor: pointer;
      user-select: none;
    }
    .pill:hover { color: var(--text); background: var(--panel-hover); }
    .pill.active { background: var(--blue-soft); border-color: var(--blue); color: var(--text); }
    .nearest-banner {
      display: none;
      margin-top: 16px;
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
      font-size: 0.85rem;
    }
    .table-wrap {
      margin-top: 10px;
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 12px;
      overflow-x: auto;
    }
    table { width: 100%; border-collapse: collapse; text-align: left; font-size: 0.88rem; }
    th {
      padding: 11px 14px;
      background: rgba(11, 16, 27, 0.55);
      color: var(--muted);
      font-weight: 600;
      font-size: 0.78rem;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      border-bottom: 1px solid var(--border);
      white-space: nowrap;
    }
    td { padding: 11px 14px; border-bottom: 1px solid rgba(38, 53, 82, 0.55); vertical-align: top; }
    tr:last-child td { border-bottom: none; }
    tr:hover td { background: rgba(255, 255, 255, 0.02); }
    .mono { font-family: var(--mono); }
    .id-cell { font-family: var(--mono); color: var(--muted); white-space: nowrap; }
    .sym-name { font-family: var(--mono); font-weight: 600; color: var(--text); word-break: break-all; }
    .sym-sig { font-family: var(--mono); font-size: 0.77rem; color: var(--muted); margin-top: 3px; }
    .sym-note { font-size: 0.8rem; color: var(--muted); margin-top: 3px; }
    .kind-tag {
      display: inline-block;
      padding: 2px 8px;
      border-radius: 6px;
      font-size: 0.73rem;
      font-family: var(--mono);
      background: rgba(255, 255, 255, 0.06);
      color: var(--muted);
    }
    .addr { font-family: var(--mono); font-size: 0.82rem; white-space: nowrap; }
    .addr.unmapped { color: rgba(142, 163, 195, 0.38); }
    .copy-btn {
      padding: 4px 9px;
      border-radius: 6px;
      border: 1px solid var(--border);
      background: rgba(13, 19, 31, 0.7);
      color: var(--blue);
      font-family: var(--mono);
      font-size: 0.75rem;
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
          <p>Interactive cross-version symbol &amp; address explorer for Sims 3 <code>.asi</code> modders</p>
        </div>
      </div>
      <div class="badges">
        <span class="badge green" id="rev-badge">DB Rev —</span>
        <span class="badge" id="count-badge">0 Symbols</span>
        <a class="badge" href="https://github.com/minervamagicka/s3al" target="_blank" rel="noopener">GitHub Repo &rarr;</a>
      </div>
    </header>

    <section class="cards" id="version-cards"></section>

    <section class="controls">
      <div class="search-box">
        <input id="search-input" type="search" placeholder="Search by symbol name, ID, comment, or paste a hex VA / RVA (e.g. 0x00F7FD51)..." autocomplete="off" autofocus />
      </div>
      <div class="pill-group" id="kind-filters">
        <button class="pill active" data-kind="all">All</button>
        <button class="pill" data-kind="function">Functions</button>
        <button class="pill" data-kind="data">Data</button>
        <button class="pill" data-kind="vtable">VTables</button>
        <button class="pill" data-kind="patch_site">Patch Sites</button>
      </div>
      <div class="pill-group">
        <button class="pill active" id="mode-va" title="Show Ghidra Virtual Addresses (0x00400000 + RVA)">VA (0x400000+)</button>
        <button class="pill" id="mode-rva" title="Show Relative Virtual Addresses (offset from ImageBase)">RVA</button>
      </div>
    </section>

    <div class="nearest-banner" id="nearest-banner"></div>

    <div class="status-row">
      <span id="results-summary">Loading symbols...</span>
      <span>Click any <code>s3al::id::*</code> button to copy its C++ identifier</span>
    </div>

    <div class="table-wrap">
      <table>
        <thead>
          <tr id="table-head">
            <th>ID</th>
            <th>Symbol</th>
            <th>Kind</th>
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

    let showVA = true;
    let activeKind = "all";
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

    function initHeader() {
      document.getElementById("rev-badge").textContent = "DB Rev " + DB.db_revision;
      document.getElementById("count-badge").textContent = DB.entries.length.toLocaleString() + " Symbols";

      const cardsEl = document.getElementById("version-cards");
      const headEl = document.getElementById("table-head");

      DB.versions.forEach((v, idx) => {
        const mapped = DB.entries.reduce((acc, e) => acc + (e.rvas[idx] ? 1 : 0), 0);
        const pct = DB.entries.length ? ((mapped / DB.entries.length) * 100).toFixed(1) : "0.0";
        const tdsText = v.tds ? ("PE " + hex32(v.tds)) : "Help Wanted (PE pending)";

        const card = document.createElement("div");
        card.className = "card";
        card.innerHTML =
          '<div class="card-title"><span>' + escapeHtml(v.display_name) + '</span><span>' + pct + '%</span></div>' +
          '<div class="card-meta">' + escapeHtml(v.exe) + ' &bull; ' + escapeHtml(tdsText) + ' &bull; ' + mapped.toLocaleString() + ' mapped</div>' +
          '<div class="bar"><div style="width:' + pct + '%"></div></div>';
        cardsEl.appendChild(card);

        const th = document.createElement("th");
        th.textContent = v.key;
        headEl.appendChild(th);
      });

      const copyTh = document.createElement("th");
      copyTh.textContent = "C++ SDK";
      headEl.appendChild(copyTh);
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
        for (const e of DB.entries) {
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

      const isHex = /^0x[0-9a-fA-F]+$/.test(raw);
      const hexVal = isHex ? parseInt(raw, 16) : null;
      const isInt = /^[0-9]+$/.test(raw);
      const intVal = isInt ? parseInt(raw, 10) : null;
      const needle = raw.toLowerCase();

      filtered = DB.entries.filter((e) => {
        if (activeKind !== "all" && e.kind !== activeKind) return false;
        if (!raw) return true;
        if (isHex) {
          for (let i = 0; i < DB.versions.length; i++) {
            const rva = e.rvas[i];
            if (!rva) continue;
            if (rva === hexVal || (DB.versions[i].base + rva) === hexVal) return true;
          }
          return false;
        }
        if (isInt && e.id === intVal) return true;
        return e.search.includes(needle);
      });

      if (isHex && filtered.length === 0) {
        const nearestLines = computeNearest(hexVal);
        if (nearestLines.length > 0) {
          nearestEl.innerHTML =
            "<strong>No exact symbol at " + hex32(hexVal) + ".</strong> Nearest preceding symbol per build:" +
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

        let html =
          '<td class="id-cell">#' + e.id + "</td>" +
          "<td>" +
            '<div class="sym-name">' + escapeHtml(e.name) + "</div>" +
            (e.sig ? '<div class="sym-sig">' + escapeHtml(e.sig) + "</div>" : "") +
            (e.comment ? '<div class="sym-note">' + escapeHtml(e.comment) + "</div>" : "") +
          "</td>" +
          '<td><span class="kind-tag">' + escapeHtml(e.kind) + "</span></td>";

        for (let vIdx = 0; vIdx < DB.versions.length; vIdx++) {
          const rva = e.rvas[vIdx];
          if (rva) {
            const val = showVA ? (DB.versions[vIdx].base + rva) : rva;
            html += '<td class="addr">' + hex32(val) + "</td>";
          } else {
            html += '<td class="addr unmapped">&mdash;</td>';
          }
        }

        const cppToken = e.cpp ? ("s3al::id::" + e.cpp) : String(e.id);
        html +=
          '<td><button class="copy-btn" data-copy="' + escapeHtml(cppToken) + '">' +
          escapeHtml(cppToken) + "</button></td>";

        tr.innerHTML = html;
        frag.appendChild(tr);
      }

      tbody.appendChild(frag);
      renderedCount = end;

      document.getElementById("results-summary").textContent =
        "Showing " + renderedCount.toLocaleString() + " of " + filtered.length.toLocaleString() + " matching symbol(s)";
      document.getElementById("load-more-btn").style.display =
        renderedCount < filtered.length ? "block" : "none";
    }

    document.addEventListener("click", (ev) => {
      const btn = ev.target.closest(".copy-btn");
      if (!btn) return;
      const text = btn.getAttribute("data-copy");
      navigator.clipboard.writeText(text).then(() => {
        const prev = btn.textContent;
        btn.textContent = "Copied!";
        setTimeout(() => { btn.textContent = prev; }, 900);
      });
    });

    document.getElementById("search-input").addEventListener("input", runFilter);
    document.getElementById("load-more-btn").addEventListener("click", renderNextPage);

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
) -> Path:
    versions_doc = json.loads(versions_path.read_text(encoding="utf-8"))
    addresses_doc = json.loads(addresses_path.read_text(encoding="utf-8"))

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
        comment = (item.get("comment") or "").strip()
        rvas_dict = item.get("rvas") or {}
        rvas = [parse_u32(rvas_dict.get(k), f"id[{eid}].{k}") for k in version_keys]
        search_blob = f"{eid} {name} {cpp} {kind} {sig} {comment}".lower()

        entries.append(
            {
                "id": eid,
                "name": name or f"<unnamed_{eid}>",
                "cpp": cpp,
                "kind": kind,
                "sig": sig,
                "comment": comment,
                "rvas": rvas,
                "search": search_blob,
            }
        )

    payload = {
        "db_revision": int(addresses_doc.get("db_revision", 1)),
        "versions": versions,
        "entries": entries,
    }

    # Escape `</` so embedded JSON can never prematurely close `<script>`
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
        f"({len(entries)} symbols across {len(versions)} builds)"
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

    build_site(args.versions, args.addresses, args.logo, args.out_dir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
