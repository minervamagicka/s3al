# Symbol Recovery Roadmap (`s3al`)

At **database revision `63`**, `s3al` indexes **`52,518` contiguous IDs** (`1..52518`) with **100.00% parity** across DVD/Retail 1.67 and Steam 1.67:

- **Named symbols:** `21,591` (**41.11%**) — `20,137` functions, `1,336` vtables, `97` data globals, `21` patch sites
- **Unnamed functions:** `30,927` (**58.89%**) in `database/functions.csv` (all already callable at runtime by permanent numeric ID via `s3al::resolve(id)`)

Every remaining unnamed function is accounted for quantitatively by [`tools/census_unnamed.py`](../tools/census_unnamed.py), which classifies the entire binary into **7 mutually exclusive, priority-ordered recovery tiers** and exports prioritized JSON workpacks.

## Running the Census & Generating Workpacks

```powershell
# Fast database-only summary (no executable required):
python tools/census_unnamed.py

# Full PE structural census across all 30,927 unnamed functions + prioritized JSON workpacks:
python tools/census_unnamed.py --exe "C:\Path\To\TS3W.exe" --export-workpacks workpacks/
```

Generated workpacks:
- `census_summary.json` — revision and exact tier counts
- `top_unnamed_vtables.json` — top 200 unnamed `.rdata` vtables ranked by unnamed slot count
- `tier1_named_vtable_slots.json` — unnamed virtual methods sitting in already-named `vt_*` vtables
- `tier3_string_or_tag_anchored.json` — unnamed functions referencing ASCII or UTF-16LE literals
- `tier4_exclusive_callee_of_named.json` — unnamed helpers whose direct callers are all already named
- `tier6_crt_init_or_data_callback.json` — `.CRT$XCU` dynamic initializers and `.data` function pointers

## Post-Round-56 Structural Census (`rev=63`)

Rounds 46–56 (Waves 96–106, expanded-filter parallel multi-agent RE waves closing UTF-16LE/indirect/raw-PE string, callback, descriptor-table, subobject-vtable, shared-base-slot, middleware-band, singleton-peer, orchestrator, and non-leaf exclusive-caller blind spots) added **`+3,979` net-new verified symbols** vs. `rev=52` (`3,654` functions promoted + `325` Steam-matched `.rdata` vtables; **`+9,105`** vs. `rev=41`, **`+10,770`** vs. `rev=30`, and **`+12,706`** vs. PR #5 base `8,885`), pushing named coverage from **`33.74%` → `41.11%`** (over **41%** of `TS3W.exe` and **`20,137` named functions**!):

- **Expanded-Filter Campaign Summary (Rounds 46–56):**
  - Round 46 (`rev=53`, `+521`): `325` Steam-matched subobject/inline vtables + `55` writers + `141` auto-attached exclusive `DeletingDtor`s (`13` shards)
  - Round 47 (`rev=54`, `+530`): newly-unlocked exclusive & shared base-class virtual overrides (`20` shards)
  - Round 48 (`rev=55`, `+535`): callbacks, `.rdata` descriptor-table entries & newly-uncovered UTF-16LE/PE strings (`16` shards)
  - Round 49 (`rev=56`, `+782`): Core EA Middleware, Expat XML & Font Fusion/T2K (`20` shards — `431` Tier 7b hits!)
  - Round 50 (`rev=57`, `+528`): Audio DSP/SND/EALayer3 & On2 VP6/FLV/CRT (`20` shards — `391` Tier 7b hits!)
  - Round 51 (`rev=58`, `+64`): `.CRT$XCU` static initializers & shared singleton peers (`11` shards)
  - Round 52 (`rev=59`, `+228`): multi-callee orchestrators (`>= 4` named callees, `15` shards)
  - Round 53 (`rev=60`, `+468`): exclusive-caller non-leaf functions (`100%` callers named, `20` shards)
  - Round 54 (`rev=61`, `+196`): exhaustive Core EA Middleware, Expat & Font Fusion/T2K pass 2 (`7` shards)
  - Round 55 (`rev=62`, `+6`): exhaustive Audio/High-band static init pairs pass 2 (`7` shards)
  - Round 56 (`rev=63`, `+121`): second-order harvest of newly-unlocked virtual slots & sandwiched leaves (`3` shards)
- **Major Band Jumps (`rev=52 → rev=63`):**
  - **Core Engine / `EAIO` / `EAText` / `UTFXml` / `Expat` / `T2K`:** **`21.2% → 54.4%`** (`704 → 1,807`, **`+33.2` pts**)
  - **Audio DSP / SND / Codecs (`EALayer3` / `rw_audio_core`):** **`11.6% → 47.4%`** (`213 → 867`, **`+35.8` pts**)
  - **Low Engine / EACOM / UTFFoundation:** **`30.0% → 41.1%`** (`181 → 248`, **`+11.1` pts**)
  - **UTFWin / UI Core:** **`29.6% → 39.9%`** (`779 → 1,051`, **`+10.3` pts**)
  - **Embedded Libraries Saturated:** Lua **`95.7%`** (`35` left), Media/Compression **`92.0%`** (`47` left), Mono VM/`eglib`/Boehm GC **`87.0%`** (`281` left)
- **Deep Frontier Collapse:** **Tier 7b (deep internal > 32B)** dropped **`9,209 → 6,430`** (`-2,779` vs. `rev=52`; **`-4,498`** vs. `rev=41`; **`-5,476`** vs. `rev=30`!), and unnamed `.rdata` vtables dropped **`694 → 537`** (`-157` vs. `rev=52`, **`-374`** vs. `rev=30`!).

### Mutually Exclusive Unnamed-Function Tiers

| Tier | Classification | Count (`rev=63`) | Delta vs `rev=52` | % of Unnamed | Primary Recovery Strategy |
| :--- | :--- | ---: | ---: | ---: | :--- |
| **Tier 1** | Named-vtable virtual slots (`1,336` `vt_*` already known) | `3,015` | `+350` | `9.7%` | Propagate shared interface slot contracts across the `325` newly named subobject & primary vtables |
| **Tier 2** | Unnamed-vtable virtual slots (`537` `.rdata` vtables, >= 4 slots) | `2,377` | `-1,169` | `7.7%` | Name remaining giant/unreferenced vtables via `AsType` switches and slot-contract diffs |
| **Tier 3** | ASCII or UTF-16LE string / allocator-tag anchored | `2,179` | `-183` | `7.0%` | Remaining short/ambiguous literal references & indirect table strings |
| **Tier 4** | Exclusive callees of named functions (all direct `E8` callers named) | `4,201` | `+60` | `13.6%` | Context-guided analysis with `>4`-subcallee chains as callers fill in |
| **Tier 5** | 1-hop neighbors of named functions (at least 1 named caller or callee) | `10,169` | `+426` | `32.9%` | Iterative wave propagation as Tiers 1–4 expand the named frontier |
| **Tier 6** | `.CRT$XCU` static initializers & `.data` callbacks | `957` | `-120` | `3.1%` | Match remaining initializer → global singleton & `atexit` destructor pairs |
| **Tier 7a** | Deep/isolated micro-leaves (`<= 32` bytes) | `1,599` | `-239` | `5.2%` | Automated field-offset getter/setter, stub, and template/COMDAT classification |
| **Tier 7b** | Deep internal functions (`> 32` bytes, 2+ hops from named frontier) | `6,430` | `-2,779` | `20.8%` | Gameplay/World/Lot/CAS subsystem clustering & community propagation |
| **Total** | **Exact Sum Check** | **`30,927`** | **`-3,654`** | **`100.0%`** | **Every indexed unnamed function accounted for** |

### Address-Band Coverage (`rev=63` vs `rev=52`)

| Address Band | Named | Unnamed | % Named (`rev=63`) | Was (`rev=52`) |
| :--- | ---: | ---: | ---: | ---: |
| Low Engine / EACOM / UTFFoundation (`0x00001000..0x00019000`) | `248` | `355` | **`41.1%`** | `30.0%` |
| Static Media & Compression (`JPEG`/`Gimex`/`zlib`/`libpng`, `0x00019000..0x00046000`) | `541` | `47` | **`92.0%`** | `92.0%` |
| Core Engine / `EAIO` / `EAText` / `UTFXml` / `Expat` / `T2K` (`0x00046000..0x00100000`) | `1,807` | `1,514` | **`54.4%`** | `21.2%` |
| `UTFWin` / UI Core (`0x00100000..0x00170000`) | `1,051` | `1,583` | **`39.9%`** | `29.6%` |
| Animation / CAS / Renderer (`0x00170000..0x00340000`) | `3,194` | `5,602` | **`36.3%`** | `32.2%` |
| Scripting / SACS / Routing / Audio (`0x00340000..0x00530000`) | `4,070` | `4,710` | **`46.4%`** | `41.4%` |
| Objects / World / Lot / Gameplay (`0x00530000..0x00A44000`) | `5,074` | `13,909` | **`26.7%`** | `23.4%` |
| Embedded Mono VM / `eglib` / Boehm GC (`0x00A44000..0x00AC2000`) | `1,884` | `281` | **`87.0%`** | `85.3%` |
| Audio DSP / SND / Codecs (`0x00AC2000..0x00B4A600`) | `867` | `963` | **`47.4%`** | `11.6%` |
| Lua 5.1.4 / LuaXML / LuaSocket (`0x00B4A600..0x00B6A500`) | `783` | `35` | **`95.7%`** | `95.6%` |
| CRT / STL / High Libraries (`0x00B6A500..0x00C00000`) | `618` | `1,928` | **`24.3%`** | `20.5%` |

## 7-Phase Execution Pipeline to Map the Remaining ~30.9k Symbols

1. **Phase 1 — Remaining Giant & Unreferenced VTables (`Tier 2`: `537` vtables, `2,377` fns):**
   Start from the top of `top_unnamed_vtables.json` (`0x00C73EC0` [361 slots / 295 unnamed], `0x00C737E0` [240 / 197], `0x00C568F4` [195 / 174], `0x00C3C020` [149 / 125], `0x00C29E30` [146 / 123]). Trace indirect factory pointers, `AsType` IIDs, and shared-slot diffs to unlock hundreds of methods per class.
2. **Phase 2 — Multi-Owner Interface Slot Contracts (`Tier 1`: `3,015` fns):**
   Apply exact slot-index contracts across the `325` newly named subobject/primary vtables and giant `IWindow`/`LotObject`/`UserTool`/`IService`/`IResource` hierarchies.
3. **Phase 3 — Remaining Short / Indirect Literal Sweep (`Tier 3`: `2,179` fns):**
   Resolve short/generic literal references once owning classes and struct fields are typed.
4. **Phase 4 — Remaining Audio DSP, On2 VP6, gSOAP & MSVC 8.0 CRT/STL:**
   Apply Ghidra FunctionID / exact upstream matching to the remaining `963` Audio DSP/SND functions and `1,928` CRT/STL/High-Library functions (`gSOAP`, `DirtySDK`, `SpeedTreeRT`, MSVC 8.0 STL).
5. **Phase 5 — Iterative Caller- & Orchestrator-Guided Frontier Propagation (`Tiers 4 & 5`: `14,370` fns):**
   Now that **`41.11%`** of `TS3W.exe` is named, `4,201` exclusive callees and `10,169` 1-hop neighbors sit directly adjacent to the named frontier; subsystem-clustered multi-hop propagation unlocks Gameplay/World/Lot/CAS internals.
6. **Phase 6 — `.CRT$XCU` Static Initializers & Micro-Accessors (`Tiers 6 & 7a`: `2,556` fns):**
   Pair remaining `.CRT$XCU` initializers with `atexit` destructors and classify micro-leaf getters/setters (`<= 32` bytes) once class struct fields are recovered.
7. **Phase 7 — Deep Internal Gameplay Subsystems (`Tier 7b`: `6,430` fns):**
   Cluster the remaining 2+-hop internal functions (down from `11,906` at `rev=30`!) by address locality and call-graph community.

## Extending Coverage to EA App `1.69` & Origin `1.69`

Because `TS3.exe` (1.69) is `.ooa`-encrypted on disk, `s3al` never bundles or implements DRM unpacking. When a contributor produces their own clean in-memory unpacked dump of `TS3.exe` (`ea_169` or `origin_169`) locally for Version Tracking:

1. Run `tools/match_retail_167.py` (1-to-1 CFG bijection matching) or Ghidra Version Tracking against Retail 1.67 `TS3W.exe` to propagate all `51,064` indexed functions in one pass (matching ~90%+ structurally, mirroring Retail↔Steam's `100.00%` bijection).
2. Export matched RVAs via `tools/ghidra/export_s3al.py` and merge with `python tools/import_symbols.py <export.json>`.
3. Verify `python tools/build_db.py`, `python tools/query_db.py --stats`, and `python -m unittest discover -s tests -p "test_*.py" -v`.

## Quality & Contribution Rules

- **Zero guesswork:** Every promoted symbol must be verified by hard binary evidence (table/slot layout, string/allocator tag, caller delegation, or exact upstream library match) in Ghidra C decompilation.
- **Cross-build parity:** Every new `vtable` or `data` entry must match 1-to-1 across `retail_167` and `steam_167`.
- **No private artifacts:** Never commit decompiled C bodies, assembly dumps, or local machine paths—only symbol names, RVAs, single-line C prototypes, and concise `[verified: ...]` comments.
- **Preserve permanent IDs:** Always promote unnamed functions via `tools/import_symbols.py` so permanent IDs in `database/functions.csv` move cleanly into `database/addresses.json`.
