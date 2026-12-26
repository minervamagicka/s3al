# Symbol Recovery Roadmap (`s3al`)

At **database revision `82`**, `s3al` indexes **`52,630` contiguous IDs** (`1..52630`) with **100.00% parity** across DVD/Retail 1.67 and Steam 1.67:

- **Named symbols:** `26,646` (**50.63%**) — `25,080` functions (**49.11%** of all `51,064` functions), `1,448` vtables, `97` data globals, `21` patch sites
- **Unnamed functions:** `25,984` (**49.37%**) in `database/functions.csv` (all already callable at runtime by permanent numeric ID via `s3al::resolve(id)`)

> **Milestone:** more than half of every indexed symbol in `TS3W.exe` 1.67 now has a verified name.

Every remaining unnamed function is accounted for quantitatively by [`tools/census_unnamed.py`](../tools/census_unnamed.py), which splits packed MSVC 8.0 `.rdata` vtables at opcode-validated `.text` immediate-VA constructor xrefs, classifies the entire binary into **7 mutually exclusive, priority-ordered recovery tiers**, and exports prioritized JSON workpacks.

## Running the Census & Generating Workpacks

```powershell
# Fast database-only summary (no executable required):
python tools/census_unnamed.py

# Full PE structural census across all 25,984 unnamed functions + prioritized JSON workpacks:
python tools/census_unnamed.py --exe "C:\Path\To\TS3W.exe" --export-workpacks workpacks/
```

Generated workpacks:
- `census_summary.json` — revision and exact tier counts
- `top_unnamed_vtables.json` — top 200 unnamed `.rdata` vtables (packed-boundary-split) ranked by unnamed slot count
- `tier1_named_vtable_slots.json` — unnamed virtual methods sitting in already-named `vt_*` vtables
- `tier3_string_or_tag_anchored.json` — unnamed functions referencing ASCII or UTF-16LE literals
- `tier4_exclusive_callee_of_named.json` — unnamed helpers whose direct callers are all already named
- `tier6_crt_init_or_data_callback.json` — `.CRT$XCU` dynamic initializers and `.data` function pointers

## Post-Round-75 Structural Census (`rev=82`)

Rounds 68–75 (Waves 118–125) added **`+2,106` net-new verified functions** vs. `rev=74`, pushing named coverage from **`46.63%` → `50.63%`**. Totals vs. earlier checkpoints: **`+5,055`** vs. `rev=63`, **`+9,034`** vs. `rev=52`, **`+14,160`** vs. `rev=41`, **`+15,825`** vs. `rev=30`, and **`+17,761`** vs. PR #5 base `8,885`. This round introduced:

- **`FUN_`/`func_0x` call edges** in the live call graph (`+446` edges previously invisible to caller analysis)
- **2-token class prefixes** (`Subsystem_Class_*`) for `.obj` translation-unit clustering and `this+0xNN` field-offset hints
- **Re-awakened passes** that revisit functions seen in early waves (`wave_36..62`) after their callers, callees and `.obj` neighbours were named
- A **stub filter** so constant-return / no-op bodies are never queued for naming

- **Campaign Summary (Rounds 68–75):**
  - Round 68 (`rev=75`, `+425`): `.obj` translation-unit clusters A (`< 0x00580000`, 1- and 2-token prefixes, unseen + re-awakened)
  - Round 69 (`rev=76`, `+234`): `.obj` translation-unit clusters B (`>= 0x00580000`)
  - Round 70 (`rev=77`, `+169`): unseen `100%`-named-caller functions & tight `.obj`-anchored neighbours
  - Round 71 (`rev=78`, `+266`): re-awakened `100%`-named-caller functions (`<= 3` sub-callees)
  - Round 72 (`rev=79`, `+114`): split-bounded named-vtable slots (unseen + re-awakened, shared-base contracts)
  - Round 73 (`rev=80`, `+302`): unseen 1-hop contextual functions (caller/callee bridges, 1-caller leaves, 2-callee anchored)
  - Round 74 (`rev=81`, `+483`): re-awakened orchestrators & caller–callee bridges — **crossed 50%**
  - Round 75 (`rev=82`, `+113`): cascade harvest (partial: 6 of 18 shards completed)
- **Deep Frontier:** **Tier 7b (deep internal > 32B)** dropped **`5,401 → 4,761`** (`-640` vs. `rev=74`; **`-7,145`** vs. `rev=30`'s `11,906`).

### Mutually Exclusive Unnamed-Function Tiers

| Tier | Classification | Count (`rev=82`) | Delta vs `rev=74` | % of Unnamed | Primary Recovery Strategy |
| :--- | :--- | ---: | ---: | ---: | :--- |
| **Tier 1** | Named-vtable virtual slots (`1,448` `vt_*` already known) | `2,183` | `-158` | `8.4%` | Propagate shared interface slot contracts across split-bounded derived vtables |
| **Tier 2** | Unnamed-vtable virtual slots (`855` split `.rdata` vtables, >= 4 slots) | `2,094` | `-93` | `8.1%` | Resolve remaining unreferenced/indirect-factory vtables via `AsType` IIDs and slot-contract diffs |
| **Tier 3** | ASCII or UTF-16LE string / allocator-tag anchored | `1,726` | `-402` | `6.6%` | Short/ambiguous literals & indirect table strings |
| **Tier 4** | Exclusive callees of named functions (all direct `E8` callers named) | `4,444` | `+229` | `17.1%` | Context-guided analysis; grows as callers are named (fed from Tier 5) |
| **Tier 5** | 1-hop neighbors of named functions (at least 1 named caller or callee) | `8,528` | `-903` | `32.8%` | Iterative wave propagation as Tiers 1–4 expand the named frontier |
| **Tier 6** | `.CRT$XCU` static initializers & `.data` callbacks | `949` | `-7` | `3.7%` | Match remaining initializer → global singleton & `atexit` destructor pairs |
| **Tier 7a** | Deep/isolated micro-leaves (`<= 32` bytes) | `1,299` | `-132` | `5.0%` | Automated field-offset getter/setter, stub, and template/COMDAT classification |
| **Tier 7b** | Deep internal functions (`> 32` bytes, 2+ hops from named frontier) | `4,761` | `-640` | `18.3%` | Gameplay/World/Lot/CAS subsystem clustering & community propagation |
| **Total** | **Exact Sum Check** | **`25,984`** | **`-2,106`** | **`100.0%`** | **Every indexed unnamed function accounted for** |

### Address-Band Coverage (`rev=82` vs `rev=74`)

| Address Band | Named | Unnamed | % Named (`rev=82`) | Was (`rev=74`) |
| :--- | ---: | ---: | ---: | ---: |
| Low Engine / EACOM / UTFFoundation (`0x00001000..0x00019000`) | `398` | `205` | **`66.0%`** | `55.2%` |
| Static Media & Compression (`JPEG`/`Gimex`/`zlib`/`libpng`, `0x00019000..0x00046000`) | `545` | `43` | **`92.7%`** | `92.0%` |
| Core Engine / `EAIO` / `EAText` / `UTFXml` / `Expat` / `T2K` (`0x00046000..0x00100000`) | `2,198` | `1,123` | **`66.2%`** | `57.9%` |
| `UTFWin` / UI Core (`0x00100000..0x00170000`) | `1,471` | `1,163` | **`55.9%`** | `52.5%` |
| Animation / CAS / Renderer (`0x00170000..0x00340000`) | `4,274` | `4,522` | **`48.6%`** | `43.2%` |
| Scripting / SACS / Routing / Audio (`0x00340000..0x00530000`) | `4,895` | `3,885` | **`55.8%`** | `51.9%` |
| Objects / World / Lot / Gameplay (`0x00530000..0x00A44000`) | `6,852` | `12,131` | **`36.1%`** | `32.4%` |
| Embedded Mono VM / `eglib` / Boehm GC (`0x00A44000..0x00AC2000`) | `1,983` | `182` | **`91.6%`** | `88.3%` |
| Audio DSP / SND / Codecs (`0x00AC2000..0x00B4A600`) | `1,043` | `787` | **`57.0%`** | `52.9%` |
| Lua 5.1.4 / LuaXML / LuaSocket (`0x00B4A600..0x00B6A500`) | `787` | `31` | **`96.2%`** | `95.8%` |
| CRT / STL / High Libraries (`0x00B6A500..0x00C00000`) | `634` | `1,912` | **`24.9%`** | `24.5%` |

## 7-Phase Execution Pipeline to Map the Remaining ~26.0k Symbols

1. **Phase 1 — Remaining Split Unnamed VTables (`Tier 2`: `855` split vtables, `2,094` fns):**
   Start from the top of `top_unnamed_vtables.json` (`0x00C29E30` [125 slots / 99 unnamed], `0x00B96C78` [67 / 65], `0x00C56A14` [48 / 43], `0x00BEC9F8` [65 / 42], `0x00BEC680` [64 / 37]).
2. **Phase 2 — Multi-Owner Interface Slot Contracts (`Tier 1`: `2,183` fns):**
   Apply exact split-vtable slot-index contracts across derived `IWindow`/`LotObject`/`UserTool`/`IService`/`IResource` hierarchies.
3. **Phase 3 — Remaining Short / Indirect Literal Sweep (`Tier 3`: `1,726` fns):**
   Resolve short/generic literal references once owning classes and struct fields are typed.
4. **Phase 4 — Remaining Audio DSP, On2 VP6, gSOAP & MSVC 8.0 CRT/STL:**
   Apply Ghidra FunctionID / exact upstream matching to the remaining `787` Audio DSP/SND functions and `1,912` CRT/STL/High-Library functions (`gSOAP`, `DirtySDK`, `SpeedTreeRT`, MSVC 8.0 STL).
5. **Phase 5 — Iterative Caller- & `.obj`-Cluster Frontier Propagation (`Tiers 4 & 5`: `12,972` fns):**
   With **`50.63%`** of `s3al` named, `4,444` exclusive callees and `8,528` 1-hop neighbors sit directly adjacent to the named frontier.
6. **Phase 6 — `.CRT$XCU` Static Initializers & Micro-Accessors (`Tiers 6 & 7a`: `2,248` fns):**
   Pair remaining `.CRT$XCU` initializers with `atexit` destructors and classify micro-leaf getters/setters (`<= 32` bytes).
7. **Phase 7 — Deep Internal Gameplay Subsystems (`Tier 7b`: `4,761` fns):**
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
