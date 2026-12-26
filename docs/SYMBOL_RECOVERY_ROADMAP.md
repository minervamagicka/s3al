# Symbol Recovery Roadmap (`s3al`)

At **database revision `30`**, `s3al` indexes **`51,778` contiguous IDs** (`1..51778`) with **100.00% parity** across DVD/Retail 1.67 and Steam 1.67:

- **Named symbols:** `10,821` (**20.90%**) — `10,107` functions, `596` vtables, `97` data globals, `21` patch sites
- **Unnamed functions:** `40,957` (**79.10%**) in `database/functions.csv` (all already callable at runtime by permanent numeric ID via `s3al::resolve(id)`)

Every remaining unnamed function is accounted for quantitatively by [`tools/census_unnamed.py`](../tools/census_unnamed.py), which classifies the entire binary into **7 mutually exclusive, priority-ordered recovery tiers** and exports prioritized JSON workpacks.

## Running the Census & Generating Workpacks

```powershell
# Fast database-only summary (no executable required):
python tools/census_unnamed.py

# Full PE structural census across all 41,723 unnamed functions + prioritized JSON workpacks:
python tools/census_unnamed.py --exe "C:\Path\To\TS3W.exe" --export-workpacks workpacks/
```

Generated workpacks:
- `census_summary.json` — revision and exact tier counts
- `top_unnamed_vtables.json` — top 200 unnamed `.rdata` vtables ranked by unnamed slot count
- `tier1_named_vtable_slots.json` — unnamed virtual methods sitting in already-named `vt_*` vtables
- `tier3_string_or_tag_anchored.json` — unnamed functions referencing ASCII or UTF-16LE literals
- `tier4_exclusive_callee_of_named.json` — unnamed helpers whose direct callers are all already named
- `tier6_crt_init_or_data_callback.json` — `.CRT$XCU` dynamic initializers and `.data` function pointers

## Post-Round-23 Structural Census (`rev=30`)

Rounds 13–23 (`+774` net-new verified symbols vs. `rev=18`: `766` functions promoted + `8` Steam-matched `.rdata` vtables; including `208` direct `rev=18` Tier 5 and `176` direct `rev=18` Tier 7b functions) lifted named coverage to **20.90%**, pushed **Static Media & Compression** from **14.5% → 37.1%**, **Lua 5.1.4** from **43.5% → 49.4%**, **Mono VM / `eglib` / Boehm GC** from **41.4% → 43.8%**, and shrank **Tier 7b** by **`583` functions** (`12,489 → 11,906`).

### Mutually Exclusive Unnamed-Function Tiers

| Tier | Classification | Count | % of Unnamed | Primary Recovery Strategy |
| :--- | :--- | ---: | ---: | :--- |
| **Tier 1** | Named-vtable virtual slots (`vt_*` already known) | `1,665` | `4.1%` | Propagate interface slot contracts (`IWindow`, `IBaseEffect`, `IDrawable`, `IService`, `IResourceFactory`, `IResource`, `CatalogProduct`, `cComponent`) |
| **Tier 2** | Unnamed-vtable virtual slots (`911` `.rdata` vtables, >= 4 slots) | `5,941` | `14.5%` | Name the owning class via constructor/allocator tag/xrefs, then unlock all `N` virtual slots in one pass |
| **Tier 3** | ASCII or UTF-16LE string / allocator-tag anchored | `3,809` | `9.3%` | Batch-decompile in Ghidra; derive names from diagnostic strings, format specs, XML tags, and EA allocator tags |
| **Tier 4** | Exclusive callees of named functions (all direct `E8` callers named) | `3,456` | `8.4%` | Context-guided Ghidra decompilation using the already-typed caller's signature and call-site semantics |
| **Tier 5** | 1-hop neighbors of named functions (at least 1 named caller or callee) | `10,394` | `25.4%` | Iterative wave propagation as Tiers 1–4 expand the named frontier |
| **Tier 6** | `.CRT$XCU` static initializers & `.data` callbacks | `1,398` | `3.4%` | Match initializer → constructed global singleton & `atexit` destructor pairs |
| **Tier 7a** | Deep/isolated micro-leaves (`<= 32` bytes) | `2,388` | `5.8%` | Automated field-offset getter/setter, stub, and template/COMDAT classification |
| **Tier 7b** | Deep internal functions (`> 32` bytes, 2+ hops from named frontier) | `11,906` | `29.1%` | Subsystem clustering, static library fingerprinting, and iterative frontier expansion |
| **Total** | **Exact Sum Check** | **`40,957`** | **`100.0%`** | **Every indexed unnamed function accounted for** |

### Address-Band Coverage

| Address Band | Named | Unnamed | % Named |
| :--- | ---: | ---: | ---: |
| Low Engine / EACOM / UTFFoundation (`0x00001000..0x00019000`) | `98` | `505` | `16.2%` |
| Static Media & Compression (`JPEG`/`Gimex`/`zlib`/`libpng`, `0x00019000..0x00046000`) | `218` | `370` | `37.1%` |
| Core Engine / `EAIO` / `EAText` / `UTFXml` / `DDF` (`0x00046000..0x00100000`) | `252` | `3,069` | `7.6%` |
| `UTFWin` / UI Core (`0x00100000..0x00170000`) | `437` | `2,197` | `16.6%` |
| Animation / CAS / Renderer (`0x00170000..0x00340000`) | `2,096` | `6,700` | `23.8%` |
| Scripting / SACS / Routing / Audio (`0x00340000..0x00530000`) | `2,671` | `6,109` | `30.4%` |
| Objects / World / Lot / Gameplay (`0x00530000..0x00A44000`) | `2,730` | `16,253` | `14.4%` |
| Embedded Mono VM / `eglib` / Boehm GC (`0x00A44000..0x00AC2000`) | `949` | `1,216` | `43.8%` |
| Audio DSP / SND / Codecs (`0x00AC2000..0x00B4A600`) | `121` | `1,709` | `6.6%` |
| Lua 5.1.4 / LuaXML / LuaSocket (`0x00B4A600..0x00B6A500`) | `404` | `414` | `49.4%` |
| CRT / STL / High Libraries (`0x00B6A500..0x00C00000`) | `131` | `2,415` | `5.2%` |

## 7-Phase Execution Pipeline to Map the Remaining ~41.7k Symbols

1. **Phase 1 — High-Leverage Unnamed VTable Class Sweep (`Tier 2`: `916` vtables, `6,051` fns):**
   Start from the top of `top_unnamed_vtables.json` (`0x00C73EC0` [361 slots], `0x00BAE848` [259], `0x00C737E0` [240], `0x00BEC8D0` [221], `0x00C568F4` [195], `0x00C29A30` [155]). Trace constructors, `AsType(uint32_t iid)` switches, and allocator tags; every single class identified unlocks dozens to hundreds of virtual methods.
2. **Phase 2 — Complete Virtual Interface Slot Contracts (`Tier 1`: `1,604` fns):**
   Expand semantic slot maps beyond `IWindow`/`IBaseEffect`/`IDrawable`/`CatalogProduct` to `IService`, `IResourceFactory`, `IResource`, `cComponent`, `UserTool`, `IRenderer`, and `SacsNode` interfaces by auditing virtual call offsets inside already-named callers.
3. **Phase 3 — Remaining String & Allocator-Tag Sweep (`Tier 3`: `4,051` fns):**
   Batch-decompile `tier3_string_or_tag_anchored.json`, grouping by subsystem (`Objects`, `World`, `Lot`, `LotRenderer`, `UserTool`, `Routing`, `CAS`, `UI`, `Renderer`, `Audio`, `SIGS`).
4. **Phase 4 — Static Library Fingerprinting (Upstream Source + Ghidra FunctionID):**
   Apply exact upstream signatures for the remaining functions in Mono VM (`1,268` unnamed), Lua 5.1.4 / LuaSocket (`462`), `zlib 1.1.3` / `libpng` / IJG `libjpeg 6a/6b` / `EAGimex` (`503`), `Audio DSP / SND` (`1,712`), and MSVC 8.0 CRT/STL (`2,420`).
5. **Phase 5 — Iterative Caller-Guided Frontier Propagation (`Tiers 4 & 5`: `13,671` fns):**
   Decompile `tier4_exclusive_callee_of_named.json` in subsystem batches, feeding newly named symbols back into Ghidra so each wave converts former Tier 5 neighbors into Tier 4 exclusive callees.
6. **Phase 6 — `.CRT$XCU` Static Initializers, `.data` Globals & Micro-Accessors (`Tiers 6 & 7a`: `3,857` fns):**
   Pair `.CRT$XCU` dynamic initializers with `atexit` destructors to recover named global singletons, and classify micro-leaf getters/setters (`<= 32` bytes) once their owning class struct fields are typed.
7. **Phase 7 — Deep Internal Subsystems (`Tier 7b`: `12,489` fns):**
   Cluster remaining 2+-hop internal code by address locality, call-graph community, and Ghidra type propagation as Phases 1–6 push named coverage past ~50–65% of the executable.

## Extending Coverage to EA App `1.69` & Origin `1.69`

Because `TS3.exe` (1.69) is `.ooa`-encrypted on disk, `s3al` never bundles or implements DRM unpacking. When a contributor produces their own clean in-memory unpacked dump of `TS3.exe` (`ea_169` or `origin_169`) locally for Version Tracking:

1. Run `tools/match_retail_167.py` (1-to-1 CFG bijection matching) or Ghidra Version Tracking against Retail 1.67 `TS3W.exe` to propagate all `51,770` indexed functions in one pass (matching ~90%+ structurally, mirroring Retail↔Steam's `100.00%` bijection).
2. Export matched RVAs via `tools/ghidra/export_s3al.py` and merge with `python tools/import_symbols.py <export.json>`.
3. Verify `python tools/build_db.py`, `python tools/query_db.py --stats`, and `python -m unittest discover -s tests -p "test_*.py" -v`.

## Quality & Contribution Rules

- **Zero guesswork:** Every promoted symbol must be verified by hard binary evidence (table/slot layout, string/allocator tag, caller delegation, or exact upstream library match) in Ghidra C decompilation.
- **Cross-build parity:** Every new `vtable` or `data` entry must match 1-to-1 across `retail_167` and `steam_167`.
- **No private artifacts:** Never commit decompiled C bodies, assembly dumps, or local machine paths—only symbol names, RVAs, single-line C prototypes, and concise `[verified: ...]` comments.
- **Preserve permanent IDs:** Always promote unnamed functions via `tools/import_symbols.py` so permanent IDs in `database/functions.csv` move cleanly into `database/addresses.json`.
