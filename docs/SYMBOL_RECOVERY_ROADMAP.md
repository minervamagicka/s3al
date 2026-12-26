# Symbol Recovery Roadmap (`s3al`)

At **database revision `52`**, `s3al` indexes **`52,193` contiguous IDs** (`1..52193`) with **100.00% parity** across DVD/Retail 1.67 and Steam 1.67:

- **Named symbols:** `17,612` (**33.74%**) — `16,483` functions, `1,011` vtables, `97` data globals, `21` patch sites
- **Unnamed functions:** `34,581` (**66.26%**) in `database/functions.csv` (all already callable at runtime by permanent numeric ID via `s3al::resolve(id)`)

Every remaining unnamed function is accounted for quantitatively by [`tools/census_unnamed.py`](../tools/census_unnamed.py), which classifies the entire binary into **7 mutually exclusive, priority-ordered recovery tiers** and exports prioritized JSON workpacks.

## Running the Census & Generating Workpacks

```powershell
# Fast database-only summary (no executable required):
python tools/census_unnamed.py

# Full PE structural census across all 34,581 unnamed functions + prioritized JSON workpacks:
python tools/census_unnamed.py --exe "C:\Path\To\TS3W.exe" --export-workpacks workpacks/
```

Generated workpacks:
- `census_summary.json` — revision and exact tier counts
- `top_unnamed_vtables.json` — top 200 unnamed `.rdata` vtables ranked by unnamed slot count
- `tier1_named_vtable_slots.json` — unnamed virtual methods sitting in already-named `vt_*` vtables
- `tier3_string_or_tag_anchored.json` — unnamed functions referencing ASCII or UTF-16LE literals
- `tier4_exclusive_callee_of_named.json` — unnamed helpers whose direct callers are all already named
- `tier6_crt_init_or_data_callback.json` — `.CRT$XCU` dynamic initializers and `.data` function pointers

## Post-Round-45 Structural Census (`rev=52`)

Rounds 35–45 (Waves 86–95, parallel multi-agent RE waves over the **`51,064 / 51,064`** locally cached Ghidra C decompilations with strict 10-gate automated verification) added **`+5,126` net-new verified symbols** vs. `rev=41` (`4,929` functions promoted + `197` Steam-matched `.rdata` vtables; **`+6,791`** vs. `rev=30` and **`+8,727`** vs. PR #5 base `8,885`), lifting named coverage from **`24.01%` → `33.74%`** (over **one third** of `TS3W.exe`!):

- **Wave Summary (Rounds 35–45):**
  - Round 35 (`rev=42`, `+9`): deterministic `StaticInit`/`StaticTerm` pairs & exclusive `DeletingDtor`s
  - Round 36 (`rev=43`, `+489`): `197` Steam-matched vtables + `292` constructors/writers/`DeletingDtor`s (`16` parallel workers)
  - Round 37 (`rev=44`, `+858`): exclusive named-vtable virtual overrides (`20` parallel workers)
  - Round 38 (`rev=45`, `+1,432`): COTS functions across Media/Mono/`eglib`/Boehm GC/Lua/LibTomMath/DirtySDK (`20` parallel workers)
  - Round 39 (`rev=46`, `+449`): string-anchored engine/UI/CAS/Renderer/SACS/Audio (`20` parallel workers)
  - Round 40 (`rev=47`, `+488`): string-anchored Gameplay/World/Lot/Terrain/SIGS/UserTool/Mono/GC (`20` parallel workers)
  - Round 41 (`rev=48`, `+431`): sandwiched functions — 100% named callers & callees (`20` parallel workers)
  - Round 42 (`rev=49`, `+68`): exhaustive COTS/CRT pass 2 (`9` parallel workers)
  - Round 43 (`rev=50`, `+250`): exhaustive Tier-1 exclusive named-vtable overrides pass 2 (`16` parallel workers)
  - Round 44 (`rev=51`, `+318`): exhaustive full-binary string-anchored pass 2 (`15` parallel workers)
  - Round 45 (`rev=52`, `+334`): newly-unlocked sandwiched & multi-caller zero-unnamed-callee leaf helpers (`16` parallel workers)
- **Exhaustive Pass Coverage:** 100% of primary-writer Steam-matched `.rdata` vtables (`>= 4` slots), exclusive named-vtable virtual overrides (`>= 40` chars), COTS-band functions (`>= 75` chars), and string-anchored functions (`>= 50` chars) have now been audited through the 10-gate verification pipeline.
- **Embedded Library Saturation:**
  - **Lua 5.1.4 / LuaXML / LuaSocket:** **`62.1% → 95.6%`** (`508 → 782`, only `36` unnamed left!)
  - **Static Media & Compression (`JPEG`/`Gimex`/`zlib`/`libpng`):** **`46.3% → 92.0%`** (`272 → 541`, only `47` unnamed left!)
  - **Embedded Mono VM / `eglib` / Boehm GC:** **`48.0% → 85.3%`** (`1,040 → 1,847`, `318` unnamed left!)
- **Tier 2 → Tier 1 & Deep Frontier Shrinkage:** unnamed `.rdata` vtables dropped **`787 → 694`** (`-93` vs. `rev=41`, `-217` vs. `rev=30`), shrinking Tier 2 by **`921`** slots (`4,467 → 3,546`), Tier 3 by **`1,167`** (`3,529 → 2,362`), and **Tier 7b (deep internal > 32B)** by **`1,719`** (`10,928 → 9,209`; **`-2,697`** vs. `rev=30`!).

### Mutually Exclusive Unnamed-Function Tiers

| Tier | Classification | Count (`rev=52`) | Delta vs `rev=41` | % of Unnamed | Primary Recovery Strategy |
| :--- | :--- | ---: | ---: | ---: | :--- |
| **Tier 1** | Named-vtable virtual slots (`1,011` `vt_*` already known) | `2,665` | `-437` | `7.7%` | Propagate shared interface slot contracts (`IWindow`, `IBaseEffect`, `IDrawable`, `IService`, `IResourceFactory`, `IResource`, `CatalogProduct`, `cComponent`, `UserTool`) |
| **Tier 2** | Unnamed-vtable virtual slots (`694` `.rdata` vtables, >= 4 slots) | `3,546` | `-921` | `10.3%` | Name the owning class via secondary writers, `AsType` switches, or xrefs, then unlock all `N` virtual slots in one pass |
| **Tier 3** | ASCII or UTF-16LE string / allocator-tag anchored | `2,362` | `-1,167` | `6.8%` | Remaining short/ambiguous literal references & indirect table strings |
| **Tier 4** | Exclusive callees of named functions (all direct `E8` callers named) | `4,141` | `+238` | `12.0%` | Context-guided analysis using the already-typed caller's signature and call-site semantics |
| **Tier 5** | 1-hop neighbors of named functions (at least 1 named caller or callee) | `9,743` | `-568` | `28.2%` | Iterative wave propagation as Tiers 1–4 expand the named frontier |
| **Tier 6** | `.CRT$XCU` static initializers & `.data` callbacks | `1,077` | `-30` | `3.1%` | Match initializer → constructed global singleton & `atexit` destructor pairs |
| **Tier 7a** | Deep/isolated micro-leaves (`<= 32` bytes) | `1,838` | `-325` | `5.3%` | Automated field-offset getter/setter, stub, and template/COMDAT classification |
| **Tier 7b** | Deep internal functions (`> 32` bytes, 2+ hops from named frontier) | `9,209` | `-1,719` | `26.6%` | Subsystem clustering, static library fingerprinting, and iterative frontier expansion |
| **Total** | **Exact Sum Check** | **`34,581`** | **`-4,929`** | **`100.0%`** | **Every indexed unnamed function accounted for** |

### Address-Band Coverage (`rev=52` vs `rev=41`)

| Address Band | Named | Unnamed | % Named (`rev=52`) | Was (`rev=41`) |
| :--- | ---: | ---: | ---: | ---: |
| Low Engine / EACOM / UTFFoundation (`0x00001000..0x00019000`) | `181` | `422` | **`30.0%`** | `17.1%` |
| Static Media & Compression (`JPEG`/`Gimex`/`zlib`/`libpng`, `0x00019000..0x00046000`) | `541` | `47` | **`92.0%`** | `46.3%` |
| Core Engine / `EAIO` / `EAText` / `UTFXml` / `DDF` (`0x00046000..0x00100000`) | `704` | `2,617` | **`21.2%`** | `9.3%` |
| `UTFWin` / UI Core (`0x00100000..0x00170000`) | `779` | `1,855` | **`29.6%`** | `19.0%` |
| Animation / CAS / Renderer (`0x00170000..0x00340000`) | `2,829` | `5,967` | **`32.2%`** | `26.4%` |
| Scripting / SACS / Routing / Audio (`0x00340000..0x00530000`) | `3,634` | `5,146` | **`41.4%`** | `33.1%` |
| Objects / World / Lot / Gameplay (`0x00530000..0x00A44000`) | `4,451` | `14,532` | **`23.4%`** | `17.3%` |
| Embedded Mono VM / `eglib` / Boehm GC (`0x00A44000..0x00AC2000`) | `1,847` | `318` | **`85.3%`** | `48.0%` |
| Audio DSP / SND / Codecs (`0x00AC2000..0x00B4A600`) | `213` | `1,617` | **`11.6%`** | `6.7%` |
| Lua 5.1.4 / LuaXML / LuaSocket (`0x00B4A600..0x00B6A500`) | `782` | `36` | **`95.6%`** | `62.1%` |
| CRT / STL / High Libraries (`0x00B6A500..0x00C00000`) | `522` | `2,024` | **`20.5%`** | `7.1%` |

## 7-Phase Execution Pipeline to Map the Remaining ~34.6k Symbols

1. **Phase 1 — Secondary-Writer & Shared-Slot Unnamed VTable Sweep (`Tier 2`: `694` vtables, `3,546` fns):**
   Start from the top of `top_unnamed_vtables.json` (`0x00C73EC0` [361 slots / 297 unnamed], `0x00BAE848` [259 / 256], `0x00C737E0` [240 / 197], `0x00C568F4` [195 / 174], `0x00BBE0A8` [149 / 142], `0x00C29A30` [155 / 140]). Trace non-primary constructor stores, `AsType(uint32_t iid)` switches, and allocator tags; every class identified unlocks dozens to hundreds of virtual methods.
2. **Phase 2 — Shared Virtual Interface Slot Contracts (`Tier 1`: `2,665` fns):**
   Propagate shared virtual slot contracts across multi-owner slots (`IWindow`, `IBaseEffect`, `IDrawable`, `IService`, `IResourceFactory`, `IResource`, `cComponent`, `UserTool`, `IRenderer`, `SacsNode`).
3. **Phase 3 — Remaining Short / Indirect Literal Sweep (`Tier 3`: `2,362` fns):**
   Process remaining literal-referencing functions grouped by subsystem once callers and sibling class fields are typed.
4. **Phase 4 — Audio DSP, gSOAP & MSVC 8.0 CRT/STL Fingerprinting:**
   Finish the small remaining pockets in Lua (`36`), Media (`47`), and Mono/GC (`318`), then apply upstream signatures / Ghidra FunctionID across `Audio DSP / SND` (`1,617`) and `CRT / STL / High Libraries` (`2,024`, including `gSOAP`, `DirtySDK`, `LibTomMath`).
5. **Phase 5 — Iterative Caller-Guided Frontier Propagation (`Tiers 4 & 5`: `13,884` fns):**
   Work through `tier4_exclusive_callee_of_named.json` (`4,141` exclusive callees — up `+238` from newly named callers!) in subsystem batches, feeding each wave back so former Tier 5 neighbors become Tier 4 exclusive callees.
6. **Phase 6 — `.CRT$XCU` Static Initializers, `.data` Globals & Micro-Accessors (`Tiers 6 & 7a`: `2,915` fns):**
   Pair `.CRT$XCU` dynamic initializers with `atexit` destructors to recover named global singletons, and classify micro-leaf getters/setters (`<= 32` bytes) once their owning class struct fields are typed.
7. **Phase 7 — Deep Internal Subsystems (`Tier 7b`: `9,209` fns):**
   Cluster remaining 2+-hop internal code by address locality, call-graph community, and Ghidra type propagation as Phases 1–6 push named coverage past ~50–65% of the executable.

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
