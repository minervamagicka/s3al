# Symbol Recovery Roadmap (`s3al`)

At **database revision `41`**, `s3al` indexes **`51,996` contiguous IDs** (`1..51996`) with **100.00% parity** across DVD/Retail 1.67 and Steam 1.67:

- **Named symbols:** `12,486` (**24.01%**) — `11,554` functions, `814` vtables, `97` data globals, `21` patch sites
- **Unnamed functions:** `39,510` (**75.99%**) in `database/functions.csv` (all already callable at runtime by permanent numeric ID via `s3al::resolve(id)`)

Every remaining unnamed function is accounted for quantitatively by [`tools/census_unnamed.py`](../tools/census_unnamed.py), which classifies the entire binary into **7 mutually exclusive, priority-ordered recovery tiers** and exports prioritized JSON workpacks.

## Running the Census & Generating Workpacks

```powershell
# Fast database-only summary (no executable required):
python tools/census_unnamed.py

# Full PE structural census across all 39,510 unnamed functions + prioritized JSON workpacks:
python tools/census_unnamed.py --exe "C:\Path\To\TS3W.exe" --export-workpacks workpacks/
```

Generated workpacks:
- `census_summary.json` — revision and exact tier counts
- `top_unnamed_vtables.json` — top 200 unnamed `.rdata` vtables ranked by unnamed slot count
- `tier1_named_vtable_slots.json` — unnamed virtual methods sitting in already-named `vt_*` vtables
- `tier3_string_or_tag_anchored.json` — unnamed functions referencing ASCII or UTF-16LE literals
- `tier4_exclusive_callee_of_named.json` — unnamed helpers whose direct callers are all already named
- `tier6_crt_init_or_data_callback.json` — `.CRT$XCU` dynamic initializers and `.data` function pointers

## Post-Round-34 Structural Census (`rev=41`)

Rounds 30–34 (Waves 71–85, enabled by multi-core Ghidra `ParallelDecompiler` caching **`51,064 / 51,064`** functions locally) added **`+789` net-new verified symbols** vs. `rev=36` (`672` functions promoted + `117` Steam-matched `.rdata` vtables; **`+1,665`** vs. `rev=30`, **`+2,439`** vs. `rev=18`, and **`+3,601`** vs. PR #5 base `8,885`), lifting named coverage to **`24.01%`**:
- **Lua 5.1.4 / LuaXML / LuaSocket:** **`60.5% → 62.1%`** (`495 → 508`)
- **Embedded Mono VM / `eglib` / Boehm GC:** **`46.7% → 48.0%`** (`1,012 → 1,040`)
- **Static Media & Compression (`JPEG`/`Gimex`/`zlib`/`libpng`):** **`45.8% → 46.3%`** (`269 → 272`)
- **Tier 2 → Tier 1 vtable unlock:** unnamed `.rdata` vtables dropped **`843 → 787`** (`-56` net), shrinking Tier 2 by **`492`** slots (`4,959 → 4,467`) and lifting Tier 1 to **`3,102`** virtual slots anchored inside `814` named vtables
- **Tier 7b (deep internal > 32B):** shrank **`11,203 → 10,928`** (`-275` vs. `rev=36`; **`-978`** vs. `rev=30`; **`-1,561`** cumulative vs. `rev=18`)

### Mutually Exclusive Unnamed-Function Tiers

| Tier | Classification | Count (`rev=41`) | Delta vs `rev=36` | % of Unnamed | Primary Recovery Strategy |
| :--- | :--- | ---: | ---: | ---: | :--- |
| **Tier 1** | Named-vtable virtual slots (`814` `vt_*` already known) | `3,102` | `+363` | `7.9%` | Propagate interface slot contracts (`IWindow`, `IBaseEffect`, `IDrawable`, `IService`, `IResourceFactory`, `IResource`, `CatalogProduct`, `cComponent`, `UserTool`) |
| **Tier 2** | Unnamed-vtable virtual slots (`787` `.rdata` vtables, >= 4 slots) | `4,467` | `-492` | `11.3%` | Name the owning class via constructor/allocator tag/xrefs, then unlock all `N` virtual slots in one pass |
| **Tier 3** | ASCII or UTF-16LE string / allocator-tag anchored | `3,529` | `-180` | `8.9%` | Derive names from diagnostic strings, format specs, XML tags, and EA allocator tags |
| **Tier 4** | Exclusive callees of named functions (all direct `E8` callers named) | `3,903` | `+125` | `9.9%` | Context-guided analysis using the already-typed caller's signature and call-site semantics |
| **Tier 5** | 1-hop neighbors of named functions (at least 1 named caller or callee) | `10,311` | `-145` | `26.1%` | Iterative wave propagation as Tiers 1–4 expand the named frontier |
| **Tier 6** | `.CRT$XCU` static initializers & `.data` callbacks | `1,107` | `0` | `2.8%` | Match initializer → constructed global singleton & `atexit` destructor pairs |
| **Tier 7a** | Deep/isolated micro-leaves (`<= 32` bytes) | `2,163` | `-68` | `5.5%` | Automated field-offset getter/setter, stub, and template/COMDAT classification |
| **Tier 7b** | Deep internal functions (`> 32` bytes, 2+ hops from named frontier) | `10,928` | `-275` | `27.7%` | Subsystem clustering, static library fingerprinting, and iterative frontier expansion |
| **Total** | **Exact Sum Check** | **`39,510`** | **`-672`** | **`100.0%`** | **Every indexed unnamed function accounted for** |

### Address-Band Coverage (`rev=41`)

| Address Band | Named | Unnamed | % Named (`rev=41`) | Was (`rev=36`) |
| :--- | ---: | ---: | ---: | ---: |
| Low Engine / EACOM / UTFFoundation (`0x00001000..0x00019000`) | `103` | `500` | `17.1%` | `16.6%` |
| Static Media & Compression (`JPEG`/`Gimex`/`zlib`/`libpng`, `0x00019000..0x00046000`) | `272` | `316` | **`46.3%`** | `45.8%` |
| Core Engine / `EAIO` / `EAText` / `UTFXml` / `DDF` (`0x00046000..0x00100000`) | `310` | `3,011` | `9.3%` | `8.5%` |
| `UTFWin` / UI Core (`0x00100000..0x00170000`) | `501` | `2,133` | `19.0%` | `17.4%` |
| Animation / CAS / Renderer (`0x00170000..0x00340000`) | `2,320` | `6,476` | `26.4%` | `25.1%` |
| Scripting / SACS / Routing / Audio (`0x00340000..0x00530000`) | `2,905` | `5,875` | `33.1%` | `31.9%` |
| Objects / World / Lot / Gameplay (`0x00530000..0x00A44000`) | `3,292` | `15,691` | `17.3%` | `15.7%` |
| Embedded Mono VM / `eglib` / Boehm GC (`0x00A44000..0x00AC2000`) | `1,040` | `1,125` | **`48.0%`** | `46.7%` |
| Audio DSP / SND / Codecs (`0x00AC2000..0x00B4A600`) | `123` | `1,707` | `6.7%` | `6.6%` |
| Lua 5.1.4 / LuaXML / LuaSocket (`0x00B4A600..0x00B6A500`) | `508` | `310` | **`62.1%`** | `60.5%` |
| CRT / STL / High Libraries (`0x00B6A500..0x00C00000`) | `180` | `2,366` | `7.1%` | `6.8%` |

## 7-Phase Execution Pipeline to Map the Remaining ~39.5k Symbols

1. **Phase 1 — High-Leverage Unnamed VTable Class Sweep (`Tier 2`: `787` vtables, `4,467` fns):**
   Start from the top of `top_unnamed_vtables.json` (`0x00C73EC0` [361 slots / 298 unnamed], `0x00BAE848` [259 / 256], `0x00C737E0` [240 / 197], `0x00BEC8D0` [221 / 176], `0x00C568F4` [195 / 174], `0x00C29A30` [155 / 144]). Trace constructors, `AsType(uint32_t iid)` switches, and allocator tags; every single class identified unlocks dozens to hundreds of virtual methods.
2. **Phase 2 — Complete Virtual Interface Slot Contracts (`Tier 1`: `3,102` fns):**
   Expand semantic slot maps beyond `IWindow`/`IBaseEffect`/`IDrawable`/`CatalogProduct` to `IService`, `IResourceFactory`, `IResource`, `cComponent`, `UserTool`, `IRenderer`, and `SacsNode` interfaces by auditing virtual call offsets inside already-named callers.
3. **Phase 3 — Remaining String & Allocator-Tag Sweep (`Tier 3`: `3,529` fns):**
   Process `tier3_string_or_tag_anchored.json` grouped by subsystem (`Objects`, `World`, `Lot`, `LotRenderer`, `UserTool`, `Routing`, `CAS`, `UI`, `Renderer`, `Audio`, `SIGS`).
4. **Phase 4 — Static Library Fingerprinting (Upstream Source + Ghidra FunctionID):**
   Apply exact upstream signatures for the remaining functions in Mono VM / `eglib` / Boehm GC (`1,125` unnamed), Lua 5.1.4 / LuaSocket (`310`), `zlib 1.1.3` / `libpng` / IJG `libjpeg 6a/6b` / `EAGimex` (`316`), `Audio DSP / SND` (`1,707`), and DirtySDK / MSVC 8.0 CRT/STL (`2,366`).
5. **Phase 5 — Iterative Caller-Guided Frontier Propagation (`Tiers 4 & 5`: `14,214` fns):**
   Work through `tier4_exclusive_callee_of_named.json` in subsystem batches, feeding newly named symbols back so each wave converts former Tier 5 neighbors into Tier 4 exclusive callees.
6. **Phase 6 — `.CRT$XCU` Static Initializers, `.data` Globals & Micro-Accessors (`Tiers 6 & 7a`: `3,270` fns):**
   Pair `.CRT$XCU` dynamic initializers with `atexit` destructors to recover named global singletons, and classify micro-leaf getters/setters (`<= 32` bytes) once their owning class struct fields are typed.
7. **Phase 7 — Deep Internal Subsystems (`Tier 7b`: `10,928` fns):**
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
