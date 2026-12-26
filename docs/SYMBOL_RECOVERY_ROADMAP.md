# Symbol Recovery Roadmap (`s3al`)

At **database revision `74`**, `s3al` indexes **`52,630` contiguous IDs** (`1..52630`) with **100.00% parity** across DVD/Retail 1.67 and Steam 1.67:

- **Named symbols:** `24,540` (**46.63%**) — `22,974` functions (**44.99%** of all `51,064` functions), `1,448` vtables, `97` data globals, `21` patch sites
- **Unnamed functions:** `28,090` (**53.37%**) in `database/functions.csv` (all already callable at runtime by permanent numeric ID via `s3al::resolve(id)`)

Every remaining unnamed function is accounted for quantitatively by [`tools/census_unnamed.py`](../tools/census_unnamed.py), which splits packed MSVC 8.0 `.rdata` vtables at opcode-validated `.text` immediate-VA constructor xrefs, classifies the entire binary into **7 mutually exclusive, priority-ordered recovery tiers**, and exports prioritized JSON workpacks.

## Running the Census & Generating Workpacks

```powershell
# Fast database-only summary (no executable required):
python tools/census_unnamed.py

# Full PE structural census across all 28,090 unnamed functions + prioritized JSON workpacks:
python tools/census_unnamed.py --exe "C:\Path\To\TS3W.exe" --export-workpacks workpacks/
```

Generated workpacks:
- `census_summary.json` — revision and exact tier counts
- `top_unnamed_vtables.json` — top 200 unnamed `.rdata` vtables (packed-boundary-split) ranked by unnamed slot count
- `tier1_named_vtable_slots.json` — unnamed virtual methods sitting in already-named `vt_*` vtables
- `tier3_string_or_tag_anchored.json` — unnamed functions referencing ASCII or UTF-16LE literals
- `tier4_exclusive_callee_of_named.json` — unnamed helpers whose direct callers are all already named
- `tier6_crt_init_or_data_callback.json` — `.CRT$XCU` dynamic initializers and `.data` function pointers

## Post-Round-67 Structural Census (`rev=74`)

Rounds 57–67 (Waves 107–117, introducing opcode-validated packed-vtable splitting, `0x01000000..0x013FFFFF` `.rdata`/`.data` VA scanning, `this+0xNN` class field-offset maps, `.obj` translation-unit class clustering, `2..3`-slot functor mini-vtables, `3+`-callee orchestrators, caller–callee bridges, and re-awakened early-wave passes) added **`+2,949` net-new verified symbols** vs. `rev=63` (`2,837` functions promoted + `112` Steam-matched `.rdata` vtables; **`+6,928`** vs. `rev=52`, **`+12,054`** vs. `rev=41`, **`+13,719`** vs. `rev=30`, and **`+15,655`** vs. PR #5 base `8,885`), pushing named coverage from **`41.11%` → `46.63%`** with **8 of 11 address bands over 50% named**:

- **Campaign Summary (Rounds 57–67):**
  - Round 57 (`rev=64`, `+222`): `112` split/deep-slot Steam-matched vtables + `97` writers/string-slots + `13` auto-attached `DeletingDtor`s (`9` shards)
  - Round 58 (`rev=65`, `+340`): split-vtable Tier-1 slots & `2..3`-slot functor mini-vtables (`14` shards — full `UTFSockets_Socket` class!)
  - Round 59 (`rev=66`, `+399`): `.obj` translation-unit class clusters A (`< 0x00680000`, `20` shards)
  - Round 60 (`rev=67`, `+187`): `.obj` translation-unit class clusters B (`>= 0x00680000`, `11` shards — under 30k unnamed!)
  - Round 61 (`rev=68`, `+368`): remaining `100%`-named & multi-named-caller frontier functions (`14` shards)
  - Round 62 (`rev=69`, `+119`): `3+`-named-callee orchestrators (`13` shards)
  - Round 63 (`rev=70`, `+347`): re-awakened `100%`-sandwiched functions from early waves (`20` shards)
  - Round 64 (`rev=71`, `+349`): re-awakened exclusive named-vtable methods with split bounds & field maps (`18` shards)
  - Round 65 (`rev=72`, `+316`): newly-unlocked `.obj` translation-unit class clusters pass 2 (`18` shards — `100%` acceptance!)
  - Round 66 (`rev=73`, `+177`): re-awakened sandwiched tail, leaf-orchestrators & bridges (`19` shards)
  - Round 67 (`rev=74`, `+125`): final cascade harvest of newly-unlocked virtual slots & sandwiched leaves (`10` shards)
- **Packed-VTable Splitter Upgrade:** [`tools/census_unnamed.py`](../tools/census_unnamed.py) now splits back-to-back MSVC 8.0 (`-GR-`) `.rdata` vtables at opcode-validated `.text` constructor xrefs, eliminating fake megablocks (`0x00C73EC0` [361] / `0x00C737E0` [240] / `0x00C717F8` [81]). Consequently, `unnamed_vtables` reflects **`855` true individual `>= 4`-slot vtables** (vs. `537` merged runs previously) while `tier2_unnamed_vtable_slots` dropped to **`2,187`** (`-190` vs. `rev=63`, **`-3,754`** vs. `rev=30`).
- **Deep Frontier Halved:** **Tier 7b (deep internal > 32B)** dropped **`6,430 → 5,401`** (`-1,029` vs. `rev=63`, **`-3,808`** vs. `rev=52`, **`-6,505`** vs. `rev=30` — cut by more than **54%**!).

### Mutually Exclusive Unnamed-Function Tiers

| Tier | Classification | Count (`rev=74`) | Delta vs `rev=63` | % of Unnamed | Primary Recovery Strategy |
| :--- | :--- | ---: | ---: | ---: | :--- |
| **Tier 1** | Named-vtable virtual slots (`1,448` `vt_*` already known) | `2,341` | `-674` | `8.3%` | Propagate shared interface slot contracts across split-bounded derived vtables |
| **Tier 2** | Unnamed-vtable virtual slots (`855` split `.rdata` vtables, >= 4 slots) | `2,187` | `-190` | `7.8%` | Resolve remaining unreferenced/indirect-factory vtables via `AsType` IIDs and slot-contract diffs |
| **Tier 3** | ASCII or UTF-16LE string / allocator-tag anchored | `2,128` | `-51` | `7.6%` | Short/ambiguous literals & indirect table strings |
| **Tier 4** | Exclusive callees of named functions (all direct `E8` callers named) | `4,215` | `+14` | `15.0%` | Context-guided analysis with `>4`-subcallee chains as callers fill in |
| **Tier 5** | 1-hop neighbors of named functions (at least 1 named caller or callee) | `9,431` | `-738` | `33.6%` | Iterative wave propagation as Tiers 1–4 expand the named frontier |
| **Tier 6** | `.CRT$XCU` static initializers & `.data` callbacks | `956` | `-1` | `3.4%` | Match remaining initializer → global singleton & `atexit` destructor pairs |
| **Tier 7a** | Deep/isolated micro-leaves (`<= 32` bytes) | `1,431` | `-168` | `5.1%` | Automated field-offset getter/setter, stub, and template/COMDAT classification |
| **Tier 7b** | Deep internal functions (`> 32` bytes, 2+ hops from named frontier) | `5,401` | `-1,029` | `19.2%` | Gameplay/World/Lot/CAS subsystem clustering & community propagation |
| **Total** | **Exact Sum Check** | **`28,090`** | **`-2,837`** | **`100.0%`** | **Every indexed unnamed function accounted for** |

### Address-Band Coverage (`rev=74` vs `rev=63`)

| Address Band | Named | Unnamed | % Named (`rev=74`) | Was (`rev=63`) |
| :--- | ---: | ---: | ---: | ---: |
| Low Engine / EACOM / UTFFoundation (`0x00001000..0x00019000`) | `333` | `270` | **`55.2%`** | `41.1%` |
| Static Media & Compression (`JPEG`/`Gimex`/`zlib`/`libpng`, `0x00019000..0x00046000`) | `541` | `47` | **`92.0%`** | `92.0%` |
| Core Engine / `EAIO` / `EAText` / `UTFXml` / `Expat` / `T2K` (`0x00046000..0x00100000`) | `1,922` | `1,399` | **`57.9%`** | `54.4%` |
| `UTFWin` / UI Core (`0x00100000..0x00170000`) | `1,384` | `1,250` | **`52.5%`** | `39.9%` |
| Animation / CAS / Renderer (`0x00170000..0x00340000`) | `3,801` | `4,995` | **`43.2%`** | `36.3%` |
| Scripting / SACS / Routing / Audio (`0x00340000..0x00530000`) | `4,556` | `4,224` | **`51.9%`** | `46.4%` |
| Objects / World / Lot / Gameplay (`0x00530000..0x00A44000`) | `6,150` | `12,833` | **`32.4%`** | `26.7%` |
| Embedded Mono VM / `eglib` / Boehm GC (`0x00A44000..0x00AC2000`) | `1,911` | `254` | **`88.3%`** | `87.0%` |
| Audio DSP / SND / Codecs (`0x00AC2000..0x00B4A600`) | `968` | `862` | **`52.9%`** | `47.4%` |
| Lua 5.1.4 / LuaXML / LuaSocket (`0x00B4A600..0x00B6A500`) | `784` | `34` | **`95.8%`** | `95.7%` |
| CRT / STL / High Libraries (`0x00B6A500..0x00C00000`) | `624` | `1,922` | **`24.5%`** | `24.3%` |

## 7-Phase Execution Pipeline to Map the Remaining ~28.1k Symbols

1. **Phase 1 — Remaining Split Unnamed VTables (`Tier 2`: `855` split vtables, `2,187` fns):**
   Start from the top of `top_unnamed_vtables.json` (`0x00C29E30` [125 slots / 103 unnamed], `0x00BAE848` [259 / 70], `0x00B96C78` [67 / 65], `0x00BEC9F8` [65 / 44], `0x00C56A14` [48 / 43]).
2. **Phase 2 — Multi-Owner Interface Slot Contracts (`Tier 1`: `2,341` fns):**
   Apply exact split-vtable slot-index contracts across derived `IWindow`/`LotObject`/`UserTool`/`IService`/`IResource` hierarchies.
3. **Phase 3 — Remaining Short / Indirect Literal Sweep (`Tier 3`: `2,128` fns):**
   Resolve short/generic literal references once owning classes and struct fields are typed.
4. **Phase 4 — Remaining Audio DSP, On2 VP6, gSOAP & MSVC 8.0 CRT/STL:**
   Apply Ghidra FunctionID / exact upstream matching to the remaining `862` Audio DSP/SND functions and `1,922` CRT/STL/High-Library functions (`gSOAP`, `DirtySDK`, `SpeedTreeRT`, MSVC 8.0 STL).
5. **Phase 5 — Iterative Caller- & `.obj`-Cluster Frontier Propagation (`Tiers 4 & 5`: `13,646` fns):**
   With **`46.63%`** of `s3al` named, `4,215` exclusive callees and `9,431` 1-hop neighbors sit directly adjacent to the named frontier.
6. **Phase 6 — `.CRT$XCU` Static Initializers & Micro-Accessors (`Tiers 6 & 7a`: `2,387` fns):**
   Pair remaining `.CRT$XCU` initializers with `atexit` destructors and classify micro-leaf getters/setters (`<= 32` bytes).
7. **Phase 7 — Deep Internal Gameplay Subsystems (`Tier 7b`: `5,401` fns):**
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
