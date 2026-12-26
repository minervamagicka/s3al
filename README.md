<div align="center">
  <img src="assets/seal_logo.png" alt="s3al - Sims 3 Address Library Logo" width="240" />

  # Sims 3 Address Library (`s3al`)
  *Universal `.asi` mod compatibility across every PC version of The Sims 3.*

  [**Browse Symbols Online (`minervamagicka.github.io/s3al`) &rarr;**](https://minervamagicka.github.io/s3al/)
</div>

---

## Why Does `s3al` Even Exist?

The Sims 3 Address Library exists because TS3 is experiencing a veritable renaissance of native `.asi` mods (mostly driven by AI being able to massively speed up production, but I digress), and this has illuminated an interesting and annoying issue; the PC playerbase is split across three different final executables whose function and global variable addresses don't line up nicely, meaning that some `.asi` mods will just end up flat-out not working on certain copies of the game.

| Build | Executable | Internal Version | `TimeDateStamp` | `SizeOfImage` | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **DVD / Retail 1.67** | `TS3W.exe` | `0.2.0.209` | `0x52D872DA` | `0x00E5B000` | Verified (`2014-01-17`, clean `.text`) |
| **Steam 1.67** | `TS3W.exe` | `0.0.0.32` | `0x52DEC247` | `0x00E5A000` | Verified (`2014-01-21`, clean `.text`) |
| **EA App 1.69 (Current)** | `TS3.exe` | `1.0.0.18` | `0x6707155C` | `0x00EB5000` | Verified (`2024-10-09` Alder Lake patch, `.ooa` encrypted on disk) |
| **Origin / Legacy 1.69** | `TS3.exe` | `0.2.0.32` | *N/A* | *N/A* | Pre-Alder Lake 1.69 (`2015–2024`) — [see Contributing](#contributing--help-wanted) |

Now, instead of hardcoding version-specific hex addresses in `.asi` code (or maintaining three separate builds of every mod), `.asi` developers can instead query **`s3al`** using permanent numeric IDs. At startup, `s3al.asi` fingerprints the running executable in memory (even if patched with the 4GB/LAA patch) and resolves each ID to the exact runtime address for the player's game version.

> **TL;DR:** Your .asi mods can Just Work(tm) across all available versions of TS3. DVD/Retail can finally get the pain-free support it deserves <3.

---

## For Players: How To Install

1. Ensure you have an `.asi` loader installed for *The Sims 3* (such as [Ultimate ASI Loader](https://github.com/ThirteenAG/Ultimate-ASI-Loader)).
2. Download the latest `s3al-win32.zip` from **Releases**.
3. Drop **`s3al.asi`** and **`s3al.bin`** (plus optional `s3al.ini`) into your game's `Game\Bin` folder (next to `TS3W.exe` / `TS3.exe`).

That's it. You literally do not have to worry about anything else here, go and be free my child.

> **Troubleshooting:** `s3al` writes a diagnostic `s3al.log` inside `Game\Bin` on startup and displays a clear popup message if a mod requires a newer `s3al.bin` database update.

> **IMPORTANT NOTE:** `s3al` will *NOT* help with .asi mods that are not updated to support it. It doesn't just magically make incompatible .asi mods work; creators will need to update their mods to use s3al!

---

## For `.asi` Mod Developers

`s3al` uses a hybrid single-header + runtime design, to make this as easy as possible to use.
- **Zero `.lib` linking required**, just `#include <s3al.hpp>`.
- **Load-order immune**, so if your `.asi` loads alphabetically *before* `s3al.asi`, `s3al.hpp` automatically loads and initializes `s3al.asi` on demand via `LoadLibraryW`.
- **EA App 1.69 `.ooa` unpacking-aware**, via `s3al::on_code_ready(...)`—runs immediately on Retail/Steam 1.67, or defers automatically until `.ooa` finishes decrypting `.text` before `WinMain` on 1.69 (even if the player uses `version.dll` as their ASI loader!).
- **Lock-free $O(\log N)$ lookups**, plus `s3al::Relocation<T>` wrappers for zero-overhead cached function/pointer calls.

But how do you use s3al, you may be asking...

### Option A: Single-Header Drop-In (Visual Studio `.vcxproj` / Any Build System)

Copy [`include/s3al.hpp`](include/s3al.hpp) (and optionally [`include/s3al_ids.hpp`](include/s3al_ids.hpp) for named ID constants) into your project's include folder. That's literally it. For those devs who rely heavily on AI coding agents, just point it at this repo I guess and it should figure out what to do from there.

### Option B: CMake (`FetchContent` or Git Submodule)

```cmake
include(FetchContent)

FetchContent_Declare(
    s3al
    GIT_REPOSITORY https://github.com/minervamagicka/s3al.git
    GIT_TAG        main # or pin a release tag like v0.1.0
)
FetchContent_MakeAvailable(s3al)

target_link_libraries(my_sims3_mod PRIVATE s3al::client)
```

### Quickstart C++ Example

```cpp
#include <s3al.hpp>
#include <s3al_ids.hpp>

// Declare game functions or globals at file scope — resolved lazily & lock-free on first use:
//   Functions : s3al::Relocation<int(__thiscall*)(void* self, float dt)> SimulatorUpdate{ 1042 };
//   Globals   : s3al::Relocation<cSimulator**> g_ppSimulator{ 1043 };
s3al::Relocation<uintptr_t> ExeEntryPoint{ s3al::id::ExeEntryPoint };

void OnModAttach() {
    // Verifies s3al.asi + s3al.bin are installed, the player's .exe is supported,
    // and s3al.bin is at least revision `kDatabaseRevision` (shows a helpful popup if not).
    if (!s3al::init("MyAwesomeMod", s3al::id::kDatabaseRevision)) {
        return;
    }

    // Install inline hooks / byte patches inside on_code_ready() so they run immediately
    // on Retail/Steam 1.67, or right after .ooa decrypts .text on EA App / Origin 1.69:
    s3al::on_code_ready([] {
        uintptr_t addr = ExeEntryPoint.address();

        // Or resolve ad-hoc typed function / data pointers:
        // auto fn = s3al::resolve_fn<void(__cdecl*)(int)>(1234);
        // auto* ptr = s3al::resolve_ptr<uint32_t>(1235);
    });
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
        OnModAttach();
    }
    return TRUE;
}
```

---

## For Reverse Engineers: Adding Addresses & Versions

All address data lives in human-readable JSON under [`database/`](database/) so community contributors can submit Pull Requests cleanly to update the database and enhance compatibility.

- [`database/versions.json`](database/versions.json), in-memory PE header fingerprints (`TimeDateStamp`, `SizeOfImage`, `AddressOfEntryPoint`) for each supported executable.
- [`database/addresses.json`](database/addresses.json), master named symbol & RVA registry (`address - 0x00400000`) keyed by permanent `uint32` ID (emits C++ constants into `include/s3al_ids.hpp`).
- [`database/functions.csv`](database/functions.csv), SKSE-style full-binary index of unnamed 1-to-1 CFG-verified functions across builds (`s3al::resolve(id)` works immediately on any indexed function without waiting for a naming PR; naming one later via `import_symbols.py` promotes its permanent ID into `addresses.json`).
- [`docs/SYMBOL_RECOVERY_ROADMAP.md`](docs/SYMBOL_RECOVERY_ROADMAP.md), quantitative 7-tier plan for mapping the remaining ~41k unnamed functions (run `python tools/census_unnamed.py --exe TS3W.exe --export-workpacks workpacks/` to generate prioritized Ghidra workpacks).

> **Golden Rule of IDs:** Once an `id` is published in a release, **never delete or reuse it**. Renaming `name` or `cpp_identifier` as reverse engineering improves is 100% safe and won't break existing compiled `.asi` mods!

> **Important Note on EA App 1.69 (`.ooa` Encryption)**
> Unlike Retail 1.67 and Steam 1.67 (whose `.text` sections are completely unencrypted on disk), **EA App 1.69 (`TS3.exe`)** uses EA's `.ooa` (`Core/Activation.dll`) wrapper, which AES-encrypts `.text` and `.data` on disk and decrypts them in memory at startup before resolving the game's imports (`d3d9.dll`, etc.).
> - **For Reverse Engineers (Ghidra):** Do **not** load `TS3.exe` (1.69) directly from disk into Ghidra, because its `.text` section is encrypted until launched. Launch the game once and dump the unpacked `TS3.exe` process from memory (e.g. with Scylla / x32dbg), *then* import that unpacked dump into Ghidra for Version Tracking!
> - **For `.asi` Modders:** Wrap any code that reads, hooks, or patches `.text`/`.data` inside **`s3al::on_code_ready([] { ... })`**. (`s3al::resolve()` works at any stage, and `s3al::on_code_ready` automatically waits until `.ooa` finishes unpacking `.text` and resolving all IAT entries before `WinMainCRTStartup`!)

### 1. Capture an Executable Fingerprint

```powershell
python tools/inspect_exe.py "C:\Path\To\TS3W.exe"
python tools/inspect_exe.py "C:\Path\To\Steam\TS3W.exe"  --update-key steam_167
python tools/inspect_exe.py "C:\Path\To\EA\TS3.exe"      --update-key ea_169
python tools/inspect_exe.py "C:\Path\To\Origin\TS3.exe"  --update-key origin_169
```

### 2. Import & Export Symbols with Ghidra

- **Pull `s3al` symbols into Ghidra (`s3al` &rarr; Ghidra):** In Ghidra's **Script Manager**, add `tools/ghidra` and run **`import_s3al.py`**. By default, it preserves any custom names you already reversed locally and prints a diff report!
- **Export new symbols from Ghidra (Ghidra &rarr; `s3al`):**
  1. Open your analyzed `TS3W.exe` / unpacked `TS3.exe` in Ghidra (use Ghidra's **Version Tracking** or **BinDiff** to propagate matches across builds).
  2. Run **`export_s3al.py`** from Ghidra's Script Manager.
  3. Merge the exported JSON into `database/addresses.json` (preserving all existing IDs and assigning new sequential IDs to new symbols):
     ```powershell
     python tools/import_symbols.py retail_export.json
     ```
     Symbols are matched by name. If a newly named function matches an unnamed entry in `database/functions.csv`, `import_symbols.py` automatically promotes its permanent ID (and pre-matched cross-build RVAs) into `addresses.json`. If you renamed an already-named symbol in Ghidra, change its `name` in `addresses.json` first, otherwise the import is refused. It is also refused if one name (e.g. an overload) appears at two addresses.

### 3. Query Symbols & Compile `s3al.bin`

```powershell
# Look up any Ghidra VA (0x00400000+), RVA, crash-log offset, ID, or keyword:
python tools/query_db.py 0x00F7FD51
python tools/query_db.py --search entry
python tools/query_db.py --stats

# Compile dist/s3al.bin and regenerate include/s3al_ids.hpp:
python tools/build_db.py
python tools/build_db.py --dump dist/s3al.bin
```

---

## Building `s3al.asi` Locally

*The Sims 3* is a **32-bit (`Win32` / `x86`)** process, so always configure CMake with `-A Win32` when building with Visual Studio / MSVC.

```powershell
python -m unittest discover -s tests -p "test_*.py" -v
python tools/build_db.py
cmake -B build -A Win32
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

GitHub Actions ([`.github/workflows/build.yml`](.github/workflows/build.yml)) also builds `s3al.asi`, compiles `s3al.bin`, runs all tests, and packages `s3al-win32.zip` automatically on every push and release tag (`v*`).

---

## Contributing & Help Wanted

Community contributions, whether you're sharing reverse-engineered function/global RVAs, improving type signatures, or helping verify edge-case executables, are super welcome!

### Help Wanted: Pre-Alder Lake 1.69 (`TS3.exe` `0.2.0.32`, 2015–2024)

In January 2025 (compiled October 2024), EA pushed the Alder Lake CPU patch (`1.0.0.18`) to EA App 1.69, which is already verified in `s3al`. However, some players still run older offline/archived **Origin 1.69 (`0.2.0.32`)** installations from before the Alder Lake update!

**If you have an untouched pre-Alder Lake 1.69 `TS3.exe`, please consider helping out so we can improve compatibility!**
1. Run `python tools/inspect_exe.py "C:\Path\To\TS3.exe"` and open an Issue or Pull Request with the printed JSON output so we can lock in the `origin_169` PE fingerprint in [`database/versions.json`](database/versions.json).
2. *(Bonus for RE folks)* If you've unpacked/dumped `0.2.0.32` in Ghidra, running [`tools/ghidra/export_s3al.py`](tools/ghidra/export_s3al.py) against `origin_169` lets us populate more RVAs!

---

## License & AI Disclosure

Released under the [MIT License](LICENSE). Reverse-engineering of the .exe files done with the assistance of an AI coding agent.