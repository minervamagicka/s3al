// Minimal example .asi mod demonstrating Sims 3 Address Library (s3al) usage.
// Works identically across DVD/Retail 1.67, Steam 1.67, and EA App 1.69!

#include <s3al.hpp>
#include <s3al_ids.hpp>

#include <cstdio>

namespace {

// Declare game addresses cleanly at file scope with lazy, lock-free resolution:
s3al::Relocation<uintptr_t> ExeEntryPoint{s3al::id::ExeEntryPoint};

void initialize_mod() {
    // 1. Validate that s3al.asi + s3al.bin (at least our required DB revision) are present
    //    and that the running Sims 3 executable was recognized.
    if (!s3al::init("ExampleSealMod", s3al::id::kDatabaseRevision)) {
        return;
    }

    // 2. Query detected game version or resolve addresses!
    const uintptr_t entry_addr = ExeEntryPoint.address();

    char debug_msg[256]{};
    std::snprintf(
        debug_msg,
        sizeof(debug_msg),
        "[ExampleSealMod] Running on %s (base=0x%08X, ExeEntryPoint=0x%08X)\n",
        s3al::game_version_name(),
        static_cast<unsigned>(s3al::module_base()),
        static_cast<unsigned>(entry_addr));
    ::OutputDebugStringA(debug_msg);
}

}  // namespace

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID /*reserved*/) {
    if (reason == DLL_PROCESS_ATTACH) {
        ::DisableThreadLibraryCalls(hModule);
        initialize_mod();
    }
    return TRUE;
}
