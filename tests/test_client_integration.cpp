// End-to-end integration test exercising the real compiled s3al.asi DLL through
// the single-header client SDK (include/s3al.hpp + include/s3al_ids.hpp).

#include <s3al.hpp>
#include <s3al_ids.hpp>

#include <cassert>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>

namespace {

void __cdecl raw_ready_callback(void* ctx) {
    auto* counter = static_cast<int*>(ctx);
    *counter += 10;
}

std::filesystem::path exe_directory() {
    wchar_t buf[MAX_PATH * 2]{};
    const DWORD len = ::GetModuleFileNameW(nullptr, buf, static_cast<DWORD>(std::size(buf)));
    assert(len > 0);
    return std::filesystem::path(buf).parent_path();
}

}  // namespace

int main() {
    const auto dir = exe_directory();
    const auto ini_path = dir / L"s3al.ini";
    const auto log_path = dir / L"s3al.log";

    // Write a test s3al.ini next to s3al.asi so the non-Sims-3 test runner process
    // forces the 'retail_167' profile without showing modal error dialogs.
    {
        std::ofstream ini(ini_path, std::ios::trunc);
        assert(ini.is_open());
        ini << "[s3al]\n"
            << "ForceVersion=retail_167\n"
            << "DatabaseFile=s3al.bin\n"
            << "EnableLog=1\n"
            << "ShowErrorDialogs=0\n";
    }

    // 1. Initialize via s3al.hpp (triggers dynamic LoadLibraryW("s3al.asi") + GetProcAddress)
    const bool ok = s3al::init("ClientIntegrationTest", s3al::id::kDatabaseRevision, false);
    assert(ok && "s3al::init failed in integration test");
    assert(s3al::status() == s3al::Status::Ok);
    assert(std::strcmp(s3al::status_message(), "OK") == 0);

    // 2. Verify forced game version & module base
    assert(s3al::game_version() == s3al::GameVersion::Retail167);
    assert(std::strcmp(s3al::game_version_key(), "retail_167") == 0);
    assert(s3al::db_revision() >= s3al::id::kDatabaseRevision);

    const uintptr_t expected_base = reinterpret_cast<uintptr_t>(::GetModuleHandleW(nullptr));
    assert(s3al::module_base() == expected_base);

    // 3. Verify RVA, ID, Name, and Relocation<T> lookups
    constexpr uint32_t kRetailEntryRva = 0x00B7FD51u;
    assert(s3al::resolve_rva(s3al::id::ExeEntryPoint) == kRetailEntryRva);
    assert(s3al::resolve(s3al::id::ExeEntryPoint) == expected_base + kRetailEntryRva);
    assert(s3al::resolve_name("ExeEntryPoint") == expected_base + kRetailEntryRva);
    assert(s3al::resolve(99999999u) == 0u);
    assert(s3al::resolve_name("DoesNotExist_12345") == 0u);

    s3al::Relocation<uintptr_t> reloc_entry{s3al::id::ExeEntryPoint};
    assert(static_cast<bool>(reloc_entry));
    assert(reloc_entry.address() == expected_base + kRetailEntryRva);

    // 4. Verify requiring a higher DB revision fails gracefully without modal popup
    assert(!s3al::init("FutureMod", s3al::db_revision() + 100u, false));

    // 5. Verify code-ready detection & on_code_ready callbacks (C callback + capturing C++ lambda)
    assert(s3al::is_code_ready());
    int callback_acc = 0;
    assert(s3al::on_code_ready(&raw_ready_callback, &callback_acc));
    assert(callback_acc == 10);

    assert(s3al::on_code_ready([&callback_acc] { callback_acc += 32; }));
    assert(callback_acc == 42);

    // 6. Verify s3al.log was written on disk with diagnostic details
    assert(std::filesystem::exists(log_path));
    {
        std::ifstream log_in(log_path);
        const std::string log_contents(
            (std::istreambuf_iterator<char>(log_in)), std::istreambuf_iterator<char>());
        assert(log_contents.find("Initialized successfully") != std::string::npos);
        assert(log_contents.find("retail_167") != std::string::npos);
    }

    // Clean up temporary runtime files
    std::error_code ec;
    std::filesystem::remove(ini_path, ec);
    std::filesystem::remove(log_path, ec);

    std::cout << "[PASS] End-to-end s3al.asi <-> s3al.hpp integration test succeeded.\n";
    return 0;
}
