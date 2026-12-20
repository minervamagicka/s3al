#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>

#include "database.hpp"

#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <unordered_set>

namespace {

constexpr uint32_t kApiVersion = 1;

struct RuntimeConfig {
    std::string force_version = "auto";
    std::wstring database_file = L"s3al.bin";
    bool enable_log = true;
    bool show_error_dialogs = true;
};

struct RuntimeState {
    std::mutex mutex;
    std::atomic<bool> ready{false};
    HMODULE self_module = nullptr;
    std::filesystem::path base_dir;
    std::filesystem::path log_path;
    RuntimeConfig config;

    uintptr_t host_base = 0;
    std::wstring host_exe_path;
    s3al::ExeFingerprint host_fp{};

    s3al::Database db;
    s3al::StatusCode status = s3al::StatusCode::kNotInitialized;
    std::string status_message = "s3al has not been initialized yet.";

    bool init_dialog_shown = false;
    std::unordered_set<uint64_t> shown_missing_dialogs;
};

RuntimeState& state() {
    static RuntimeState s;
    return s;
}

void write_log(const RuntimeState& st, const char* fmt, ...) {
    if (!st.config.enable_log || st.log_path.empty()) {
        return;
    }

    char buffer[1024];
    va_list args;
    va_start(args, fmt);
    std::vsnprintf(buffer, sizeof(buffer), fmt, args);
    va_end(args);

    SYSTEMTIME now{};
    ::GetLocalTime(&now);

    std::ofstream out(st.log_path, std::ios::app);
    if (out.is_open()) {
        char prefix[64];
        std::snprintf(
            prefix,
            sizeof(prefix),
            "[%04u-%02u-%02u %02u:%02u:%02u.%03u] ",
            now.wYear,
            now.wMonth,
            now.wDay,
            now.wHour,
            now.wMinute,
            now.wSecond,
            now.wMilliseconds);
        out << prefix << buffer << "\n";
    }
}

std::filesystem::path get_module_path(HMODULE mod) {
    wchar_t buf[MAX_PATH * 4]{};
    const DWORD len = ::GetModuleFileNameW(mod, buf, static_cast<DWORD>(std::size(buf)));
    if (len == 0 || len >= std::size(buf)) {
        return {};
    }
    return std::filesystem::path(buf);
}

RuntimeConfig load_ini_config(const std::filesystem::path& ini_path) {
    RuntimeConfig cfg;
    if (!std::filesystem::exists(ini_path)) {
        return cfg;
    }

    const std::wstring ini_w = ini_path.wstring();

    wchar_t force_buf[64]{};
    ::GetPrivateProfileStringW(L"s3al", L"ForceVersion", L"auto", force_buf, 64, ini_w.c_str());
    char narrow_force[64]{};
    ::WideCharToMultiByte(CP_UTF8, 0, force_buf, -1, narrow_force, 64, nullptr, nullptr);
    cfg.force_version = narrow_force;

    wchar_t db_buf[MAX_PATH]{};
    ::GetPrivateProfileStringW(L"s3al", L"DatabaseFile", L"s3al.bin", db_buf, MAX_PATH, ini_w.c_str());
    if (db_buf[0] != L'\0') {
        cfg.database_file = db_buf;
    }

    cfg.enable_log = ::GetPrivateProfileIntW(L"s3al", L"EnableLog", 1, ini_w.c_str()) != 0;
    cfg.show_error_dialogs =
        ::GetPrivateProfileIntW(L"s3al", L"ShowErrorDialogs", 1, ini_w.c_str()) != 0;
    return cfg;
}

bool read_host_pe_fingerprint(uintptr_t module_base, s3al::ExeFingerprint* out_fp) {
    if (!module_base || !out_fp) {
        return false;
    }

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(module_base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) {
        return false;
    }

    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(
        module_base + static_cast<uintptr_t>(dos->e_lfanew));
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return false;
    }

    out_fp->time_date_stamp = nt->FileHeader.TimeDateStamp;
    out_fp->size_of_image = nt->OptionalHeader.SizeOfImage;
    out_fp->entry_point_rva = nt->OptionalHeader.AddressOfEntryPoint;
    return true;
}

bool read_file_bytes(const std::filesystem::path& path, std::vector<uint8_t>* out_bytes) {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file.is_open()) {
        return false;
    }
    const std::streamsize size = file.tellg();
    if (size < 0) {
        return false;
    }
    out_bytes->resize(static_cast<size_t>(size));
    file.seekg(0, std::ios::beg);
    return size == 0 || static_cast<bool>(file.read(reinterpret_cast<char*>(out_bytes->data()), size));
}

void ensure_initialized_locked(RuntimeState& st) {
    if (st.ready.load(std::memory_order_relaxed)) {
        return;
    }

    const auto self_path = get_module_path(st.self_module);
    st.base_dir = self_path.empty() ? std::filesystem::current_path() : self_path.parent_path();

    st.config = load_ini_config(st.base_dir / L"s3al.ini");
    st.log_path = st.base_dir / L"s3al.log";

    if (st.config.enable_log) {
        // Truncate previous session log on startup.
        std::ofstream trunc(st.log_path, std::ios::trunc);
    }

    write_log(st, "Sims 3 Address Library (s3al) API v%u starting up...", kApiVersion);

    HMODULE host_mod = ::GetModuleHandleW(nullptr);
    st.host_base = reinterpret_cast<uintptr_t>(host_mod);
    st.host_exe_path = get_module_path(host_mod).wstring();

    if (!read_host_pe_fingerprint(st.host_base, &st.host_fp)) {
        st.status = s3al::StatusCode::kUnsupportedGameExe;
        st.status_message = "Failed to read host executable PE headers in memory.";
        write_log(st, "ERROR: %s", st.status_message.c_str());
        st.ready.store(true, std::memory_order_release);
        return;
    }

    write_log(
        st,
        "Host module base=0x%08X | TimeDateStamp=0x%08X | SizeOfImage=0x%08X | EntryPointRVA=0x%08X",
        static_cast<unsigned>(st.host_base),
        st.host_fp.time_date_stamp,
        st.host_fp.size_of_image,
        st.host_fp.entry_point_rva);

    std::filesystem::path db_path = st.config.database_file;
    if (db_path.is_relative()) {
        db_path = st.base_dir / db_path;
    }

    if (!std::filesystem::exists(db_path)) {
        st.status = s3al::StatusCode::kDatabaseNotFound;
        st.status_message = "s3al.bin database file was not found next to s3al.asi.";
        write_log(st, "ERROR: %s", st.status_message.c_str());
        st.ready.store(true, std::memory_order_release);
        return;
    }

    std::vector<uint8_t> db_bytes;
    if (!read_file_bytes(db_path, &db_bytes)) {
        st.status = s3al::StatusCode::kDatabaseReadError;
        st.status_message = "Failed to read s3al.bin from disk.";
        write_log(st, "ERROR: %s", st.status_message.c_str());
        st.ready.store(true, std::memory_order_release);
        return;
    }

    std::string parse_err;
    st.status = st.db.load_from_memory(std::move(db_bytes), &parse_err);
    if (st.status != s3al::StatusCode::kOk) {
        st.status_message = parse_err;
        write_log(st, "ERROR: %s", st.status_message.c_str());
        st.ready.store(true, std::memory_order_release);
        return;
    }

    bool matched = false;
    bool exact_match = true;
    if (!st.config.force_version.empty() && st.config.force_version != "auto") {
        matched = st.db.select_version_by_key(st.config.force_version);
        if (matched) {
            write_log(
                st,
                "Forced game version via s3al.ini: %s (%s)",
                st.db.active_version_key(),
                st.db.active_version_display_name());
        } else {
            write_log(
                st,
                "WARNING: s3al.ini ForceVersion='%s' did not match any version in s3al.bin; falling back to auto-detect.",
                st.config.force_version.c_str());
        }
    }

    if (!matched) {
        matched = st.db.select_version_by_fingerprint(st.host_fp, &exact_match);
    }

    if (!matched) {
        st.status = s3al::StatusCode::kUnsupportedGameExe;
        char msg[256];
        std::snprintf(
            msg,
            sizeof(msg),
            "Unrecognized Sims 3 executable (TimeDateStamp=0x%08X, SizeOfImage=0x%08X). "
            "Supported builds: Steam 1.67, DVD/Retail 1.67, and EA App 1.69.",
            st.host_fp.time_date_stamp,
            st.host_fp.size_of_image);
        st.status_message = msg;
        write_log(st, "ERROR: %s", st.status_message.c_str());
        st.ready.store(true, std::memory_order_release);
        return;
    }

    st.status = s3al::StatusCode::kOk;
    st.status_message = "OK";
    write_log(
        st,
        "Initialized successfully: detected '%s' [%s%s] | DB rev=%u | Entries=%u",
        st.db.active_version_display_name(),
        st.db.active_version_key(),
        exact_match ? "" : ", timestamp-only match",
        st.db.db_revision(),
        st.db.entry_count());
    st.ready.store(true, std::memory_order_release);
}

RuntimeState& ensure_initialized() {
    auto& st = state();
    if (!st.ready.load(std::memory_order_acquire)) {
        std::lock_guard<std::mutex> lock(st.mutex);
        ensure_initialized_locked(st);
    }
    return st;
}

}  // namespace

extern "C" {

uint32_t __cdecl s3al_get_api_version() {
    return kApiVersion;
}

uint32_t __cdecl s3al_get_db_revision() {
    auto& st = ensure_initialized();
    return st.db.is_loaded() ? st.db.db_revision() : 0;
}

int32_t __cdecl s3al_get_status() {
    auto& st = ensure_initialized();
    return static_cast<int32_t>(st.status);
}

const char* __cdecl s3al_get_status_message() {
    auto& st = ensure_initialized();
    return st.status_message.c_str();
}

uint32_t __cdecl s3al_get_game_version() {
    auto& st = ensure_initialized();
    return st.db.active_version_id();
}

const char* __cdecl s3al_get_game_version_key() {
    auto& st = ensure_initialized();
    return st.db.active_version_key();
}

const char* __cdecl s3al_get_game_version_name() {
    auto& st = ensure_initialized();
    return st.db.active_version_display_name();
}

uintptr_t __cdecl s3al_get_module_base() {
    auto& st = ensure_initialized();
    return st.host_base;
}

uint32_t __cdecl s3al_resolve_rva(uint32_t id) {
    auto& st = ensure_initialized();
    if (st.status != s3al::StatusCode::kOk) {
        return 0;
    }
    const uint32_t rva = st.db.resolve_rva(id);
    if (rva == 0) {
        std::lock_guard<std::mutex> lock(st.mutex);
        const char* sym = st.db.find_symbol_name(id);
        write_log(
            st,
            "WARNING: Address ID #%u (%s) is not mapped for '%s'.",
            id,
            (sym && *sym) ? sym : "unknown symbol",
            st.db.active_version_key());
    }
    return rva;
}

uintptr_t __cdecl s3al_resolve_id(uint32_t id) {
    auto& st = ensure_initialized();
    const uint32_t rva = s3al_resolve_rva(id);
    return rva != 0 ? (st.host_base + static_cast<uintptr_t>(rva)) : 0;
}

uint32_t __cdecl s3al_resolve_rva_by_name(const char* name) {
    auto& st = ensure_initialized();
    if (st.status != s3al::StatusCode::kOk || !name || !*name) {
        return 0;
    }
    const uint32_t rva = st.db.resolve_rva_by_name(name);
    if (rva == 0) {
        std::lock_guard<std::mutex> lock(st.mutex);
        write_log(
            st,
            "WARNING: Symbol '%s' is not mapped for '%s'.",
            name,
            st.db.active_version_key());
    }
    return rva;
}

uintptr_t __cdecl s3al_resolve_name(const char* name) {
    auto& st = ensure_initialized();
    const uint32_t rva = s3al_resolve_rva_by_name(name);
    return rva != 0 ? (st.host_base + static_cast<uintptr_t>(rva)) : 0;
}

void __cdecl s3al_notify_error(
    const char* mod_name,
    uint32_t required_db_revision,
    uint32_t missing_id,
    const char* detail) {
    auto& st = ensure_initialized();
    std::lock_guard<std::mutex> lock(st.mutex);

    const char* safe_mod = (mod_name && *mod_name) ? mod_name : "An ASI mod";
    char body[768]{};

    if (st.status != s3al::StatusCode::kOk) {
        write_log(st, "ERROR reported by '%s': %s", safe_mod, st.status_message.c_str());
        if (!st.config.show_error_dialogs || st.init_dialog_shown) {
            return;
        }
        st.init_dialog_shown = true;
        std::snprintf(
            body,
            sizeof(body),
            "%s could not initialize because Sims 3 Address Library (s3al) encountered an error:\n\n"
            "%s\n\n"
            "Check Game\\Bin\\s3al.log for details.",
            safe_mod,
            st.status_message.c_str());
    } else if (required_db_revision > st.db.db_revision()) {
        write_log(
            st,
            "ERROR: '%s' requires s3al.bin revision %u, but installed revision is %u.",
            safe_mod,
            required_db_revision,
            st.db.db_revision());
        const uint64_t key = (static_cast<uint64_t>(1) << 32) | required_db_revision;
        if (!st.config.show_error_dialogs || !st.shown_missing_dialogs.insert(key).second) {
            return;
        }
        std::snprintf(
            body,
            sizeof(body),
            "%s requires a newer Sims 3 Address Library database (s3al.bin).\n\n"
            "Required revision: %u\n"
            "Installed revision: %u\n\n"
            "Please download the latest s3al release and replace s3al.bin in Game\\Bin.",
            safe_mod,
            required_db_revision,
            st.db.db_revision());
    } else if (missing_id != 0) {
        const char* sym = st.db.find_symbol_name(missing_id);
        const char* label = (sym && *sym) ? sym : ((detail && *detail) ? detail : "unmapped symbol");
        write_log(
            st,
            "ERROR: '%s' requested missing address ID #%u (%s) on '%s'.",
            safe_mod,
            missing_id,
            label,
            st.db.active_version_display_name());
        const uint64_t key = (static_cast<uint64_t>(2) << 32) | missing_id;
        if (!st.config.show_error_dialogs || !st.shown_missing_dialogs.insert(key).second) {
            return;
        }
        std::snprintf(
            body,
            sizeof(body),
            "%s requested address #%u (%s), which is not yet mapped for %s in your installed s3al.bin.\n\n"
            "Please check for an updated Sims 3 Address Library (s3al) release.",
            safe_mod,
            missing_id,
            label,
            st.db.active_version_display_name());
    } else {
        const char* msg = (detail && *detail) ? detail : "Unknown address resolution failure.";
        write_log(st, "ERROR reported by '%s': %s", safe_mod, msg);
        if (!st.config.show_error_dialogs) {
            return;
        }
        std::snprintf(body, sizeof(body), "%s reported an s3al error:\n\n%s", safe_mod, msg);
    }

    ::MessageBoxA(
        nullptr,
        body,
        "Sims 3 Address Library (s3al)",
        MB_OK | MB_ICONERROR | MB_SETFOREGROUND);
}

}  // extern "C"

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID /*lpReserved*/) {
    if (ul_reason_for_call == DLL_PROCESS_ATTACH) {
        ::DisableThreadLibraryCalls(hModule);
        auto& st = state();
        std::lock_guard<std::mutex> lock(st.mutex);
        st.self_module = hModule;
        ensure_initialized_locked(st);
    }
    return TRUE;
}
