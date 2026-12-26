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
#include <cstring>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <unordered_set>
#include <vector>

extern "C" typedef void(__cdecl* s3al_code_ready_callback_fn)(void* user_data);

namespace {

constexpr uint32_t kApiVersion = 1;

// Minimal NT loader notification definitions for observing .ooa import resolution
// without linking ntdll.lib or touching DRM code.
struct NtUnicodeString {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
};

struct LdrDllLoadedNotificationData {
    ULONG Flags;
    const NtUnicodeString* FullDllName;
    const NtUnicodeString* BaseDllName;
    PVOID DllBase;
    ULONG SizeOfImage;
};

union LdrDllNotificationData {
    LdrDllLoadedNotificationData Loaded;
    LdrDllLoadedNotificationData Unloaded;
};

using PfnLdrDllNotification =
    VOID(CALLBACK*)(ULONG NotificationReason, const LdrDllNotificationData* NotificationData, PVOID Context);
using PfnLdrRegisterDllNotification =
    LONG(NTAPI*)(ULONG Flags, PfnLdrDllNotification NotificationFunction, PVOID Context, PVOID* Cookie);
using PfnLdrUnregisterDllNotification = LONG(NTAPI*)(PVOID Cookie);
using PfnGetSystemTimeAsFileTime = VOID(WINAPI*)(LPFILETIME lpSystemTimeAsFileTime);

constexpr ULONG kLdrDllNotificationReasonLoaded = 1;

struct PendingCallback {
    s3al_code_ready_callback_fn fn = nullptr;
    void* user_data = nullptr;
};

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

    // .ooa delayed decryption tracking (EA App / Origin 1.69)
    std::atomic<bool> code_ready{false};
    bool has_ooa_section = false;
    uintptr_t* crt_hook_iat_slot = nullptr;
    uintptr_t* last_named_iat_slot = nullptr;
    bool crt_iat_hook_installed = false;
    PfnGetSystemTimeAsFileTime orig_get_system_time = nullptr;
    PVOID ldr_notification_cookie = nullptr;
    std::vector<PendingCallback> pending_callbacks;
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

bool read_host_pe_fingerprint(
    uintptr_t module_base,
    s3al::ExeFingerprint* out_fp,
    bool* out_has_ooa,
    uint32_t* out_rdata_rva,
    uint32_t* out_rdata_size) {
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

    if (out_has_ooa) *out_has_ooa = false;
    if (out_rdata_rva) *out_rdata_rva = 0;
    if (out_rdata_size) *out_rdata_size = 0;

    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (std::memcmp(sec[i].Name, ".ooa\0\0\0\0", 5) == 0) {
            if (out_has_ooa) *out_has_ooa = true;
        } else if (std::memcmp(sec[i].Name, ".rdata\0\0", 7) == 0) {
            if (out_rdata_rva) *out_rdata_rva = sec[i].VirtualAddress;
            if (out_rdata_size) {
                *out_rdata_size =
                    sec[i].Misc.VirtualSize ? sec[i].Misc.VirtualSize : sec[i].SizeOfRawData;
            }
        }
    }
    return true;
}

bool is_resolved_iat_value(uintptr_t val, uintptr_t host_base, uint32_t size_of_image) noexcept {
    if (val == 0) {
        return false;
    }
    // Unresolved 32-bit ordinal import (0x80000000..0x8000FFFF)
    if ((val & 0xFFFF0000u) == 0x80000000u) {
        return false;
    }
    // Unresolved IMAGE_IMPORT_BY_NAME RVA (< SizeOfImage)
    if (val < static_cast<uintptr_t>(size_of_image)) {
        return false;
    }
    // Any address inside the host image itself is not an external DLL export
    if (val >= host_base && val < host_base + static_cast<uintptr_t>(size_of_image)) {
        return false;
    }
    return true;
}

void unregister_ldr_notification_locked(RuntimeState& st) {
    if (!st.ldr_notification_cookie) {
        return;
    }
    if (HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll")) {
        auto unregister_fn = reinterpret_cast<PfnLdrUnregisterDllNotification>(
            ::GetProcAddress(ntdll, "LdrUnregisterDllNotification"));
        if (unregister_fn) {
            unregister_fn(st.ldr_notification_cookie);
        }
    }
    st.ldr_notification_cookie = nullptr;
}

VOID WINAPI hooked_GetSystemTimeAsFileTime(LPFILETIME lpSystemTimeAsFileTime);

bool try_install_crt_iat_hook_locked(RuntimeState& st) {
    if (st.crt_iat_hook_installed || !st.crt_hook_iat_slot) {
        return st.crt_iat_hook_installed;
    }
    const uintptr_t current_val = *st.crt_hook_iat_slot;
    if (!is_resolved_iat_value(current_val, st.host_base, st.host_fp.size_of_image)) {
        return false;
    }

    DWORD old_protect = 0;
    if (!::VirtualProtect(
            st.crt_hook_iat_slot, sizeof(uintptr_t), PAGE_READWRITE, &old_protect)) {
        return false;
    }

    st.orig_get_system_time = reinterpret_cast<PfnGetSystemTimeAsFileTime>(current_val);
    *st.crt_hook_iat_slot = reinterpret_cast<uintptr_t>(&hooked_GetSystemTimeAsFileTime);

    DWORD dummy = 0;
    ::VirtualProtect(st.crt_hook_iat_slot, sizeof(uintptr_t), old_protect, &dummy);
    st.crt_iat_hook_installed = true;
    write_log(
        st,
        "Installed one-shot post-.ooa CRT startup hook on GetSystemTimeAsFileTime IAT slot (0x%08X).",
        static_cast<unsigned>(reinterpret_cast<uintptr_t>(st.crt_hook_iat_slot)));
    return true;
}

VOID WINAPI hooked_GetSystemTimeAsFileTime(LPFILETIME lpSystemTimeAsFileTime) {
    PfnGetSystemTimeAsFileTime orig_fn = nullptr;
    std::vector<PendingCallback> callbacks_to_run;

    {
        auto& st = state();
        std::lock_guard<std::mutex> lock(st.mutex);
        orig_fn = st.orig_get_system_time;

        if (st.crt_hook_iat_slot && orig_fn) {
            DWORD old_protect = 0;
            if (::VirtualProtect(
                    st.crt_hook_iat_slot, sizeof(uintptr_t), PAGE_READWRITE, &old_protect)) {
                *st.crt_hook_iat_slot = reinterpret_cast<uintptr_t>(orig_fn);
                DWORD dummy = 0;
                ::VirtualProtect(st.crt_hook_iat_slot, sizeof(uintptr_t), old_protect, &dummy);
            }
        }

        unregister_ldr_notification_locked(st);
        st.code_ready.store(true, std::memory_order_release);
        callbacks_to_run.swap(st.pending_callbacks);
        write_log(
            st,
            "Host .text/.data unpacking complete; running %u deferred on_code_ready callback(s).",
            static_cast<unsigned>(callbacks_to_run.size()));
    }

    if (orig_fn) {
        orig_fn(lpSystemTimeAsFileTime);
    } else {
        ::GetSystemTimeAsFileTime(lpSystemTimeAsFileTime);
    }

    for (const auto& cb : callbacks_to_run) {
        if (cb.fn) {
            cb.fn(cb.user_data);
        }
    }
}

VOID CALLBACK on_ldr_dll_notification(
    ULONG reason,
    const LdrDllNotificationData* /*data*/,
    PVOID /*context*/) {
    if (reason != kLdrDllNotificationReasonLoaded) {
        return;
    }
    auto& st = state();
    if (st.code_ready.load(std::memory_order_acquire)) {
        return;
    }
    std::lock_guard<std::mutex> lock(st.mutex);
    if (try_install_crt_iat_hook_locked(st)) {
        unregister_ldr_notification_locked(st);
    }
}

void setup_code_ready_tracking_locked(
    RuntimeState& st,
    bool has_ooa,
    uint32_t rdata_rva,
    uint32_t rdata_size) {
    st.has_ooa_section = has_ooa;
    if (!has_ooa || rdata_rva == 0 || rdata_size < sizeof(uintptr_t) * 4) {
        st.code_ready.store(true, std::memory_order_release);
        return;
    }

    // Scan the unencrypted .rdata IAT groups to locate:
    //  1. last_named_iat_slot (to test whether all 24 IAT groups have already been resolved)
    //  2. crt_hook_iat_slot   (GetSystemTimeAsFileTime, called first in WinMainCRTStartup)
    uintptr_t real_get_sys_time = 0;
    if (HMODULE k32 = ::GetModuleHandleW(L"kernel32.dll")) {
        real_get_sys_time =
            reinterpret_cast<uintptr_t>(::GetProcAddress(k32, "GetSystemTimeAsFileTime"));
    }

    const uint32_t max_scan_bytes = rdata_size < 0x4000u ? rdata_size : 0x4000u;
    const size_t max_slots = max_scan_bytes / sizeof(uintptr_t);
    auto* slots = reinterpret_cast<uintptr_t*>(st.host_base + rdata_rva);

    size_t idx = 0;
    while (idx < max_slots && slots[idx] != 0) {
        while (idx < max_slots && slots[idx] != 0) {
            const uintptr_t val = slots[idx];
            const bool resolved =
                is_resolved_iat_value(val, st.host_base, st.host_fp.size_of_image);
            const bool unresolved_name_rva =
                (val >= rdata_rva && val + 24 < rdata_rva + rdata_size);

            if (resolved || unresolved_name_rva) {
                st.last_named_iat_slot = &slots[idx];
            }

            if (!st.crt_hook_iat_slot) {
                if (resolved && real_get_sys_time != 0 && val == real_get_sys_time) {
                    st.crt_hook_iat_slot = &slots[idx];
                } else if (unresolved_name_rva) {
                    const char* sym_name =
                        reinterpret_cast<const char*>(st.host_base + val + 2);
                    if (std::strcmp(sym_name, "GetSystemTimeAsFileTime") == 0) {
                        st.crt_hook_iat_slot = &slots[idx];
                    }
                }
            }
            ++idx;
        }
        ++idx;  // step past group's null terminator
    }

    // If the final IAT group is already resolved, .ooa unpacking has completely finished!
    if (st.last_named_iat_slot &&
        is_resolved_iat_value(*st.last_named_iat_slot, st.host_base, st.host_fp.size_of_image)) {
        st.code_ready.store(true, std::memory_order_release);
        write_log(st, "Detected .ooa section; host .text and IAT are already unpacked.");
        return;
    }

    write_log(
        st,
        "Detected .ooa section with encrypted/unpacking .text; deferring on_code_ready callbacks until CRT startup.");

    // If GetSystemTimeAsFileTime (Group 5) is already resolved (e.g. d3d9.dll loaded at Group 19),
    // install the one-shot IAT hook immediately; otherwise watch DLL loads until Group 5 resolves.
    if (!try_install_crt_iat_hook_locked(st)) {
        if (HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll")) {
            auto register_fn = reinterpret_cast<PfnLdrRegisterDllNotification>(
                ::GetProcAddress(ntdll, "LdrRegisterDllNotification"));
            if (register_fn) {
                register_fn(
                    0, &on_ldr_dll_notification, nullptr, &st.ldr_notification_cookie);
            }
        }
    }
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

    bool has_ooa = false;
    uint32_t rdata_rva = 0;
    uint32_t rdata_size = 0;
    if (!read_host_pe_fingerprint(st.host_base, &st.host_fp, &has_ooa, &rdata_rva, &rdata_size)) {
        st.status = s3al::StatusCode::kUnsupportedGameExe;
        st.status_message = "Failed to read host executable PE headers in memory.";
        write_log(st, "ERROR: %s", st.status_message.c_str());
        st.ready.store(true, std::memory_order_release);
        return;
    }

    setup_code_ready_tracking_locked(st, has_ooa, rdata_rva, rdata_size);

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

int32_t __cdecl s3al_is_code_ready() {
    auto& st = ensure_initialized();
    if (st.code_ready.load(std::memory_order_acquire)) {
        return 1;
    }
    // Re-check final IAT slot in case unpacking completed without hitting our hook
    std::lock_guard<std::mutex> lock(st.mutex);
    if (!st.code_ready.load(std::memory_order_relaxed) && st.last_named_iat_slot &&
        is_resolved_iat_value(*st.last_named_iat_slot, st.host_base, st.host_fp.size_of_image)) {
        unregister_ldr_notification_locked(st);
        st.code_ready.store(true, std::memory_order_release);
    }
    return st.code_ready.load(std::memory_order_relaxed) ? 1 : 0;
}

int32_t __cdecl s3al_on_code_ready(s3al_code_ready_callback_fn callback, void* user_data) {
    if (!callback) {
        return 0;
    }
    auto& st = ensure_initialized();
    if (s3al_is_code_ready() != 0) {
        callback(user_data);
        return 1;
    }

    bool invoke_now = false;
    {
        std::lock_guard<std::mutex> lock(st.mutex);
        if (st.code_ready.load(std::memory_order_relaxed)) {
            invoke_now = true;
        } else {
            st.pending_callbacks.push_back(PendingCallback{callback, user_data});
        }
    }

    if (invoke_now) {
        callback(user_data);
    }
    return 1;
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
