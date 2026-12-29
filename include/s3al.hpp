// ============================================================================
// Sims 3 Address Library (s3al / "seal") - Single-Header Client SDK
// https://github.com/minervamagicka/s3al
//
// Drop this single header into any Sims 3 .asi / .dll project to resolve
// game functions, globals, and vtables across:
//   - DVD / Retail 1.67           (TS3W.exe 0.2.0.209)
//   - Steam 1.67                  (TS3W.exe 0.0.0.32)
//   - EA App 1.69 (Alder Lake)    (TS3.exe  1.0.0.18)
//   - Origin / Legacy 1.69        (TS3.exe  0.2.0.32)
//   - Sims Medieval EA App 2.0.113 (TSM.exe  2.0.113)
//
// No .lib linking required, and immune to .asi alphabetical load order:
// calling s3al::init() or any s3al::resolve*() helper automatically loads
// and initializes s3al.asi on demand if it hasn't been loaded yet.
// ============================================================================
#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

// C-compatible constants & function pointer types
enum S3alGameVersion {
    S3AL_GAME_UNKNOWN    = 0,
    S3AL_GAME_RETAIL_167 = 1,
    S3AL_GAME_STEAM_167  = 2,
    S3AL_GAME_EA_169     = 3,
    S3AL_GAME_ORIGIN_169    = 4,
    S3AL_GAME_TSM_EA_20113  = 5,
};

enum S3alStatus {
    S3AL_OK                        = 0,
    S3AL_ERR_NOT_INITIALIZED       = -1,
    S3AL_ERR_DATABASE_NOT_FOUND    = -2,
    S3AL_ERR_DATABASE_READ_ERROR   = -3,
    S3AL_ERR_DATABASE_CORRUPT      = -4,
    S3AL_ERR_DATABASE_FORMAT_VER   = -5,
    S3AL_ERR_UNSUPPORTED_GAME_EXE  = -6,
    S3AL_ERR_RUNTIME_MISSING       = -100,
    S3AL_ERR_API_INCOMPATIBLE      = -101,
};

typedef uint32_t(__cdecl* s3al_get_api_version_fn)(void);
typedef uint32_t(__cdecl* s3al_get_db_revision_fn)(void);
typedef int32_t(__cdecl* s3al_get_status_fn)(void);
typedef const char*(__cdecl* s3al_get_status_message_fn)(void);
typedef uint32_t(__cdecl* s3al_get_game_version_fn)(void);
typedef const char*(__cdecl* s3al_get_game_version_key_fn)(void);
typedef const char*(__cdecl* s3al_get_game_version_name_fn)(void);
typedef uintptr_t(__cdecl* s3al_get_module_base_fn)(void);
typedef uint32_t(__cdecl* s3al_resolve_rva_fn)(uint32_t id);
typedef uintptr_t(__cdecl* s3al_resolve_id_fn)(uint32_t id);
typedef uint32_t(__cdecl* s3al_resolve_rva_by_name_fn)(const char* name);
typedef uintptr_t(__cdecl* s3al_resolve_name_fn)(const char* name);
typedef void(__cdecl* s3al_code_ready_callback_fn)(void* user_data);
typedef int32_t(__cdecl* s3al_is_code_ready_fn)(void);
typedef int32_t(__cdecl* s3al_on_code_ready_fn)(
    s3al_code_ready_callback_fn callback,
    void* user_data);
typedef void(__cdecl* s3al_notify_error_fn)(
    const char* mod_name,
    uint32_t required_db_revision,
    uint32_t missing_id,
    const char* detail);

#ifdef __cplusplus

#include <atomic>
#include <cstdio>
#include <type_traits>
#include <utility>

namespace s3al {

constexpr uint32_t kExpectedApiVersion = 1;

enum class GameVersion : uint32_t {
    Unknown   = S3AL_GAME_UNKNOWN,
    Retail167 = S3AL_GAME_RETAIL_167,
    Steam167  = S3AL_GAME_STEAM_167,
    EA169     = S3AL_GAME_EA_169,
    Origin169  = S3AL_GAME_ORIGIN_169,
    TsmEA20113 = S3AL_GAME_TSM_EA_20113,
};

enum class Status : int32_t {
    Ok                   = S3AL_OK,
    NotInitialized       = S3AL_ERR_NOT_INITIALIZED,
    DatabaseNotFound     = S3AL_ERR_DATABASE_NOT_FOUND,
    DatabaseReadError    = S3AL_ERR_DATABASE_READ_ERROR,
    DatabaseCorrupt      = S3AL_ERR_DATABASE_CORRUPT,
    DatabaseFormatVer    = S3AL_ERR_DATABASE_FORMAT_VER,
    UnsupportedGameExe   = S3AL_ERR_UNSUPPORTED_GAME_EXE,
    RuntimeMissing       = S3AL_ERR_RUNTIME_MISSING,
    ApiIncompatible      = S3AL_ERR_API_INCOMPATIBLE,
};

namespace detail {

struct ApiTable {
    std::atomic<int> init_state{0};  // 0 = uninitialized, 1 = initializing, 2 = ready
    Status bind_status = Status::RuntimeMissing;
#ifdef _WIN32
    HMODULE module = nullptr;
#endif
    s3al_get_api_version_fn get_api_version = nullptr;
    s3al_get_db_revision_fn get_db_revision = nullptr;
    s3al_get_status_fn get_status = nullptr;
    s3al_get_status_message_fn get_status_message = nullptr;
    s3al_get_game_version_fn get_game_version = nullptr;
    s3al_get_game_version_key_fn get_game_version_key = nullptr;
    s3al_get_game_version_name_fn get_game_version_name = nullptr;
    s3al_get_module_base_fn get_module_base = nullptr;
    s3al_resolve_rva_fn resolve_rva = nullptr;
    s3al_resolve_id_fn resolve_id = nullptr;
    s3al_resolve_rva_by_name_fn resolve_rva_by_name = nullptr;
    s3al_resolve_name_fn resolve_name = nullptr;
    s3al_is_code_ready_fn is_code_ready = nullptr;
    s3al_on_code_ready_fn on_code_ready = nullptr;
    s3al_notify_error_fn notify_error = nullptr;
};

inline ApiTable& api_table() noexcept {
    static ApiTable table;
    return table;
}

#ifdef _WIN32
inline void anchor_symbol() noexcept {}

inline HMODULE try_load_from_dir(const wchar_t* dir_path, size_t dir_len, const wchar_t* file_name) noexcept {
    if (dir_len == 0 || dir_len + 32 >= MAX_PATH * 2) {
        return nullptr;
    }
    wchar_t candidate[MAX_PATH * 2]{};
    for (size_t i = 0; i < dir_len; ++i) {
        candidate[i] = dir_path[i];
    }
    size_t pos = dir_len;
    if (candidate[pos - 1] != L'\\' && candidate[pos - 1] != L'/') {
        candidate[pos++] = L'\\';
    }
    for (size_t j = 0; file_name[j] != L'\0' && pos + 1 < MAX_PATH * 2; ++j) {
        candidate[pos++] = file_name[j];
    }
    candidate[pos] = L'\0';

    if (::GetFileAttributesW(candidate) == INVALID_FILE_ATTRIBUTES) {
        return nullptr;
    }
    return ::LoadLibraryW(candidate);
}

inline size_t extract_parent_dir(const wchar_t* full_path, DWORD len) noexcept {
    size_t last_sep = 0;
    for (DWORD i = 0; i < len; ++i) {
        if (full_path[i] == L'\\' || full_path[i] == L'/') {
            last_sep = i;
        }
    }
    return last_sep;
}

inline HMODULE locate_or_load_runtime() noexcept {
    if (HMODULE existing = ::GetModuleHandleW(L"s3al.asi")) {
        return existing;
    }
    if (HMODULE existing = ::GetModuleHandleW(L"s3al.dll")) {
        return existing;
    }

    // 1. Try the same directory (and parent directory) as the calling .asi mod.
    HMODULE caller_mod = nullptr;
    if (::GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(&anchor_symbol),
            &caller_mod) &&
        caller_mod != nullptr) {
        wchar_t caller_path[MAX_PATH * 2]{};
        const DWORD len = ::GetModuleFileNameW(caller_mod, caller_path, MAX_PATH * 2);
        const size_t dir_len = extract_parent_dir(caller_path, len);
        if (HMODULE m = try_load_from_dir(caller_path, dir_len, L"s3al.asi")) return m;
        if (HMODULE m = try_load_from_dir(caller_path, dir_len, L"..\\s3al.asi")) return m;
    }

    // 2. Try the host executable's directory (Game\Bin) and common ASI loader subfolders.
    wchar_t exe_path[MAX_PATH * 2]{};
    const DWORD exe_len = ::GetModuleFileNameW(nullptr, exe_path, MAX_PATH * 2);
    const size_t exe_dir_len = extract_parent_dir(exe_path, exe_len);
    if (HMODULE m = try_load_from_dir(exe_path, exe_dir_len, L"s3al.asi")) return m;
    if (HMODULE m = try_load_from_dir(exe_path, exe_dir_len, L"Plugins\\s3al.asi")) return m;
    if (HMODULE m = try_load_from_dir(exe_path, exe_dir_len, L"scripts\\s3al.asi")) return m;

    // 3. Fallback to standard Windows search order.
    if (HMODULE m = ::LoadLibraryW(L"s3al.asi")) return m;
    return ::LoadLibraryW(L"s3al.dll");
}
#endif

inline const ApiTable& bind_runtime() noexcept {
    auto& tbl = api_table();
    if (tbl.init_state.load(std::memory_order_acquire) == 2) {
        return tbl;
    }

    int expected = 0;
    if (!tbl.init_state.compare_exchange_strong(expected, 1, std::memory_order_acq_rel)) {
        while (tbl.init_state.load(std::memory_order_acquire) != 2) {
#ifdef _WIN32
            ::SwitchToThread();
#endif
        }
        return tbl;
    }

#ifdef _WIN32
    HMODULE mod = locate_or_load_runtime();
    if (mod != nullptr) {
        tbl.module = mod;
        tbl.get_api_version =
            reinterpret_cast<s3al_get_api_version_fn>(::GetProcAddress(mod, "s3al_get_api_version"));
        tbl.get_db_revision =
            reinterpret_cast<s3al_get_db_revision_fn>(::GetProcAddress(mod, "s3al_get_db_revision"));
        tbl.get_status =
            reinterpret_cast<s3al_get_status_fn>(::GetProcAddress(mod, "s3al_get_status"));
        tbl.get_status_message = reinterpret_cast<s3al_get_status_message_fn>(
            ::GetProcAddress(mod, "s3al_get_status_message"));
        tbl.get_game_version =
            reinterpret_cast<s3al_get_game_version_fn>(::GetProcAddress(mod, "s3al_get_game_version"));
        tbl.get_game_version_key = reinterpret_cast<s3al_get_game_version_key_fn>(
            ::GetProcAddress(mod, "s3al_get_game_version_key"));
        tbl.get_game_version_name = reinterpret_cast<s3al_get_game_version_name_fn>(
            ::GetProcAddress(mod, "s3al_get_game_version_name"));
        tbl.get_module_base =
            reinterpret_cast<s3al_get_module_base_fn>(::GetProcAddress(mod, "s3al_get_module_base"));
        tbl.resolve_rva =
            reinterpret_cast<s3al_resolve_rva_fn>(::GetProcAddress(mod, "s3al_resolve_rva"));
        tbl.resolve_id =
            reinterpret_cast<s3al_resolve_id_fn>(::GetProcAddress(mod, "s3al_resolve_id"));
        tbl.resolve_rva_by_name = reinterpret_cast<s3al_resolve_rva_by_name_fn>(
            ::GetProcAddress(mod, "s3al_resolve_rva_by_name"));
        tbl.resolve_name =
            reinterpret_cast<s3al_resolve_name_fn>(::GetProcAddress(mod, "s3al_resolve_name"));
        tbl.is_code_ready =
            reinterpret_cast<s3al_is_code_ready_fn>(::GetProcAddress(mod, "s3al_is_code_ready"));
        tbl.on_code_ready =
            reinterpret_cast<s3al_on_code_ready_fn>(::GetProcAddress(mod, "s3al_on_code_ready"));
        tbl.notify_error =
            reinterpret_cast<s3al_notify_error_fn>(::GetProcAddress(mod, "s3al_notify_error"));

        if (tbl.get_api_version && tbl.get_status && tbl.resolve_id && tbl.resolve_rva) {
            if (tbl.get_api_version() == kExpectedApiVersion) {
                tbl.bind_status = Status::Ok;
            } else {
                tbl.bind_status = Status::ApiIncompatible;
            }
        } else {
            tbl.bind_status = Status::ApiIncompatible;
        }
    } else {
        tbl.bind_status = Status::RuntimeMissing;
    }
#else
    tbl.bind_status = Status::RuntimeMissing;
#endif

    tbl.init_state.store(2, std::memory_order_release);
    return tbl;
}

}  // namespace detail

// Returns the current status of s3al (loads s3al.asi on demand if not yet loaded).
inline Status status() noexcept {
    const auto& api = detail::bind_runtime();
    if (api.bind_status != Status::Ok) {
        return api.bind_status;
    }
    return static_cast<Status>(api.get_status());
}

// Human-readable diagnostic status string.
inline const char* status_message() noexcept {
    const auto& api = detail::bind_runtime();
    if (api.bind_status == Status::RuntimeMissing) {
        return "s3al.asi is not installed in Game\\Bin.";
    }
    if (api.bind_status == Status::ApiIncompatible) {
        return "Installed s3al.asi uses an incompatible major API version.";
    }
    return api.get_status_message ? api.get_status_message() : "Unknown status.";
}

// Initializes and validates s3al for a mod. Recommended at the start of your ASI startup code.
inline bool init(
    const char* mod_name,
    uint32_t min_db_revision = 1,
    bool show_error_dialog = true) noexcept {
    const auto& api = detail::bind_runtime();
    const char* safe_mod = (mod_name && *mod_name) ? mod_name : "An ASI mod";

    if (api.bind_status != Status::Ok) {
#ifdef _WIN32
        if (show_error_dialog) {
            char msg[512]{};
            std::snprintf(
                msg,
                sizeof(msg),
                "%s requires Sims 3 Address Library (s3al), which was not found or is incompatible.\n\n"
                "Reason: %s\n\n"
                "Please install s3al.asi and s3al.bin into your Sims 3 Game\\Bin folder.",
                safe_mod,
                status_message());
            ::MessageBoxA(
                nullptr,
                msg,
                "Sims 3 Address Library (s3al) Required",
                MB_OK | MB_ICONERROR | MB_SETFOREGROUND);
        }
#else
        (void)safe_mod;
        (void)show_error_dialog;
#endif
        return false;
    }

    if (api.get_status() != S3AL_OK) {
        if (show_error_dialog && api.notify_error) {
            api.notify_error(safe_mod, 0, 0, nullptr);
        }
        return false;
    }

    if (api.get_db_revision && api.get_db_revision() < min_db_revision) {
        if (show_error_dialog && api.notify_error) {
            api.notify_error(safe_mod, min_db_revision, 0, nullptr);
        }
        return false;
    }

    return true;
}

inline uint32_t db_revision() noexcept {
    const auto& api = detail::bind_runtime();
    return (api.bind_status == Status::Ok && api.get_db_revision) ? api.get_db_revision() : 0;
}

inline GameVersion game_version() noexcept {
    const auto& api = detail::bind_runtime();
    return (api.bind_status == Status::Ok && api.get_game_version)
               ? static_cast<GameVersion>(api.get_game_version())
               : GameVersion::Unknown;
}

inline const char* game_version_key() noexcept {
    const auto& api = detail::bind_runtime();
    return (api.bind_status == Status::Ok && api.get_game_version_key) ? api.get_game_version_key()
                                                                       : "unknown";
}

inline const char* game_version_name() noexcept {
    const auto& api = detail::bind_runtime();
    return (api.bind_status == Status::Ok && api.get_game_version_name)
               ? api.get_game_version_name()
               : "Unknown";
}

inline uintptr_t module_base() noexcept {
    const auto& api = detail::bind_runtime();
    return (api.bind_status == Status::Ok && api.get_module_base) ? api.get_module_base() : 0;
}

// Resolves a permanent numeric ID to its RVA (offset from ImageBase), or 0 if unmapped.
inline uint32_t resolve_rva(uint32_t id) noexcept {
    const auto& api = detail::bind_runtime();
    return (api.bind_status == Status::Ok && api.resolve_rva) ? api.resolve_rva(id) : 0;
}

// Resolves a permanent numeric ID to its absolute runtime virtual address, or 0 if unmapped.
inline uintptr_t resolve(uint32_t id) noexcept {
    const auto& api = detail::bind_runtime();
    return (api.bind_status == Status::Ok && api.resolve_id) ? api.resolve_id(id) : 0;
}

// Resolves a permanent numeric ID and displays an error dialog via s3al if unmapped.
inline uintptr_t resolve_checked(
    uint32_t id,
    const char* mod_name = nullptr,
    const char* symbol_hint = nullptr) noexcept {
    const uintptr_t addr = resolve(id);
    if (addr == 0) {
        const auto& api = detail::bind_runtime();
        if (api.bind_status == Status::Ok && api.notify_error) {
            api.notify_error(mod_name, 0, id, symbol_hint);
        }
    }
    return addr;
}

// Resolves a canonical symbol name (e.g. "ExeEntryPoint") to its absolute runtime address.
inline uintptr_t resolve_name(const char* symbol_name) noexcept {
    const auto& api = detail::bind_runtime();
    return (api.bind_status == Status::Ok && api.resolve_name) ? api.resolve_name(symbol_name) : 0;
}

// Returns true if the game's .text / .data sections are unpacked and safe to read, patch, or hook.
// Always true on Retail 1.67 and Steam 1.67; on EA App / Origin 1.69 (.ooa), becomes true once
// Core/Activation.dll finishes decrypting .text and resolving imports before WinMainCRTStartup.
inline bool is_code_ready() noexcept {
    const auto& api = detail::bind_runtime();
    if (api.bind_status != Status::Ok) {
        return false;
    }
    return api.is_code_ready ? (api.is_code_ready() != 0) : true;
}

// Runs `callback(user_data)` immediately if `.text` is already unpacked, or automatically defers it
// until the exact moment `.ooa` finishes decrypting `.text` (before WinMain runs) on EA/Origin 1.69.
inline bool on_code_ready(s3al_code_ready_callback_fn callback, void* user_data = nullptr) noexcept {
    if (!callback) {
        return false;
    }
    const auto& api = detail::bind_runtime();
    if (api.bind_status != Status::Ok) {
        return false;
    }
    if (api.on_code_ready) {
        return api.on_code_ready(callback, user_data) != 0;
    }
    callback(user_data);
    return true;
}

namespace detail {

template <typename Decayed>
struct CodeReadyThunk {
    static void __cdecl invoke(void* ctx) {
        auto* callable = static_cast<Decayed*>(ctx);
        (*callable)();
        delete callable;
    }
};

}  // namespace detail

// Convenience C++17 overload accepting any zero-argument lambda or callable:
//   s3al::on_code_ready([] { InstallHooks(); });
template <
    typename Fn,
    std::enable_if_t<std::is_invocable_v<std::decay_t<Fn>&>, int> = 0>
inline bool on_code_ready(Fn&& fn) {
    using Decayed = std::decay_t<Fn>;
    auto* heap_fn = new Decayed(std::forward<Fn>(fn));
    const bool ok = on_code_ready(&detail::CodeReadyThunk<Decayed>::invoke, heap_fn);
    if (!ok) {
        delete heap_fn;
    }
    return ok;
}

// Resolves a permanent numeric ID directly to a typed pointer (global variable, vtable, patch site).
template <typename T>
inline T* resolve_ptr(uint32_t id) noexcept {
    return reinterpret_cast<T*>(resolve(id));
}

// Resolves a permanent numeric ID directly to a typed function pointer.
template <typename FnPtr>
inline FnPtr resolve_fn(uint32_t id) noexcept {
    static_assert(
        std::is_pointer_v<FnPtr> && std::is_function_v<std::remove_pointer_t<FnPtr>>,
        "s3al::resolve_fn<FnPtr> requires a function pointer type, e.g. int(__thiscall*)(void*, float)");
    return reinterpret_cast<FnPtr>(resolve(id));
}

// Lazy, lock-free cached address wrapper safe to declare at global/static scope.
// Works with both function pointers (`Relocation<int(__cdecl*)(int)>`) and data pointers (`Relocation<MyStruct*>`).
template <typename T = uintptr_t>
class Relocation {
public:
    constexpr explicit Relocation(uint32_t id) noexcept : id_(id) {}

    uint32_t id() const noexcept { return id_; }

    uintptr_t address() const noexcept {
        uintptr_t cached = cached_.load(std::memory_order_acquire);
        if (cached == kUnresolvedSentinel) {
            cached = resolve(id_);
            cached_.store(cached, std::memory_order_release);
        }
        return cached;
    }

    explicit operator bool() const noexcept { return address() != 0; }

    T get() const noexcept {
        if constexpr (std::is_same_v<T, uintptr_t>) {
            return address();
        } else {
            static_assert(std::is_pointer_v<T>, "Relocation<T> requires uintptr_t or a pointer type.");
            return reinterpret_cast<T>(address());
        }
    }

    template <
        typename U = T,
        std::enable_if_t<std::is_pointer_v<U> && !std::is_function_v<std::remove_pointer_t<U>>, int> = 0>
    std::remove_pointer_t<U>& operator*() const noexcept {
        return *get();
    }

    template <
        typename U = T,
        std::enable_if_t<std::is_pointer_v<U> && !std::is_function_v<std::remove_pointer_t<U>>, int> = 0>
    U operator->() const noexcept {
        return get();
    }

    template <
        typename... Args,
        typename U = T,
        std::enable_if_t<std::is_pointer_v<U> && std::is_function_v<std::remove_pointer_t<U>>, int> = 0>
    decltype(auto) operator()(Args&&... args) const {
        return get()(std::forward<Args>(args)...);
    }

private:
    static constexpr uintptr_t kUnresolvedSentinel = ~static_cast<uintptr_t>(0);

    uint32_t id_;
    mutable std::atomic<uintptr_t> cached_{kUnresolvedSentinel};
};

}  // namespace s3al

#endif  // __cplusplus
