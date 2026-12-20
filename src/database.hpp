#pragma once

#include "format.hpp"

#include <algorithm>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace s3al {

enum class StatusCode : int32_t {
    kOk                     = 0,
    kNotInitialized         = -1,
    kDatabaseNotFound       = -2,
    kDatabaseReadError      = -3,
    kDatabaseCorrupt        = -4,
    kDatabaseUnsupportedVer = -5,
    kUnsupportedGameExe     = -6,
};

struct ExeFingerprint {
    uint32_t time_date_stamp = 0;
    uint32_t size_of_image   = 0;
    uint32_t entry_point_rva = 0;
};

class Database {
public:
    Database() = default;

    StatusCode load_from_memory(std::vector<uint8_t> buffer, std::string* out_error = nullptr) {
        clear();

        if (buffer.size() < sizeof(format::FileHeader)) {
            set_error(out_error, "s3al.bin is truncated (smaller than 32-byte header).");
            return StatusCode::kDatabaseCorrupt;
        }

        format::FileHeader hdr{};
        std::memcpy(&hdr, buffer.data(), sizeof(hdr));

        if (hdr.magic != format::kMagic) {
            set_error(out_error, "s3al.bin has an invalid magic header (expected 'S3AL').");
            return StatusCode::kDatabaseCorrupt;
        }

        if (hdr.format_version != format::kFormatVersion) {
            set_error(out_error, "s3al.bin uses a newer or unsupported format version.");
            return StatusCode::kDatabaseUnsupportedVer;
        }

        if (hdr.version_count == 0 || hdr.string_table_size == 0) {
            set_error(out_error, "s3al.bin contains zero game versions or an empty string table.");
            return StatusCode::kDatabaseCorrupt;
        }

        // Compute section offsets using 64-bit arithmetic to prevent 32-bit overflow.
        const uint64_t off_versions = sizeof(format::FileHeader);
        const uint64_t bytes_versions =
            static_cast<uint64_t>(hdr.version_count) * sizeof(format::VersionRecord);
        const uint64_t off_entries = off_versions + bytes_versions;
        const uint64_t bytes_entries =
            static_cast<uint64_t>(hdr.entry_count) * sizeof(format::EntryRecord);
        const uint64_t off_rvas = off_entries + bytes_entries;
        const uint64_t bytes_rvas =
            static_cast<uint64_t>(hdr.entry_count) * hdr.version_count * sizeof(uint32_t);
        const uint64_t off_names = off_rvas + bytes_rvas;
        const uint64_t bytes_names =
            static_cast<uint64_t>(hdr.name_index_count) * sizeof(format::NameIndexRecord);
        const uint64_t off_strings = off_names + bytes_names;
        const uint64_t total_expected = off_strings + hdr.string_table_size;

        if (total_expected != buffer.size()) {
            set_error(out_error, "s3al.bin section sizes do not match total file size.");
            return StatusCode::kDatabaseCorrupt;
        }

        const uint32_t computed_checksum = format::fnv1a_32(
            reinterpret_cast<const char*>(buffer.data() + sizeof(format::FileHeader)),
            buffer.size() - sizeof(format::FileHeader));
        if (computed_checksum != hdr.checksum) {
            set_error(out_error, "s3al.bin checksum verification failed.");
            return StatusCode::kDatabaseCorrupt;
        }

        const char* str_base = reinterpret_cast<const char*>(buffer.data() + off_strings);
        if (str_base[0] != '\0' || str_base[hdr.string_table_size - 1] != '\0') {
            set_error(out_error, "s3al.bin string table is not properly null-terminated.");
            return StatusCode::kDatabaseCorrupt;
        }

        raw_ = std::move(buffer);
        header_ = hdr;
        versions_ = reinterpret_cast<const format::VersionRecord*>(raw_.data() + off_versions);
        entries_ = reinterpret_cast<const format::EntryRecord*>(raw_.data() + off_entries);
        rva_table_ = reinterpret_cast<const uint32_t*>(raw_.data() + off_rvas);
        name_index_ = reinterpret_cast<const format::NameIndexRecord*>(raw_.data() + off_names);
        strings_ = reinterpret_cast<const char*>(raw_.data() + off_strings);

        // Validate string offsets & entry sort order once at load time.
        for (uint32_t i = 0; i < header_.version_count; ++i) {
            if (versions_[i].key_offset >= header_.string_table_size ||
                versions_[i].display_name_offset >= header_.string_table_size) {
                clear();
                set_error(out_error, "s3al.bin version record has an out-of-bounds string offset.");
                return StatusCode::kDatabaseCorrupt;
            }
        }

        for (uint32_t i = 0; i < header_.entry_count; ++i) {
            if (entries_[i].name_offset >= header_.string_table_size) {
                clear();
                set_error(out_error, "s3al.bin entry record has an out-of-bounds string offset.");
                return StatusCode::kDatabaseCorrupt;
            }
            if (i > 0 && entries_[i].id <= entries_[i - 1].id) {
                clear();
                set_error(out_error, "s3al.bin entry table is not strictly sorted by ID.");
                return StatusCode::kDatabaseCorrupt;
            }
        }

        for (uint32_t i = 0; i < header_.name_index_count; ++i) {
            if (name_index_[i].entry_index >= header_.entry_count) {
                clear();
                set_error(out_error, "s3al.bin name index points outside entry table.");
                return StatusCode::kDatabaseCorrupt;
            }
            if (i > 0 && name_index_[i].name_hash < name_index_[i - 1].name_hash) {
                clear();
                set_error(out_error, "s3al.bin name index is not sorted by hash.");
                return StatusCode::kDatabaseCorrupt;
            }
        }

        loaded_ = true;
        return StatusCode::kOk;
    }

    void clear() noexcept {
        raw_.clear();
        header_ = {};
        versions_ = nullptr;
        entries_ = nullptr;
        rva_table_ = nullptr;
        name_index_ = nullptr;
        strings_ = nullptr;
        active_slot_ = kInvalidSlot;
        loaded_ = false;
    }

    bool is_loaded() const noexcept { return loaded_; }
    uint32_t db_revision() const noexcept { return header_.db_revision; }
    uint32_t version_count() const noexcept { return header_.version_count; }
    uint32_t entry_count() const noexcept { return header_.entry_count; }

    // Selects the active game version by short key (e.g. "retail_167", "steam_167", "ea_169").
    bool select_version_by_key(std::string_view key) noexcept {
        if (!loaded_ || key.empty()) {
            return false;
        }
        for (uint32_t i = 0; i < header_.version_count; ++i) {
            if (key == get_string(versions_[i].key_offset)) {
                active_slot_ = i;
                return true;
            }
        }
        return false;
    }

    // Matches the running executable's PE header against known VersionRecords.
    // Prefers an exact match on TimeDateStamp + SizeOfImage + EntryPoint, then falls back
    // to TimeDateStamp alone (to tolerate wrappers/patches that expand SizeOfImage).
    bool select_version_by_fingerprint(const ExeFingerprint& fp, bool* out_exact = nullptr) noexcept {
        if (!loaded_ || fp.time_date_stamp == 0) {
            return false;
        }

        uint32_t fallback_slot = kInvalidSlot;
        for (uint32_t i = 0; i < header_.version_count; ++i) {
            const auto& v = versions_[i];
            if (v.time_date_stamp == 0 || v.time_date_stamp != fp.time_date_stamp) {
                continue;
            }

            const bool size_ok = (v.size_of_image == 0 || v.size_of_image == fp.size_of_image);
            const bool ep_ok = (v.entry_point_rva == 0 || v.entry_point_rva == fp.entry_point_rva);
            if (size_ok && ep_ok) {
                active_slot_ = i;
                if (out_exact) {
                    *out_exact = true;
                }
                return true;
            }

            if (fallback_slot == kInvalidSlot) {
                fallback_slot = i;
            }
        }

        if (fallback_slot != kInvalidSlot) {
            active_slot_ = fallback_slot;
            if (out_exact) {
                *out_exact = false;
            }
            return true;
        }

        return false;
    }

    bool has_active_version() const noexcept { return loaded_ && active_slot_ != kInvalidSlot; }

    uint32_t active_version_id() const noexcept {
        return has_active_version() ? versions_[active_slot_].version_id : format::kGameUnknown;
    }

    const char* active_version_key() const noexcept {
        return has_active_version() ? get_string(versions_[active_slot_].key_offset) : "unknown";
    }

    const char* active_version_display_name() const noexcept {
        return has_active_version() ? get_string(versions_[active_slot_].display_name_offset)
                                    : "Unknown / Unsupported Sims 3 Executable";
    }

    // O(log N) lookup of RVA by permanent numeric ID for the active game version.
    uint32_t resolve_rva(uint32_t id) const noexcept {
        if (!has_active_version() || id == 0 || header_.entry_count == 0) {
            return 0;
        }

        uint32_t lo = 0;
        uint32_t hi = header_.entry_count;
        while (lo < hi) {
            const uint32_t mid = lo + (hi - lo) / 2;
            const uint32_t mid_id = entries_[mid].id;
            if (mid_id == id) {
                return rva_table_[static_cast<size_t>(mid) * header_.version_count + active_slot_];
            }
            if (mid_id < id) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        return 0;
    }

    // O(log N) lookup of canonical symbol name for a given ID (useful for diagnostics/logs).
    const char* find_symbol_name(uint32_t id) const noexcept {
        if (!loaded_ || id == 0 || header_.entry_count == 0) {
            return "";
        }
        uint32_t lo = 0;
        uint32_t hi = header_.entry_count;
        while (lo < hi) {
            const uint32_t mid = lo + (hi - lo) / 2;
            const uint32_t mid_id = entries_[mid].id;
            if (mid_id == id) {
                return get_string(entries_[mid].name_offset);
            }
            if (mid_id < id) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        return "";
    }

    // O(log N) lookup of RVA by canonical symbol name (with exact string match to resolve collisions).
    uint32_t resolve_rva_by_name(const char* name, uint32_t* out_id = nullptr) const noexcept {
        if (!has_active_version() || !name || !*name || header_.name_index_count == 0) {
            return 0;
        }

        const uint32_t target_hash = format::fnv1a_32_cstr(name);

        // Lower-bound binary search on name_index_[].name_hash
        uint32_t lo = 0;
        uint32_t hi = header_.name_index_count;
        while (lo < hi) {
            const uint32_t mid = lo + (hi - lo) / 2;
            if (name_index_[mid].name_hash < target_hash) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }

        for (uint32_t i = lo; i < header_.name_index_count && name_index_[i].name_hash == target_hash; ++i) {
            const uint32_t entry_idx = name_index_[i].entry_index;
            const char* candidate_name = get_string(entries_[entry_idx].name_offset);
            if (std::strcmp(candidate_name, name) == 0) {
                if (out_id) {
                    *out_id = entries_[entry_idx].id;
                }
                return rva_table_[static_cast<size_t>(entry_idx) * header_.version_count + active_slot_];
            }
        }

        return 0;
    }

private:
    static constexpr uint32_t kInvalidSlot = 0xFFFFFFFFu;

    const char* get_string(uint32_t offset) const noexcept {
        if (!strings_ || offset >= header_.string_table_size) {
            return "";
        }
        return strings_ + offset;
    }

    static void set_error(std::string* out_error, const char* msg) {
        if (out_error) {
            *out_error = msg;
        }
    }

    std::vector<uint8_t> raw_;
    format::FileHeader header_{};
    const format::VersionRecord* versions_ = nullptr;
    const format::EntryRecord* entries_ = nullptr;
    const uint32_t* rva_table_ = nullptr;
    const format::NameIndexRecord* name_index_ = nullptr;
    const char* strings_ = nullptr;
    uint32_t active_slot_ = kInvalidSlot;
    bool loaded_ = false;
};

}  // namespace s3al
