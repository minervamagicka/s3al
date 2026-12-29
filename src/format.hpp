#pragma once

#include <stdint.h>

namespace s3al::format {

// Magic bytes: "S3AL" in little-endian (0x4C413353)
constexpr uint32_t kMagic = 0x4C413353u;
constexpr uint16_t kFormatVersion = 1;

enum GameVersionId : uint32_t {
    kGameUnknown   = 0,
    kGameRetail167 = 1,
    kGameSteam167  = 2,
    kGameEA169     = 3,
    kGameOrigin169 = 4,  // Pre-Alder Lake 1.69 (0.2.0.32, 2015-2024)
    kGameTsmEA20113 = 5, // The Sims Medieval EA App / Origin 2.0.113 (Pirates & Nobles)
};

enum SymbolKind : uint16_t {
    kKindUnknown   = 0,
    kKindFunction  = 1,
    kKindData      = 2,
    kKindVTable    = 3,
    kKindPatchSite = 4,
};

#pragma pack(push, 1)

// File layout of s3al.bin (all little-endian):
//   1. FileHeader
//   2. VersionRecord[version_count]
//   3. EntryRecord[entry_count]                  (sorted strictly ascending by id)
//   4. uint32_t rva_table[entry_count * version_count]
//        rva_table[entry_idx * version_count + version_slot] -> RVA from ImageBase (0 = unmapped)
//   5. NameIndexRecord[name_index_count]         (sorted ascending by name_hash)
//   6. char string_table[string_table_size]      (null-terminated UTF-8 strings; offset 0 is always '\0')

struct FileHeader {
    uint32_t magic;              // kMagic ("S3AL")
    uint16_t format_version;     // kFormatVersion (1)
    uint16_t flags;              // Reserved (0)
    uint32_t db_revision;        // Monotonically increasing database revision
    uint32_t version_count;      // Number of VersionRecord entries
    uint32_t entry_count;        // Number of EntryRecord entries
    uint32_t name_index_count;   // Number of named entries in NameIndexRecord table
    uint32_t string_table_size;  // Size in bytes of string table
    uint32_t checksum;           // FNV-1a 32-bit hash of all bytes following FileHeader
};
static_assert(sizeof(FileHeader) == 32, "FileHeader must be 32 bytes");

struct VersionRecord {
    uint32_t version_id;           // GameVersionId enum value (e.g. 1 = Retail 1.67)
    uint32_t time_date_stamp;      // PE FileHeader.TimeDateStamp (0 = unpopulated placeholder)
    uint32_t size_of_image;        // PE OptionalHeader.SizeOfImage (0 = ignore)
    uint32_t entry_point_rva;      // PE OptionalHeader.AddressOfEntryPoint (0 = ignore)
    uint32_t default_image_base;   // Default PE ImageBase (0x00400000 on x86 TS3)
    uint32_t key_offset;           // String table offset for short key (e.g. "retail_167")
    uint32_t display_name_offset;  // String table offset for human-readable label
    uint32_t reserved;             // Reserved (0)
};
static_assert(sizeof(VersionRecord) == 32, "VersionRecord must be 32 bytes");

struct EntryRecord {
    uint32_t id;           // Permanent unique numeric ID (> 0)
    uint32_t name_offset;  // String table offset for canonical symbol name (0 = unnamed)
    uint32_t name_hash;    // FNV-1a 32-bit hash of canonical symbol name (0 if unnamed)
    uint16_t kind;         // SymbolKind
    uint16_t flags;        // Reserved (0)
};
static_assert(sizeof(EntryRecord) == 16, "EntryRecord must be 16 bytes");

struct NameIndexRecord {
    uint32_t name_hash;    // FNV-1a 32-bit hash of canonical symbol name
    uint32_t entry_index;  // Index into EntryRecord[]
};
static_assert(sizeof(NameIndexRecord) == 8, "NameIndexRecord must be 8 bytes");

#pragma pack(pop)

constexpr uint32_t fnv1a_32(const char* data, size_t len) noexcept {
    uint32_t hash = 0x811C9DC5u;
    for (size_t i = 0; i < len; ++i) {
        hash ^= static_cast<uint8_t>(data[i]);
        hash *= 0x01000193u;
    }
    return hash;
}

constexpr uint32_t fnv1a_32_cstr(const char* str) noexcept {
    if (!str || !*str) {
        return 0;
    }
    uint32_t hash = 0x811C9DC5u;
    while (*str) {
        hash ^= static_cast<uint8_t>(*str++);
        hash *= 0x01000193u;
    }
    return hash;
}

}  // namespace s3al::format
