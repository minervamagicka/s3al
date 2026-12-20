#include "database.hpp"

#include <cassert>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <vector>

namespace {

std::vector<uint8_t> load_file(const char* path) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    assert(f.is_open() && "Failed to open s3al.bin test fixture");
    const auto sz = f.tellg();
    std::vector<uint8_t> buf(static_cast<size_t>(sz));
    f.seekg(0, std::ios::beg);
    f.read(reinterpret_cast<char*>(buf.data()), sz);
    return buf;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "Usage: s3al_test_database <path/to/s3al.bin>\n";
        return 1;
    }

    const auto valid_bytes = load_file(argv[1]);

    // 1. Valid database load + Retail 1.67 fingerprint match
    {
        s3al::Database db;
        std::string err;
        const auto st = db.load_from_memory(valid_bytes, &err);
        assert(st == s3al::StatusCode::kOk);
        assert(db.is_loaded());
        assert(db.version_count() >= 3);
        assert(db.entry_count() >= 1);

        // Exact Retail 1.67 PE header match
        s3al::ExeFingerprint retail_fp{};
        retail_fp.time_date_stamp = 0x52D872DAu;
        retail_fp.size_of_image = 0x00E5B000u;
        retail_fp.entry_point_rva = 0x00B7FD51u;

        bool exact = false;
        assert(db.select_version_by_fingerprint(retail_fp, &exact));
        assert(exact);
        assert(db.active_version_id() == s3al::format::kGameRetail167);
        assert(db.resolve_rva(1) == 0x00B7FD51u);

        uint32_t resolved_id = 0;
        assert(db.resolve_rva_by_name("ExeEntryPoint", &resolved_id) == 0x00B7FD51u);
        assert(resolved_id == 1u);
        assert(db.resolve_rva(999999u) == 0u);
        assert(db.resolve_rva_by_name("NonExistentSymbol") == 0u);

        // Exact Steam 1.67 PE header match
        s3al::ExeFingerprint steam_fp{};
        steam_fp.time_date_stamp = 0x52DEC247u;
        steam_fp.size_of_image = 0x00E5A000u;
        steam_fp.entry_point_rva = 0x00B7F371u;
        assert(db.select_version_by_fingerprint(steam_fp, &exact) && exact);
        assert(db.active_version_id() == s3al::format::kGameSteam167);
        assert(db.resolve_rva(1) == 0x00B7F371u);

        // Exact EA App 1.69 PE header match
        s3al::ExeFingerprint ea_fp{};
        ea_fp.time_date_stamp = 0x6707155Cu;
        ea_fp.size_of_image = 0x00EB5000u;
        ea_fp.entry_point_rva = 0x00EB4000u;
        assert(db.select_version_by_fingerprint(ea_fp, &exact) && exact);
        assert(db.active_version_id() == s3al::format::kGameEA169);
    }

    // 2. Modified SizeOfImage fallback (e.g. wrapper/patched exe preserving TimeDateStamp)
    {
        s3al::Database db;
        assert(db.load_from_memory(valid_bytes) == s3al::StatusCode::kOk);

        s3al::ExeFingerprint patched_fp{};
        patched_fp.time_date_stamp = 0x52D872DAu;
        patched_fp.size_of_image = 0x00F00000u;
        patched_fp.entry_point_rva = 0x00C00000u;

        bool exact = true;
        assert(db.select_version_by_fingerprint(patched_fp, &exact));
        assert(!exact);
        assert(db.active_version_id() == s3al::format::kGameRetail167);
    }

    // 3. Corruption & checksum tamper rejection
    {
        auto corrupted = valid_bytes;
        corrupted.back() ^= 0xFFu;
        s3al::Database db;
        assert(db.load_from_memory(corrupted) == s3al::StatusCode::kDatabaseCorrupt);
    }

    std::cout << "[PASS] All s3al::Database C++ tests succeeded.\n";
    return 0;
}
