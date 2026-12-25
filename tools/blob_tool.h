#pragma once
#include <cstdint>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

inline std::vector<uint8_t> read_file(const char* path) {
    std::ifstream in(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}
inline bool write_file(const char* path, const std::vector<uint8_t>& data) {
    std::ofstream out(path, std::ios::binary);
    out.write(reinterpret_cast<const char*>(data.data()), data.size());
    return bool(out);
}
inline bool pe_text(const std::vector<uint8_t>& exe, const uint8_t*& ptr, size_t& size) {
    const auto u16 = [&](size_t o) { return uint16_t(exe[o] | (uint16_t(exe[o + 1]) << 8)); };
    const auto u32 = [&](size_t o) { return uint32_t(exe[o] | (uint32_t(exe[o + 1]) << 8) |
        (uint32_t(exe[o + 2]) << 16) | (uint32_t(exe[o + 3]) << 24)); };
    if (exe.size() < 0x40 || u16(0) != 0x5a4d) return false;
    size_t pe = u32(0x3c);
    if (pe + 24 > exe.size() || u32(pe) != 0x4550) return false;
    uint16_t n = u16(pe + 6), opt = u16(pe + 20);
    size_t s = pe + 24 + opt;
    for (uint16_t i = 0; i < n; ++i, s += 40) {
        if (s + 40 > exe.size()) return false;
        if (exe[s] == '.' && exe[s + 1] == 't' && exe[s + 2] == 'e' && exe[s + 3] == 'x' && exe[s + 4] == 't') {
            size = u32(s + 8);
            uint32_t off = u32(s + 20);
            if (off + size > exe.size()) return false;
            ptr = exe.data() + off;
            return true;
        }
    }
    return false;
}
