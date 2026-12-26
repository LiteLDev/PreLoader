#pragma once
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace blob_tool {
using Bytes = std::vector<uint8_t>;
inline void require(bool ok, const std::string& message) {
    if (!ok) throw std::runtime_error(message);
}
inline uint16_t u16(const uint8_t* p) { return p[0] | uint16_t(p[1]) << 8; }
inline uint32_t u32(const uint8_t* p) { return u16(p) | uint32_t(u16(p + 2)) << 16; }
inline uint64_t u64(const uint8_t* p) { return u32(p) | uint64_t(u32(p + 4)) << 32; }
inline void put(uint8_t* p, uint64_t value, unsigned bytes) {
    for (unsigned i = 0; i < bytes; ++i) p[i] = uint8_t(value >> (8 * i));
}
inline Bytes read_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    require(bool(in), "cannot open " + path);
    auto length = in.tellg();
    require(length >= 0, "cannot measure " + path);
    Bytes bytes(static_cast<size_t>(length));
    in.seekg(0);
    in.read(reinterpret_cast<char*>(bytes.data()), bytes.size());
    require(bool(in), "cannot read " + path);
    return bytes;
}
inline void write_file(const std::string& path, const uint8_t* data, size_t size) {
    std::ofstream out(path, std::ios::binary);
    require(bool(out), "cannot open output " + path);
    out.write(reinterpret_cast<const char*>(data), size);
    out.close();
    require(bool(out), "cannot write " + path);
}
inline Bytes pe_text(const Bytes& exe) {
    require(exe.size() >= 64 && u16(exe.data()) == 0x5a4d, "invalid DOS header");
    size_t pe = u32(exe.data() + 60);
    require(pe <= exe.size() && exe.size() - pe >= 24 &&
            u32(exe.data() + pe) == 0x4550, "invalid PE header");
    size_t section = pe + 24 + u16(exe.data() + pe + 20);
    for (unsigned i = 0; i < u16(exe.data() + pe + 6); ++i, section += 40) {
        require(section <= exe.size() && exe.size() - section >= 40, "truncated section table");
        const auto* s = exe.data() + section;
        if (std::memcmp(s, ".text\0\0\0", 8)) continue;
        size_t size = u32(s + 8), raw_size = u32(s + 16), offset = u32(s + 20);
        size_t count = std::min(size, raw_size);
        require(offset <= exe.size() && count <= exe.size() - offset, "truncated .text");
        Bytes text(size, 0); // PE loader zero-fills VirtualSize beyond raw data.
        std::copy_n(exe.data() + offset, count, text.data());
        return text;
    }
    throw std::runtime_error("game executable has no .text section");
}
inline std::string hex(const uint8_t* data, size_t size) {
    constexpr char digits[] = "0123456789abcdef";
    std::string out(size * 2, '0');
    for (size_t i = 0; i < size; ++i) {
        out[2 * i] = digits[data[i] >> 4];
        out[2 * i + 1] = digits[data[i] & 15];
    }
    return out;
}
inline std::string number(uint64_t value, unsigned bytes = 8) {
    uint8_t buf[8];
    for (unsigned i = 0; i < bytes; ++i) buf[bytes - 1 - i] = uint8_t(value >> (8 * i));
    return "0x" + hex(buf, bytes);
}
inline uint64_t parse_number(const std::string& s) {
    require(!s.empty() && s[0] != '-', "invalid unsigned integer");
    size_t consumed;
    uint64_t result = std::stoull(s, &consumed, s.rfind("0x", 0) == 0 ? 16 : 10);
    require(consumed == s.size(), "invalid integer: " + s);
    return result;
}
inline Bytes unhex(const std::string& s) {
    require(s.size() % 2 == 0, "odd hex byte string");
    auto digit = [](char c) -> unsigned {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        throw std::runtime_error("invalid hex byte string");
    };
    Bytes bytes(s.size() / 2);
    for (size_t i = 0; i < bytes.size(); ++i) bytes[i] = digit(s[2*i]) * 16 + digit(s[2*i+1]);
    return bytes;
}
} // namespace blob_tool
