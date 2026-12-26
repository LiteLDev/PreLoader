// SPDX-License-Identifier: MIT
// Open-source replacement for the closed-source prelink.exe used by the
// LeviLamina xmake link rule.
//
// Usage (observed from the closed-source tool):
//   prelink.exe <target> <dir> <bedrock_runtime_data> [obj/lib ...]
//
// It scans COFF object/archive inputs for symbol-table entries whose names
// exist in the encrypted bedrock_runtime_data symbol index (Region A only),
// then emits a deterministic GNU-format archive containing COFF import
// library members for bedrock_runtime.dll at:
//   <dir>/lib/bedrock_runtime_api.lib
//
// The COFF import member layout matches LLVM's COFF short-import/import
// descriptor objects; the archive container matches LLVM's GNU ArchiveWriter
// deterministic output (temporary file .temp-archive-%%%%%%%.a then rename).

#include "magic_blob.h"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <random>
#include <string>
#include <string_view>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#endif

namespace {

constexpr const char* kOutputLibName = "bedrock_runtime_api.lib";
constexpr const char* kRuntimeDllName = "bedrock_runtime.dll";

// ---------------------------------------------------------------------------
// LLVM-compatible COFF import-library members for bedrock_runtime.dll.
// The three fixed members below are byte-identical to the objects emitted by
// LLVM's COFF import library writer for a single-symbol import library.
// ---------------------------------------------------------------------------
static const unsigned char kImportDescriptorMember[] = {
    0x64, 0x86, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xaa, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x2e, 0x69, 0x64, 0x61, 0x74, 0x61, 0x24, 0x32, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x64, 0x00, 0x00, 0x00, 0x78, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x40, 0x00, 0x30, 0xc0, 0x2e, 0x69, 0x64, 0x61,
    0x74, 0x61, 0x24, 0x36, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00,
    0x96, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x40, 0x00, 0x20, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
    0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x03, 0x00, 0x10, 0x00, 0x00, 0x00,
    0x04, 0x00, 0x00, 0x00, 0x03, 0x00, 0x62, 0x65, 0x64, 0x72, 0x6f, 0x63, 0x6b, 0x5f, 0x72, 0x75,
    0x6e, 0x74, 0x69, 0x6d, 0x65, 0x2e, 0x64, 0x6c, 0x6c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x2e, 0x69, 0x64, 0x61,
    0x74, 0x61, 0x24, 0x32, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x68, 0x00, 0x2e, 0x69,
    0x64, 0x61, 0x74, 0x61, 0x24, 0x36, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x03, 0x00,
    0x2e, 0x69, 0x64, 0x61, 0x74, 0x61, 0x24, 0x34, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x68, 0x00, 0x2e, 0x69, 0x64, 0x61, 0x74, 0x61, 0x24, 0x35, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x68, 0x00, 0x00, 0x00, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x41, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x62, 0x00, 0x00, 0x00, 0x5f, 0x5f, 0x49, 0x4d,
    0x50, 0x4f, 0x52, 0x54, 0x5f, 0x44, 0x45, 0x53, 0x43, 0x52, 0x49, 0x50, 0x54, 0x4f, 0x52, 0x5f,
    0x62, 0x65, 0x64, 0x72, 0x6f, 0x63, 0x6b, 0x5f, 0x72, 0x75, 0x6e, 0x74, 0x69, 0x6d, 0x65, 0x00,
    0x5f, 0x5f, 0x4e, 0x55, 0x4c, 0x4c, 0x5f, 0x49, 0x4d, 0x50, 0x4f, 0x52, 0x54, 0x5f, 0x44, 0x45,
    0x53, 0x43, 0x52, 0x49, 0x50, 0x54, 0x4f, 0x52, 0x00, 0x7f, 0x62, 0x65, 0x64, 0x72, 0x6f, 0x63,
    0x6b, 0x5f, 0x72, 0x75, 0x6e, 0x74, 0x69, 0x6d, 0x65, 0x5f, 0x4e, 0x55, 0x4c, 0x4c, 0x5f, 0x54,
    0x48, 0x55, 0x4e, 0x4b, 0x5f, 0x44, 0x41, 0x54, 0x41, 0x00,
};
static constexpr size_t kImportDescriptorMemberSize = sizeof(kImportDescriptorMember);

static const unsigned char kNullImportDescriptorMember[] = {
    0x64, 0x86, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x50, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x2e, 0x69, 0x64, 0x61, 0x74, 0x61, 0x24, 0x33, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x30, 0xc0, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
    0x02, 0x00, 0x1d, 0x00, 0x00, 0x00, 0x5f, 0x5f, 0x4e, 0x55, 0x4c, 0x4c, 0x5f, 0x49, 0x4d, 0x50,
    0x4f, 0x52, 0x54, 0x5f, 0x44, 0x45, 0x53, 0x43, 0x52, 0x49, 0x50, 0x54, 0x4f, 0x52, 0x00,
};
static constexpr size_t kNullImportDescriptorMemberSize = sizeof(kNullImportDescriptorMember);

static const unsigned char kNullThunkMember[] = {
    0x64, 0x86, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x74, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x2e, 0x69, 0x64, 0x61, 0x74, 0x61, 0x24, 0x35, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x64, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x40, 0xc0, 0x2e, 0x69, 0x64, 0x61,
    0x74, 0x61, 0x24, 0x34, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00,
    0x6c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x40, 0x00, 0x40, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x25, 0x00, 0x00, 0x00, 0x7f, 0x62, 0x65, 0x64, 0x72, 0x6f,
    0x63, 0x6b, 0x5f, 0x72, 0x75, 0x6e, 0x74, 0x69, 0x6d, 0x65, 0x5f, 0x4e, 0x55, 0x4c, 0x4c, 0x5f,
    0x54, 0x48, 0x55, 0x4e, 0x4b, 0x5f, 0x44, 0x41, 0x54, 0x41, 0x00,
};
static constexpr size_t kNullThunkMemberSize = sizeof(kNullThunkMember);


static uint16_t rd16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}
static uint32_t rd32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
static void wr32be(std::vector<uint8_t>& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>(v >> 24));
    out.push_back(static_cast<uint8_t>(v >> 16));
    out.push_back(static_cast<uint8_t>(v >> 8));
    out.push_back(static_cast<uint8_t>(v));
}

static std::string shortImportMember(const std::string& symbol, const std::string& dll) {
    // Standard COFF short import object:
    //   0000 ffff 0000 8664 00000000 <size> <hint=0> <type/nameType=0004>
    //   <export name>\0<dll name>\0
    const uint32_t dataSize = static_cast<uint32_t>(symbol.size() + 1 + dll.size() + 1);
    std::string out;
    out.resize(20);
    uint8_t* p = reinterpret_cast<uint8_t*>(&out[0]);
    p[0] = 0x00; p[1] = 0x00;             // Sig1
    p[2] = 0xff; p[3] = 0xff;             // Sig2
    p[4] = 0x00; p[5] = 0x00;             // Version
    p[6] = 0x64; p[7] = 0x86;             // IMAGE_FILE_MACHINE_AMD64
    p[8] = p[9] = p[10] = p[11] = 0;      // TimeDateStamp
    p[12] = static_cast<uint8_t>(dataSize);
    p[13] = static_cast<uint8_t>(dataSize >> 8);
    p[14] = static_cast<uint8_t>(dataSize >> 16);
    p[15] = static_cast<uint8_t>(dataSize >> 24);
    p[16] = p[17] = 0;                    // Ordinal/Hint
    p[18] = 0x04; p[19] = 0x00;           // IMPORT_CODE | IMPORT_NAME << 2
    out.append(symbol);
    out.push_back('\0');
    out.append(dll);
    out.push_back('\0');
    return out;
}

// ---------------------------------------------------------------------------
// COFF object/archive parsing
// ---------------------------------------------------------------------------

static std::string coffName(const uint8_t* entry, size_t nameOffset, uint32_t strtabOff,
                            uint32_t strtabSize, const uint8_t* data, size_t size) {
    if (entry[nameOffset] == 0 && entry[nameOffset + 1] == 0 &&
        entry[nameOffset + 2] == 0 && entry[nameOffset + 3] == 0) {
        const uint32_t off = rd32(entry + nameOffset + 4);
        if (off < 4 || off >= strtabSize) return {};
        const uint64_t at = static_cast<uint64_t>(strtabOff) + off;
        if (at >= size) return {};
        size_t end = static_cast<size_t>(at);
        while (end < static_cast<size_t>(strtabOff + strtabSize) && end < size && data[end] != 0) ++end;
        return std::string(reinterpret_cast<const char*>(data + at), end - static_cast<size_t>(at));
    }
    size_t n = 0;
    while (n < 8 && entry[nameOffset + n] != 0) ++n;
    return std::string(reinterpret_cast<const char*>(entry + nameOffset), n);
}

static bool parseCoffObject(const uint8_t* data, size_t size, std::vector<std::string>& symbols) {
    if (!data || size < 20) return false;

    // COFF short import object is a valid input but defines no referenced
    // symbols for our purposes.
    if (rd16(data) == 0 && rd16(data + 2) == 0xffff) {
        if (size >= 20 && rd16(data + 4) == 0) {
            const uint32_t dataSize = rd32(data + 12);
            if (static_cast<uint64_t>(20) + dataSize > size) return false;
            return true;
        }
        // BigObj (version 2)
        if (size >= 56 && rd16(data + 4) == 2) {
            const uint16_t machine = rd16(data + 6);
            if (machine != 0x8664 && machine != 0x14c && machine != 0xaa64) return false;
            const uint32_t nsections = rd32(data + 44);
            const uint32_t symoff = rd32(data + 48);
            const uint32_t nsyms = rd32(data + 52);
            (void)nsections;
            if (nsyms != 0) {
                const uint64_t symEnd = static_cast<uint64_t>(symoff) + static_cast<uint64_t>(nsyms) * 20ull;
                if (symEnd > size) return false;
                const uint32_t strtabOff = static_cast<uint32_t>(symEnd);
                uint32_t strtabSize = 0;
                if (static_cast<uint64_t>(strtabOff) + 4 <= size) strtabSize = rd32(data + strtabOff);
                for (uint32_t i = 0; i < nsyms;) {
                    const uint8_t* e = data + symoff + static_cast<size_t>(i) * 20;
                    std::string nm = coffName(e, 0, strtabOff, strtabSize, data, size);
                    if (!nm.empty()) symbols.push_back(std::move(nm));
                    const uint8_t aux = e[19];
                    if (aux > nsyms - i - 1) break;
                    i += 1 + aux;
                }
            }
            return true;
        }
        return false;
    }

    const uint16_t machine = rd16(data);
    if (machine != 0x8664 && machine != 0x14c && machine != 0xaa64) return false;
    const uint32_t nsections = rd16(data + 2);
    const uint32_t symoff = rd32(data + 8);
    const uint32_t nsyms = rd32(data + 12);
    const uint16_t optsize = rd16(data + 16);
    const uint64_t secEnd = 20ull + optsize + static_cast<uint64_t>(nsections) * 40ull;
    if (secEnd > size) return false;
    if (nsyms == 0) {
        if (symoff > size) return false;
        return true;
    }
    const uint64_t symEnd = static_cast<uint64_t>(symoff) + static_cast<uint64_t>(nsyms) * 18ull;
    if (symEnd > size) return false;
    const uint32_t strtabOff = static_cast<uint32_t>(symEnd);
    uint32_t strtabSize = 0;
    if (static_cast<uint64_t>(strtabOff) + 4 <= size) strtabSize = rd32(data + strtabOff);

    for (uint32_t i = 0; i < nsyms;) {
        const uint8_t* e = data + symoff + static_cast<size_t>(i) * 18;
        std::string nm = coffName(e, 0, strtabOff, strtabSize, data, size);
        if (!nm.empty()) symbols.push_back(std::move(nm));
        const uint8_t aux = e[17];
        if (aux > nsyms - i - 1) break;
        i += 1 + aux;
    }
    return true;
}

static std::string trimField(const uint8_t* p, size_t n) {
    while (n > 0 && (p[n - 1] == ' ' || p[n - 1] == '\0' || p[n - 1] == '\r' || p[n - 1] == '\n')) --n;
    size_t b = 0;
    while (b < n && p[b] == ' ') ++b;
    return std::string(reinterpret_cast<const char*>(p + b), n - b);
}

static std::string archiveLongName(const std::string& table, size_t off) {
    if (off >= table.size()) return {};
    size_t end = off;
    while (end < table.size() && table[end] != '/' && table[end] != '\n' && table[end] != '\0') ++end;
    return table.substr(off, end - off);
}

static bool processArchive(const uint8_t* data, size_t size, const std::string& path,
                           const bedrock_runtime_data* db, std::vector<std::string>& imports) {
    (void)path;
    size_t pos = 8;
    std::string longNames;
    while (pos < size) {
        if (size - pos < 60) return false;
        const uint8_t* hdr = data + pos;
        if (hdr[58] != '`' || hdr[59] != '\n') return false;
        const std::string sizeStr = trimField(hdr + 48, 10);
        if (sizeStr.empty()) return false;
        char* endp = nullptr;
        unsigned long long msize = std::strtoull(sizeStr.c_str(), &endp, 10);
        if (!endp || *endp != '\0') return false;
        if (msize > size - pos - 60) return false;
        const uint8_t* body = hdr + 60;
        std::string name = trimField(hdr, 16);
        pos += 60 + static_cast<size_t>(msize);
        if ((msize & 1u) != 0) {
            if (pos >= size) return false; // missing archive pad byte
            ++pos;
        }

        if (name == "/" || name == "/SYM64/" || name.empty()) {
            continue;
        }
        if (name == "//") {
            longNames.assign(reinterpret_cast<const char*>(body), static_cast<size_t>(msize));
            continue;
        }
        if (!name.empty() && name[0] == '/' && name.size() > 1) {
            bool digits = true;
            for (size_t k = 1; k < name.size(); ++k) {
                if (name[k] < '0' || name[k] > '9') { digits = false; break; }
            }
            if (digits) {
                const size_t off = static_cast<size_t>(std::strtoull(name.c_str() + 1, nullptr, 10));
                name = archiveLongName(longNames, off);
            } else {
                continue;
            }
        } else {
            size_t slash = name.find('/');
            if (slash != std::string::npos) name.resize(slash);
        }
        if (name.empty() || name == "__.SYMDEF" || name == "__.SYMDEF SORTED") continue;

        std::vector<std::string> memberSyms;
        if (!parseCoffObject(body, static_cast<size_t>(msize), memberSyms)) {
            // Valid archives may contain non-COFF payload members; the closed
            // tool skips them when child binary creation fails.
            continue;
        }
        for (const auto& raw : memberSyms) {
            std::string lookup = raw;
            if (lookup.rfind("__imp_", 0) == 0) lookup.erase(0, 6);
            if (!lookup.empty() && db && db->symbol_exists(lookup)) {
                imports.push_back(std::move(lookup));
            }
        }
    }
    return true;
}

// ---------------------------------------------------------------------------
// Deterministic GNU ar writer matching LLVM ArchiveWriter output
// ---------------------------------------------------------------------------

struct OutMember {
    std::vector<uint8_t> body;
    std::vector<std::string> definedSymbols;
};

static void appendHeader(std::vector<uint8_t>& out, const std::string& name,
                         bool specialNoMeta, const char* mode, size_t size) {
    char hdr[61];
    std::memset(hdr, ' ', 60);
    std::memcpy(hdr, name.data(), std::min<size_t>(name.size(), 16));
    if (specialNoMeta) {
        // LLVM GNU writer leaves date/uid/gid/mode blank for the // table.
    } else {
        hdr[16] = '0'; // deterministic timestamp
        hdr[28] = '0'; // uid
        hdr[34] = '0'; // gid
        std::string m = mode ? mode : "";
        std::memcpy(hdr + 40, m.data(), std::min<size_t>(m.size(), 8));
    }
    std::string sz = std::to_string(size);
    std::memcpy(hdr + 48, sz.data(), std::min<size_t>(sz.size(), 10));
    hdr[58] = '`';
    hdr[59] = '\n';
    out.insert(out.end(), reinterpret_cast<uint8_t*>(hdr), reinterpret_cast<uint8_t*>(hdr) + 60);
}

static std::vector<uint8_t> buildImportLibrary(const std::vector<std::string>& imports,
                                               const std::string& dll) {
    std::vector<OutMember> members;
    {
        OutMember m;
        m.body.assign(kImportDescriptorMember, kImportDescriptorMember + kImportDescriptorMemberSize);
        m.definedSymbols.push_back("__IMPORT_DESCRIPTOR_bedrock_runtime");
        members.push_back(std::move(m));
    }
    {
        OutMember m;
        m.body.assign(kNullImportDescriptorMember, kNullImportDescriptorMember + kNullImportDescriptorMemberSize);
        m.definedSymbols.push_back("__NULL_IMPORT_DESCRIPTOR");
        members.push_back(std::move(m));
    }
    {
        OutMember m;
        m.body.assign(kNullThunkMember, kNullThunkMember + kNullThunkMemberSize);
        m.definedSymbols.push_back(std::string("\x7f") + "bedrock_runtime_NULL_THUNK_DATA");
        members.push_back(std::move(m));
    }
    for (const auto& sym : imports) {
        OutMember m;
        std::string b = shortImportMember(sym, dll);
        m.body.assign(b.begin(), b.end());
        m.definedSymbols.push_back("__imp_" + sym);
        m.definedSymbols.push_back(sym);
        members.push_back(std::move(m));
    }

    // Long-name table for member name == DLL name (19 bytes > 15).
    std::string strtab;
    if (dll.size() > 15) {
        strtab = dll + "/\n";
        if (strtab.size() & 1u) strtab.push_back('\n');
    }

    // GNU symbol table body: count + offsets + NUL-terminated names.
    const size_t symCount = [&]() {
        size_t n = 0;
        for (const auto& m : members) n += m.definedSymbols.size();
        return n;
    }();
    size_t symtabBodySize = 4 + 4 * symCount;
    for (const auto& m : members)
        for (const auto& s : m.definedSymbols) symtabBodySize += s.size() + 1;

    auto pad = [](size_t n) { return n + (n & 1u); };
    const size_t symHeaderOff = 8;
    const size_t strHeaderOff = symHeaderOff + 60 + pad(symtabBodySize);
    const size_t firstObjOff = strHeaderOff + 60 + pad(strtab.size());
    std::vector<uint32_t> memberOffsets;
    memberOffsets.reserve(members.size());
    size_t cur = firstObjOff;
    for (const auto& m : members) {
        memberOffsets.push_back(static_cast<uint32_t>(cur));
        cur += 60 + pad(m.body.size());
    }

    std::vector<uint8_t> symtabBody;
    wr32be(symtabBody, static_cast<uint32_t>(symCount));
    size_t symIndex = 0;
    for (size_t mi = 0; mi < members.size(); ++mi) {
        for (size_t k = 0; k < members[mi].definedSymbols.size(); ++k) {
            wr32be(symtabBody, memberOffsets[mi]);
            ++symIndex;
        }
    }
    for (const auto& m : members) {
        for (const auto& s : m.definedSymbols) {
            symtabBody.insert(symtabBody.end(), s.begin(), s.end());
            symtabBody.push_back(0);
        }
    }
    // symtabBodySize was computed above; must match.
    (void)symIndex;

    std::vector<uint8_t> out;
    const char magic[] = "!<arch>\n";
    out.insert(out.end(), magic, magic + 8);

    appendHeader(out, "/", false, "0", symtabBody.size());
    out.insert(out.end(), symtabBody.begin(), symtabBody.end());
    if (symtabBody.size() & 1u) out.push_back('\n');

    appendHeader(out, "//", true, "", strtab.size());
    out.insert(out.end(), strtab.begin(), strtab.end());
    if (strtab.size() & 1u) out.push_back('\n');

    const std::string memberName = (dll.size() > 15) ? "/0" : (dll + "/");
    for (auto& m : members) {
        appendHeader(out, memberName, false, "644", m.body.size());
        out.insert(out.end(), m.body.begin(), m.body.end());
        if (m.body.size() & 1u) out.push_back('\n');
    }
    return out;
}

static bool writeOutputArchive(const std::string& outDir, const std::vector<uint8_t>& archive) {
    std::filesystem::path dir(outDir);
    std::filesystem::path finalPath = dir / "lib" / kOutputLibName;
    std::string finalStr = finalPath.string();

    static const char* hex = "0123456789abcdef";
    std::random_device rd;
    std::string suffix;
    for (int i = 0; i < 7; ++i) suffix.push_back(hex[rd() & 0xF]);
    std::string tempStr = finalStr + ".temp-archive-" + suffix + ".a";

    FILE* f = std::fopen(tempStr.c_str(), "wb");
    if (!f) {
        std::fputs("Cannot create bedrock_runtime_api.lib, no such file or directory\n", stderr);
        return false;
    }
    bool ok = archive.empty() || std::fwrite(archive.data(), 1, archive.size(), f) == archive.size();
    if (std::fclose(f) != 0) ok = false;
    if (!ok) {
        std::remove(tempStr.c_str());
        std::fputs("Cannot create bedrock_runtime_api.lib, no such file or directory\n", stderr);
        return false;
    }

#ifdef _WIN32
    if (!MoveFileExA(tempStr.c_str(), finalStr.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        std::remove(tempStr.c_str());
        std::fputs("Cannot create bedrock_runtime_api.lib, no such file or directory\n", stderr);
        return false;
    }
#else
    if (std::rename(tempStr.c_str(), finalStr.c_str()) != 0) {
        std::remove(tempStr.c_str());
        std::fputs("Cannot create bedrock_runtime_api.lib, no such file or directory\n", stderr);
        return false;
    }
#endif
    return true;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 4) {
        std::fputs("[Prelink]: Usage: prelink.exe <bedrock_runtime_data> <dir> <obj1> [<obj2> ...]\n", stderr);
        return 1;
    }

    // argv[1] is the target/triple accepted by the build rule. The observed
    // closed-source prelink does not validate or change its behavior for it.
    const std::string_view target = argv[1];
    (void)target;
    const std::string outDir = argv[2];
    const std::string dataPath = argv[3];

    std::fputs("[Prelink]: Generating bedrock_runtime_api.lib...\n", stderr);

    std::vector<uint8_t> dataBuf;
    {
        FILE* f = std::fopen(dataPath.c_str(), "rb");
        if (!f) {
            std::fputs("[Prelink]: can't open bedrock_runtime_data\n", stderr);
            return 1;
        }
        if (std::fseek(f, 0, SEEK_END) != 0) {
            std::fclose(f);
            std::fputs("[Prelink]: failed to read bedrock_runtime_data\n", stderr);
            return 1;
        }
        long end = std::ftell(f);
        if (end < 0 || std::fseek(f, 0, SEEK_SET) != 0) {
            std::fclose(f);
            std::fputs("[Prelink]: failed to read bedrock_runtime_data\n", stderr);
            return 1;
        }
        dataBuf.resize(static_cast<size_t>(end));
        if (!dataBuf.empty() && std::fread(dataBuf.data(), 1, dataBuf.size(), f) != dataBuf.size()) {
            std::fclose(f);
            std::fputs("[Prelink]: failed to read bedrock_runtime_data\n", stderr);
            return 1;
        }
        std::fclose(f);
    }

    bedrock_runtime_data* db = nullptr;
    if (!blob_load_symbol_index(dataBuf.empty() ? nullptr : dataBuf.data(), dataBuf.size(), db) || !db) {
        std::fputs("[Prelink]: failed to read bedrock_runtime_data\n", stderr);
        return 1;
    }

    std::vector<std::string> imports;
    for (int i = 4; i < argc; ++i) {
        const std::string inputPath = argv[i];
        FILE* f = std::fopen(inputPath.c_str(), "rb");
        if (!f) {
            std::fprintf(stderr, "[Prelink]: Failed to open file: %s\n", inputPath.c_str());
            continue;
        }
        if (std::fseek(f, 0, SEEK_END) != 0) {
            std::fclose(f);
            std::fprintf(stderr, "[Prelink]: Failed to parse binary: %s\n", inputPath.c_str());
            continue;
        }
        long end = std::ftell(f);
        if (end < 0 || std::fseek(f, 0, SEEK_SET) != 0) {
            std::fclose(f);
            std::fprintf(stderr, "[Prelink]: Failed to parse binary: %s\n", inputPath.c_str());
            continue;
        }
        std::vector<uint8_t> buf(static_cast<size_t>(end));
        if (!buf.empty() && std::fread(buf.data(), 1, buf.size(), f) != buf.size()) {
            std::fclose(f);
            std::fprintf(stderr, "[Prelink]: Failed to parse binary: %s\n", inputPath.c_str());
            continue;
        }
        std::fclose(f);

        const bool isArchive = buf.size() >= 8 && std::memcmp(buf.data(), "!<arch>\n", 8) == 0;
        if (isArchive) {
            std::fprintf(stderr, "[Prelink]: Processing archive: %s\n", inputPath.c_str());
            if (!processArchive(buf.data(), buf.size(), inputPath, db, imports)) {
                std::fprintf(stderr, "[Prelink]: Error iterating archive children in: %s\n", inputPath.c_str());
            }
            continue;
        }

        std::vector<std::string> syms;
        if (!parseCoffObject(buf.data(), buf.size(), syms)) {
            std::fprintf(stderr, "[Prelink]: Failed to parse binary: %s\n", inputPath.c_str());
            continue;
        }
        for (const auto& raw : syms) {
            std::string lookup = raw;
            if (lookup.rfind("__imp_", 0) == 0) lookup.erase(0, 6);
            if (!lookup.empty() && db->symbol_exists(lookup)) {
                imports.push_back(std::move(lookup));
            }
        }
    }

    delete db;

    const std::vector<uint8_t> archive = buildImportLibrary(imports, kRuntimeDllName);
    if (!writeOutputArchive(outDir, archive)) {
        return -1;
    }

    std::fputs("[Prelink]: Done.\n", stderr);
    return 0;
}
