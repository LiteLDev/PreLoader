#include "magic_blob/magic_blob.h"
#include "magic_blob/crypto/chacha20.h"

#include "pl/internal/Internal.h"
#include "pl/internal/Logger.h"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <mutex>
#include <string>
#include <utility>
#include <vector>
#include "parallel_hashmap/phmap.h"
#include "asmjit/asmjit.h"
#include <string_view>

#ifdef _WIN32
#include <windows.h>
#endif

namespace {

bedrock_runtime_data* g_runtime = nullptr;
void*                 g_blob    = nullptr;
size_t                g_blob_sz = 0;
std::mutex            g_lookup_mutex;

struct RecordKeyEntry {
    uint64_t key;
    uint32_t record_index;
};

struct RegionCIndexEntry {
    uint32_t rva;
    uint32_t record_index;
};

struct KnownNameEntry {
    uint64_t    key;
    std::string name;
};

// Indexed by Region B record id. Empty means no known name for that record.
std::vector<std::string>        g_record_names;
// Region C (RVA -> record id), sorted by RVA for nearest-symbol lookup.
std::vector<RegionCIndexEntry>  g_region_c_index;
bool                            g_reverse_lookup_ready = false;

inline uint16_t get_u16le(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}

inline uint32_t get_u32le(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline uint64_t get_u64le(const uint8_t* p) {
    return static_cast<uint64_t>(get_u32le(p)) |
           (static_cast<uint64_t>(get_u32le(p + 4)) << 32);
}

inline bool bit_get(const uint8_t* bits, uint32_t bit) {
    return ((bits[bit >> 3] >> (bit & 7)) & 1u) != 0;
}

// Collect every Region A record key together with its Region B record id.
// Region A maps a symbol-name hash key to a value index (stored in the
// block's bitmap_b rank), and that value index maps to the Region B record.
bool collect_record_keys(bedrock_runtime_data const& rt,
                         std::vector<RecordKeyEntry>& out) {
    auto const& layout = rt.get_layout();
    auto const& meta   = rt.get_metadata();
    uint8_t block[magic_blob::kRegionBlockPayload];
    uint8_t value_block[magic_blob::kRegionBlockPayload];
    uint64_t cached_value_block = UINT64_MAX;

    for (uint64_t b = 0; b < layout.a_blocks; ++b) {
        if (!rt.read_region_block(0, layout.a_offset, b, block)) return false;
        const uint32_t value_base = get_u32le(block + 0xF78);
        uint32_t rank = 0;
        for (uint32_t slot = 0; slot < 480; ++slot) {
            if (!bit_get(block + 0xF3C, slot)) continue;
            const uint64_t value_index = static_cast<uint64_t>(value_base) + rank;
            ++rank;
            if (value_index >= meta.record_n) return false;

            const uint64_t value_block_index = value_index / 34;
            if (value_block_index >= layout.a_blocks) return false;
            if (value_block_index != cached_value_block) {
                if (!rt.read_region_block(0, layout.a_offset, value_block_index, value_block))
                    return false;
                cached_value_block = value_block_index;
            }
            const uint32_t slot_in_value_block = static_cast<uint32_t>(value_index % 34);
            const uint16_t record_index =
                get_u16le(value_block + 0xF7C + 2 * slot_in_value_block);
            if (record_index >= meta.record_n) return false;

            out.push_back({get_u64le(block + 8ull * slot), record_index});
        }
    }
    return true;
}

// Collect Region C entries: each non-empty 6-byte entry is
// { uint32_t rva; uint16_t record_index; }.
bool collect_region_c_index(bedrock_runtime_data const& rt,
                            std::vector<RegionCIndexEntry>& out) {
    auto const& layout = rt.get_layout();
    auto const& meta   = rt.get_metadata();
    uint8_t block[magic_blob::kRegionBlockPayload];

    for (uint64_t b = 0; b < layout.c_blocks; ++b) {
        if (!rt.read_region_block(3, layout.c_offset, b, block)) return false;
        for (uint32_t off = 0; off + 6 <= magic_blob::kRegionBlockPayload; off += 6) {
            const uint32_t rva = get_u32le(block + off);
            const uint16_t record_index = get_u16le(block + off + 4);
            if (rva == 0xFFFFFFFFu || record_index == 0xFFFFu) continue;
            if (record_index >= meta.record_n) return false;
            out.push_back({rva, static_cast<uint32_t>(record_index)});
        }
    }
    return true;
}

bool load_known_symbol_names(std::vector<std::string>& names) {
    std::ifstream in("./known_symbol_names.txt", std::ios::binary);
    if (!in) return false; // optional file

    bool first_line = true;
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (first_line) {
            first_line = false;
            if (line.size() >= 3 &&
                static_cast<unsigned char>(line[0]) == 0xEF &&
                static_cast<unsigned char>(line[1]) == 0xBB &&
                static_cast<unsigned char>(line[2]) == 0xBF) {
                line.erase(0, 3);
            }
        }
        // Accept both one-name-per-line and the tab-separated named-symbol
        // export format (rva<TAB>type<TAB>name).
        const size_t tab = line.rfind('\t');
        if (tab != std::string::npos) line.erase(0, tab + 1);
        const size_t begin = line.find_first_not_of(" \t");
        if (begin == std::string::npos) continue;
        const size_t end = line.find_last_not_of(" \t");
        names.push_back(line.substr(begin, end - begin + 1));
    }
    return true;
}

void init_reverse_lookup() {
    if (!g_runtime) return;
    std::vector<std::string> names;
    if (!load_known_symbol_names(names)) return;
    if (names.empty()) {
        pl::log::info("known_symbol_names.txt is empty; reverse lookup disabled");
        return;
    }

    const uint64_t salt = g_runtime->get_metadata().salt;

    // First sort: hashed names from known_symbol_names.txt.
    std::vector<KnownNameEntry> known;
    known.reserve(names.size());
    for (auto& name : names) {
        known.push_back({
            magic_blob::compute_symbol_key(name.data(), name.size(), salt),
            std::move(name)
        });
    }
    std::sort(known.begin(), known.end(),
              [](KnownNameEntry const& a, KnownNameEntry const& b) {
                  return a.key < b.key;
              });

    // Second sort: existing record keys from Region A.
    std::vector<RecordKeyEntry> records;
    if (!collect_record_keys(*g_runtime, records)) {
        pl::log::warn("Failed to enumerate Region A record keys; reverse lookup disabled");
        return;
    }
    std::sort(records.begin(), records.end(),
              [](RecordKeyEntry const& a, RecordKeyEntry const& b) {
                  return a.key < b.key;
              });

    // Linear merge: record key -> record id -> symbol name.
    g_record_names.assign(g_runtime->get_metadata().record_n, std::string{});
    size_t matched = 0;
    size_t i = 0, j = 0;
    while (i < known.size() && j < records.size()) {
        if (known[i].key < records[j].key) {
            ++i;
        } else if (known[i].key > records[j].key) {
            ++j;
        } else {
            const uint32_t record_index = records[j].record_index;
            if (record_index < g_record_names.size() &&
                g_record_names[record_index].empty()) {
                g_record_names[record_index] = std::move(known[i].name);
                ++matched;
            }
            ++i;
            ++j;
        }
    }

    if (!collect_region_c_index(*g_runtime, g_region_c_index)) {
        pl::log::warn("Failed to enumerate Region C index; reverse lookup disabled");
        g_record_names.clear();
        g_region_c_index.clear();
        return;
    }
    std::sort(g_region_c_index.begin(), g_region_c_index.end(),
              [](RegionCIndexEntry const& a, RegionCIndexEntry const& b) {
                  return a.rva < b.rva;
              });

    g_reverse_lookup_ready = true;
    pl::log::info("Loaded %zu known symbol names (%zu matched records, %zu Region C entries)",
                  known.size(), matched, g_region_c_index.size());
}

#ifdef _WIN32
phmap::flat_hash_map<uintptr_t, void*> g_data_thunks;
asmjit::JitRuntime                    g_jit_runtime;

// PreLoader 1.16.8 resolves record type 25 (accessor functions such as
// typeid_storage_impl / $vftable / EMPTY, whose database value is the
// returned static data address) to a tiny callable stub:
//     mov rax, imm64
//     ret
// Callers invoke the symbol as a function and receive the data address.
void* make_data_accessor_thunk(uintptr_t data_va) {
    auto it = g_data_thunks.find(data_va);
    if (it != g_data_thunks.end()) return it->second;

    using namespace asmjit;
    CodeHolder code;
    code.init(g_jit_runtime.environment());
    x86::Assembler a(&code);
    a.mov(x86::rax, Imm(static_cast<uint64_t>(data_va)));
    a.ret();

    void* fn = nullptr;
    if (g_jit_runtime.add(&fn, &code) != kErrorOk) return nullptr;
    g_data_thunks[data_va] = fn;
    return fn;
}
#endif

void* resolve(std::string_view name, bool report_missing) {
    if (!g_runtime) {
        if (report_missing) {
            pl::log::error("pl_resolve_symbol called before init (name: %.*s)",
                           (int)name.size(), name.data());
        }
        return nullptr;
    }
    std::lock_guard<std::mutex> lock(g_lookup_mutex);
    bedrock_runtime_data::symbol_record rec;
    if (!g_runtime->symbol_lookup(name, &rec)) {
        if (report_missing) {
            pl::log::error("Could not find function in memory: %.*s",
                           (int)name.size(), name.data());
        }
        return nullptr;
    }
    if (g_runtime->image_base == 0) return nullptr;
    uintptr_t va = g_runtime->image_base + static_cast<uintptr_t>(rec.value);
#ifdef _WIN32
    if (rec.type == 25) {
        return make_data_accessor_thunk(va);
    }
#endif
    return reinterpret_cast<void*>(va);
}

} // namespace

namespace pl::symbol_provider {

void init() {
    if (g_runtime) return;

    void*  raw = nullptr;
    size_t sz  = 0;
    if (!blob_file(raw, sz, "./bedrock_runtime_data")) {
        pl::log::error("bedrock_runtime_data not found");
        return;
    }

    void*  text      = nullptr;
    size_t text_size = 0;
    if (!blob_gettext(text, text_size)) {
        pl::log::error("Failed to locate main module .text section");
        blob_free(raw);
        return;
    }

    if (!blob_decrypt(raw, sz, text, text_size)) {
        pl::log::error("Failed to decrypt/verify bedrock_runtime_data (size=%zu text=%zu)",
                   sz, text_size);
        blob_free(raw);
        return;
    }

    bedrock_runtime_data* rt = nullptr;
    if (!blob_load(rt, raw, sz)) {
        pl::log::error("Failed to load bedrock_runtime_data after decryption");
        blob_free(raw);
        return;
    }

    g_blob    = raw;
    g_blob_sz = sz;
    g_runtime = rt;
    pl::log::info("Loaded %u symbols from bedrock_runtime_data",
              rt->get_metadata().record_n);
    init_reverse_lookup();
}

} // namespace pl::symbol_provider

extern "C" {

void* pl_resolve_symbol(char const* symbolName) {
    if (!symbolName) return nullptr;
    return resolve(std::string_view(symbolName), true);
}

void* pl_resolve_symbol_n(char const* symbolName, size_t size) {
    if (!symbolName) return nullptr;
    return resolve(std::string_view(symbolName, size), true);
}

void* pl_resolve_symbol_silent(char const* symbolName) {
    if (!symbolName) return nullptr;
    return resolve(std::string_view(symbolName), false);
}

void* pl_resolve_symbol_silent_n(char const* symbolName, size_t size) {
    if (!symbolName) return nullptr;
    return resolve(std::string_view(symbolName, size), false);
}

char const* const* pl_lookup_symbol(void* func, size_t* resultLength) {
    return pl_lookup_symbol_disp(func, resultLength, nullptr);
}

char const* const* pl_lookup_symbol_disp(void* func, size_t* resultLength,
                                         unsigned int* displacement) {
    if (resultLength) *resultLength = 0;
    if (displacement) *displacement = 0;
    if (!func || !g_runtime || g_runtime->image_base == 0) return nullptr;

    std::lock_guard<std::mutex> lock(g_lookup_mutex);
    if (!g_reverse_lookup_ready || g_region_c_index.empty() || g_record_names.empty())
        return nullptr;

    uintptr_t addr = reinterpret_cast<uintptr_t>(func);
#ifdef _WIN32
    // type 25 symbols resolve to generated data-accessor thunks; translate
    // the thunk back to the static data VA before looking up its RVA.
    for (auto const& entry : g_data_thunks) {
        if (reinterpret_cast<uintptr_t>(entry.second) == addr) {
            addr = entry.first;
            break;
        }
    }
#endif
    if (addr < g_runtime->image_base) return nullptr;
    const uint64_t rva64 = static_cast<uint64_t>(addr - g_runtime->image_base);
    if (rva64 > 0xFFFFFFFFull) return nullptr;
    const uint32_t rva = static_cast<uint32_t>(rva64);

    auto it = std::upper_bound(
        g_region_c_index.begin(), g_region_c_index.end(), rva,
        [](uint32_t value, RegionCIndexEntry const& entry) {
            return value < entry.rva;
        });
    if (it == g_region_c_index.begin()) return nullptr;
    --it;
    if (it->record_index >= g_record_names.size()) return nullptr;

    std::string const& name = g_record_names[it->record_index];
    if (name.empty()) return nullptr;

    if (displacement) *displacement = rva - it->rva;

    char const** result = new char const*[2];
    char* name_copy = new char[name.size() + 1];
    std::memcpy(name_copy, name.c_str(), name.size() + 1);
    result[0] = name_copy;
    result[1] = nullptr;
    if (resultLength) *resultLength = 1;
    return result;
}

void pl_free_lookup_result(char const* const* result) {
    if (!result) return;
    for (size_t i = 0; result[i] != nullptr; ++i) {
        delete[] const_cast<char*>(result[i]);
    }
    delete[] const_cast<char const**>(result);
}

void pl_notice(char const* message) {
    if (message) pl::log::info("%s", message);
}

} // extern "C"
