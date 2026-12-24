#include "magic_blob/magic_blob.h"

#include "pl/internal/Internal.h"
#include "pl/internal/Logger.h"

#include <cstring>
#include <mutex>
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
    (void)func;
    if (resultLength) *resultLength = 0;
    return nullptr;
}

char const* const* pl_lookup_symbol_disp(void* func, size_t* resultLength,
                                         unsigned int* displacement) {
    (void)func;
    if (resultLength) *resultLength = 0;
    if (displacement) *displacement = 0;
    return nullptr;
}

void pl_free_lookup_result(char const* const* result) {
    (void)result;
}

void pl_notice(char const* message) {
    if (message) pl::log::info("%s", message);
}

} // extern "C"
