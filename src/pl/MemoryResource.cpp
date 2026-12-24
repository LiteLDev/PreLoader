#include "pl/internal/Internal.h"

#include <cstddef>
#include <cstdint>
#include <mutex>
#include "parallel_hashmap/phmap.h"

#include <windows.h>

namespace {

// MSVC x64 std::pmr::memory_resource vtable layout:
//   [0] virtual destructor (scalar deleting destructor)
//   [1] do_allocate(size_t, size_t)
//   [2] do_deallocate(void*, size_t, size_t)
//   [3] do_is_equal(memory_resource const&) const
//
// The MinGW libstdc++ vtable layout differs (two destructor slots), so the
// objects exposed across the DLL boundary are built manually with the exact
// MSVC layout expected by LeviLamina and other MSVC-compiled mods.
struct MemoryResourceVtable {
    void (*destroy)(void* self, unsigned int flags);
    void* (*allocate)(void* self, size_t bytes, size_t align);
    void (*deallocate)(void* self, void* ptr, size_t bytes, size_t align);
    bool (*is_equal)(void* self, void* other);
};

struct RawMemoryResource {
    MemoryResourceVtable const* vtable;
    void*                       impl;
};

std::mutex                              g_alloc_mutex;
phmap::flat_hash_map<void*, void*>      g_alloc_bases;

void* rwx_allocate(size_t bytes, size_t align) {
    if (bytes == 0) bytes = 1;
    if (align < 16) align = 16;
    // VirtualAlloc returns 64 KiB-aligned memory.  Over-allocate for larger
    // alignments and record the real base address separately.
    size_t total = bytes + align;
    void* base = VirtualAlloc(nullptr, total, MEM_COMMIT | MEM_RESERVE,
                              PAGE_EXECUTE_READWRITE);
    if (!base) return nullptr;

    uintptr_t p = reinterpret_cast<uintptr_t>(base);
    uintptr_t aligned = (p + (align - 1)) & ~(uintptr_t)(align - 1);
    void* result = reinterpret_cast<void*>(aligned);

    std::lock_guard<std::mutex> lock(g_alloc_mutex);
    g_alloc_bases[result] = base;
    return result;
}

void rwx_deallocate(void* ptr) {
    if (!ptr) return;
    std::lock_guard<std::mutex> lock(g_alloc_mutex);
    auto it = g_alloc_bases.find(ptr);
    if (it != g_alloc_bases.end()) {
        void* base = it->second;
        g_alloc_bases.erase(it);
        VirtualFree(base, 0, MEM_RELEASE);
    } else {
        VirtualFree(ptr, 0, MEM_RELEASE);
    }
}

extern "C" {

void mr_destroy(void* self, unsigned int flags) {
    (void)self;
    (void)flags;
}

bool mr_is_equal(void* self, void* other) {
    return self == other;
}

void* mr_allocate(void* self, size_t bytes, size_t align) {
    (void)self;
    return rwx_allocate(bytes, align);
}

void mr_deallocate(void* self, void* ptr, size_t bytes, size_t align) {
    (void)self;
    (void)bytes;
    (void)align;
    rwx_deallocate(ptr);
}

} // extern "C"

MemoryResourceVtable g_dm_vtable = {
    &mr_destroy,
    &mr_allocate,
    &mr_deallocate,
    &mr_is_equal,
};

MemoryResourceVtable g_rwx_vtable = {
    &mr_destroy,
    &mr_allocate,
    &mr_deallocate,
    &mr_is_equal,
};

RawMemoryResource g_dm_obj  = { &g_dm_vtable, nullptr };
RawMemoryResource g_rwx_obj = { &g_rwx_vtable, nullptr };

} // namespace

extern "C" {

void* pl_dm_getInstance() {
    return &g_dm_obj;
}

void* pl_dm_executable(void* self, void* ptr, size_t bytes, size_t align) {
    (void)self;
    (void)bytes;
    (void)align;
    // Our allocation is already RWX, so the writable and executable views are
    // the same address.
    return ptr;
}

void* pl_rwx_getInstance() {
    return &g_rwx_obj;
}

} // extern "C"
