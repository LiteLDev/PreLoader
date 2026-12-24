#pragma once

#include <cstddef>

namespace pl {

void loadConfig();

namespace symbol_provider {
void init();
}

} // namespace pl

// Exact C ABI exports from PreLoader 1.16.8.  These are exported by
// PreLoader.def without MSVC name decoration (or with exact MSVC mangled
// aliases for the few C++ ABI exports).
extern "C" {

extern char const* pl_mod_manager_name;
extern bool        pl_color_log;
extern int         pl_log_level;
extern char const* pl_log_path;
extern char const* pl_mods_path;

void* pl_resolve_symbol(char const* symbolName);
void* pl_resolve_symbol_n(char const* symbolName, size_t size);
void* pl_resolve_symbol_silent(char const* symbolName);
void* pl_resolve_symbol_silent_n(char const* symbolName, size_t size);
char const* const* pl_lookup_symbol(void* func, size_t* resultLength);
char const* const* pl_lookup_symbol_disp(void* func, size_t* resultLength, unsigned int* displacement);
void pl_free_lookup_result(char const* const* result);

int pl_hook(void* target, void* detour, void** originalFunc, int priority);
int pl_hook_ex(void* target, void* detour, void** originalFunc, int priority, int options);
bool pl_unhook(void* target, void* detour);
bool pl_hook_options(void* target, int options, bool replace);

void pl_notice(char const* message);

// C-name helper entry points exported under the exact MSVC-mangled names in
// PreLoader.def.
void* pl_dm_getInstance();
void* pl_dm_executable(void* self, void* ptr, size_t bytes, size_t align);
void* pl_rwx_getInstance();

} // extern "C"
