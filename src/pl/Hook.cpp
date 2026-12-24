#include "pl/internal/Internal.h"
#include "pl/internal/Logger.h"

#include <cstring>
#include <mutex>
#include <set>
#include "parallel_hashmap/phmap.h"

#include <windows.h>

#ifndef _AMD64_
#define _AMD64_
#endif
#include "detours/detours.h"

namespace {

using FuncPtr = void*;
void setThunkTarget(FuncPtr thunk, FuncPtr target);

struct HookElement {
    FuncPtr  detour{};
    FuncPtr* originalFunc{};
    int      priority{};
    int      id{};

    bool operator<(HookElement const& other) const {
        if (priority != other.priority) return priority < other.priority;
        return id < other.id;
    }
};

struct HookData {
    FuncPtr               target{};
    FuncPtr               origin{};
    FuncPtr               start{};
    FuncPtr               thunk{};
    int                   hookId{};
    int                   options{};
    std::set<HookElement> hooks{};

    ~HookData() {
        if (thunk) {
            VirtualFree(thunk, 0, MEM_RELEASE);
            thunk = nullptr;
        }
    }

    void updateCallList() {
        FuncPtr newStart = origin;
        FuncPtr* last = nullptr;
        for (auto& item : hooks) {
            if (last == nullptr) {
                newStart = item.detour;
                last     = item.originalFunc;
            } else {
                if (last) *last = item.detour;
                last = item.originalFunc;
            }
        }
        if (last != nullptr) {
            *last = origin;
        }
        start = newStart;
        setThunkTarget(thunk, newStart);
    }

    int nextHookId() { return ++hookId; }
};

phmap::flat_hash_map<FuncPtr, HookData*> g_hooks;
std::mutex                              g_hooksMutex;

constexpr size_t kThunkSize = 16;

void* createThunk(FuncPtr initialTarget) {
    // ff 25 02 00 00 00   jmp qword ptr [rip+2]
    // 90 90               nop padding for 8-byte aligned target slot
    // <8-byte target>     updated dynamically as the hook chain changes
    auto* mem = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE,
                     PAGE_EXECUTE_READWRITE));
    if (!mem) return nullptr;
    uint8_t code[kThunkSize] = {0xFF, 0x25, 0x02, 0x00, 0x00, 0x00,
                                0x90, 0x90};
    std::memcpy(code + 8, &initialTarget, sizeof(initialTarget));
    std::memcpy(mem, code, sizeof(code));
    FlushInstructionCache(GetCurrentProcess(), mem, sizeof(code));
    return mem;
}

void setThunkTarget(FuncPtr thunk, FuncPtr target) {
    if (!thunk) return;
    auto* slot = reinterpret_cast<volatile LONG64*>(
        static_cast<uint8_t*>(thunk) + 8);
    InterlockedExchange64(slot, static_cast<LONG64>(reinterpret_cast<intptr_t>(target)));
    FlushInstructionCache(GetCurrentProcess(), thunk, kThunkSize);
}

int attachHook(FuncPtr target, FuncPtr detour, FuncPtr* outOrigin) {
    FuncPtr tmp = target;
    LONG    rv  = DetourTransactionBegin();
    if (rv != NO_ERROR) return (int)rv;
    rv = DetourUpdateThread(GetCurrentThread());
    if (rv == NO_ERROR) rv = DetourAttach(&tmp, detour);
    if (rv == NO_ERROR) rv = DetourTransactionCommit();
    else DetourTransactionAbort();
    if (rv == NO_ERROR) {
        *outOrigin = tmp;
    }
    return (int)rv;
}

int hookImpl(FuncPtr target, FuncPtr detour, FuncPtr* originalFunc,
             int priority, int options) {
    if (!target || !detour || !originalFunc) return ERROR_INVALID_PARAMETER;

    std::lock_guard<std::mutex> lock(g_hooksMutex);

    auto it = g_hooks.find(target);
    if (it != g_hooks.end()) {
        HookData* hd = it->second;
        hd->hooks.insert(HookElement{detour, originalFunc, priority, hd->nextHookId()});
        hd->options |= options;
        hd->updateCallList();
        return ERROR_SUCCESS;
    }

    auto* hd = new HookData();
    hd->target  = target;
    hd->options = options;
    hd->hooks.insert(HookElement{detour, originalFunc, priority, hd->nextHookId()});

    hd->start  = detour;
    hd->origin = target;
    hd->thunk  = createThunk(hd->start);
    if (!hd->thunk) {
        delete hd;
        return ERROR_NOT_ENOUGH_MEMORY;
    }

    FuncPtr origin = nullptr;
    int rv = attachHook(target, hd->thunk, &origin);
    if (rv != ERROR_SUCCESS) {
        pl::log::error("pl_hook failed for target %p detour %p (error %d)",
                   target, detour, rv);
        delete hd;
        return rv;
    }

    hd->origin = origin;
    hd->updateCallList();
    g_hooks.emplace(target, hd);
    return ERROR_SUCCESS;
}

} // namespace

extern "C" {

int pl_hook(void* target, void* detour, void** originalFunc, int priority) {
    return hookImpl(target, detour, originalFunc, priority, 0);
}

int pl_hook_ex(void* target, void* detour, void** originalFunc,
               int priority, int options) {
    return hookImpl(target, detour, originalFunc, priority, options);
}

bool pl_unhook(void* target, void* detour) {
    if (!target || !detour) return false;
    std::lock_guard<std::mutex> lock(g_hooksMutex);
    auto it = g_hooks.find(target);
    if (it == g_hooks.end()) return false;
    HookData* hd = it->second;
    for (auto hit = hd->hooks.begin(); hit != hd->hooks.end(); ++hit) {
        if (hit->detour != detour) continue;
        hd->hooks.erase(hit);
        hd->updateCallList();
        return true;
    }
    return false;
}

bool pl_hook_options(void* target, int options, bool replace) {
    if (!target) return false;
    std::lock_guard<std::mutex> lock(g_hooksMutex);
    auto it = g_hooks.find(target);
    if (it == g_hooks.end()) return false;
    HookData* hd = it->second;
    if (hd->hooks.empty()) return false;
    if (replace) hd->options = options;
    else hd->options |= options;
    return true;
}

} // extern "C"
