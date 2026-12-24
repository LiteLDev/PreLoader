#pragma once

#include "pl/Macro.h"

#ifdef __cplusplus
namespace pl::inline hook {
#endif

typedef void* FuncPtr;

enum Priority {
    PriorityHighest = 0,
    PriorityHigh    = 100,
    PriorityNormal  = 200,
    PriorityLow     = 300,
    PriorityLowest  = 400,
};

enum RegisterSaveOptions {
    SaveNone = 0,
    SaveR10  = 1 << 0,
    SaveR11  = 1 << 1,
    SaveXmm4 = 1 << 2,
    SaveXmm5 = 1 << 3,
    SaveAll  = SaveR10 | SaveR11 | SaveXmm4 | SaveXmm5
};

/**
 * @brief Hook a function with a detour.
 *
 * @param target [in] The target function to hook.
 * @param detour [in] The detour function to call instead of the target.
 * @param originalFunc [in/out] Where to dynamically set the original function pointer.
 * Warning: This pointer will be dynamically changed if hooks are added or removed.
 * So you should keep the memory pointed by this pointer valid until you remove the hook.
 * @param priority [in] The priority of the hook. Higher priority means it will be called first.
 * @return int 0 on success, non-zero on failure.
 */
PLCAPI int pl_hook(FuncPtr target, FuncPtr detour, FuncPtr* originalFunc, Priority priority);

/**
 * @brief Hook a function with a detour.
 *
 * @param target [in] The target function to hook.
 * @param detour [in] The detour function to call instead of the target.
 * @param originalFunc [in/out] Where to dynamically set the original function pointer.
 * Warning: This pointer will be dynamically changed if hooks are added or removed.
 * So you should keep the memory pointed by this pointer valid until you remove the hook.
 * @param priority [in] The priority of the hook. Higher priority means it will be called first.
 * @param options [in] Options for register saving. If is not SaveNone, the performance may be affected.
 * The options will be appended to the existing options if any.
 * @return int 0 on success, non-zero on failure.
 */
PLCAPI int
pl_hook_ex(FuncPtr target, FuncPtr detour, FuncPtr* originalFunc, Priority priority, RegisterSaveOptions options);

/**
 * @brief Unhook a function.
 *
 * @param target The target function to unhook.
 * @param detour The detour function to remove.
 * @return true on success, false on failure.
 */
PLCAPI bool pl_unhook(FuncPtr target, FuncPtr detour);

/**
 * @brief Set register save options for a hook.
 *
 * @param target The target function to set options for.
 * @param options The options to set for register saving.
 * @param replace If true, replace the existing options. Otherwise, append the options.
 * @return true on success, false on failure.
 */
PLCAPI bool pl_hook_options(FuncPtr target, RegisterSaveOptions options, bool replace);

#ifdef __cplusplus
} // namespace pl::inline hook
#endif
