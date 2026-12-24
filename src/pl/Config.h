#pragma once

#include "pl/Macro.h" // IWYU pragma: export

#ifdef __cplusplus
namespace pl {
#endif

PLCAPI extern char const* pl_mod_manager_name;
PLCAPI extern bool        pl_color_log;
PLCAPI extern int         pl_log_level;
PLCAPI extern char const* pl_log_path;
PLCAPI extern char const* pl_mods_path;

#ifdef __cplusplus
}
#endif
