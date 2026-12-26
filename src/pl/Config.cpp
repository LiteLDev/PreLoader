#include "pl/internal/Internal.h"
#include "pl/internal/Logger.h"

#include <filesystem>
#include <fstream>
#include <string>

#include "nlohmann/json.hpp"

extern "C" {
char const* pl_mod_manager_name = "preload-native";
bool        pl_color_log        = true;
int         pl_log_level        = 4;
char const* pl_log_path         = "./logs/";
char const* pl_mods_path        = "./mods/";
}

namespace pl {
namespace {

std::string g_log_path      = "./logs/";
std::string g_mods_path     = "./mods/";
bool        g_config_loaded = false;

void refresh_pointers() {
    pl_log_path  = g_log_path.c_str();
    pl_mods_path = g_mods_path.c_str();
}

void write_default_config(std::filesystem::path const& configPath) {
    nlohmann::json config;
    config["version"]  = 1;
    config["colorLog"] = (bool)pl_color_log;
    config["logLevel"] = pl_log_level;
    config["logPath"]  = pl_log_path;
    config["modsPath"] = pl_mods_path;
    std::ofstream out(configPath);
    if (out) out << config.dump(4);
}

} // namespace

void loadConfig() {
    if (g_config_loaded) return;
    g_config_loaded = true;

    namespace fs = std::filesystem;
    fs::path configPath = "./PreLoaderConfig.json";

    try {
        std::ifstream in(configPath);
        if (in) {
            nlohmann::json config;
            in >> config;
            if (config.value("version", 0) == 1) {
                pl_color_log = config.value("colorLog", (bool)pl_color_log);
                pl_log_level = config.value("logLevel", pl_log_level);
                if (config.contains("logPath") && config["logPath"].is_string())
                    g_log_path = config["logPath"].get<std::string>();
                if (config.contains("modsPath") && config["modsPath"].is_string())
                    g_mods_path = config["modsPath"].get<std::string>();
                refresh_pointers();
                return;
            }
        }
    } catch (...) {}

    try {
        write_default_config(configPath);
    } catch (...) {}
    refresh_pointers();
}

} // namespace pl
