#include "pl/internal/Internal.h"
#include "pl/dependency/DependencyWalker.h"
#include "pl/internal/Logger.h"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>

#include "nlohmann/json.hpp"
#include <vector>

#include <windows.h>


namespace pl {
namespace {

std::wstring utf8_to_wide(std::string const& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), out.data(), n);
    return out;
}

std::filesystem::path get_main_module_path() {
    std::wstring buf(MAX_PATH, L'\0');
    for (;;) {
        DWORD n = GetModuleFileNameW(nullptr, buf.data(), (DWORD)buf.size());
        if (n == 0) return {};
        if (n < buf.size() - 1) {
            buf.resize(n);
            return std::filesystem::path(buf);
        }
        buf.resize(buf.size() * 2);
    }
}

bool load_library_w(std::filesystem::path const& path, std::string const& displayName) {
    HMODULE mod = LoadLibraryW(path.c_str());
    if (mod) {
        log::info("Loaded %s", displayName.c_str());
        return true;
    }
    DWORD err = GetLastError();
    log::error("Can't load %s (path: %ls)", displayName.c_str(), path.c_str());
    log::error("Error code: %lu", (unsigned long)err);
    wchar_t* msg = nullptr;
    DWORD n = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
                                 FORMAT_MESSAGE_IGNORE_INSERTS,
                             nullptr, err, 0, (LPWSTR)&msg, 0, nullptr);
    if (n && msg) {
        std::wstring w(msg, n);
        while (!w.empty() && (w.back() == L'\r' || w.back() == L'\n' || w.back() == L' ')) w.pop_back();
        int m = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
        if (m > 0) {
            std::string u((size_t)m, '\0');
            WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), u.data(), m, nullptr, nullptr);
            log::error("%s", u.c_str());
        }
        LocalFree(msg);
    }
    if (err == 126 || err == 127) {
        log::error("Analyzing dependency, please wait...");
        auto diagnostic = dependency_walker::pl_diagnostic_dependency_string(path);
        if (!diagnostic.empty()) {
            log::error("Dependency diagnostic:\n%s", diagnostic.c_str());
        }
    }
    return false;
}

void loadPreloadNativeMods() {
    namespace fs = std::filesystem;

    std::wstring mods_wide = utf8_to_wide(pl_mods_path ? pl_mods_path : "./mods/");
    if (mods_wide.empty()) mods_wide = L"./mods/";
    fs::path modsDir(mods_wide);

    std::error_code ec;
    fs::directory_iterator it(modsDir, ec);
    fs::directory_iterator end;
    if (ec) {
        log::warn("Mods directory not accessible: %ls", modsDir.c_str());
        return;
    }

    for (; it != end; it.increment(ec)) {
        if (ec) break;
        std::error_code ec2;
        if (!it->is_directory(ec2) || ec2) continue;

        fs::path manifestPath = it->path() / L"manifest.json";
        if (!fs::exists(manifestPath, ec2) || ec2) continue;

        std::ifstream in(manifestPath);
        if (!in) continue;
        nlohmann::json manifest;
        try {
            in >> manifest;
        } catch (...) {
            continue;
        }
        if (!manifest.contains("type") || !manifest["type"].is_string()) continue;
        std::string type = manifest["type"].get<std::string>();
        if (type != pl_mod_manager_name) continue;
        std::string modName = manifest.value("name", std::string{});
        if (!manifest.contains("entry") || !manifest["entry"].is_string()) continue;
        std::string modEntry = manifest["entry"].get<std::string>();

        fs::path entryPath = it->path() / utf8_to_wide(modEntry);
        if (!fs::exists(entryPath, ec2) || ec2) {
            log::error("Entry not exists: %ls", entryPath.c_str());
            continue;
        }
        log::info("Preloading: %s <%s>", modName.c_str(), modEntry.c_str());
        load_library_w(entryPath, modName.empty() ? modEntry : modName);
    }
}

void init() {
    loadConfig();
    symbol_provider::init();
    loadPreloadNativeMods();
}

} // namespace
} // namespace pl

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason != DLL_PROCESS_ATTACH) return TRUE;

    DisableThreadLibraryCalls(hModule);

    SetConsoleCP(CP_UTF8);
    SetConsoleOutputCP(CP_UTF8);
    DWORD mode = 0;
    if (GetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), &mode)) {
        SetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE),
                       mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
    }

    auto mainExe = pl::get_main_module_path();
    if (!mainExe.empty()) {
        SetCurrentDirectoryW(mainExe.parent_path().c_str());
    }

    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX |
                 SEM_NOOPENFILEERRORBOX | SEM_NOALIGNMENTFAULTEXCEPT);

    pl::init();
    return TRUE;
}
