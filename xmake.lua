add_rules("mode.debug", "mode.release")

option("tools_only")
    set_default(false)
    set_showmenu(true)
    set_description("Build standalone tools without PreLoader's Windows dependencies")
option_end()

if not has_config("vs_runtime") then
    set_runtimes("MD")
end

add_requires("nlohmann_json v3.11.3")

if not has_config("tools_only") then
    add_repositories("liteldev-repo https://github.com/LiteLDev/xmake-repo.git")
    add_requires("fmt 10.2.1")
    add_requires("parallel-hashmap 1.35")
    add_requires("pe_bliss v1.0.0")

    add_requires("detours v4.0.1-xmake.1")
    add_requires("demangler v17.0.7")
    add_requires("asmjit")

    target("PreLoader")
        set_kind("shared")
        set_languages("c++20")
        set_symbols("debug")
        set_exceptions("none")
        add_headerfiles("src/(**.h)")
        add_includedirs("./src", "./src/magic_blob")
        add_defines("PRELOADER_EXPORT", "UNICODE")
        add_cxflags("/utf-8", "/EHa")
        add_shflags("/DEF:$(projectdir)/PreLoader.def", {force = true})
        add_files("src/**.cpp")
        add_packages("nlohmann_json", "parallel-hashmap", "demangler", "detours", "asmjit", "fmt", "pe_bliss")
        if is_mode("debug") then
            add_defines("PL_DEBUG")
        end
end

target("prelink")
    set_kind("binary")
    set_languages("c++17")
    add_includedirs("./src", "./src/magic_blob", "./tools")
    add_files("tools/prelink/prelink.cpp", "src/magic_blob/magic_blob.cpp", "src/magic_blob/crypto/*.cpp")

target("magicblob")
    set_kind("binary")
    set_languages("c++20")
    add_includedirs("./src/magic_blob", "./tools/magicblob")
    add_files("tools/magicblob/main.cpp", "src/magic_blob/magic_blob.cpp", "src/magic_blob/crypto/*.cpp")
    add_packages("nlohmann_json")
