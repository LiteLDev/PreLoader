#include "blob_tool.h"
#include "magic_blob/magic_blob.h"
#include <iostream>

int main(int argc, char** argv) {
    if (argc != 5 || (std::string(argv[1]) != "encrypt" && std::string(argv[1]) != "decrypt")) {
        std::cerr << "usage: magicblob-crypto <encrypt|decrypt> <gameexe> <src> <dst>\n";
        return 2;
    }
    auto exe = read_file(argv[2]);
    auto blob = read_file(argv[3]);
    const uint8_t* text = nullptr;
    size_t text_size = 0;
    if (!pe_text(exe, text, text_size) || blob.empty()) {
        std::cerr << "cannot read game executable .text or source blob\n";
        return 1;
    }
    bool ok = std::string(argv[1]) == "encrypt"
        ? blob_encrypt(blob.data(), blob.size(), text, text_size)
        : blob_decrypt(blob.data(), blob.size(), text, text_size);
    if (!ok || !write_file(argv[4], blob)) {
        std::cerr << "blob conversion failed\n";
        return 1;
    }
    return 0;
}
