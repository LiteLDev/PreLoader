// SPDX-License-Identifier: MIT
#include "io.h"
#include "magic_blob.h"
#include "crypto/record.h"
#include <nlohmann/json.hpp>
#include <iostream>
#include <sstream>
#include <unordered_map>

using namespace blob_tool;
using Json = nlohmann::ordered_json;
constexpr size_t Header = 40, Block = 4064, Payload = 4032, Mac = 32;

static std::string digest(const uint8_t* data, size_t size) {
    uint8_t result[32];
    magic_blob::sha3_256(data, size, result);
    return hex(result, sizeof(result));
}
static Json read_json(const std::string& path) {
    std::ifstream in(path);
    require(bool(in), "cannot open " + path);
    return Json::parse(in);
}
struct Layout {
    uint32_t a_count, value_count, records;
    size_t a_blocks, b_blocks, c_blocks, b_start, c_start, end;
    Layout(uint32_t a, uint32_t v, uint32_t r) : a_count(a), value_count(v), records(r) {
        a_blocks = (uint64_t(a) + 359) / 360;
        b_blocks = (uint64_t(r) + 447) / 448;
        c_blocks = (uint64_t(v) + 503) / 504;
        b_start = Header + a_blocks * Block;
        c_start = b_start + b_blocks * Block;
        end = c_start + c_blocks * Block;
        require(a_blocks && b_blocks && c_blocks, "empty blob region");
    }
    size_t record(size_t i) const { return b_start + (i / 448) * Block + (i % 448) * 9; }
    size_t c_slot(size_t i) const { return c_start + (i / 672) * Block + (i % 672) * 6; }
};

// Return every A slot pointing to each B record. Record identity is array order.
static std::vector<std::vector<size_t>> record_slots(const Bytes& blob, const Layout& l) {
    std::vector<std::vector<size_t>> slots(l.records);
    for (size_t block = 0; block < l.a_blocks; ++block) {
        const auto* a = blob.data() + Header + block * Block;
        uint64_t t = u32(a + 0xf78);
        for (size_t slot = 0; slot < 480; ++slot) {
            bool used = (a[0xf00 + slot / 8] >> (slot % 8)) & 1;
            bool mapped = (a[0xf3c + slot / 8] >> (slot % 8)) & 1;
            if (!mapped) continue;
            require(used && t < l.records && t / 34 < l.a_blocks, "invalid Region A record mapping");
            size_t value_offset = Header + (t / 34) * Block + 0xf7c + (t % 34) * 2;
            ++t;
            size_t record = u16(blob.data() + value_offset);
            require(record < l.records, "Region A record number out of range");
            slots[record].push_back(Header + block * Block + slot * 8);
        }
    }
    return slots;
}

using Names = std::unordered_map<uint64_t, std::string>;
static Names read_names(const std::vector<std::string>& paths, uint64_t salt) {
    Names names;
    auto add = [&](const std::string& name) {
        if (!name.empty()) names.emplace(magic_blob::compute_symbol_key(name.data(), name.size(), salt), name);
    };
    for (const auto& path : paths) {
        auto data = read_file(path);
        std::string content(data.begin(), data.end());
        size_t first = content.find_first_not_of(" \t\r\n");
        if (first == std::string::npos) continue;
        if (content[first] == '[' || content[first] == '{') {
            Json input = Json::parse(content);
            if (input.is_object()) input = input.at("symbols");
            require(input.is_array(), "names JSON must be an array or an object with symbols");
            for (const auto& entry : input) {
                if (entry.is_string()) add(entry.get<std::string>());
                else if (entry.contains("name") && entry.at("name").is_string())
                    add(entry.at("name").get<std::string>());
            }
        } else {
            std::istringstream lines(content);
            std::string line;
            while (std::getline(lines, line)) {
                if (!line.empty() && line.back() == '\r') line.pop_back();
                add(line);
            }
        }
    }
    return names; // Supplied keys, RVAs and types are deliberately ignored.
}

static Json export_blob(Bytes blob, const Bytes& text, const std::vector<std::string>& name_paths) {
    const std::string original_hash = digest(blob.data(), blob.size());
    require(blob_decrypt(blob.data(), blob.size(), text.data(), text.size()), "blob authentication/decryption failed");
    auto* p = blob.data();
    Layout l(u32(p + 28), u32(p + 32), u32(p + 36));
    uint64_t tag = u64(p + 12), salt = u64(p + 20);
    Names names = read_names(name_paths, salt);
    auto slots = record_slots(blob, l);
    Json doc;
    doc["encrypt_parms"] = {
        {"tag", number(tag)}, {"salt", number(salt)},
        {"text_sha3", digest(text.data(), text.size())}, {"text_size", text.size()},
        {"magic_version", hex(p, 12)}, {"file_size", blob.size()},
        {"bitmap_a_n", l.a_count}, {"value_n", l.value_count}, {"record_n", l.records},
        {"blob_sha3", original_hash}, {"container_mac", hex(p + blob.size() - Mac, Mac)}
    };
    doc["symbols"] = Json::array();
    size_t named = 0;
    for (size_t i = 0; i < l.records; ++i) {
        Json symbol = Json::object();
        if (!slots[i].empty()) {
            uint64_t key = u64(p + slots[i][0]);
            for (size_t offset : slots[i])
                require(u64(p + offset) == key, "multiple distinct keys for one record are not supported");
            auto it = names.find(key);
            if (it == names.end()) symbol["key"] = number(key);
            else { symbol["name"] = it->second; ++named; }
        }
        const auto* r = p + l.record(i);
        uint64_t encoded = u64(r);
        symbol["type"] = std::to_string(r[8]);
        symbol["rva"] = number(magic_blob::decode_record_rva(encoded), 4);
        symbol["record"] = number(encoded);
        doc["symbols"].push_back(std::move(symbol));
    }
    size_t c_entries = 0;
    for (size_t i = 0; i < l.c_blocks * 672; ++i) {
        const auto* entry = p + l.c_slot(i);
        uint32_t rva = u32(entry);
        uint16_t index = u16(entry + 4);
        if (index == 0xffff) {
            require(rva == 0, "noncanonical empty C slot");
            continue;
        }
        require(index < l.records, "C record index out of range");
        auto& symbol = doc["symbols"][index];
        require(!symbol.contains("regionC_id") &&
                parse_number(symbol["rva"].get<std::string>()) == rva, "inconsistent C entry");
        symbol["regionC_id"] = i;
        ++c_entries;
    }
    // Preserve A's original placement, including occupied keys with no B record.
    // Frame MACs are recomputed, not embedded as redundant state.
    auto& layout = doc["layout"];
    layout["regionA"] = Json::array();
    for (size_t i = 0; i < l.a_blocks; ++i)
        layout["regionA"].push_back(hex(p + Header + i * Block, Payload));
    size_t tail_size = l.b_blocks * Payload - size_t(l.records) * 9;
    layout["regionB_tail"] = hex(p + l.record(l.records), tail_size);
    // Zero padding is represented by file_size; retain only nonzero runs.
    layout["padding"] = Json::array();
    size_t cursor = l.end;
    while (cursor < blob.size() - Mac) {
        if (!p[cursor]) { ++cursor; continue; }
        size_t start = cursor++;
        while (cursor < blob.size() - Mac && p[cursor]) ++cursor;
        layout["padding"].push_back({{"offset", start - l.end}, {"hex", hex(p + start, cursor - start)}});
    }
    std::cerr << "exported " << l.records << " records (" << named << " named), "
              << c_entries << " Region C slots\n";
    return doc;
}

static Bytes rebuild_blob(const Json& doc, const Bytes& text) {
    const auto& params = doc.at("encrypt_parms");
    require(params.at("text_size").get<size_t>() == text.size() &&
            params.at("text_sha3").get<std::string>() == digest(text.data(), text.size()),
            "game executable .text SHA3-256 mismatch");
    Layout l(params.at("bitmap_a_n").get<uint32_t>(), params.at("value_n").get<uint32_t>(),
             params.at("record_n").get<uint32_t>());
    const auto& symbols = doc.at("symbols");
    require(symbols.is_array() && symbols.size() == l.records, "symbols count differs from record_n");
    size_t file_size = params.at("file_size").get<size_t>();
    require(file_size >= Mac && l.end <= file_size - Mac, "file_size too small for regions");
    Bytes blob(file_size, 0);
    auto* p = blob.data();
    Bytes magic = unhex(params.at("magic_version").get<std::string>());
    require(magic.size() == 12, "invalid magic/version size");
    std::copy(magic.begin(), magic.end(), p);
    put(p + 12, parse_number(params.at("tag").get<std::string>()), 8);
    uint64_t salt = parse_number(params.at("salt").get<std::string>());
    put(p + 20, salt, 8);
    put(p + 28, l.a_count, 4); put(p + 32, l.value_count, 4); put(p + 36, l.records, 4);
    const auto& layout = doc.at("layout");
    const auto& a = layout.at("regionA");
    require(a.is_array() && a.size() == l.a_blocks, "Region A block count mismatch");
    for (size_t i = 0; i < l.a_blocks; ++i) {
        auto payload = unhex(a[i].get<std::string>());
        require(payload.size() == Payload, "Region A payload size mismatch");
        std::copy(payload.begin(), payload.end(), p + Header + i * Block);
    }
    auto slots = record_slots(blob, l);
    for (size_t i = 0; i < l.c_blocks * 672; ++i) put(p + l.c_slot(i) + 4, 0xffff, 2);
    for (size_t i = 0; i < l.records; ++i) {
        const auto& symbol = symbols[i];
        if (!slots[i].empty()) {
            require(symbol.contains("name") != symbol.contains("key"), "symbol needs exactly one of name/key");
            uint64_t key;
            if (symbol.contains("name")) {
                auto name = symbol.at("name").get<std::string>();
                key = magic_blob::compute_symbol_key(name.data(), name.size(), salt);
            } else key = parse_number(symbol.at("key").get<std::string>());
            for (size_t slot : slots[i]) require(u64(p + slot) == key, "name/key differs from Region A");
        }
        uint64_t record = parse_number(symbol.at("record").get<std::string>());
        uint64_t rva = parse_number(symbol.at("rva").get<std::string>());
        uint64_t type = parse_number(symbol.at("type").get<std::string>());
        require(type <= 255 && rva == magic_blob::decode_record_rva(record), "type or record/RVA mismatch");
        put(p + l.record(i), record, 8);
        p[l.record(i) + 8] = uint8_t(type);
        if (symbol.contains("regionC_id")) {
            size_t id = symbol.at("regionC_id").get<size_t>();
            require(id < l.c_blocks * 672 && i < 0xffff, "regionC_id/record number out of range");
            auto* entry = p + l.c_slot(id);
            require(u16(entry + 4) == 0xffff, "duplicate regionC_id");
            put(entry, rva, 4); put(entry + 4, i, 2);
        }
    }
    auto tail = unhex(layout.at("regionB_tail").get<std::string>());
    require(tail.size() == l.b_blocks * Payload - size_t(l.records) * 9, "Region B tail size mismatch");
    std::copy(tail.begin(), tail.end(), p + l.record(l.records));
    size_t previous_end = 0;
    size_t padding_size = blob.size() - Mac - l.end;
    for (const auto& run : layout.at("padding")) {
        size_t offset = run.at("offset").get<size_t>();
        auto bytes = unhex(run.at("hex").get<std::string>());
        require(offset >= previous_end && offset <= padding_size && bytes.size() <= padding_size - offset,
                "padding run out of range or overlapping");
        std::copy(bytes.begin(), bytes.end(), p + l.end + offset);
        previous_end = offset + bytes.size();
    }
    require(blob_encrypt(p, blob.size(), text.data(), text.size()), "original-format encryption failed");
    require(hex(p + blob.size() - Mac, Mac) == params.at("container_mac").get<std::string>(),
            "rebuilt container MAC differs from original");
    require(digest(p, blob.size()) == params.at("blob_sha3").get<std::string>(),
            "rebuilt blob differs from original SHA3-256");
    return blob;
}

int main(int argc, char** argv) {
    if (argc < 5 || (std::string(argv[1]) != "export" && std::string(argv[1]) != "rebuild")) {
        std::cerr << "usage: magicblob export <gameexe> <blob> <json> [--names <list>]...\n"
                     "       magicblob rebuild <gameexe> <json> <blob>\n";
        return 2;
    }
    try {
        std::vector<std::string> names;
        for (int i = 5; i < argc; ++i) {
            require(std::string(argv[1]) == "export" && std::string(argv[i]) == "--names" && i + 1 < argc,
                    "expected --names <list> after export arguments");
            names.emplace_back(argv[++i]);
        }
        auto text = pe_text(read_file(argv[2]));
        if (std::string(argv[1]) == "export") {
            auto doc = export_blob(read_file(argv[3]), text, names);
            const auto output = doc.dump(4) + "\n";
            write_file(argv[4], reinterpret_cast<const uint8_t*>(output.data()), output.size());
        } else {
            auto blob = rebuild_blob(read_json(argv[3]), text);
            write_file(argv[4], blob.data(), blob.size());
            std::cerr << "rebuilt " << blob.size() << " bytes; original SHA3-256 verified\n";
        }
    } catch (const std::exception& e) {
        std::cerr << "magicblob: " << e.what() << '\n';
        return 1;
    }
}
