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

// Original layout calculation with all three counts set to the complete key
// count. The file retains this capacity after B/C records have been filtered.
static size_t full_file_size(uint32_t count) {
    const uint64_t n = count;
    auto ceil_div = [](uint64_t value, uint64_t divisor) { return (value + divisor - 1) / divisor; };
    unsigned width = 1;
    while (width < 4 && (n >> (8 * width))) ++width;
    uint64_t a = ceil_div(n, 360);
    uint64_t inline_values = std::min(n, a * (68 / width));
    uint64_t overflow = ceil_div(n - inline_values, Payload / width);
    uint64_t b = ceil_div(n, 448);
    uint64_t c = ceil_div(ceil_div(4 * n, 3), Payload / (4 + width));
    return Header + Block * (a + overflow + b + c) + Mac;
}

// Recreate keys, both bitmaps, prefix counts and the packed B-record mapping.
static void write_region_a(Bytes& blob, const Layout& l, const Json& symbols, uint64_t salt) {
    std::vector<size_t> records(l.a_blocks * 480, l.records);
    for (size_t i = 0; i < symbols.size(); ++i) {
        const auto& symbol = symbols[i];
        if (!symbol.contains("regionA_id")) {
            require(i < l.records && !symbol.contains("name") && !symbol.contains("key"),
                    "indexed symbol needs regionA_id");
            continue;
        }
        require(symbol.contains("name") != symbol.contains("key"), "symbol needs exactly one of name/key");
        if (i >= l.records)
            require(!symbol.contains("record") && !symbol.contains("type") &&
                    !symbol.contains("rva") && !symbol.contains("regionC_id"),
                    "A-only symbol must not contain B/C record fields");
        size_t id = symbol.at("regionA_id").get<size_t>();
        require(id < records.size(), "regionA_id out of range");
        auto* a = blob.data() + Header + (id / 480) * Block;
        size_t slot = id % 480;
        uint8_t mask = uint8_t(1u << (slot % 8));
        require(!(a[0xf00 + slot / 8] & mask), "duplicate regionA_id");
        uint64_t key;
        if (symbol.contains("name")) {
            const auto& name = symbol.at("name").get_ref<const std::string&>();
            key = magic_blob::compute_symbol_key(name.data(), name.size(), salt);
        } else key = parse_number(symbol.at("key").get<std::string>());
        put(a + slot * 8, key, 8);
        a[0xf00 + slot / 8] |= mask;
        if (i < l.records) {
            require(i < 0x10000, "Region A record number out of range");
            a[0xf3c + slot / 8] |= mask;
            records[id] = i;
        }
    }
    size_t t = 0;
    for (size_t block = 0; block < l.a_blocks; ++block) {
        auto* a = blob.data() + Header + block * Block;
        put(a + 0xf78, t, 4);
        for (size_t slot = 0; slot < 480; ++slot) {
            size_t record = records[block * 480 + slot];
            if (record == l.records) continue;
            require(t / 34 < l.a_blocks, "Region A mapping table too small");
            put(blob.data() + Header + (t / 34) * Block + 0xf7c + (t % 34) * 2, record, 2);
            ++t;
        }
    }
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
    require(blob_decrypt(blob.data(), blob.size(), text.data(), text.size()), "blob authentication/decryption failed");
    auto* p = blob.data();
    Layout l(u32(p + 28), u32(p + 32), u32(p + 36));
    require(blob.size() == full_file_size(l.a_count), "blob size differs from full-key layout capacity");
    require(std::all_of(p + l.end, p + blob.size() - Mac, [](uint8_t byte) { return byte == 0; }),
            "nonzero bytes in unused layout capacity");
    uint64_t tag = u64(p + 12), salt = u64(p + 20);
    Names names = read_names(name_paths, salt);
    Json doc;
    doc["encrypt_parms"] = {
        {"tag", number(tag)}, {"salt", number(salt)},
        {"text_sha3", digest(text.data(), text.size())}, {"magic_version", hex(p, 12)},
        {"bitmap_a_n", l.a_count}, {"value_n", l.value_count}, {"record_n", l.records}
    };
    doc["symbols"] = Json::array();
    size_t named = 0;
    for (size_t i = 0; i < l.records; ++i) {
        Json symbol = Json::object();
        const auto* r = p + l.record(i);
        uint64_t encoded = u64(r);
        symbol["type"] = std::to_string(r[8]);
        symbol["rva"] = number(magic_blob::decode_record_rva(encoded), 4);
        symbol["record"] = number(encoded);
        doc["symbols"].push_back(std::move(symbol));
    }
    // Keep B records first so their array indices remain their record numbers.
    // Append occupied A slots without B records in global slot order.
    auto& symbols = doc["symbols"];
    for (size_t block = 0; block < l.a_blocks; ++block) {
        const auto* a = p + Header + block * Block;
        size_t t = u32(a + 0xf78);
        for (size_t slot = 0; slot < 480; ++slot) {
            bool used = (a[0xf00 + slot / 8] >> (slot % 8)) & 1;
            bool mapped = (a[0xf3c + slot / 8] >> (slot % 8)) & 1;
            require(used || !mapped, "unoccupied Region A slot has a record mapping");
            if (!used) continue;
            size_t index;
            if (mapped) {
                require(t < l.records && t / 34 < l.a_blocks, "invalid Region A record mapping");
                index = u16(p + Header + (t / 34) * Block + 0xf7c + (t % 34) * 2);
                ++t;
                require(index < l.records, "Region A record number out of range");
                require(!symbols[index].contains("regionA_id"), "multiple A slots for one B record");
            } else {
                index = symbols.size();
                symbols.push_back(Json::object());
            }
            auto& symbol = symbols[index];
            uint64_t key = u64(a + slot * 8);
            auto it = names.find(key);
            if (it == names.end()) symbol["key"] = number(key);
            else { symbol["name"] = it->second; ++named; }
            symbol["regionA_id"] = block * 480 + slot;
        }
    }
    // Refuse an export that would silently discard noncanonical A bytes.
    Bytes regenerated(l.b_start, 0);
    write_region_a(regenerated, l, symbols, salt);
    for (size_t i = 0; i < l.a_blocks; ++i)
        require(std::memcmp(p + Header + i * Block, regenerated.data() + Header + i * Block, Payload) == 0,
                "Region A contains data not representable by symbols/regionA_id");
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
    auto& layout = doc["layout"];
    size_t tail_size = l.b_blocks * Payload - size_t(l.records) * 9;
    layout["regionB_tail"] = hex(p + l.record(l.records), tail_size);
    std::cerr << "exported " << doc.at("symbols").size() << " symbols (" << named << " named), "
              << l.records << " B records, "
              << c_entries << " Region C slots\n";
    return doc;
}

static Bytes rebuild_blob(const Json& doc, const Bytes& text) {
    const auto& params = doc.at("encrypt_parms");
    require(params.at("text_sha3").get<std::string>() == digest(text.data(), text.size()),
            "game executable .text SHA3-256 mismatch");
    Layout l(params.at("bitmap_a_n").get<uint32_t>(), params.at("value_n").get<uint32_t>(),
             params.at("record_n").get<uint32_t>());
    const auto& symbols = doc.at("symbols");
    require(symbols.is_array() && symbols.size() >= l.records, "symbols count is less than record_n");
    size_t file_size = full_file_size(l.a_count);
    require(l.end <= file_size - Mac, "regions exceed full-key layout capacity");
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
    write_region_a(blob, l, symbols, salt);
    for (size_t i = 0; i < l.c_blocks * 672; ++i) put(p + l.c_slot(i) + 4, 0xffff, 2);
    for (size_t i = 0; i < l.records; ++i) {
        const auto& symbol = symbols[i];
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
    require(blob_encrypt(p, blob.size(), text.data(), text.size()), "original-format encryption failed");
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
            std::cerr << "rebuilt " << blob.size() << " bytes\n";
        }
    } catch (const std::exception& e) {
        std::cerr << "magicblob: " << e.what() << '\n';
        return 1;
    }
}
