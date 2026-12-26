// SPDX-License-Identifier: MIT
#include "magic_blob.h"
#include "crypto/chacha20.h"
#include "crypto/record.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

#ifdef _WIN32
#include <windows.h>
#endif

namespace {

constexpr size_t kHeaderSize = 0x28;
constexpr size_t kMetaOffset = 0x14;
constexpr size_t kTrailerSize = 0x20;
constexpr size_t kBlockSize = 0xFE0;

const uint8_t kMagic[12] = {
    0x0b, 0x0e, 0x0b, 0x6f, 0x66, 0x42, 0x44, 0x53,
    0x02, 0x00, 0x00, 0x00,
};

uint32_t rd32(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
uint64_t rd64(const uint8_t* p) {
    return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}
uint64_t ceil_div(uint64_t a, uint64_t b) { return (a + b - 1) / b; }

struct parsed_layout {
    uint64_t a_blocks = 0;
    uint64_t b_blocks = 0;
    uint64_t c_blocks = 0;
    uint64_t b_offset = 0;
    uint64_t c_offset = 0;
    uint64_t vector_size = 0;
};

bool parse_metadata(const uint8_t* meta20, parsed_layout& L) {
    uint32_t bitmap_a_n = rd32(meta20 + 8);
    uint32_t value_n = rd32(meta20 + 12);
    uint32_t record_n = rd32(meta20 + 16);
    L.a_blocks = ceil_div(bitmap_a_n, 360);
    L.b_blocks = ceil_div(record_n, 448);
    L.c_blocks = ceil_div(value_n, 504);
    L.b_offset = L.a_blocks * kBlockSize;
    L.c_offset = (L.a_blocks + L.b_blocks) * kBlockSize;
    L.vector_size = (L.a_blocks + L.b_blocks + L.c_blocks) * kBlockSize;
    return L.a_blocks != 0 && L.b_blocks != 0 && L.c_blocks != 0;
}

// Record fixup: runs after blob_decrypt() and before the runtime object is
// created.  Region B stores 448 x 9-byte records per block payload
// ({uint64_t encoded_value; uint8_t type}).  Replace each encoded value with
// its final 32-bit RVA, keeping the type byte intact.
bool fixup_records_in_place(uint8_t* p, size_t size) {
    if (!p || size < kHeaderSize + kTrailerSize) return false;
    if (std::memcmp(p, kMagic, sizeof(kMagic)) != 0) return false;

    parsed_layout L;
    if (!parse_metadata(p + kMetaOffset, L)) return false;
    if (L.vector_size > size - kHeaderSize - kTrailerSize) return false;

    const uint32_t record_n = rd32(p + kMetaOffset + 16);
    constexpr uint64_t kRecordSize = 9;
    constexpr uint64_t kRecordsPerBlock = magic_blob::kRegionBlockPayload / kRecordSize;
    static_assert(kRecordsPerBlock == 448, "Region B record packing");

    for (uint64_t b = 0; b < L.b_blocks; ++b) {
        uint64_t first = b * kRecordsPerBlock;
        if (first >= record_n) break;
        uint64_t count = (uint64_t)record_n - first;
        if (count > kRecordsPerBlock) count = kRecordsPerBlock;
        uint8_t* payload = p + kHeaderSize + L.b_offset + b * kBlockSize;
        for (uint64_t i = 0; i < count; ++i) {
            uint8_t* rec = payload + i * kRecordSize;
            uint64_t encoded = rd64(rec);
            uint64_t rva = magic_blob::decode_record_rva(encoded);
            for (int k = 0; k < 8; ++k) rec[k] = (uint8_t)(rva >> (8 * k));
        }
    }
    return true;
}

#ifdef _WIN32
bool load_main_module_text(void*& out_ptr, size_t& out_size) {
    HMODULE mod = GetModuleHandleW(nullptr);
    const uint8_t* base = reinterpret_cast<const uint8_t*>(mod);
    if (!base) return false;
    uint32_t peoff;
    std::memcpy(&peoff, base + 0x3c, 4);
    uint16_t nsec;
    std::memcpy(&nsec, base + peoff + 6, 2);
    uint16_t optsize;
    std::memcpy(&optsize, base + peoff + 20, 2);
    const uint8_t* sh = base + peoff + 24 + optsize;
    for (uint16_t i = 0; i < nsec; ++i, sh += 40) {
        if (std::memcmp(sh, ".text\0\0\0", 8) != 0) continue;
        uint32_t vs, va;
        std::memcpy(&vs, sh + 8, 4);
        std::memcpy(&va, sh + 12, 4);
        out_ptr = const_cast<uint8_t*>(base + va);
        out_size = vs;
        return true;
    }
    return false;
}
#endif

} // namespace

void blob_free(void* buffer) { std::free(buffer); }

bool blob_gettext(void*& buffer, size_t& size) {
    buffer = nullptr;
    size = 0;
#ifdef _WIN32
    return load_main_module_text(buffer, size);
#else
    return false;
#endif
}

bool blob_file(void*& buffer, size_t& size, const char* filename) {
    buffer = nullptr;
    size = 0;
    if (!filename) return false;

    FILE* f = std::fopen(filename, "rb");
    if (!f) return false;
    if (std::fseek(f, 0, SEEK_END) != 0) { std::fclose(f); return false; }
    long end = std::ftell(f);
    if (end < 0) { std::fclose(f); return false; }
    if (std::fseek(f, 0, SEEK_SET) != 0) { std::fclose(f); return false; }

    size_t n = (size_t)end;
    void* mem = std::malloc(n ? n : 1);
    if (!mem) { std::fclose(f); return false; }
    if (n && std::fread(mem, 1, n, f) != n) {
        std::free(mem);
        std::fclose(f);
        return false;
    }
    std::fclose(f);
    buffer = mem;
    size = n;
    return true;
}

bool blob_decrypt(void* buffer, size_t size, const void* text, size_t text_size) {
    if (!buffer || size < kHeaderSize + kTrailerSize) return false;
    if (!text && text_size != 0) return false;
    uint8_t* p = static_cast<uint8_t*>(buffer);
    if (std::memcmp(p, kMagic, sizeof(kMagic)) != 0) return false;

    uint64_t tag = rd64(p + 0x0c);
    if (!magic_blob::verify_container_mac(p, size, tag)) return false;

    // Outer ChaCha20 stream over metadata + vector + padding (not the MAC).
    size_t enc_len = size - kTrailerSize - kMetaOffset;
    magic_blob::chacha20_custom_xor(tag, 0, p + kMetaOffset, p + kMetaOffset, enc_len);

    // Parse decrypted metadata and derive Region layout.
    parsed_layout L;
    if (!parse_metadata(p + kMetaOffset, L)) return false;
    if (L.vector_size > size - kHeaderSize - kTrailerSize) return false;

    // Host binding + stream KDF.
    uint8_t b32[32];
    magic_blob::compute_host_binding(static_cast<const uint8_t*>(text), text_size, b32);
    magic_blob::runtime_stream_object streams[3];
    magic_blob::derive_stream_objects(tag, b32, streams);

    const uint8_t host_nonce_sid[3] = {0, 2, 3};
    const uint64_t region_base[3] = {0, L.b_offset, L.c_offset};
    const uint64_t region_blocks[3] = {L.a_blocks, L.b_blocks, L.c_blocks};

    // Verify and decrypt every Region A/B/C block in place.
    for (int r = 0; r < 3; ++r) {
        uint8_t sid = host_nonce_sid[r];
        const uint64_t base = region_base[r];
        const uint64_t nb = region_blocks[r];
        for (uint64_t b = 0; b < nb; ++b) {
            uint8_t* blk = p + kHeaderSize + base + b * kBlockSize;
            if (!magic_blob::verify_region_block_mac(
                    blk, streams[r].hmac_key_copy, tag, sid, b))
                return false;
            uint8_t key72[72];
            std::memcpy(key72, streams[r].cipher_key_copy, 64);
            std::memcpy(key72 + 64, &streams[r].parity, 8);
            uint64_t nonce = ((uint64_t)sid << 56) ^ b;
            magic_blob::block_transform_xor(blk, magic_blob::kRegionBlockPayload,
                                            key72, tag, nonce, 0);
        }
    }
    return true;
}

bool blob_encrypt(void* buffer, size_t size, const void* text, size_t text_size) {
    if (!buffer || size < kHeaderSize + kTrailerSize || (!text && text_size)) return false;
    auto* p = static_cast<uint8_t*>(buffer);
    if (std::memcmp(p, kMagic, sizeof(kMagic)) != 0) return false;
    parsed_layout layout;
    if (!parse_metadata(p + kMetaOffset, layout) ||
        layout.vector_size > size - kHeaderSize - kTrailerSize) return false;
    const uint64_t tag = rd64(p + 0x0c);
    uint8_t binding[32];
    magic_blob::compute_host_binding(static_cast<const uint8_t*>(text), text_size, binding);
    magic_blob::runtime_stream_object streams[3];
    magic_blob::derive_stream_objects(tag, binding, streams);
    const uint8_t sid[3] = {0, 2, 3};
    const uint64_t bases[3] = {0, layout.b_offset, layout.c_offset};
    const uint64_t counts[3] = {layout.a_blocks, layout.b_blocks, layout.c_blocks};
    for (unsigned r = 0; r < 3; ++r) {
        uint8_t key[72];
        std::memcpy(key, streams[r].cipher_key, 64);
        std::memcpy(key + 64, &streams[r].parity, 8);
        for (uint64_t i = 0; i < counts[r]; ++i) {
            auto* block = p + kHeaderSize + bases[r] + i * kBlockSize;
            magic_blob::block_transform_xor(block, magic_blob::kRegionBlockPayload,
                key, tag, (uint64_t(sid[r]) << 56) ^ i, 0);
            magic_blob::compute_region_block_mac(block, streams[r].hmac_key,
                tag, sid[r], i, block + magic_blob::kRegionBlockPayload);
        }
    }
    magic_blob::chacha20_custom_xor(tag, 0, p + kMetaOffset, p + kMetaOffset,
                                  size - kMetaOffset - kTrailerSize);
    magic_blob::compute_container_mac(p, size, tag, p + size - kTrailerSize);
    return true;
}

bool blob_load_symbol_index(void* buffer, size_t size, bedrock_runtime_data*& data) {
    data = nullptr;
    if (!buffer || size < kHeaderSize + kTrailerSize) return false;
    uint8_t* p = static_cast<uint8_t*>(buffer);
    if (std::memcmp(p, kMagic, sizeof(kMagic)) != 0) return false;

    const uint64_t tag = rd64(p + 0x0c);
    if (!magic_blob::verify_container_mac(p, size, tag)) return false;

    // Outer ChaCha20 stream over metadata + vector + padding (not the MAC).
    const size_t enc_len = size - kTrailerSize - kMetaOffset;
    magic_blob::chacha20_custom_xor(tag, 0, p + kMetaOffset, p + kMetaOffset, enc_len);

    parsed_layout L;
    if (!parse_metadata(p + kMetaOffset, L)) return false;
    if (L.vector_size > size - kHeaderSize - kTrailerSize) return false;

    // Region A (symbol name index) is encrypted with a stream derived from
    // the file tag only, so no host .text binding is required.
    magic_blob::runtime_stream_object streamA;
    magic_blob::derive_symbol_index_stream(tag, streamA);
    uint8_t key72[72];
    std::memcpy(key72, streamA.cipher_key_copy, 64);
    std::memcpy(key72 + 64, &streamA.parity, 8);
    for (uint64_t b = 0; b < L.a_blocks; ++b) {
        uint8_t* blk = p + kHeaderSize + b * kBlockSize;
        if (!magic_blob::verify_region_block_mac(blk, streamA.hmac_key_copy, tag, 0, b)) {
            return false;
        }
        magic_blob::block_transform_xor(blk, magic_blob::kRegionBlockPayload,
                                        key72, tag, b, 0);
    }

    auto* obj = new bedrock_runtime_data();
    if (!obj->init(buffer, size)) {
        delete obj;
        return false;
    }
    data = obj;
    return true;
}

bool bedrock_runtime_data::init(void* buffer, size_t size) {
    last_error_ = "";
    if (!buffer || size < kHeaderSize + kTrailerSize) {
        last_error_ = "buffer too small for bedrock_runtime_data";
        return false;
    }
    const uint8_t* p = static_cast<const uint8_t*>(buffer);
    if (std::memcmp(p, kMagic, sizeof(kMagic)) != 0) {
        last_error_ = "bad magic/version (was blob_decrypt called?)";
        return false;
    }

    file_base = p;
    file_size = size;
    tag = rd64(p + 0x0c);

    const uint8_t* m = p + kMetaOffset;
    meta.salt = rd64(m + 0);
    meta.bitmap_a_n = rd32(m + 8);
    meta.value_n = rd32(m + 12);
    meta.record_n = rd32(m + 16);

    parsed_layout L;
    if (!parse_metadata(m, L)) {
        last_error_ = "invalid runtime metadata";
        return false;
    }
    regions.a_blocks = L.a_blocks;
    regions.b_blocks = L.b_blocks;
    regions.c_blocks = L.c_blocks;
    regions.a_offset = 0;
    regions.b_offset = L.b_offset;
    regions.c_offset = L.c_offset;
    regions.vector_size = L.vector_size;

    payload_size = size - kHeaderSize - kTrailerSize;
    if (regions.vector_size > payload_size) {
        last_error_ = "derived vector_size exceeds file payload";
        return false;
    }

    vector = p + kHeaderSize;
    vector_size = (size_t)regions.vector_size;
    trailer = p + size - kTrailerSize;

    // seed0 depends only on the file tag; needed for symbol index probing.
    uint8_t seed0[64];
    magic_blob::derive_symbol_seed0(tag, seed0);
    std::memcpy(&symbol_seed0_q0, seed0, 8);

    // Host main-module base for direct VA resolution.  Callers on other
    // platforms / test harnesses may assign image_base explicitly.
    image_base = 0;
#ifdef _WIN32
    image_base = reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
#endif
    return true;
}

bool blob_load(bedrock_runtime_data*& data, void* buffer, size_t size) {
    data = nullptr;
    // Decryption is complete; perform record fixup (encoded value -> RVA)
    // before generating the runtime data object.
    if (!fixup_records_in_place(static_cast<uint8_t*>(buffer), size))
        return false;
    auto* obj = new bedrock_runtime_data();
    if (!obj->init(buffer, size)) {
        delete obj;
        return false;
    }
    data = obj;
    return true;
}

bool bedrock_runtime_data::read_region_block(
    uint8_t sid, uint64_t base_offset, uint64_t block_index,
    uint8_t out_payload[magic_blob::kRegionBlockPayload]) const {
    if (sid != 0 && sid != 2 && sid != 3) {
        last_error_ = "unknown region stream id";
        return false;
    }
    uint64_t off = base_offset + block_index * kBlockSize;
    if (base_offset > vector_size ||
        block_index > (vector_size - base_offset) / kBlockSize ||
        off + magic_blob::kRegionBlockPayload > vector_size) {
        last_error_ = "region block out of range";
        return false;
    }
    std::memcpy(out_payload, vector + off, magic_blob::kRegionBlockPayload);
    return true;
}

namespace {
uint64_t splitmix64_mix(uint64_t x) {
    uint64_t z = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}
inline uint32_t get_u32le(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
inline uint16_t get_u16le(const uint8_t* p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}
inline bool bit_get(const uint8_t* bits, uint32_t bit) {
    return ((bits[bit >> 3] >> (bit & 7)) & 1) != 0;
}
} // namespace

bool bedrock_runtime_data::symbol_lookup(std::string_view name,
                                         symbol_record* out) const {
    if (!vector || regions.a_blocks == 0) {
        last_error_ = "runtime data not loaded";
        return false;
    }
    if (name.size() > (1u << 20)) {
        last_error_ = "symbol name too long";
        return false;
    }

    uint64_t key = magic_blob::compute_symbol_key(name.data(), name.size(), meta.salt);

    uint64_t total_slots = 480ull * regions.a_blocks;
    uint64_t initial = splitmix64_mix(key ^ tag ^ symbol_seed0_q0) % total_slots;

    uint8_t blk[magic_blob::kRegionBlockPayload];
    uint64_t cur_block = UINT64_MAX;
    uint64_t cur_v88 = 0;
    uint8_t bitmap_a[60] = {};
    uint8_t bitmap_b[60] = {};

    uint64_t matched_slot = 0;
    bool found = false;
    for (uint64_t step = 0; step < total_slots; ++step) {
        uint64_t gslot = initial + step;
        if (gslot >= total_slots) gslot -= total_slots;
        uint64_t block = gslot / 480;
        uint32_t slot_in_block = (uint32_t)(gslot % 480);

        if (block != cur_block) {
            if (!read_region_block(0, regions.a_offset, block, blk)) {
                last_error_ = "failed to read Region A block";
                return false;
            }
            std::memcpy(bitmap_a, blk + 0xF00, 60);
            std::memcpy(bitmap_b, blk + 0xF3C, 60);
            cur_v88 = get_u32le(blk + 0xF78);
            cur_block = block;
        }

        if (!bit_get(bitmap_a, slot_in_block)) {
            last_error_ = "symbol not found";
            return false;
        }
        uint64_t slot_key;
        std::memcpy(&slot_key, blk + 8ull * slot_in_block, 8);
        if (slot_key == key) {
            matched_slot = slot_in_block;
            found = true;
            break;
        }
    }
    if (!found) {
        last_error_ = "symbol not found";
        return false;
    }

    if (!bit_get(bitmap_b, (uint32_t)matched_slot)) {
        last_error_ = "symbol slot has no valid record";
        return false;
    }

    uint32_t rank = 0;
    for (uint32_t s = 0; s < (uint32_t)matched_slot; ++s)
        rank += bit_get(bitmap_b, s) ? 1u : 0u;
    uint64_t t = cur_v88 + rank;
    if (t >= meta.record_n) {
        last_error_ = "value index out of range";
        return false;
    }

    constexpr uint32_t kValuesPerBlock = 34;
    uint64_t vblock = t / kValuesPerBlock;
    uint32_t voff_in_block = (uint32_t)(t % kValuesPerBlock);
    if (!read_region_block(0, regions.a_offset, vblock, blk)) {
        last_error_ = "failed to read Region A value block";
        return false;
    }
    uint16_t record_idx = get_u16le(blk + 0xF7C + 2u * voff_in_block);
    if (record_idx >= meta.record_n) {
        last_error_ = "record index out of range";
        return false;
    }

    uint64_t bblock = record_idx / 448;
    uint32_t brec_in_block = record_idx % 448;
    if (!read_region_block(2, regions.b_offset, bblock, blk)) {
        last_error_ = "failed to read Region B block";
        return false;
    }
    const uint8_t* rec = blk + 9ull * brec_in_block;
    symbol_record result;
    result.value = 0;
    for (int i = 0; i < 8; ++i) result.value |= ((uint64_t)rec[i]) << (8 * i);
    result.type = rec[8];
    result.record_index = record_idx;
    if (out) *out = result;
    return true;
}

bool bedrock_runtime_data::symbol_exists(std::string_view name) const {
    if (!vector || regions.a_blocks == 0) {
        last_error_ = "runtime data not loaded";
        return false;
    }
    if (name.size() > (1u << 20)) {
        last_error_ = "symbol name too long";
        return false;
    }

    const uint64_t key = magic_blob::compute_symbol_key(name.data(), name.size(), meta.salt);
    const uint64_t total_slots = 480ull * regions.a_blocks;
    const uint64_t initial = splitmix64_mix(key ^ tag ^ symbol_seed0_q0) % total_slots;

    uint8_t blk[magic_blob::kRegionBlockPayload];
    uint64_t cur_block = UINT64_MAX;
    uint8_t bitmap_a[60] = {};
    uint8_t bitmap_b[60] = {};
    for (uint64_t step = 0; step < total_slots; ++step) {
        uint64_t gslot = initial + step;
        if (gslot >= total_slots) gslot -= total_slots;
        const uint64_t block = gslot / 480;
        const uint32_t slot_in_block = (uint32_t)(gslot % 480);

        if (block != cur_block) {
            if (!read_region_block(0, regions.a_offset, block, blk)) {
                last_error_ = "failed to read Region A block";
                return false;
            }
            std::memcpy(bitmap_a, blk + 0xF00, 60);
            std::memcpy(bitmap_b, blk + 0xF3C, 60);
            cur_block = block;
        }

        if (!bit_get(bitmap_a, slot_in_block)) {
            last_error_ = "symbol not found";
            return false;
        }
        uint64_t slot_key;
        std::memcpy(&slot_key, blk + 8ull * slot_in_block, 8);
        if (slot_key == key) {
            if (!bit_get(bitmap_b, slot_in_block)) {
                last_error_ = "symbol slot has no valid record";
                return false;
            }
            return true;
        }
    }
    last_error_ = "symbol not found";
    return false;
}

bool bedrock_runtime_data::symbol_lookup_va(std::string_view name,
                                            uintptr_t* va_out) const {
    if (!va_out) {
        last_error_ = "null VA output";
        return false;
    }
    symbol_record rec;
    if (!symbol_lookup(name, &rec)) return false;
    if (image_base == 0) {
        last_error_ = "host image base not set";
        return false;
    }
    *va_out = image_base + static_cast<uintptr_t>(rec.value);
    return true;
}

uintptr_t bedrock_runtime_data::resolve_symbol(std::string_view name) const noexcept {
    if (image_base == 0) return 0;
    symbol_record rec;
    if (!symbol_lookup(name, &rec)) return 0;
    return image_base + static_cast<uintptr_t>(rec.value);
}
