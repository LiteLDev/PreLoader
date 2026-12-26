// SPDX-License-Identifier: MIT
/*
 * magic_blob.h - PreLoader 1.16.8 bedrock_runtime_data library interface
 *
 * This header is intentionally written as living documentation of the file
 * format and the decrypt pipeline reconstructed so far.
 *
 * Pipeline:
 *
 *   void *raw = nullptr; size_t raw_size = 0;
 *   blob_file(raw, &raw_size, "bedrock_runtime_data");
 *   blob_decrypt(raw, raw_size, host_text, host_text_size);
 *   bedrock_runtime_data *rt = nullptr;
 *   blob_load(rt, raw, raw_size);      // performs record fixup + object init
 *   // rt->resolve_symbol(name) -> host VA
 *   // rt->symbol_lookup(name, &rec), rt->vector_data(), ...
 *   delete rt;
 *   blob_free(raw);
 *
 * ---------------------------------------------------------------------------
 * bedrock_runtime_data physical layout (little endian)
 * ---------------------------------------------------------------------------
 *
 *   [0x00, 0x0c)  magic + version: 0b 0e 0b 6f 66 42 44 53 02 00 00 00
 *   [0x0c, 0x14)  uint64_t tag (ChaCha64 tag/nonce)
 *   [0x14, 0x28)  20-byte encrypted metadata
 *   [0x28, 0x28 + vector_size) encrypted Region A/B/C block vector
 *   [0x28 + vector_size, size - 0x20) encrypted zero padding
 *   [size - 0x20, size) 32-byte encrypted trailer
 *
 * blob_decrypt() XORs the continuous custom ChaCha20 stream over
 * [0x14, size).  The metadata occupies stream bytes [0,20); the payload
 * therefore starts at stream offset 20 (file offset 0x28).
 *
 * ---------------------------------------------------------------------------
 * Decrypted metadata (20 bytes)
 * ---------------------------------------------------------------------------
 *
 *   uint64_t salt;
 *   uint32_t bitmap_a_n;   // popcount of bitmapA over all Region A blocks
 *   uint32_t value_n;      // used entries in the value/encoding stream
 *   uint32_t record_n;     // total records in Region B
 *
 * Region layout is derived from bitmap_a_n/value_n/record_n:
 *
 *   A_blocks = ceil(bitmap_a_n / 360)   // 480 bits/block, 75% load target
 *   B_blocks = ceil(record_n   / 448)   // 448 x 9-byte records per block
 *   C_blocks = ceil(value_n    / 504)   // 672 x 6-byte entries/block, 75% target
 *
 *   Region A offset = 0
 *   Region B offset = A_blocks * 0xFE0
 *   Region C offset = (A_blocks + B_blocks) * 0xFE0
 *   vector_size     = (A_blocks + B_blocks + C_blocks) * 0xFE0
 *
 * Each vector block is 0xFE0 = 4064 bytes:
 *   0xFC0 (4032) encrypted payload bytes + 32-byte HMAC-SHA3-256 trailer.
 * Per-block decryption uses the reconstructed Threefish-style transform with
 * keys bound to the host main module .text; each block's HMAC-SHA3-256 frame
 * MAC is verified before decryption.
 *
 * Record fixup:
 *   blob_load() decodes every Region B record value to its final RVA before
 *   constructing the bedrock_runtime_data object.  The buffer is mutated in
 *   place: record value (9 bytes: u64 value + u8 type) becomes an RVA.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>

#include "crypto/block_cipher.h"

// Opaque/forward declaration: the concrete runtime object is defined below.
struct bedrock_runtime_data;

// ---------------------------------------------------------------------------
// Alloc/free helpers
// ---------------------------------------------------------------------------

/**
 * Load filename into a heap buffer allocated with std::malloc().
 *
 * On success returns true, sets `buffer` to the allocated bytes (may be null
 * only for an empty file) and `size` to the file size.  Release with
 * blob_free().  On failure returns false; `buffer` is null and `size` is 0.
 */
bool blob_file(void*& buffer, size_t& size, const char* filename);

/** Free a buffer returned by blob_file(). Safe with nullptr. */
void blob_free(void* buffer);

/**
 * Return the current process main module PE .text virtual address and
 * VirtualSize (Windows).  This is the host binding input used by PreLoader.
 *
 * Other-module PE loading belongs in caller/test code; pass its .text bytes
 * directly to blob_decrypt().
 */
bool blob_gettext(void*& buffer, size_t& size);

// ---------------------------------------------------------------------------
// Outer ChaCha20 decryption
// ---------------------------------------------------------------------------

/**
 * Fully decrypt a raw bedrock_runtime_data image in place.
 *
 * Steps performed here (no on-demand block decryption later):
 *   1. Verify raw container MAC at file[size-32..size).
 *   2. XOR custom ChaCha20 stream over file[0x14 .. size-0x20).
 *   3. Derive host binding B32 = SHA3-256(P32 || text[0..text_size)).
 *   4. Derive the 3 stream seeds/objects and verify+decrypt every Region A/B/C
 *      block payload in place (0xFC0 payload bytes per 0xFE0 block stride).
 *
 * `text`/`text_size` are the host main module .text bytes (see blob_gettext).
 * Returns false on bad magic/size, container MAC failure, or any block MAC
 * failure.
 */
bool blob_decrypt(void* buffer, size_t size, const void* text, size_t text_size);

/**
 * Encrypt an original-layout image with encoded (not fixed-up) record values.
 * Recomputes frame/container MACs and retains the original magic/version.
 */
bool blob_encrypt(void* buffer, size_t size, const void* text, size_t text_size);

// ---------------------------------------------------------------------------
// bedrock_runtime_data
// ---------------------------------------------------------------------------

/**
 * Parsed runtime data object.
 *
 * The object does NOT take ownership of the decrypted buffer; the caller must
 * keep it alive for as long as the object is used (and free it afterwards).
 */
struct bedrock_runtime_data {
    struct metadata {
        uint64_t salt = 0;
        uint32_t bitmap_a_n = 0;
        uint32_t value_n = 0;
        uint32_t record_n = 0;
    };

    struct layout {
        uint64_t a_blocks = 0;
        uint64_t b_blocks = 0;
        uint64_t c_blocks = 0;
        uint64_t a_offset = 0;
        uint64_t b_offset = 0;
        uint64_t c_offset = 0;
        uint64_t vector_size = 0;
    };

    /** Region B record after blob_load() record fixup. */
    struct symbol_record {
        uint64_t value = 0;      // fixed RVA (after blob_load record fixup)
        uint8_t type = 0;        // observed types: 1,9,11,25 (function=9)
        uint32_t record_index = 0; // Region B record index (0..record_n-1)
    };

    uint64_t tag = 0;
    metadata meta;
    layout regions;

    const uint8_t* file_base = nullptr; // start of decrypted file image
    size_t file_size = 0;
    const uint8_t* vector = nullptr;    // file_base + 0x28
    size_t vector_size = 0;
    const uint8_t* trailer = nullptr;   // file_base + file_size - 0x20
    size_t payload_size = 0;            // file_size - 0x48

    // Seed0 qword for the symbol index hash; computed from file tag only.
    uint64_t symbol_seed0_q0 = 0;

    // Host main-module base VA used to turn fixed RVAs into callable VAs.
    // On Windows it is initialized from GetModuleHandleW(nullptr); tests or
    // other hosts may assign it explicitly before calling symbol_lookup_va().
    uintptr_t image_base = 0;

    /** Error string for the most recent failed operation. */
    const char* last_error() const noexcept { return last_error_; }

    /**
     * Look up a symbol by its mangled name.
     *
     * After blob_load() record fixup, symbol_record::value is the direct RVA.
     * Lookup flow:
     *   name -> SHA3-256(PREFIX32 || name || salt8) -> 64-bit key
     *        -> Region A open-addressed table (480 slots/block, linear probe)
     *        -> Region A value table -> Region B 9-byte record
     */
    bool symbol_lookup(std::string_view name, symbol_record* out = nullptr) const;

    /**
     * Check whether a symbol exists in the Region A symbol index without
     * touching Region B/C. Only usable together with blob_load_symbol_index()
     * (or a fully decrypted blob); returns false on lookup errors.
     */
    bool symbol_exists(std::string_view name) const;

    /**
     * Look up a symbol and return its directly callable host VA
     * (image_base + fixed RVA).  No trampoline/jump table is generated.
     * Returns false if lookup fails or image_base is not set.
     */
    bool symbol_lookup_va(std::string_view name, uintptr_t* va_out) const;

    /** Convenience VA lookup; returns 0 on failure. */
    uintptr_t resolve_symbol(std::string_view name) const noexcept;

    /**
     * Copy one already-decrypted 0xFC0 payload from the decrypted vector.
     * Blocks were verified and decrypted in blob_decrypt(); this is a plain
     * memory accessor.  sid mapping: 0=A, 2=B, 3=C.
     */
    bool read_region_block(uint8_t sid, uint64_t base_offset,
                           uint64_t block_index,
                           uint8_t out_payload[magic_blob::kRegionBlockPayload]) const;

    /** Convenience accessors. */
    const metadata& get_metadata() const noexcept { return meta; }
    const layout& get_layout() const noexcept { return regions; }
    const uint8_t* vector_data() const noexcept { return vector; }
    size_t get_vector_size() const noexcept { return vector_size; }
    uint64_t get_tag() const noexcept { return tag; }

private:
    mutable const char* last_error_ = "";
    friend bool blob_load(bedrock_runtime_data*&, void*, size_t);
    friend bool blob_load_symbol_index(void*, size_t, bedrock_runtime_data*&);
    bool init(void* buffer, size_t size);
};

/**
 * Perform record fixup on a decrypted buffer, then construct a
 * bedrock_runtime_data object from it.
 *
 * Record fixup decodes every Region B record's 64-bit value into its final
 * 32-bit RVA in place.  This happens after blob_decrypt() completes and before
 * the runtime data object is created.  After fixup, symbol lookups return the
 * fixed RVA and symbol_lookup_va()/resolve_symbol() return the callable VA.
 *
 * On success returns true and allocates *data with operator new (caller uses
 * delete).  On failure returns false and sets data to nullptr.
 */
bool blob_load(bedrock_runtime_data*& data, void* buffer, size_t size);

/**
 * Build-time lightweight loader used by the open-source prelink tool.
 *
 * Verifies the legacy encrypted container MAC, decrypts the outer ChaCha20
 * metadata stream, derives the tag-only Region A stream and decrypts/verifies
 * only Region A blocks in place. Region B/C stay encrypted, but
 * symbol_exists() can still probe the complete name index without requiring
 * the host main-module .text.
 */
bool blob_load_symbol_index(void* buffer, size_t size, bedrock_runtime_data*& data);

// ---------------------------------------------------------------------------
// Self-contained crypto primitives (OpenSSL-free)
// ---------------------------------------------------------------------------

namespace magic_blob {

/** FIPS-202 SHA3-256. */
void sha3_256(const void* data, size_t len, uint8_t out[32]);

/** HMAC-SHA3-256 (RFC 2104 construction with SHA3-256). */
void hmac_sha3_256(const void* key, size_t key_len,
                   const void* data, size_t data_len, uint8_t out[32]);

} // namespace magic_blob
