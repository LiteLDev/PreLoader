// SPDX-License-Identifier: MIT
/*
 * chacha20.h - whole-blob encryption, hashing, KDF, MAC and host binding
 *
 * Reconstructed from PreLoader 1.16.8:
 *   - custom-constant ChaCha20 outer stream (64-byte state, 20 rounds)
 *   - Keccak-f[1600], SHA3-256, SHA3-512, HMAC-SHA3-256
 *   - outer container authentication
 *   - host main-module .text binding B32
 *   - per-stream seed/key derivation for Region A/B/C
 *   - symbol-name hash key
 *
 * Standard ChaCha20 constants are not used, so EVP_chacha20 cannot generate
 * this stream; the implementation lives here and includes the oracle vectors
 * C0..C3 used to validate it.
 */
#pragma once
#include <cstddef>
#include <cstdint>

namespace magic_blob {

extern const uint8_t CHACHA_S[48];

void chacha20_custom_block(uint64_t tag, uint64_t counter, uint8_t out[64]);
void chacha20_custom_xor(uint64_t tag, uint64_t stream_offset,
                         const uint8_t* in, uint8_t* out, size_t len);

// Keccak-f[1600] + SHA3-256/512 + HMAC-SHA3-256.
void keccak_f1600(uint64_t st[25]);
void sha3_256(const void* data, size_t len, uint8_t out[32]);
void sha3_512(const void* data, size_t len, uint8_t out[64]);
void hmac_sha3_256(const void* key, size_t key_len,
                   const void* data, size_t data_len, uint8_t out[32]);

/** In-memory stream object layout used by the runtime reader (size 0x108). */
struct runtime_stream_object {
    uint8_t hmac_key[64];        // +0x00 (duplicated at +0x40)
    uint8_t hmac_key_copy[64];   // +0x40 (used by frame MAC)
    uint8_t cipher_key[64];      // +0x80 (duplicated at +0xC0)
    uint8_t cipher_key_copy[64]; // +0xC0 (key72 starts here)
    uint64_t parity;             // +0x100 (Threefish parity word)
};
static_assert(sizeof(runtime_stream_object) == 0x108, "stream object size");

/**
 * Outer container authentication:
 *   outer_key64 = SHA3-512(C32B || "BMB/v2/outer/authentication" || tag_le8)
 *   digest      = SHA3-256("BMB/v2/container" || file[0 .. size-32))
 *   trailer32   = HMAC-SHA3-256(outer_key64, digest)
 * The last 32 bytes of the raw file are the unencrypted container MAC.
 */
bool verify_container_mac(const uint8_t* file, size_t size, uint64_t tag);

/** Compute the original-format container MAC over file[0..size-32). */
void compute_container_mac(const uint8_t* file, size_t size, uint64_t tag, uint8_t mac[32]);

/**
 * Host binding value B32:
 *   B32 = SHA3-256(P32 || host_main_module_.text[VirtualSize])
 * P32 is a fixed 32-byte namespace constant (see chacha20.cpp).
 */
void compute_host_binding(const uint8_t* host_text, size_t host_text_size,
                          uint8_t out_b32[32]);

/**
 * Derive the three runtime stream objects (symbol index / symbol records /
 * rva index) from file tag and host B32:
 *
 *   seed[0] = SHA3-512(C64 || "BMB/v2/symbol/index"   || tag_le8)
 *   seed[1] = SHA3-512(C64 || "BMB/v2/symbol/records" || tag_le8 || A32 || B32)
 *   seed[2] = SHA3-512(C64 || "BMB/v2/rva/index"      || tag_le8 || A32 || B32)
 *
 *   stream.hmac_key[64]   = SHA3-512(seed || "BMB/v2/frame/authentication")
 *   stream.cipher_key[64] = SHA3-512(seed || "BMB/v2/frame/encryption")
 *   stream.parity         = 0x1BD11BDAA9FC1A22 ^ XOR(cipher_key qwords)
 */
void derive_stream_objects(uint64_t tag, const uint8_t b32[32],
                           runtime_stream_object out[3]);

/** Derive seed0 = SHA3-512(C64 || "BMB/v2/symbol/index" || tag_le8). */
void derive_symbol_seed0(uint64_t tag, uint8_t out64[64]);

/**
 * Derive the Region A (symbol index) stream object from the file tag alone.
 * Region A does not use host .text binding (B32 is only mixed into streams
 * B/C), which lets build-time tools check symbol existence without the host
 * executable.
 */
void derive_symbol_index_stream(uint64_t tag, runtime_stream_object& out);

/** Derive the three 64-byte stream seeds (used by derive_stream_objects). */
void derive_stream_seeds(uint64_t tag, const uint8_t b32[32],
                         uint8_t out_seeds[3][64]);

/**
 * Symbol-name hash key:
 *   digest = SHA3-256(P32 || name[0..len) || salt_le8)
 *   key    = LE64(digest[0..8])
 */
uint64_t compute_symbol_key(const void* name, size_t name_len, uint64_t salt);

/** Outer level key derivation. */
void derive_outer_key(uint64_t tag, uint8_t out_key64[64]);

} // namespace magic_blob
