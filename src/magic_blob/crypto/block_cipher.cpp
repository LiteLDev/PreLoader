// SPDX-License-Identifier: MIT
#include "crypto/block_cipher.h"

#include <array>
#include <cstring>

namespace magic_blob {
namespace {

constexpr uint64_t H64_MUL = 0xC67D2B912DBECF3BULL;
constexpr uint64_t H_BASE_INC = 0x20C18BB8ULL;
constexpr uint64_t H_INIT = 0xC67D2B914E805AF3ULL; // H64_MUL + H_BASE_INC
constexpr uint64_t ROUND_MUL = 0x8CFA57229D00B5E7ULL;
constexpr uint64_t WORD_MUL = 0x2D79E33E95C8A741ULL;
constexpr uint32_t WORD_C = 0x88FD7163u; // -1996656285 mod 2^32

constexpr unsigned ROT[8][4] = {
    {46, 36, 19, 37}, {33, 27, 14, 42}, {17, 49, 36, 39}, {44, 9, 54, 56},
    {39, 30, 34, 24}, {13, 50, 10, 17}, {25, 29, 39, 43}, {8, 35, 56, 22},
};

inline uint32_t rol32(uint32_t x, unsigned n) {
    n &= 31;
    return n ? (x << n) | (x >> (32 - n)) : x;
}
inline uint64_t rol64(uint64_t x, unsigned n) {
    n &= 63;
    return n ? (x << n) | (x >> (64 - n)) : x;
}

// Used by the permutation generator: two rounds of xorshift/multiply.
inline uint64_t h_permu64(uint64_t x) {
    uint64_t y = (x ^ (x >> 29)) * H64_MUL;
    return y ^ (y >> 31);
}
// Used by word/pair mixing layer.
inline uint64_t h_word64(uint64_t x) {
    uint64_t y = (x ^ (x >> 30)) * WORD_MUL;
    return y ^ (y >> 27);
}

std::array<uint8_t, 8> make_perm(uint64_t round) {
    uint64_t p1 = h_permu64(H_INIT ^ (ROUND_MUL * round));
    uint64_t p2 = h_permu64(p1);
    std::array<uint8_t, 8> a{};
    for (int i = 0; i < 8; ++i) a[i] = (uint8_t)i;
    auto sw = [&](int i, uint64_t j) {
        i &= 7; j &= 7;
        uint8_t t = a[i]; a[i] = a[j]; a[j] = t;
    };

    sw(0, p1);
    sw(1, p1 + p2 + 1);
    uint64_t p3 = h_permu64(p2);
    uint64_t ecx = p1 + p2 + p3;
    uint64_t eax = ecx + 1;
    sw(2, ecx + 3);
    uint64_t p4 = h_permu64(p3);
    eax += p4 + 5;
    sw(3, eax);
    uint64_t p5 = h_permu64(p4);
    eax = (eax ^ 4) + p5;
    sw(4, eax);
    uint64_t p6 = h_permu64(p5);
    ecx = eax + p6;
    sw(5, ecx + 5);
    uint64_t p7 = h_permu64(p6);
    eax = p7 + ecx + 5;
    ecx = ecx + p7 + 0xb;
    sw(6, ecx);
    uint64_t p8 = h_permu64(p7);
    eax += p8 + 5;
    sw(7, eax);
    return a;
}

inline uint8_t sbox_byte(uint8_t b, uint8_t kb) {
    uint8_t rot_b = (uint8_t)((uint8_t)(b << 1) | ((b & 8) ? 1 : 0));
    uint8_t v65 = (uint8_t)((b >> 4) ^ ((rot_b ^ kb ^ (uint8_t)(b * b)) & 0x0F));
    uint8_t v66 = (uint8_t)(b ^ (uint8_t)((v65 << 1) | (v65 >> 3)) ^
                            (uint8_t)(v65 * v65) ^ (uint8_t)(kb + 7));
    uint8_t rot_66 = (uint8_t)((uint8_t)(v66 << 1) | ((v66 & 8) ? 1 : 0));
    uint8_t v67 = (uint8_t)(v65 ^ (((rot_66 ^ (uint8_t)(v66 * v66) ^
                                       (uint8_t)(kb + 14)) & 0x0F)));
    uint8_t lo = (uint8_t)((v66 ^ (uint8_t)((v67 << 1) | (v67 >> 3)) ^
                            (uint8_t)(v67 * v67) ^ (uint8_t)(kb + 5)) & 0x0F);
    return (uint8_t)((v67 << 4) | lo);
}

uint64_t sbox_word(uint64_t w, uint64_t k) {
    uint8_t kb = (uint8_t)k;
    uint64_t out = 0;
    for (int i = 0; i < 8; ++i) {
        uint8_t b = (uint8_t)(w >> (8 * i));
        out |= (uint64_t)sbox_byte(b, kb) << (8 * i);
        ++kb;
    }
    return out;
}

uint64_t word_transform(uint64_t w, uint64_t k) {
    uint32_t klo = (uint32_t)k, khi = (uint32_t)(k >> 32);
    uint32_t wlo = (uint32_t)w, whi = (uint32_t)(w >> 32);
    uint32_t rot = ((klo >> 12) & 7u) + 5u;

    uint32_t t1 = rol32((uint32_t)(whi + klo) ^ khi, rot);
    uint32_t m1 = WORD_C * t1;
    uint32_t v157 = wlo ^ m1 ^ (m1 >> 9);

    uint32_t t2 = rol32((uint32_t)(v157 + klo) ^ khi, rot);
    uint32_t m2 = WORD_C * t2;
    uint32_t v159 = whi ^ m2 ^ (m2 >> 10);

    uint32_t t3 = rol32((uint32_t)(v159 + klo) ^ khi, rot);
    uint32_t m3 = WORD_C * t3;
    uint32_t hi = v157 ^ m3 ^ (m3 >> 11);

    uint64_t combined = ((uint64_t)hi << 32) | v159;
    uint64_t v161 = k ^ combined;
    return rol64(v161, ((klo >> 7) & 0x1Fu) + 1u) + rol64(k, 17);
}

void threefish_round(uint64_t x[8], uint64_t round) {
    const unsigned* r = ROT[round & 7u];
    uint64_t y0 = x[0] + x[1];
    uint64_t y1 = rol64(x[1], r[0]) ^ y0;
    uint64_t y2 = x[2] + x[3];
    uint64_t y3 = rol64(x[3], r[1]) ^ y2;
    uint64_t y4 = x[4] + x[5];
    uint64_t y5 = rol64(x[5], r[2]) ^ y4;
    uint64_t y6 = x[6] + x[7];
    uint64_t y7 = rol64(x[7], r[3]) ^ y6;
    x[0] = y2; x[1] = y1; x[2] = y4; x[3] = y7;
    x[4] = y6; x[5] = y5; x[6] = y0; x[7] = y3;
}

void subkey_add(uint64_t x[8], const uint64_t K[9], const uint64_t tw[3],
                uint64_t s) {
    for (int i = 0; i < 8; ++i) x[i] += K[(s + i) % 9];
    x[5] += tw[s % 3];
    x[6] += tw[(s + 1) % 3];
    x[7] += s;
}

} // namespace

void block_keystream(uint8_t out[64], const uint8_t key72[72],
                     uint64_t tag, uint64_t nonce, uint64_t counter) {
    uint64_t K[9];
    std::memcpy(K, key72, 72);
    // K[8] is the Threefish parity word: TF_PARITY ^ K[0] ^ ... ^ K[7].
    // Runtime stream objects store it at +0x100; we use it as provided because
    // the live descriptor schedules are validated against the oracle.

    uint64_t tw0 = tag ^ nonce;
    uint64_t tw1 = counter;
    uint64_t tw[3] = {tw0, tw1, tw0 ^ tw1};

    uint64_t x[8];
    for (int i = 0; i < 8; ++i) x[i] = K[i];
    x[5] += tw0;
    x[6] += tw1;

    for (uint64_t g = 0; g < 8; ++g) {
        for (uint64_t q = 0; q < 4; ++q) {
            uint64_t r = g * 4 + q;
            threefish_round(x, r);

            uint64_t base = ROUND_MUL * r + H_INIT;
            std::array<uint8_t, 8> perm = make_perm(r);
            uint64_t outw[8] = {};
            for (int j = 0; j < 8; ++j) {
                uint64_t k = h_word64(base + (uint64_t)j);
                uint64_t w = x[j];
                if (q == 0) w = sbox_word(w, k);
                outw[perm[j]] = word_transform(w, k);
            }
            for (int p = 0; p < 4; ++p) {
                uint64_t h = h_word64(base + 8 + (uint64_t)p);
                uint64_t v = outw[2 * p] + h;
                outw[2 * p + 1] ^= rol64(v, ((unsigned)(h & 0x1F)) + 1u);
            }
            for (int i = 0; i < 8; ++i) x[i] = outw[i];
        }
        subkey_add(x, K, tw, g + 1);
    }

    for (int i = 0; i < 8; ++i) {
        out[8 * i + 0] = (uint8_t)(x[i]);
        out[8 * i + 1] = (uint8_t)(x[i] >> 8);
        out[8 * i + 2] = (uint8_t)(x[i] >> 16);
        out[8 * i + 3] = (uint8_t)(x[i] >> 24);
        out[8 * i + 4] = (uint8_t)(x[i] >> 32);
        out[8 * i + 5] = (uint8_t)(x[i] >> 40);
        out[8 * i + 6] = (uint8_t)(x[i] >> 48);
        out[8 * i + 7] = (uint8_t)(x[i] >> 56);
    }
}

void block_transform_xor(uint8_t* buf, size_t len, const uint8_t key72[72],
                         uint64_t tag, uint64_t nonce, uint64_t counter) {
    uint8_t ks[64];
    size_t off = 0;
    while (off < len) {
        block_keystream(ks, key72, tag, nonce, counter++);
        size_t n = len - off < 64 ? len - off : 64;
        for (size_t i = 0; i < n; ++i) buf[off + i] ^= ks[i];
        off += n;
    }
}

void compute_region_block_mac(const uint8_t* block,
                             const uint8_t hmac_key[64],
                             uint64_t file_tag, uint8_t sid,
                             uint64_t block_index, uint8_t mac[32]) {
    uint8_t header[40];
    std::memcpy(header, "MBFRAME2", 8);
    for (int i = 0; i < 8; ++i) header[8 + i] = (uint8_t)(file_tag >> (8 * i));
    header[16] = sid;
    std::memset(header + 17, 0, 7);
    for (int i = 0; i < 8; ++i) header[24 + i] = (uint8_t)(block_index >> (8 * i));
    for (int i = 0; i < 8; ++i) header[32 + i] = (uint8_t)(kRegionBlockPayload >> (8 * i));

    // SHA3-256(header || encrypted_payload)
    uint8_t digest[32];
    {
        // Build a small state by reusing public SHA3 through a contiguous temp
        // to keep the implementation simple and transparent.
        uint8_t* msg = new uint8_t[40 + kRegionBlockPayload];
        std::memcpy(msg, header, 40);
        std::memcpy(msg + 40, block, kRegionBlockPayload);
        sha3_256(msg, 40 + kRegionBlockPayload, digest);
        delete[] msg;
    }
    hmac_sha3_256(hmac_key, 64, digest, 32, mac);
}

bool verify_region_block_mac(const uint8_t block[kRegionBlockSize],
                             const uint8_t hmac_key[64], uint64_t file_tag,
                             uint8_t sid, uint64_t block_index) {
    uint8_t mac[32];
    compute_region_block_mac(block, hmac_key, file_tag, sid, block_index, mac);
    uint8_t diff = 0;
    for (int i = 0; i < 32; ++i) diff |= (uint8_t)(mac[i] ^ block[kRegionBlockPayload + i]);
    return diff == 0;
}

bool decrypt_region_block(uint8_t out_payload[kRegionBlockPayload],
                          const uint8_t block[kRegionBlockSize],
                          const runtime_stream_object& stream,
                          uint64_t file_tag, uint8_t sid, uint64_t block_index) {
    if (!verify_region_block_mac(block, stream.hmac_key_copy, file_tag, sid, block_index))
        return false;

    std::memcpy(out_payload, block, kRegionBlockPayload);
    uint8_t key72[72];
    std::memcpy(key72, stream.cipher_key_copy, 64);
    std::memcpy(key72 + 64, &stream.parity, 8);
    uint64_t nonce = ((uint64_t)sid << 56) ^ block_index;
    block_transform_xor(out_payload, kRegionBlockPayload, key72, file_tag, nonce, 0);
    return true;
}

} // namespace magic_blob

