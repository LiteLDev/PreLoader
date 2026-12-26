// SPDX-License-Identifier: MIT
#include "crypto/chacha20.h"
#include <cstdlib>
#include <cstring>

namespace magic_blob {

/*
 * 48-byte fixed constant S.  In the runtime state this is stored as six
 * little-endian qwords:
 *   0x90e89e88e88a80e3, 0x9ae78b80e358448c, 0x9ce68ebae4b194e7,
 *   0xe5a281e6a18ae58d, 0x9f9ce69d88e58da4, 0xaee8a1aee884a2e9
 */
const uint8_t CHACHA_S[48] = {
    0xe3, 0x80, 0x8a, 0xe8, 0x88, 0x9e, 0xe8, 0x90,
    0x8c, 0x44, 0x58, 0xe3, 0x80, 0x8b, 0xe7, 0x9a,
    0xe7, 0x94, 0xb1, 0xe4, 0xba, 0x8e, 0xe6, 0x9c,
    0x8d, 0xe5, 0x8a, 0xa1, 0xe6, 0x81, 0xa2, 0xe5,
    0xa4, 0x8d, 0xe5, 0x88, 0x9d, 0xe6, 0x9c, 0x9f,
    0xe9, 0xa2, 0x84, 0xe8, 0xae, 0xa1, 0xe8, 0xae,
};

static inline uint32_t rotl32(uint32_t x, unsigned n) {
    return (x << n) | (x >> (32 - n));
}

#define QR(a, b, c, d)                                                        \
    do {                                                                      \
        (a) += (b); (d) = rotl32((d) ^ (a), 16);                              \
        (c) += (d); (b) = rotl32((b) ^ (c), 12);                              \
        (a) += (b); (d) = rotl32((d) ^ (a), 8);                               \
        (c) += (d); (b) = rotl32((b) ^ (c), 7);                               \
    } while (0)

void chacha20_custom_block(uint64_t tag, uint64_t counter, uint8_t out[64]) {
    uint32_t init[16], x[16];
    std::memcpy(init, CHACHA_S, 48);
    init[12] = (uint32_t)counter;
    init[13] = (uint32_t)(counter >> 32);
    init[14] = (uint32_t)tag;
    init[15] = (uint32_t)(tag >> 32);
    std::memcpy(x, init, sizeof(x));

    for (int i = 0; i < 10; ++i) {
        QR(x[0], x[4], x[8],  x[12]);
        QR(x[1], x[5], x[9],  x[13]);
        QR(x[2], x[6], x[10], x[14]);
        QR(x[3], x[7], x[11], x[15]);
        QR(x[0], x[5], x[10], x[15]);
        QR(x[1], x[6], x[11], x[12]);
        QR(x[2], x[7], x[8],  x[13]);
        QR(x[3], x[4], x[9],  x[14]);
    }
    for (int i = 0; i < 16; ++i) x[i] += init[i];

    for (int i = 0; i < 16; ++i) {
        out[4 * i + 0] = (uint8_t)(x[i]);
        out[4 * i + 1] = (uint8_t)(x[i] >> 8);
        out[4 * i + 2] = (uint8_t)(x[i] >> 16);
        out[4 * i + 3] = (uint8_t)(x[i] >> 24);
    }
}

void chacha20_custom_xor(uint64_t tag, uint64_t stream_offset,
                         const uint8_t* in, uint8_t* out, size_t len) {
    uint64_t counter = stream_offset >> 6;
    unsigned pos = (unsigned)(stream_offset & 63u);
    uint8_t ks[64];
    size_t i = 0;
    while (i < len) {
        chacha20_custom_block(tag, counter++, ks);
        for (; pos < 64 && i < len; ++pos, ++i) out[i] = in[i] ^ ks[pos];
        pos = 0;
    }
}

/* ------------------------------------------------------------------------- */
/* Keccak-f[1600] / SHA3-256 / HMAC-SHA3-256                                 */
/* ------------------------------------------------------------------------- */

static inline uint64_t rd64le(const uint8_t* p) {
    uint64_t v;
    std::memcpy(&v, p, 8);
    return v;
}
static inline void wr64le(uint8_t* p, uint64_t v) { std::memcpy(p, &v, 8); }

static inline uint64_t rotl64(uint64_t x, unsigned n) {
    return n == 0 ? x : ((x << n) | (x >> (64 - n)));
}

static const uint64_t RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
};
static const unsigned RHO[24] = {
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
    27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
};
static const unsigned PI[24] = {
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
};

void keccak_f1600(uint64_t st[25]) {
    for (int round = 0; round < 24; ++round) {
        uint64_t bc[5];
        for (int x = 0; x < 5; ++x)
            bc[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
        for (int x = 0; x < 5; ++x) {
            uint64_t t = bc[(x + 4) % 5] ^ rotl64(bc[(x + 1) % 5], 1);
            for (int y = 0; y < 25; y += 5) st[y + x] ^= t;
        }
        uint64_t t = st[1];
        for (int i = 0; i < 24; ++i) {
            int j = (int)PI[i];
            uint64_t tmp = st[j];
            st[j] = rotl64(t, RHO[i]);
            t = tmp;
        }
        for (int y = 0; y < 25; y += 5) {
            uint64_t a[5];
            for (int x = 0; x < 5; ++x) a[x] = st[y + x];
            for (int x = 0; x < 5; ++x)
                st[y + x] = a[x] ^ ((~a[(x + 1) % 5]) & a[(x + 2) % 5]);
        }
        st[0] ^= RC[round];
    }
}


static void sha3_hash(const void* data, size_t len, uint8_t* out,
                      size_t out_len, size_t rate) {
    const uint8_t* p = static_cast<const uint8_t*>(data);
    const size_t rate_words = rate / 8;
    uint64_t st[25] = {};
    while (len >= rate) {
        for (size_t i = 0; i < rate_words; ++i)
            st[i] ^= rd64le(p + 8 * i);
        keccak_f1600(st);
        p += rate;
        len -= rate;
    }
    uint8_t last[200] = {};
    if (len) std::memcpy(last, p, len);
    last[len] ^= 0x06;
    last[rate - 1] ^= 0x80;
    for (size_t i = 0; i < rate_words; ++i)
        st[i] ^= rd64le(last + 8 * i);
    keccak_f1600(st);

    size_t produced = 0;
    while (produced < out_len) {
        size_t chunk = out_len - produced;
        if (chunk > rate) chunk = rate;
        for (size_t off = 0; off < chunk; off += 8) {
            size_t n = chunk - off < 8 ? chunk - off : 8;
            uint8_t lane[8];
            wr64le(lane, st[off / 8]);
            std::memcpy(out + produced + off, lane, n);
        }
        produced += chunk;
        if (produced < out_len) keccak_f1600(st);
    }
}

void sha3_256(const void* data, size_t len, uint8_t out[32]) {
    sha3_hash(data, len, out, 32, 136);
}

void sha3_512(const void* data, size_t len, uint8_t out[64]) {
    sha3_hash(data, len, out, 64, 72);
}

void hmac_sha3_256(const void* key, size_t key_len,
                   const void* data, size_t data_len, uint8_t out[32]) {
    enum { BS = 136, HS = 32 };
    uint8_t k[BS] = {};
    if (key_len > BS) {
        uint8_t digest[32];
        sha3_256(key, key_len, digest);
        std::memcpy(k, digest, HS);
    } else if (key_len) {
        std::memcpy(k, key, key_len);
    }
    uint8_t ipad[BS], opad[BS];
    for (int i = 0; i < BS; ++i) {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }
    uint8_t inner[32];
    uint8_t* msg = static_cast<uint8_t*>(std::malloc(BS + data_len));
    if (!msg) { std::memset(out, 0, 32); return; }
    std::memcpy(msg, ipad, BS);
    if (data_len) std::memcpy(msg + BS, data, data_len);
    sha3_256(msg, BS + data_len, inner);
    std::memcpy(msg, opad, BS);
    std::memcpy(msg + BS, inner, HS);
    sha3_256(msg, BS + HS, out);
    std::free(msg);
}

} // namespace magic_blob

namespace magic_blob {
namespace {

constexpr uint64_t TF_PARITY = 0x1BD11BDAA9FC1A22ULL;

// Fixed constants recovered from PreLoader's generated label table.
static const uint8_t KDF_C64[64] = {
    0xe5,0x85,0xb3,0xe4,0xba,0x8e,0xe6,0x9c,0xac,0xe6,0xac,0xa1,0xe5,0xbc,0x82,0xe5,
    0xb8,0xb8,0xe5,0xaf,0xb9,0xe5,0xba,0x94,0xe7,0x9a,0x84,0xe7,0x8e,0xa9,0xe5,0xae,
    0xb6,0xe8,0xa1,0xa5,0xe5,0x81,0xbf,0xe6,0x96,0xb9,0xe6,0xa1,0x88,0xef,0xbc,0x8c,
    0xe5,0x90,0x8e,0xe7,0xbb,0xad,0xe5,0xb0,0x86,0xe5,0x8f,0xa6,0xe8,0xa1,0x8c,0xe9,
};
static const uint8_t KDF_P32[32] = {
    0xe6,0xad,0xa4,0xe6,0xac,0xa1,0xe5,0xbc,0x82,0xe5,0xb8,0xb8,0xe7,0xbb,0x99,0xe5,
    0x90,0x84,0xe4,0xbd,0x8d,0xe7,0x8e,0xa9,0xe5,0xae,0xb6,0xe5,0xb8,0xa6,0xe6,0x9d,
};
static const uint8_t KDF_C32B[32] = {
    0xe5,0x8f,0xaf,0xe8,0x83,0xbd,0xe4,0xbc,0x9a,0xe5,0x87,0xba,0xe7,0x8e,0xb0,0xe8,
    0xbf,0x9e,0xe6,0x8e,0xa5,0xe7,0xbc,0x93,0xe6,0x85,0xa2,0xe6,0x88,0x96,0xe6,0x9a,
};
// A32 is a fixed 32-byte binding constant: identical in the client and BDS
// runtime data, and written before any file-derived label or KDF is executed.
static const uint8_t KDF_A32[32] = {
    0x2c,0xf7,0x49,0xd0,0x20,0x6e,0x9c,0x53,0xa5,0x18,0x04,0xd7,0x30,0x55,0x44,0x98,
    0x72,0xf3,0xbf,0x94,0xaa,0x24,0x62,0xe0,0xff,0x92,0xe3,0x02,0xe0,0x5f,0xb4,0x7c,
};

static const char L_SYMBOL_INDEX[]   = "BMB/v2/symbol/index";          // 19
static const char L_SYMBOL_RECORDS[] = "BMB/v2/symbol/records";        // 21
static const char L_RVA_INDEX[]      = "BMB/v2/rva/index";             // 16
static const char L_FRAME_AUTH[]     = "BMB/v2/frame/authentication";  // 27
static const char L_FRAME_ENC[]      = "BMB/v2/frame/encryption";      // 23
static const char L_OUTER_AUTH[]     = "BMB/v2/outer/authentication";  // 27
static const char L_CONTAINER[]      = "BMB/v2/container";             // 16

inline void put64le(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> (8 * i));
}

void hash_concat_sha3_512(uint8_t out[64], const void* a, size_t an,
                          const void* b = nullptr, size_t bn = 0,
                          const void* c = nullptr, size_t cn = 0,
                          const void* d = nullptr, size_t dn = 0,
                          const void* e = nullptr, size_t en = 0) {
    // Fixed-size stack buffer: all call sites use < 256 bytes.
    uint8_t buf[512];
    size_t pos = 0;
    auto add = [&](const void* p, size_t n) {
        if (n) { std::memcpy(buf + pos, p, n); pos += n; }
    };
    add(a, an); add(b, bn); add(c, cn); add(d, dn); add(e, en);
    sha3_512(buf, pos, out);
}

} // namespace

void derive_outer_key(uint64_t tag, uint8_t out_key64[64]) {
    uint8_t tagb[8]; put64le(tagb, tag);
    hash_concat_sha3_512(out_key64, KDF_C32B, 32, L_OUTER_AUTH, 27, tagb, 8);
}

void compute_container_mac(const uint8_t* file, size_t size, uint64_t tag, uint8_t mac[32]) {
    uint8_t key64[64];
    derive_outer_key(tag, key64);

    const size_t body_len = size - 32;
    uint8_t* msg = new uint8_t[16 + body_len];
    std::memcpy(msg, L_CONTAINER, 16);
    std::memcpy(msg + 16, file, body_len);
    uint8_t digest[32];
    sha3_256(msg, 16 + body_len, digest);
    delete[] msg;

    hmac_sha3_256(key64, 64, digest, 32, mac);
}

bool verify_container_mac(const uint8_t* file, size_t size, uint64_t tag) {
    if (!file || size < 0x48) return false;
    const size_t body_len = size - 32;
    uint8_t mac[32];
    compute_container_mac(file, size, tag, mac);
    uint8_t diff = 0;
    for (int i = 0; i < 32; ++i) diff |= (uint8_t)(mac[i] ^ file[body_len + i]);
    return diff == 0;
}

void compute_host_binding(const uint8_t* host_text, size_t host_text_size,
                          uint8_t out_b32[32]) {
    uint8_t* msg = new uint8_t[32 + host_text_size];
    std::memcpy(msg, KDF_P32, 32);
    if (host_text_size) std::memcpy(msg + 32, host_text, host_text_size);
    sha3_256(msg, 32 + host_text_size, out_b32);
    delete[] msg;
}

void derive_symbol_seed0(uint64_t tag, uint8_t out64[64]) {
    uint8_t tagb[8]; put64le(tagb, tag);
    hash_concat_sha3_512(out64, KDF_C64, 64, L_SYMBOL_INDEX, 19, tagb, 8);
}

void derive_stream_seeds(uint64_t tag, const uint8_t b32[32],
                         uint8_t seeds[3][64]) {
    uint8_t tagb[8]; put64le(tagb, tag);
    derive_symbol_seed0(tag, seeds[0]);
    hash_concat_sha3_512(seeds[1], KDF_C64, 64, L_SYMBOL_RECORDS, 21,
                         tagb, 8, KDF_A32, 32, b32, 32);
    hash_concat_sha3_512(seeds[2], KDF_C64, 64, L_RVA_INDEX, 16,
                         tagb, 8, KDF_A32, 32, b32, 32);
}

uint64_t compute_symbol_key(const void* name, size_t name_len, uint64_t salt) {
    uint8_t* msg = new uint8_t[32 + name_len + 8];
    std::memcpy(msg, KDF_P32, 32);
    if (name_len) std::memcpy(msg + 32, name, name_len);
    put64le(msg + 32 + name_len, salt);
    uint8_t digest[32];
    sha3_256(msg, 32 + name_len + 8, digest);
    delete[] msg;
    uint64_t key;
    std::memcpy(&key, digest, 8);
    return key;
}

void derive_stream_objects(uint64_t tag, const uint8_t b32[32],
                           runtime_stream_object out[3]) {
    uint8_t seeds[3][64];
    derive_stream_seeds(tag, b32, seeds);

    for (int i = 0; i < 3; ++i) {
        runtime_stream_object& o = out[i];
        std::memset(&o, 0, sizeof(o));
        uint8_t hkey[64], ckey[64];
        hash_concat_sha3_512(hkey, seeds[i], 64, L_FRAME_AUTH, 27);
        hash_concat_sha3_512(ckey, seeds[i], 64, L_FRAME_ENC, 23);

        std::memcpy(o.hmac_key, hkey, 64);
        std::memcpy(o.hmac_key_copy, hkey, 64);
        std::memcpy(o.cipher_key, ckey, 64);
        std::memcpy(o.cipher_key_copy, ckey, 64);
        uint64_t parity = TF_PARITY;
        for (int q = 0; q < 8; ++q) {
            uint64_t v; std::memcpy(&v, ckey + 8 * q, 8);
            parity ^= v;
        }
        o.parity = parity;
    }
}

void derive_symbol_index_stream(uint64_t tag, runtime_stream_object& o) {
    std::memset(&o, 0, sizeof(o));
    uint8_t seed[64];
    derive_symbol_seed0(tag, seed);
    uint8_t hkey[64], ckey[64];
    hash_concat_sha3_512(hkey, seed, 64, L_FRAME_AUTH, 27);
    hash_concat_sha3_512(ckey, seed, 64, L_FRAME_ENC, 23);
    std::memcpy(o.hmac_key, hkey, 64);
    std::memcpy(o.hmac_key_copy, hkey, 64);
    std::memcpy(o.cipher_key, ckey, 64);
    std::memcpy(o.cipher_key_copy, ckey, 64);
    uint64_t parity = TF_PARITY;
    for (int q = 0; q < 8; ++q) {
        uint64_t v;
        std::memcpy(&v, ckey + 8 * q, 8);
        parity ^= v;
    }
    o.parity = parity;
}

} // namespace magic_blob
