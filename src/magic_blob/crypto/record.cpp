// SPDX-License-Identifier: MIT
#include "crypto/record.h"

namespace magic_blob {
namespace {
inline uint32_t rol32(uint32_t x, unsigned n) {
    n &= 31;
    return n ? (x << n) | (x >> (32 - n)) : x;
}
} // namespace

uint64_t integer_sqrt_oracle(uint64_t v) {
    // Oracle 0x137F20 base cases observed at V==2 and V==3.
    if (v == 2) return 2;
    if (v == 3) return 3;
    // Oracle overflow boundary: for V >= 2^64 - 0x1400 its floating-point
    // seed rounds up to 2^32 and its correction loop cannot undo it.
    if (v >= 0xFFFFFFFFFFFFEC00ULL) return 0x100000000ULL;

    // Exact floor(sqrt(v)) using restoring bit-by-bit square root.
    uint64_t x = 0;
    uint64_t bit = 1ULL << 62;
    while (bit > v) bit >>= 2;
    while (bit != 0) {
        if (v >= x + bit) {
            v -= x + bit;
            x = (x >> 1) + bit;
        } else {
            x >>= 1;
        }
        bit >>= 2;
    }
    return x;
}

uint64_t decode_record_rva(uint64_t value) {
    uint64_t s = integer_sqrt_oracle(value);
    uint64_t p = s * s;               // mod 2^64, matching native imul
    uint64_t a = value - p;           // mod 2^64
    uint64_t b = a - s;               // mod 2^64

    uint32_t x, y;
    if (a < s) {                      // unsigned 64-bit comparison
        x = (uint32_t)a;
        y = (uint32_t)s;
    } else {
        x = (uint32_t)s;
        y = (uint32_t)b;
    }
    return (uint64_t)(rol32(x, 27) ^ rol32(y, 25) ^ rol32(y, 12));
}

} // namespace magic_blob
