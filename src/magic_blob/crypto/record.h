// SPDX-License-Identifier: MIT
/*
 * record.h - Region B record value -> RVA decoder
 *
 * PreLoader 1.16.8 encodes each Region B record's 64-bit value with a
 * two-stage transform.  The resolver performs the same computation in
 * helper functions 0x137F20 (integer square root), 0x132AA0 (decompose)
 * and 0x1368E0 (linear mix).  This is independently reconstructed from
 * the decoded VMP handlers and oracle probes.
 *
 * Stage 1 (0x132AA0):
 *   S = isqrt(V)                       (helper 0x137F20)
 *   P = S * S           (mod 2^64)
 *   A = V - P           (mod 2^64)
 *   B = A - S           (mod 2^64)
 *   if (A < S)  { X = A; Y = S; }
 *   else        { X = S; Y = B; }
 *
 * Stage 2 (0x1368E0):
 *   RVA = ROL32(X, 27) ^ ROL32(Y, 25) ^ ROL32(Y, 12)
 *
 * The integer square-root helper 0x137F20 is floor(sqrt(V)) except for
 * the oracle's small-value base cases (V==2/3) and its 64-bit overflow
 * boundary at the very top of the range; integer_sqrt_oracle() mirrors
 * those exact behaviors.
 */
#pragma once
#include <cstddef>
#include <cstdint>

namespace magic_blob {

/** Exact equivalent of PreLoader helper 0x137F20 (integer square root). */
uint64_t integer_sqrt_oracle(uint64_t v);

/** Decode a Region B record's 64-bit encoded value into a 32-bit RVA. */
uint64_t decode_record_rva(uint64_t value);

} // namespace magic_blob
