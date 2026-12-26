// SPDX-License-Identifier: MIT
/*
 * block_cipher.h - reconstructed per-block transform (sub_18044E3A0)
 *
 * PreLoader's bedrock_runtime_data vector is a concatenation of 0xFE0-byte
 * blocks:
 *
 *   [0x000, 0xFC0)  encrypted block payload
 *   [0xFC0, 0xFE0)  32-byte HMAC-SHA3-256 trailer
 *
 * The transform is called once per 64-byte chunk with:
 *
 *   transform(slice{len=64, ptr}, key72, tag, nonce, counter)
 *
 * and XORs a 64-byte keystream block into the chunk.  Effective arguments:
 *   - tag     = file tag (header +0x0c)
 *   - nonce   = (uint64_t(sid) << 56) ^ block_index
 *   - counter = 64-byte chunk index inside the block (0..62)
 *
 * key72 is the stream object's 72-byte key schedule (8 key words + parity).
 * The reconstructed cipher is a 32-round Threefish-512-style ARX cipher with
 * a custom permutation/ARX layer every round; subkeys are injected before
 * round 0 and after every 4 rounds following the Threefish schedule with
 * tweak = (tag ^ nonce, counter).
 *
 * Frame MAC:
 *   digest = SHA3-256("MBFRAME2" || tag_le64 || sid_u8 || 7*0 ||
 *                     block_index_le64 || 0xFC0_le64 || encrypted_payload)
 *   trailer == HMAC-SHA3-256(stream.hmac_key[64], digest)
 */
#pragma once
#include <cstddef>
#include <cstdint>

#include "crypto/chacha20.h"

namespace magic_blob {

constexpr size_t kRegionBlockSize = 0xFE0;
constexpr size_t kRegionBlockPayload = 0xFC0;
constexpr size_t kRegionBlockMac = 0x20;

/** Generate and XOR the 64-byte keystream chunk into buf[0..len). */
void block_transform_xor(uint8_t* buf, size_t len,
                         const uint8_t key72[72],
                         uint64_t tag, uint64_t nonce, uint64_t counter);

/** Generate one 64-byte keystream block. */
void block_keystream(uint8_t out[64], const uint8_t key72[72],
                     uint64_t tag, uint64_t nonce, uint64_t counter);

/** Verify the 32-byte frame MAC of a 0xFE0-byte vector block. */
void compute_region_block_mac(const uint8_t* block, const uint8_t hmac_key[64],
                              uint64_t file_tag, uint8_t sid, uint64_t block_index,
                              uint8_t mac[32]);

bool verify_region_block_mac(const uint8_t block[kRegionBlockSize],
                             const uint8_t hmac_key[64],
                             uint64_t file_tag, uint8_t sid,
                             uint64_t block_index);

/** Verify and decrypt one vector block into out_payload. */
bool decrypt_region_block(uint8_t out_payload[kRegionBlockPayload],
                          const uint8_t block[kRegionBlockSize],
                          const runtime_stream_object& stream,
                          uint64_t file_tag, uint8_t sid,
                          uint64_t block_index);

} // namespace magic_blob
