#include "blob_tool.h"
#include "magic_blob/magic_blob.h"
#include <iomanip>
#include <iostream>

static uint32_t u32(const uint8_t* p) { return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24; }
static uint64_t u64(const uint8_t* p) { return uint64_t(u32(p)) | uint64_t(u32(p + 4)) << 32; }
static bool bit(const uint8_t* p, uint32_t i) { return (p[i >> 3] >> (i & 7)) & 1; }

int main(int argc, char** argv) {
    if (argc != 2) { std::cerr << "usage: magicblob-export <decrypted-blob>\n"; return 2; }
    auto blob = read_file(argv[1]);
    if (!blob_is_plaintext(blob.data(), blob.size())) {
        std::cerr << "input is not an authenticated decrypted magic blob\n"; return 1;
    }
    const uint8_t* p = blob.data();
    uint32_t a_n = u32(p + 0x1c), value_n = u32(p + 0x20), record_n = u32(p + 0x24);
    uint64_t ab = (a_n + 359) / 360, bb = (record_n + 447) / 448;
    uint64_t bbase = ab * 0xfe0, cbase = (ab + bb) * 0xfe0;
    (void)cbase;
    std::cout << "[\n";
    bool comma = false;
    for (uint64_t block = 0; block < ab; ++block) {
        const uint8_t* a = p + 0x28 + block * 0xfe0;
        const uint8_t* ba = a + 0xf00;
        const uint8_t* bbm = a + 0xf3c;
        uint32_t base = u32(a + 0xf78);
        for (uint32_t slot = 0; slot < 480; ++slot) {
            if (!bit(ba, slot) || !bit(bbm, slot)) continue;
            uint32_t rank = 0;
            for (uint32_t i = 0; i < slot; ++i) rank += bit(bbm, i);
            uint64_t t = uint64_t(base) + rank;
            if (t >= value_n) continue;
            const uint8_t* vb = p + 0x28 + (t / 34) * 0xfe0;
            uint16_t ri = uint16_t(vb[0xf7c + 2 * (t % 34)] | uint16_t(vb[0xf7d + 2 * (t % 34)]) << 8);
            if (ri >= record_n) continue;
            uint64_t roff = 0x28 + bbase + (ri / 448) * 0xfe0 + (ri % 448) * 9;
            uint64_t rva = u64(p + roff), key = u64(a + 8 * slot);
            if (comma) std::cout << ",\n";
            comma = true;
            std::cout << "  {\"name\":\"0x" << std::hex << std::setw(16) << std::setfill('0') << key
                      << "\",\"type\":\"" << std::dec << unsigned(p[roff + 8]) << "\",\"rva\":\"0x"
                      << std::hex << rva << "\"}";
        }
    }
    std::cout << "\n]\n";
}
