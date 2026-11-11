//
// Created by Wihy on 11/11/26.
//

#include "siphash.h"

#define ROTL(x, b) (uint64_t)(((x) << (b)) | ((x) >> (64 - (b))))

#define SIPROUND do {                                            \
    v0 += v1; v1 = ROTL(v1, 13); v1 ^= v0; v0 = ROTL(v0, 32);    \
    v2 += v3; v3 = ROTL(v3, 16); v3 ^= v2;                       \
    v0 += v3; v3 = ROTL(v3, 21); v3 ^= v0;                       \
    v2 += v1; v1 = ROTL(v1, 17); v1 ^= v2; v2 = ROTL(v2, 32);    \
} while (0)

/* Generates a SipHash-c-d over exactly two 64-bit words.
 * Message is 16 bytes, so the blocks are: a, b, and the length-tagged
 * final block (16 << 56) with no leftover bytes to pad. */
#define DEFINE_SIPHASH(name, C_ROUNDS, D_ROUNDS)                            \
uint64_t name(const siphash_key key, const uint64_t a, const uint64_t b) {  \
    uint64_t v0 = 0x736f6d6570736575ULL ^ key.k0;                           \
    uint64_t v1 = 0x646f72616e646f6dULL ^ key.k1;                           \
    uint64_t v2 = 0x6c7967656e657261ULL ^ key.k0;                           \
    uint64_t v3 = 0x7465646279746573ULL ^ key.k1;                           \
                                                                            \
    const uint64_t blocks[3] = { a, b, (uint64_t)16 << 56 };                \
                                                                            \
    for (int i = 0; i < 3; i++) {                                           \
        v3 ^= blocks[i];                                                    \
        for (int r = 0; r < (C_ROUNDS); r++) SIPROUND;                      \
        v0 ^= blocks[i];                                                    \
    }                                                                       \
                                                                            \
    v2 ^= 0xff;                                                             \
    for (int r = 0; r < (D_ROUNDS); r++) SIPROUND;                          \
                                                                            \
    return v0 ^ v1 ^ v2 ^ v3;                                               \
}

DEFINE_SIPHASH(siphash13_2x64, 1, 3)
