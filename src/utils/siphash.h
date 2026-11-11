//
// Created by Wihy on 11/11/26.
//

#ifndef SECUREMALLOC_SIPHASH_H
#define SECUREMALLOC_SIPHASH_H
#include <stdint.h>

typedef struct {
    uint64_t k0;
    uint64_t k1;
} siphash_key;

uint64_t siphash13_2x64(siphash_key key, uint64_t a, uint64_t b);

#endif //SECUREMALLOC_SIPHASH_H