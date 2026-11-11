//
// Created by Wihy on 9/20/26.
//

#ifndef SECUREMALLOC_UTILS_H
#define SECUREMALLOC_UTILS_H
#include <stddef.h>

#include "siphash.h"

size_t max(size_t a, size_t b);

/* Keyed heap cookie. Binds the chunk to both its address and its size, so a
 * disclosed cookie cannot be replayed at another address or with a forged
 * size. Never returns 0 — 0 is the "chunk is in use, no cookie" sentinel.
 * Pass the FLAG-MASKED size (CHUNK_SIZE), never chunk->size: the PREVINUSE
 * flag mutates the low bits while a chunk is linked. */
size_t compute_cookie(siphash_key key, size_t addr, size_t size);
void hexdump(void *ptr, size_t size);
void die(const char* message);


#endif //SECUREMALLOC_UTILS_H
