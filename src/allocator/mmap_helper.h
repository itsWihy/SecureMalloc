//
// Created by Wihy on 10/5/26.
//

#ifndef SECUREMALLOC_MMAP_HELPER_H
#define SECUREMALLOC_MMAP_HELPER_H
#include <stddef.h>

#include "../utils/siphash.h"

#define MMAP_THRESHOLD (128 * 1024)
#define IS_MMAPED(sz) ((sz) & CHUNK_MMAPED)

typedef struct mmap_header {
    size_t cookie;
    size_t size;
} mmap_header;

void * mmap_allocate(size_t page_aligned_size, siphash_key key);
void mmap_free(void *ptr, size_t total_size, siphash_key key);

#endif //SECUREMALLOC_MMAP_HELPER_H
