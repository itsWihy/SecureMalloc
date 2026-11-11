//
// Created by Wihy on 10/5/26.
//

#include "mmap_helper.h"

#include <sys/mman.h>
#include "secure_malloc.h"
#include "../utils/utils.h"

void * mmap_allocate(const size_t page_aligned_size, const siphash_key key) {
    mmap_header *chunk = mmap(NULL, page_aligned_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

    if (chunk == MAP_FAILED)
        die("MMAP allocation failed!");

    chunk->size = page_aligned_size | CHUNK_MMAPED;
    chunk->cookie = compute_cookie(key, (size_t)chunk, page_aligned_size);
    return (char *) chunk + sizeof(mmap_header);
}

void mmap_free(void *ptr, const size_t total_size, const siphash_key key) {
    mmap_header *chunk = (mmap_header *)((char *) ptr - sizeof(mmap_header));

    if (compute_cookie(key, (size_t)chunk, total_size) != chunk->cookie)
        die("Incorrect MMAP cookie!");

    munmap(chunk, total_size);
}