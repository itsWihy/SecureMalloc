//
// Created by Wihy on 9/20/26.
//

#ifndef SECUREMALLOC_UTILS_H
#define SECUREMALLOC_UTILS_H
#include <stddef.h>

size_t max(size_t a, size_t b);
size_t compute_cookie(size_t secret, size_t value);
void hexdump(void *ptr, size_t size);
void die(const char* message);


#endif //SECUREMALLOC_UTILS_H
