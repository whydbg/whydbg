// expect: heap-overflow
// A 32-bit size computation wraps, so the buffer is far too small.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

struct rec {
    uint64_t id;
    uint64_t value;
};

static struct rec *alloc_records(uint32_t count) {
    uint32_t bytes = count * (uint32_t)sizeof(struct rec);  // bug: wraps
    return malloc(bytes);
}

int main(void) {
    uint32_t count = 0x10000001u;
    struct rec *r = alloc_records(count);  // 16 bytes
    char *tag = malloc(16);
    for (uint32_t i = 0; i < 3; i++) {
        r[i].id = i;
        r[i].value = 0x1000 + i;
    }
    free(tag);  // aborts
    free(r);
    return 0;
}
