// expect: heap-overflow
// A buffer is shrunk with realloc, but the code still writes the old length.
#include <stdlib.h>
#include <string.h>

int main(void) {
    size_t cap = 256;
    char *buf = malloc(cap);
    memset(buf, 'x', cap);
    buf = realloc(buf, 32);  // shrink
    char *other = malloc(216);  // takes the piece realloc split off
    memset(buf, 'y', cap);  // bug: cap is stale
    free(other);
    free(buf);
    return 0;
}
