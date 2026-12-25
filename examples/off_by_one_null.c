// expect: heap-overflow
// A buffer sized by strlen() has no room for the terminating NUL, which lands
// on the low byte of the next chunk's size field ("poison null byte").
#include <stdlib.h>
#include <string.h>

struct cache {
    char *label;
    char *blob;
};

static void cache_init(struct cache *c, const char *name) {
    c->label = malloc(strlen(name));  // bug: no room for the NUL
    c->blob = malloc(0x500);
    memset(c->blob, 0, 0x500);
    strcpy(c->label, name);
}

int main(void) {
    struct cache c;
    cache_init(&c, "user-profile-cache-entry");  // 24 chars
    free(c.blob);  // aborts: blob's size lost its low byte
    free(c.label);
    return 0;
}
