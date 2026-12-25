// expect: heap-overflow
// A name copy overruns a 24-byte buffer and smashes the next chunk's header.
// glibc notices only later, when the neighbouring block is freed.
#include <stdlib.h>
#include <string.h>

struct session {
    char *name;
    char *token;
};

static void set_name(struct session *s, const char *name) {
    strcpy(s->name, name);  // bug: no length check
}

int main(void) {
    struct session s;
    s.name = malloc(24);
    s.token = malloc(24);
    set_name(&s, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    free(s.token);  // aborts: size field of token's chunk is garbage
    free(s.name);
    return 0;
}
