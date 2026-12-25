// expect: double-free
// An error path frees a buffer that the normal cleanup path frees again.
#include <stdlib.h>
#include <string.h>

struct request {
    char *body;
};

static int parse(struct request *r) {
    if (strlen(r->body) > 4) {
        free(r->body);  // bug: freed here, pointer left dangling
        return -1;
    }
    return 0;
}

static void cleanup(struct request *r) {
    free(r->body);
}

int main(void) {
    struct request r;
    r.body = malloc(32);
    strcpy(r.body, "too long");
    parse(&r);
    cleanup(&r);
    return 0;
}
