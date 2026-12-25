// expect: invalid-free
// The pointer passed to free() is not the one malloc() returned.
#include <stdlib.h>
#include <string.h>

struct packet {
    char header[8];
    char body[24];
};

static char *body_of(struct packet *p) { return p->body; }

int main(void) {
    struct packet *p = malloc(sizeof *p);
    memset(p, 0, sizeof *p);
    char *body = body_of(p);
    free(body);  // bug: should be free(p)
    return 0;
}
