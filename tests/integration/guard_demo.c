// why guard demo: a use-after-free that touches the freed block's first field.
// Run it under the guard and it stops at the use, before any crash.
#include <stdlib.h>
#include <string.h>

struct conn {
    void (*close)(struct conn *);
    char host[24];
};

static void do_close(struct conn *c) { (void)c; }

int main(void) {
    struct conn *c = malloc(sizeof *c);
    c->close = do_close;
    strcpy(c->host, "db");
    free(c);
    c->close(c);   // use-after-free: calls through c->close of a freed block
    return 0;
}
