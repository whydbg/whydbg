/* A use-after-free that does NOT crash: the freed block is read at offset 16
 * (a function pointer past a data field) while still mapped, so the program
 * runs to a clean exit. whydbg's guard must catch it live anyway -- proof that
 * it covers the whole freed block, not just its first field. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct session { char user[16]; int (*auth)(struct session *); long token; };

static int allow(struct session *s) { return s->token == 0x1337; }

static struct session *open_session(const char *u) {
    struct session *s = malloc(sizeof *s);
    strncpy(s->user, u, sizeof s->user - 1);
    s->user[sizeof s->user - 1] = 0;
    s->auth = allow;
    s->token = 0x1337;
    return s;
}

int main(void) {
    struct session *s = open_session("guest");
    free(s);
    if (s->auth(s))                 /* use-after-free: reads s->auth (offset 16) */
        printf("welcome %s\n", s->user);
    return 0;
}
