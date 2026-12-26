// expect: use-after-free
// instant: memory-corruption
// A stale session pointer writes into memory that now belongs to the config.
// The crash happens later, in config code that did nothing wrong.
#include <stdio.h>
#include <stdlib.h>

struct session {
    long last_seen;
    char user[16];
};

struct config {
    void (*on_reload)(struct config *);
    char path[16];
};

static void reload(struct config *c) { printf("reload %s\n", c->path); }

static struct session *session_open(void) {
    struct session *s = calloc(1, sizeof *s);
    return s;
}

static void session_close(struct session *s) { free(s); }

static void touch(struct session *s, long now) {
    s->last_seen = now;  // bug when s is closed
}

static struct config *config_load(void) {
    struct config *c = malloc(sizeof *c);
    c->on_reload = reload;
    snprintf(c->path, sizeof c->path, "/etc/app.conf");
    return c;
}

int main(void) {
    struct session *s = session_open();
    session_close(s);
    struct config *cfg = config_load();  // reuses the session's chunk
    touch(s, 0x5eed1234);
    cfg->on_reload(cfg);  // crash
    return 0;
}
