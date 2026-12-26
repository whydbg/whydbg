// expect: use-after-free
// instant: memory-corruption
// An unsubscribed listener is freed but stays in the registry.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct listener {
    void (*on_event)(struct listener *, int);
    char tag[16];
};

struct registry {
    struct listener *items[8];
    int n;
};

static void print_event(struct listener *l, int ev) { printf("%s got %d\n", l->tag, ev); }

static struct listener *subscribe(struct registry *r, const char *tag) {
    struct listener *l = malloc(sizeof *l);
    l->on_event = print_event;
    snprintf(l->tag, sizeof l->tag, "%s", tag);
    r->items[r->n++] = l;
    return l;
}

static void unsubscribe(struct listener *l) {
    free(l);  // bug: not removed from the registry
}

static void dispatch(struct registry *r, int ev) {
    for (int i = 0; i < r->n; i++) {
        struct listener *l = r->items[i];
        l->on_event(l, ev);
    }
}

int main(void) {
    struct registry reg = {0};
    subscribe(&reg, "audit");
    struct listener *ui = subscribe(&reg, "ui");
    dispatch(&reg, 1);
    unsubscribe(ui);
    char *note = malloc(sizeof(struct listener));
    memset(note, 'N', sizeof(struct listener));
    dispatch(&reg, 2);  // crash
    free(note);
    return 0;
}
