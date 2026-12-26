// expect: use-after-free
// instant: memory-corruption
// A tiny inventory. It crashes after a few items are added. Why?
//
//   whydbg prog.c
//   (gdb) run
//   (gdb) why explain      or   why tui
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct item {
    char name[16];
    void (*use)(struct item *);
};

struct inventory {
    struct item *items;
    size_t len, cap;
};

static void eat(struct item *it) { printf("you eat the %s\n", it->name); }

static struct item *add(struct inventory *inv, const char *name) {
    if (inv->len == inv->cap) {
        inv->cap = inv->cap ? inv->cap * 2 : 1;
        inv->items = realloc(inv->items, inv->cap * sizeof *inv->items);
    }
    struct item *it = &inv->items[inv->len++];
    strncpy(it->name, name, sizeof it->name - 1);
    it->name[sizeof it->name - 1] = '\0';
    it->use = eat;
    return it;
}

static char *log_line(const char *msg) {
    char *line = malloc(24);
    snprintf(line, 24, "[log] %-30s", msg);
    return line;
}

int main(void) {
    struct inventory inv = {0};
    struct item *favorite = add(&inv, "apple");
    favorite->use(favorite);

    add(&inv, "bread");
    add(&inv, "cheese");
    char *line = log_line("added bread and cheese");
    puts(line);

    favorite->use(favorite);
    free(line);
    free(inv.items);
    return 0;
}
