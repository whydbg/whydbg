/* recparse: a tiny record parser with three real bugs, for `whydbg triage`.
 *
 * Input file (argv[1]) is a list of records: one opcode byte, then a payload.
 *   H              create the handler object
 *   X              drop the handler (bug: the pointer is kept)
 *   S <len> <data> store a string (malloc(len), copy data)
 *   C              call the handler
 *   R              print a report, which also calls the handler
 *   N <len> <data> set the name (bug: copies len bytes into a 16-byte block)
 *   F              flush: frees the owner record that follows the name
 *   G <key>        get a config value (bug: unknown keys give NULL)
 *
 * Fuzzers find each bug through several paths, so the stacks differ while
 * the root cause is the same.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct handler {
    char name[16];
    void (*fn)(struct handler *);
};

struct config { const char *key; const char *value; };

static struct handler *handler;
static char *name, *owner;
static char *strings[64];
static int nstrings;
static const struct config configs[] = {{"mode", "fast"}, {"level", "3"}};

static void on_default(struct handler *h) { printf("handler %s\n", h->name); }

static const struct config *config_find(char key) {
    for (size_t i = 0; i < sizeof configs / sizeof *configs; i++)
        if (configs[i].key[0] == key)
            return &configs[i];
    return NULL;  /* bug: callers do not check */
}

static void report(void) {
    printf("report:\n");
    if (handler)
        handler->fn(handler);  /* use after free when X came first */
}

static size_t payload(const unsigned char *p, size_t left, size_t *len) {
    if (left < 1)
        return 0;
    *len = p[0];
    return *len + 1 <= left ? *len : left - 1;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s input\n", argv[0]);
        return 2;
    }
    FILE *f = fopen(argv[1], "rb");
    if (!f) {
        perror(argv[1]);
        return 2;
    }
    unsigned char buf[4096];
    size_t n = fread(buf, 1, sizeof buf, f), i = 0;
    fclose(f);

    while (i < n) {
        unsigned char op = buf[i++];
        size_t len = 0, got;
        switch (op) {
        case 'H':
            handler = malloc(sizeof *handler);
            strcpy(handler->name, "main");
            handler->fn = on_default;
            break;
        case 'X':
            free(handler);  /* bug: handler still points to the freed block */
            break;
        case 'S':
            got = payload(buf + i, n - i, &len);
            if (nstrings < 64) {
                char *s = malloc(len ? len : 1);
                memcpy(s, buf + i + 1, got);
                strings[nstrings++] = s;
            }
            i += got + 1;
            break;
        case 'C':
            if (handler)
                handler->fn(handler);  /* use after free when X came first */
            break;
        case 'R':
            report();
            break;
        case 'N':
            got = payload(buf + i, n - i, &len);
            name = malloc(16);
            owner = malloc(16);
            strcpy(owner, "owner");
            memcpy(name, buf + i + 1, got);  /* bug: no check against 16 */
            i += got + 1;
            break;
        case 'F':
            free(owner);
            owner = NULL;
            break;
        case 'G':
            if (i < n) {
                const struct config *c = config_find(buf[i++]);
                printf("%s\n", c->value);  /* null dereference for unknown keys */
            }
            break;
        default:
            break;
        }
    }
    free(owner);
    free(name);
    return 0;
}
