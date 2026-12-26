// expect: uninitialized
// instant: null-deref
/* A config parser builds one entry per "key=value" line. Entries without a
 * '=' get a key but no value: new_entry() never sets `value` for them, and
 * printing the config later runs strlen on whatever malloc left there. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct entry {
    char *key;
    char *value;
    struct entry *next;
};

static struct entry *new_entry(const char *line) {
    struct entry *e = malloc(sizeof *e);
    const char *eq = strchr(line, '=');
    e->key = strndup(line, eq ? (size_t)(eq - line) : strlen(line));
    if (eq)
        e->value = strdup(eq + 1);
    /* bug: no `else e->value = NULL;` and no default either */
    e->next = NULL;
    return e;
}

static size_t width(const struct entry *e) {
    return strlen(e->key) + 1 + strlen(e->value);
}

int main(void) {
    const char *lines[] = {"name=demo", "verbose", "level=3"};
    struct entry *head = NULL, **tail = &head;
    for (int i = 0; i < 3; i++) {
        *tail = new_entry(lines[i]);
        tail = &(*tail)->next;
    }
    for (struct entry *e = head; e; e = e->next)
        printf("%-20s (%zu)\n", e->key, width(e));
    return 0;
}
