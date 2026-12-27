/* Objects with a recognisable layout, for `why struct` and `why export`:
 * a list of items, each with a name, a next pointer, a callback, a count and
 * a label string. It crashes at the end (a NULL callback) so that GDB stops. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct item {
    char name[16];
    struct item *next;
    void (*show)(struct item *);
    size_t count;
    const char *label;
};

static void show_item(struct item *it) { printf("%s x%zu (%s)\n", it->name, it->count, it->label); }

static struct item *add(struct item *head, const char *name, size_t count) {
    struct item *it = malloc(sizeof *it);
    strncpy(it->name, name, sizeof it->name - 1);
    it->name[15] = 0;
    it->next = head;
    it->show = show_item;
    it->count = count;
    it->label = count > 2 ? "many" : "few";
    return it;
}

int main(void) {
    struct item *list = NULL;
    list = add(list, "apple", 3);
    list = add(list, "pear", 1);
    list = add(list, "plum", 7);
    for (struct item *it = list; it; it = it->next)
        it->show(it);
    list->next->show = NULL;  /* the bug */
    for (struct item *it = list; it; it = it->next)
        it->show(it);
    return 0;
}
