// expect: null-deref
// A lookup returns NULL for a missing key and the caller does not check.
#include <stdio.h>
#include <string.h>

struct entry {
    const char *key;
    int value;
};

static struct entry table[] = {{"alpha", 1}, {"beta", 2}};

static struct entry *lookup(const char *key) {
    for (size_t i = 0; i < sizeof table / sizeof table[0]; i++)
        if (strcmp(table[i].key, key) == 0)
            return &table[i];
    return NULL;
}

int main(void) {
    struct entry *e = lookup("gamma");
    printf("%d\n", e->value);  // crash: e is NULL
    return 0;
}
