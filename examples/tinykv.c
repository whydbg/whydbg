// expect: use-after-free
// instant: memory-corruption
// tinykv: a small in-memory key-value store with an open-addressing table.
//
// A "watch" keeps a pointer to a slot so it can fire a callback when the key
// changes. Inserting more keys grows the table, which moves every slot to a
// new array and frees the old one. The watch still points into the old array.
// Later a journal page reuses that memory, and firing the watch jumps through
// journal text.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct slot {
    char *key;
    char *value;
    void (*on_change)(struct slot *);
    uint64_t version;
};

struct kv {
    struct slot *slots;
    size_t cap, len;
};

static uint64_t hash(const char *s) {
    uint64_t h = 1469598103934665603ull;
    while (*s)
        h = (h ^ (unsigned char)*s++) * 1099511628211ull;
    return h;
}

static struct slot *find_slot(struct slot *slots, size_t cap, const char *key) {
    for (size_t i = hash(key) & (cap - 1);; i = (i + 1) & (cap - 1))
        if (!slots[i].key || strcmp(slots[i].key, key) == 0)
            return &slots[i];
}

static void kv_grow(struct kv *kv) {
    size_t ncap = kv->cap * 2;
    struct slot *ns = calloc(ncap, sizeof *ns);
    for (size_t i = 0; i < kv->cap; i++)
        if (kv->slots[i].key)
            *find_slot(ns, ncap, kv->slots[i].key) = kv->slots[i];
    free(kv->slots);  // every pointer into the old array is now dangling
    kv->slots = ns;
    kv->cap = ncap;
}

static struct slot *kv_put(struct kv *kv, const char *key, const char *value) {
    if ((kv->len + 1) * 4 > kv->cap * 3)
        kv_grow(kv);
    struct slot *s = find_slot(kv->slots, kv->cap, key);
    if (!s->key) {
        s->key = strdup(key);
        kv->len++;
    } else {
        free(s->value);
    }
    s->value = strdup(value);
    s->version++;
    if (s->on_change)
        s->on_change(s);
    return s;
}

static void log_change(struct slot *s) {
    if (s->version % 64 == 0)
        printf("%s -> %s (v%llu)\n", s->key, s->value, (unsigned long long)s->version);
}

#define JOURNAL_PAGE 512

struct journal {
    char *pages[64];
    int n;
};

static void journal_flush(struct journal *j, int upto) {
    char *page = malloc(JOURNAL_PAGE);
    int off = 0;
    for (int i = upto - 50; i < upto && off < JOURNAL_PAGE - 40; i++)
        off += snprintf(page + off, JOURNAL_PAGE - off, "put session/%04d/user;", i);
    j->pages[j->n++] = page;
}

struct watch {
    struct slot *slot;  // bug: points into kv->slots, which kv_grow frees
};

static struct watch watch_key(struct kv *kv, const char *key) {
    struct slot *s = find_slot(kv->slots, kv->cap, key);
    s->on_change = log_change;
    return (struct watch){s};
}

int main(void) {
    struct kv kv = {calloc(16, sizeof(struct slot)), 16, 0};
    kv_put(&kv, "config/mode", "fast");
    struct watch w = watch_key(&kv, "config/mode");

    struct journal j = {0};
    char key[32], value[48];
    for (int i = 0; i < 400; i++) {
        snprintf(key, sizeof key, "session/%04d/user", i);
        snprintf(value, sizeof value, "user-%d@example.com", i * 7919 % 10007);
        kv_put(&kv, key, value);
        if (i % 50 == 49)
            journal_flush(&j, i + 1);
    }
    w.slot->version++;
    w.slot->on_change(w.slot);  // crash
    return 0;
}
