// expect: type-confusion
/* Each event slot holds either a callback or a pointer to a listener object,
 * told apart by a tag. One registration path sets the callback but leaves the
 * tag saying "object", so the dispatcher reads the function's machine code as
 * a listener struct and follows a garbage `next` pointer. */
#include <stdio.h>
#include <stdlib.h>

struct listener {
    const char *name;
    struct listener *next;
    int hits;
};

enum kind { CALLBACK, OBJECT };

struct slot {
    enum kind kind;
    union {
        void (*fn)(int);
        struct listener *obj;
    } u;
};

static void on_tick(int n) { printf("tick %d\n", n); }

static struct slot slots[3];

static void add_callback(int i, void (*fn)(int)) {
    slots[i].u.fn = fn;  /* bug: forgets slots[i].kind = CALLBACK */
}

static void add_listener(int i, const char *name) {
    struct listener *l = calloc(1, sizeof *l);
    l->name = name;
    slots[i].kind = OBJECT;
    slots[i].u.obj = l;
}

static void dispatch(int n) {
    for (int i = 0; i < 3; i++) {
        if (slots[i].kind == CALLBACK) {
            slots[i].u.fn(n);
            continue;
        }
        struct listener *l = slots[i].u.obj;
        l->hits++;
        if (l->next)
            printf("%s -> %s\n", l->name, l->next->name);
    }
}

int main(void) {
    add_listener(0, "audio");
    add_listener(1, "video");
    slots[2].kind = OBJECT;  /* slot 2 was an object before */
    add_callback(2, on_tick);
    dispatch(1);
    return 0;
}
