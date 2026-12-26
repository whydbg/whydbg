// expect: use-after-free
// instant: memory-corruption
// Use-after-free demo: a dangling `user` pointer calls through memory
// that a later allocation has overwritten.
//
// Build: gcc -g -O0 -fno-omit-frame-pointer -o uaf uaf.c
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct user {
    char name[16];
    void (*greet)(struct user *);
};

struct note {
    char text[24];
};

static void say_hello(struct user *u) { printf("hello, %s\n", u->name); }

static struct user *login(const char *name) {
    struct user *u = malloc(sizeof *u);
    strncpy(u->name, name, sizeof u->name - 1);
    u->name[sizeof u->name - 1] = '\0';
    u->greet = say_hello;
    return u;
}

static void logout(struct user *u) {
    free(u);  // bug: caller keeps using u afterwards
}

static struct note *write_note(const char *text) {
    struct note *n = malloc(sizeof *n);  // same size class: reuses u's chunk
    memcpy(n->text, text, sizeof n->text);
    return n;
}

int main(void) {
    struct user *u = login("alice");
    u->greet(u);

    logout(u);
    struct note *n = write_note("AAAAAAAAAAAAAAAABBBBBBBB");

    u->greet(u);  // crash: greet now holds "BBBBBBBB"
    free(n);
    return 0;
}
