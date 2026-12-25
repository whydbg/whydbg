// expect: heap-overflow
// Copying a long input overruns a buffer and the handler object behind it.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct handler {
    void (*fn)(const char *);
};

static void greet(const char *s) { printf("hi %s\n", s); }

static void read_input(char *dst, const char *src, size_t n) {
    memcpy(dst, src, n);  // bug: n is the input size, not the buffer size
}

int main(void) {
    const char *input = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABBBBBBBB";
    char *buf = malloc(24);
    struct handler *h = malloc(sizeof *h);
    h->fn = greet;
    read_input(buf, input, strlen(input));
    h->fn(buf);  // crash: fn is "BBBBBBBB"
    return 0;
}
