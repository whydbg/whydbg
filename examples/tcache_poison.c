// expect: heap-overflow
// cflags: -fno-stack-protector
/* A CTF-style heap bug: a name is copied into a 24-byte block without a
 * length check, runs over the next chunk (already freed into tcache) and
 * replaces its free-list link. The next two mallocs of that size hand out
 * the overwritten address: tcache poisoning. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct note { char text[24]; };

int main(void) {
    struct note *a = malloc(sizeof *a);
    struct note *b = malloc(sizeof *b);
    struct note *c = malloc(sizeof *c);
    free(c);
    free(b);  /* tcache[0x20]: b -> c */
    /* bug: 40 bytes into a 24-byte block: over b's size field and its link */
    memcpy(a->text, "AAAAAAAAAAAAAAAAAAAAAAAA" "\x21\0\0\0\0\0\0\0" "BBBBBBBB", 40);
    struct note *x = malloc(sizeof *x);  /* b */
    struct note *y = malloc(sizeof *y);  /* the poisoned address */
    strcpy(y->text, "pwned");
    printf("%p %p %s\n", (void *)x, (void *)y, y->text);
    return 0;
}
