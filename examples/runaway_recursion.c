// expect: stack-exhaustion
/* A JSON-ish nesting parser with no depth limit: "[[[[..." recurses once per
 * bracket until the stack runs out. */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static const char *parse_value(const char *p, int *count);

static const char *parse_array(const char *p, int *count) {
    char scratch[64];                 /* some per-level state */
    snprintf(scratch, sizeof scratch, "level %d", *count);
    (*count)++;
    p = parse_value(p + 1, count);    /* bug: no depth limit */
    return *p == ']' ? p + 1 : p;
}

static const char *parse_value(const char *p, int *count) {
    if (*p == '[')
        return parse_array(p, count);
    return p;
}

int main(void) {
    size_t n = 50 * 1000 * 1000;
    char *doc = malloc(n + 1);
    memset(doc, '[', n);
    doc[n] = 0;
    int count = 0;
    parse_value(doc, &count);
    printf("%d levels\n", count);
    return 0;
}
