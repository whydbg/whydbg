// expect: heap-overflow
// A loop writes one element past the end of a heap array.
#include <stdint.h>
#include <stdlib.h>

struct stats {
    int64_t *samples;
    int count;
};

static void record(struct stats *s) {
    for (int i = 0; i <= s->count; i++)  // bug: <= instead of <
        s->samples[i] = 1000 + i * 37;
}

int main(void) {
    struct stats st = {malloc(3 * sizeof(int64_t)), 3};
    char *name = malloc(16);
    record(&st);
    free(name);  // aborts: name's chunk header was overwritten by samples[3]
    free(st.samples);
    return 0;
}
