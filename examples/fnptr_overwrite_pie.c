// expect: control-flow-hijack
// cflags: -s
/* The same off-by-one function-pointer overwrite as fnptr_overwrite.c, but
 * built as a position-independent executable (the modern default) instead of
 * -no-pie. On x86-64 the call is still `call *%rax`, but the pointer is loaded
 * rip-relative, so this checks that the slot is still found and the hijack is
 * named on a PIE binary -- not just the no-pie CTF build. */
#include <stdio.h>
#include <string.h>

#define ROWS 24

static struct {
    unsigned long grid[ROWS];
    void (*report)(const unsigned long *);
} state;

static unsigned long next[ROWS + 1];

static void report(const unsigned long *g) { printf("row0 = %016lx\n", g[0]); }

static void step(void) {
    for (int r = 0; r <= ROWS; r++)  /* bug: <= computes a 25th row */
        next[r] = (r ? state.grid[r - 1] : 0) ^ (state.grid[r % ROWS] << 1) ^ 0x4141414141414141UL;
    memcpy(state.grid, next, sizeof next);  /* 25 rows into 24 */
}

int main(void) {
    state.report = report;
    for (int r = 0; r < ROWS; r++)
        state.grid[r] = 0x0101010101010101UL * (unsigned long)r;
    for (int gen = 0; gen < 3; gen++)
        step();
    state.report(state.grid);
    return 0;
}
