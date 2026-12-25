// expect: control-flow-hijack
// cflags: -s -no-pie
/* A cellular-automaton step writes one row too many: the copy back into the
 * 24-row grid is 25 rows long, and the 25th lands on the function pointer
 * stored right after the grid. Built stripped (-s), like a CTF binary. */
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
