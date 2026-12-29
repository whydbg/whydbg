// expect: out-of-bounds
/* A sample index is trusted as-is and used to read an array without a bound
 * check. The index is far past the small allocation, so the load lands well
 * outside it -- an out-of-bounds read. whydbg names the base pointer and the
 * index that carried it out of range, with no heap tracking needed. */
#include <stdlib.h>
int main(void) {
    long *samples = malloc(8 * sizeof(long));  /* room for 8 samples */
    long i = 100000;                           /* a bogus index, e.g. from input */
    return (int)samples[i];                    /* reads ~800 KB past the block */
}
