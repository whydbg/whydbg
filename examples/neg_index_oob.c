// expect: out-of-bounds
/* A signed length underflows (`have - want` goes negative, a classic off-by
 * when a count is subtracted the wrong way) and the negative value is used as
 * an array index. `buf[idx]` with a large negative idx lands far before the
 * block -- an out-of-bounds write, not a null dereference. whydbg names the
 * base pointer and the index that carried it out of range, with no heap
 * tracking needed. */
#include <stdlib.h>
int main(void) {
    long *buf = malloc(64 * sizeof(long));
    long have = 3, want = 100003;
    long idx = have - want;   /* -100000 */
    buf[idx] = 0x41;          /* &buf[-100000] is ~800 KB before buf */
    free(buf);
    return 0;
}
