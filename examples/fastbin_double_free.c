// expect: double-free
// With the tcache full, a double free reaches the fastbin check.
#include <stdlib.h>

int main(void) {
    void *keep[7];
    for (int i = 0; i < 7; i++)
        keep[i] = malloc(40);
    void *a = malloc(40);
    for (int i = 0; i < 7; i++)
        free(keep[i]);  // fills the 0x30 tcache bin
    free(a);
    free(a);  // bug: aborts with "double free or corruption (fasttop)"
    return 0;
}
