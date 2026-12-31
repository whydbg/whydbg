/* Two heap bugs that do NOT crash under the normal allocator (the overrun and
 * the freed block stay mapped), but DO fault at the access under the whyguard
 * LD_PRELOAD guard allocator -- which is the point of `why guard preload`.
 *   argv[1] "uaf": use after free   ·   anything else: heap overflow */
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc > 1 && argv[1][0] == 'u') {
        char *p = malloc(32);
        free(p);
        p[0] = 0x41;                       /* use after free */
        volatile char c = p[0]; (void)c;
    } else {
        char *p = malloc(16);
        memset(p, 'A', 24);                /* 8 bytes past the end */
        volatile char c = p[20]; (void)c;
    }
    return 0;
}
