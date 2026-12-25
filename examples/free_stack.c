// expect: invalid-free
// A cleanup path frees a buffer that lives on the stack.
#include <stdlib.h>
#include <string.h>

static void process(int use_heap) {
    char local[64];
    char *buf = use_heap ? malloc(64) : local;
    memset(buf, 0, 64);
    free(buf);  // bug: buf may be the stack array
}

int main(void) {
    process(1);
    process(0);
    return 0;
}
