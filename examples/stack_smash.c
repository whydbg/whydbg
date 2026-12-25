// expect: stack-buffer-overflow
// A fixed-size stack buffer is overrun; the stack protector aborts on return.
#include <stdio.h>
#include <string.h>

static int parse_name(const char *input) {
    char name[16];
    strcpy(name, input);  // bug: no bound
    return (int)strlen(name);
}

int main(void) {
    printf("%d\n", parse_name("this-name-is-much-longer-than-sixteen-bytes"));
    return 0;
}
