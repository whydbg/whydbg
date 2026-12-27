// expect: assertion-failed
// A function asserts a precondition its caller violates; glibc aborts.
#include <assert.h>
#include <string.h>

static void use(const char *name) {
    assert(name != NULL && strlen(name) > 0);   // fails: name is empty
    (void)name;
}

int main(void) {
    use("");
    return 0;
}
