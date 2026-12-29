// expect: invalid-free
/* A delete/delete[] mismatch. `new T[4]` on a type with a destructor stores an
 * array cookie (the element count) in front of the returned pointer, so the
 * real heap block starts 8 or 16 bytes earlier. Scalar `delete` passes the
 * user pointer straight to free(), which then reads a chunk header that is not
 * there and faults inside glibc. The pointer freed is not a valid heap block --
 * an invalid free. (The malloc+fill makes the bogus header land unmapped so the
 * crash is deterministic.) */
#include <cstdlib>
struct T {
    long a[4];
    ~T() {}            // a non-trivial destructor forces the array cookie
};
int main() {
    T *p = new T[4];
    char *q = (char *)malloc(64);
    for (int i = 0; i < 64; i++) q[i] = 0x41;
    delete p;          // bug: must be delete[] p
    return 0;
}
