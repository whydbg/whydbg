// expect: double-free
// Two owners delete the same object.
#include <cstdio>

struct Buffer {
    char data[24];
};

struct Owner {
    Buffer *buf;
    ~Owner() { delete buf; }
};

int main() {
    Buffer *shared = new Buffer();
    {
        Owner a{shared};
        Owner b{shared};  // bug: both think they own it
        std::puts("two owners");
    }
    return 0;
}
