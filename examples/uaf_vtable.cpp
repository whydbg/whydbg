// expect: use-after-free
// instant: memory-corruption
// A virtual call through a deleted object whose memory now holds a string.
#include <cstdio>
#include <cstdlib>
#include <cstring>

struct Animal {
    virtual void speak() = 0;
    virtual ~Animal() {}
    char name[8];
};

struct Dog : Animal {
    void speak() override { std::puts("woof"); }
};

static char *make_title(const char *s) {
    char *t = static_cast<char *>(std::malloc(sizeof(Dog)));
    std::memcpy(t, s, sizeof(Dog));
    return t;
}

int main() {
    Animal *pet = new Dog();
    pet->speak();
    delete pet;  // bug: pet is used again below
    char *title = make_title("AAAAAAAAAAAAAAA");
    pet->speak();  // crash: vtable pointer is now "AAAAAAAA"
    std::free(title);
    return 0;
}
