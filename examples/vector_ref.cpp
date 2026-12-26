// expect: use-after-free
// instant: memory-corruption
// A reference into a std::vector dangles after push_back reallocates it.
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

struct Plugin {
    void (*init)(Plugin &);
    char name[16];
};

static void hello(Plugin &p) { std::printf("init %s\n", p.name); }

int main() {
    std::vector<Plugin> plugins;
    plugins.push_back(Plugin{hello, "core"});
    Plugin &core = plugins[0];
    plugins.push_back(Plugin{hello, "net"});  // reallocates: core dangles
    std::vector<char> scratch(sizeof(Plugin), 'Z');  // reuses the old storage
    core.init(core);  // crash
    return 0;
}
