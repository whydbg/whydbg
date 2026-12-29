// expect: divide-by-zero
// skip-arch: aarch64,arm64
// A plain integer divide by zero. Only x86 traps it as SIGFPE; on aarch64 the
// CPU returns a result and the program keeps running, so this crash is x86-only
// and the harness skips it on aarch64.
int main(int argc, char **argv) {
    int zero = argc - 1;   // 0 when the program is run with no arguments
    return 5 / zero;
}
