// expect: control-flow-hijack
// asan: stack-buffer-overflow
// cflags: -fno-stack-protector
/* The classic CTF stack overflow, without a canary: a request is copied into
 * a 32-byte buffer with strcpy. The input here is a `cyclic` pattern (what
 * pwntools and pwndbg generate), so the crash names the offset of the bytes
 * that became the return address. */
#include <stdio.h>
#include <string.h>

static const char *request =
    "aaaabaaacaaadaaaeaaafaaagaaahaaaiaaajaaakaaalaaamaaanaaaoaaapaaaqaaaraaasaaataaauaaavaaawaaaxaaayaaazaabbaabcaabdaabeaabfaabgaabhaabiaabjaabkaablaabmaabnaaboaab";

static void greet(const char *name) {
    char buf[32];
    strcpy(buf, name);  /* bug: no bound */
    printf("hello %.8s\n", buf);
}

static int serve(void) {
    greet(request);
    return 0;
}

int main(void) {
    return serve();
}
