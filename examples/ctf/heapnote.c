/* A typical CTF heap challenge: a note manager whose `delete` forgets to
 * clear the pointer, so `edit` writes into a freed note (use-after-free).
 * Build it stripped against an old glibc to see what whydbg says without
 * symbols or source:
 *
 *   gcc -O0 -o heapnote heapnote.c && strip heapnote
 *   gdb ./heapnote -ex 'run < poison.txt'
 *
 * poison.txt frees two notes, overwrites the second one's tcache link with
 * "AAAAAAAA" through `edit`, and allocates twice: tcache poisoning. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *notes[8];

static int ask(const char *what) {
    char line[32];
    printf("%s> ", what);
    if (!fgets(line, sizeof line, stdin))
        exit(0);
    return atoi(line);
}

static void read_text(char *dst) {
    char line[256];
    if (!fgets(line, sizeof line, stdin))
        exit(0);
    line[strcspn(line, "\n")] = 0;
    strcpy(dst, line);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    for (;;) {
        int op = ask("1 add / 2 delete / 3 edit / 4 show");
        int i = ask("index") & 7;
        if (op == 1) {
            notes[i] = malloc(ask("size"));
            read_text(notes[i]);
        } else if (op == 2) {
            free(notes[i]);  /* bug: notes[i] keeps the freed pointer */
        } else if (op == 3) {
            read_text(notes[i]);  /* use-after-free write once deleted */
        } else if (op == 4) {
            puts(notes[i]);
        }
    }
}
