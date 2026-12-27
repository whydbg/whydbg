// why is <expr> demo: p becomes NULL, then is dereferenced. Ask the debugger
// why p is 0 and it reverse-executes to the write.
#include <stdlib.h>

struct node { struct node *next; int val; };

static struct node *advance(struct node *n) { return n->next; }  // returns NULL

int main(void) {
    struct node a = { 0, 42 };   // a.next = NULL
    struct node *p = &a;
    p = advance(p);              // p becomes NULL here
    return p->val;               // SIGSEGV: deref NULL
}
