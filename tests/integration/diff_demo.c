/* One input crashes, another does not: `why diff` shows where they split.
 * Builds a list of n nodes, then always dereferences the first two. With
 * n >= 2 that is fine; with n < 2 the second node is NULL and it crashes. */
#include <stdio.h>
#include <stdlib.h>

struct node { int v; struct node *next; };

int main(void) {
    int n = 0;
    if (scanf("%d", &n) != 1) return 1;
    struct node *head = NULL;
    for (int i = 0; i < n; i++) {
        struct node *x = malloc(sizeof *x);
        x->v = i;
        x->next = head;
        head = x;
    }
    int sum = head->v + head->next->v;   /* bug: assumes at least two nodes */
    printf("sum=%d\n", sum);
    return 0;
}
