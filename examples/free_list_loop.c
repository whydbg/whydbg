// expect: use-after-free
// glibc-2.23: skip          (the fastbin keeps n->next intact: no crash)
// glibc-2.27-aarch64: double-free   (the unwinder cannot leave free(): the pointer is unknown)
// glibc-2.27-x86_64: use-after-free  (n->next still reads the freed-then-reused chunk)
// Freeing a linked list reads n->next after free(n).
#include <stdio.h>
#include <stdlib.h>

struct node {
    int value;
    struct node *next;
};

static struct node *push(struct node *head, int v) {
    struct node *n = malloc(sizeof *n);
    n->value = v;
    n->next = head;
    return n;
}

static void free_list(struct node *head) {
    for (struct node *n = head; n; n = n->next)  // bug: n->next read after free(n)
        free(n);
}

int main(void) {
    struct node *list = NULL;
    for (int i = 0; i < 5; i++)
        list = push(list, i);
    printf("head=%d\n", list->value);
    free_list(list);
    return 0;
}
