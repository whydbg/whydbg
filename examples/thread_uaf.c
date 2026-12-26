// expect: use-after-free
// instant: memory-corruption
// A worker thread frees a job that the main thread still uses.
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct job {
    void (*done)(struct job *);
    char name[16];
};

static void report(struct job *j) { printf("done: %s\n", j->name); }

static void *worker(void *arg) {
    struct job *j = arg;
    j->done(j);
    free(j);  // bug: main still holds j
    return NULL;
}

int main(void) {
    struct job *j = malloc(sizeof *j);
    j->done = report;
    strcpy(j->name, "resize");
    pthread_t t;
    pthread_create(&t, NULL, worker, j);
    pthread_join(t, NULL);
    char *msg = malloc(sizeof *j);
    memset(msg, 'C', sizeof *j);
    j->done(j);  // crash
    free(msg);
    return 0;
}
