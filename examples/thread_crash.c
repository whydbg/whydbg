// expect: null-deref
// The crash happens on a worker thread, not main: whydbg names the thread.
#include <pthread.h>

static int *p;

static void *worker(void *arg) {
    (void)arg;
    return (void *)(long)*p;   // SIGSEGV here, on the worker thread (p is NULL)
}

int main(void) {
    pthread_t t;
    pthread_create(&t, NULL, worker, NULL);
    pthread_join(t, NULL);
    return 0;
}
