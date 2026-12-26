/* whydbg heap-event log, loaded with LD_PRELOAD.
 *
 * Records every malloc/calloc/realloc/free (and the memalign family) with
 * its return addresses into an append-only log in this process's memory.
 * GDB reads the log when the program stops, so tracking costs a few
 * microseconds per call instead of two debugger stops.
 *
 * GDB finds the log through these symbols:
 *   whydbg_log    array of struct whydbg_ev
 *   whydbg_n      number of slots taken (a slot with kind 0 is not written yet)
 *   whydbg_cap    capacity; past it events are counted but not kept
 *   whydbg_event  called after event #seq when seq == whydbg_stop_seq, or
 *                 after every event when whydbg_every is set (GDB breaks here)
 *   whydbg_stop_seq, whydbg_every
 *                 start from $WHYDBG_STOP_SEQ and $WHYDBG_EVERY; GDB may
 *                 rewrite them while the program is stopped
 *
 * The real allocator is reached through glibc's __libc_* entry points, so no
 * dlsym (which itself allocates) is needed. */
#define _GNU_SOURCE
#include <errno.h>
#include <execinfo.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

extern void *__libc_malloc(size_t);
extern void *__libc_calloc(size_t, size_t);
extern void *__libc_realloc(void *, size_t);
extern void __libc_free(void *);
extern void *__libc_memalign(size_t, size_t);

#define NPC 12

enum { EV_MALLOC = 1, EV_CALLOC, EV_REALLOC, EV_FREE, EV_REALLOC_FREE };

struct whydbg_ev {
    uint64_t kind, addr, size, npc;
    uint64_t pc[NPC];
};

struct whydbg_ev *whydbg_log;
volatile uint64_t whydbg_n;
uint64_t whydbg_cap;
volatile uint64_t whydbg_stop_seq;
volatile uint64_t whydbg_every;
static __thread int busy;

__attribute__((noinline, used)) void whydbg_event(uint64_t seq) {
    __asm__ volatile("" : : "r"(seq) : "memory");
}

static void setup(void) {
    if (whydbg_log)
        return;
    uint64_t cap = 8u << 20; /* 8M events, 1 GiB of address space, touched as used */
    void *p = mmap(NULL, cap * sizeof(struct whydbg_ev), PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (p == MAP_FAILED)
        return;
    whydbg_cap = cap;
    whydbg_log = p;
}

__attribute__((constructor)) static void init(void) {
    busy = 1;
    setup();
    const char *s = getenv("WHYDBG_STOP_SEQ");
    whydbg_stop_seq = s ? strtoull(s, NULL, 10) : 0;
    whydbg_every = getenv("WHYDBG_EVERY") != NULL;
    void *warm[2];
    backtrace(warm, 2); /* loads libgcc_s now, not inside the first malloc */
    busy = 0;
}

static void record(int kind, void *addr, size_t size, void **pcs, int npc) {
    if (!whydbg_log)
        return;
    uint64_t i = __atomic_fetch_add(&whydbg_n, 1, __ATOMIC_SEQ_CST);
    if (i < whydbg_cap) {
        struct whydbg_ev *e = &whydbg_log[i];
        e->addr = (uintptr_t)addr;
        e->size = size;
        e->npc = npc < 0 ? 0 : (uint64_t)npc;
        for (int k = 0; k < npc && k < NPC; k++)
            e->pc[k] = (uintptr_t)pcs[k];
        __atomic_store_n(&e->kind, (uint64_t)kind, __ATOMIC_RELEASE);
    }
    if (whydbg_every || i + 1 == whydbg_stop_seq)
        whydbg_event(i + 1);
}

/* Return addresses, starting inside this file: GDB drops the shim's frames. */
#define TRACE(pcs, n)              \
    void *pcs[NPC];                \
    int n = backtrace(pcs, NPC);

void *malloc(size_t n) {
    if (busy)
        return __libc_malloc(n);
    busy = 1;
    TRACE(pcs, np);
    void *r = __libc_malloc(n);
    record(EV_MALLOC, r, n, pcs, np);
    busy = 0;
    return r;
}

void *calloc(size_t a, size_t b) {
    if (busy)
        return __libc_calloc(a, b);
    busy = 1;
    TRACE(pcs, np);
    void *r = __libc_calloc(a, b);
    record(EV_CALLOC, r, a * b, pcs, np);
    busy = 0;
    return r;
}

static void *do_realloc(void *p, size_t n) {
    TRACE(pcs, np);
    void *r = __libc_realloc(p, n);
    if (p && r) {
        record(EV_REALLOC_FREE, p, 0, pcs, np);
        record(EV_REALLOC, r, n, pcs, np);
    } else if (p && !n) { /* realloc(p, 0) frees p */
        record(EV_FREE, p, 0, pcs, np);
    } else {
        record(EV_REALLOC, r, n, pcs, np);
    }
    return r;
}

void *realloc(void *p, size_t n) {
    if (busy)
        return __libc_realloc(p, n);
    busy = 1;
    void *r = do_realloc(p, n);
    busy = 0;
    return r;
}

void *reallocarray(void *p, size_t a, size_t b) {
    size_t n;
    if (__builtin_mul_overflow(a, b, &n)) {
        errno = ENOMEM;
        return NULL;
    }
    if (busy)
        return __libc_realloc(p, n);
    busy = 1;
    void *r = do_realloc(p, n);
    busy = 0;
    return r;
}

void free(void *p) {
    if (busy || !p) {
        __libc_free(p);
        return;
    }
    busy = 1;
    TRACE(pcs, np);
    record(EV_FREE, p, 0, pcs, np); /* before the free: a crash inside it keeps the event */
    __libc_free(p);
    busy = 0;
}

static void *aligned(size_t align, size_t n) {
    if (busy)
        return __libc_memalign(align, n);
    busy = 1;
    TRACE(pcs, np);
    void *r = __libc_memalign(align, n);
    record(EV_MALLOC, r, n, pcs, np);
    busy = 0;
    return r;
}

void *memalign(size_t align, size_t n) { return aligned(align, n); }
void *aligned_alloc(size_t align, size_t n) { return aligned(align, n); }
void *valloc(size_t n) { return aligned(4096, n); }

int posix_memalign(void **out, size_t align, size_t n) {
    if (align % sizeof(void *) || (align & (align - 1)))
        return EINVAL;
    void *r = aligned(align, n);
    if (!r && n)
        return ENOMEM;
    *out = r;
    return 0;
}
