/* whyguard: an LD_PRELOAD guard-page allocator for whydbg.
 *
 * Catches heap overflows and use-after-free at the ACCESS, on an unmodified
 * binary, with no rebuild -- covering what `why guard` (a few hardware
 * watchpoints, 8 bytes each) cannot. Each allocation gets its own pages with a
 * PROT_NONE guard page right after the user data, which is placed as close to
 * the guard as the malloc ABI alignment (>= 16 bytes) allows, so an overrun
 * faults at once. free() turns the block's pages PROT_NONE and
 * quarantines them, so a later read/write of freed memory faults too. The fault
 * is a clean SIGSEGV at the offending instruction; whydbg then reads the
 * registry this allocator exports and names the bug: heap overflow or
 * use-after-free, with the block and the site that freed it.
 *
 * Page-granular (Electric Fence style): catches past-the-end overflow and
 * use-after-free, not intra-object or underflow at ASan's byte redzone
 * granularity. Memory-heavy and slow -- a debugging aid, not a runtime.
 *
 *   cc -shared -fPIC -O2 -o whyguard.so whyguard.c
 *   LD_PRELOAD=./whyguard.so ./prog ...
 */
#define _GNU_SOURCE
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define WG_MAGIC 0x5759475541524421ULL /* "WYGUARD!" */

/* Registry record whydbg reads. Stable layout: 6 little-endian uint64 = 48 B.
 * state: 1 live, 2 freed (quarantined), 0 evicted (unmapped). */
struct wg_rec {
    uint64_t user;    /* user pointer */
    uint64_t size;    /* user request */
    uint64_t base;    /* mmap base */
    uint64_t maplen;  /* total mapped bytes (data pages + 1 guard page) */
    uint64_t state;
    uint64_t free_pc; /* return address into free()'s caller, when freed */
};

/* Exported, read by whydbg (names kept stable -- do not rename). */
struct wg_rec *__whyguard_table;
uint64_t __whyguard_count;
uint64_t __whyguard_pagesize;

struct hdr {
    uint64_t magic;
    uint64_t rec;    /* index into __whyguard_table */
};

static uint64_t wg_cap;
static volatile int wg_lock;
#define LOCK   while (__sync_lock_test_and_set(&wg_lock, 1)) { }
#define UNLOCK __sync_lock_release(&wg_lock)

static size_t pagesz(void) {
    if (!__whyguard_pagesize) __whyguard_pagesize = (uint64_t)sysconf(_SC_PAGESIZE);
    return (size_t)__whyguard_pagesize;
}

/* Append a record under lock; returns its index, or -1. Grows the table by
 * remapping a larger one. */
static uint64_t rec_add(uint64_t user, uint64_t size, uint64_t base, uint64_t maplen) {
    LOCK;
    if (__whyguard_count >= wg_cap) {
        uint64_t ncap = wg_cap ? wg_cap * 2 : 4096;
        size_t nb = ncap * sizeof(struct wg_rec);
        struct wg_rec *nt = mmap(NULL, nb, PROT_READ | PROT_WRITE,
                                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (nt == MAP_FAILED) { UNLOCK; return (uint64_t)-1; }
        if (__whyguard_table)
            memcpy(nt, __whyguard_table, (size_t)wg_cap * sizeof(struct wg_rec));
        struct wg_rec *old = __whyguard_table;
        uint64_t oldcap = wg_cap;
        __whyguard_table = nt;
        wg_cap = ncap;
        if (old) munmap(old, (size_t)oldcap * sizeof(struct wg_rec));
    }
    uint64_t i = __whyguard_count++;
    __whyguard_table[i] = (struct wg_rec){user, size, base, maplen, 1, 0};
    UNLOCK;
    return i;
}

/* Quarantine ring: hold freed mappings PROT_NONE, release the oldest to bound
 * memory (marking its record evicted). */
#define WG_QUARANTINE 8192
static void    *q_base[WG_QUARANTINE];
static size_t   q_len[WG_QUARANTINE];
static uint64_t q_rec[WG_QUARANTINE];
static unsigned q_head;

static void quarantine_push(void *base, size_t len, uint64_t rec) {
    unsigned i = __sync_fetch_and_add(&q_head, 1) % WG_QUARANTINE;
    void *old = q_base[i];
    size_t oldlen = q_len[i];
    uint64_t oldrec = q_rec[i];
    q_base[i] = base; q_len[i] = len; q_rec[i] = rec;
    if (old) {
        if (oldrec < __whyguard_count) __whyguard_table[oldrec].state = 0;
        munmap(old, oldlen);
    }
}

#define WG_MINALIGN 16  /* malloc() alignment on LP64 (max_align_t) */

/* Allocate n bytes aligned to `align` (a power of two), with a guard page right
 * after. The block is 16-byte (or `align`) aligned per the malloc ABI, so SSE /
 * NEON aligned stores do not fault; up to align-1 bytes of slack may sit between
 * the block end and the guard page. Returns NULL (no crash) on overflow/OOM. */
static void *wg_alloc_aligned(size_t n, size_t align) {
    size_t ps = pagesz();
    if (align < WG_MINALIGN) align = WG_MINALIGN;
    if (n > SIZE_MAX - sizeof(struct hdr) - align - ps) return NULL; /* ENOMEM */
    size_t need = n + sizeof(struct hdr) + (align - 1);
    size_t datapages = (need + ps - 1) / ps;
    if (datapages == 0) datapages = 1;
    if (datapages > SIZE_MAX / ps - 1) return NULL;                 /* ENOMEM */
    size_t maplen = (datapages + 1) * ps;
    void *base = mmap(NULL, maplen, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED) return NULL;
    void *guard = (char *)base + datapages * ps;
    mprotect(guard, ps, PROT_NONE);
    /* Align (guard - n) down so the block honours the ABI alignment and its last
     * byte sits as near the guard page as that alignment allows. */
    uintptr_t u = ((uintptr_t)guard - n) & ~((uintptr_t)align - 1);
    char *user = (char *)u;
    if (user - sizeof(struct hdr) < (char *)base) { /* no room for the header */
        munmap(base, maplen);
        return NULL;
    }
    struct hdr *h = (struct hdr *)(user - sizeof(struct hdr));
    uint64_t rec = rec_add((uint64_t)(uintptr_t)user, n,
                           (uint64_t)(uintptr_t)base, maplen);
    h->magic = WG_MAGIC;
    h->rec = rec;
    return user;
}

static void *wg_alloc(size_t n) { return wg_alloc_aligned(n, WG_MINALIGN); }

static struct hdr *wg_hdr(void *p) {
    struct hdr *h = (struct hdr *)((char *)p - sizeof(struct hdr));
    return h->magic == WG_MAGIC ? h : NULL;
}

void *malloc(size_t n) { return wg_alloc(n ? n : 1); }

void free(void *p) {
    if (!p) return;
    struct hdr *h = wg_hdr(p);
    if (!h) return; /* not ours (allocated before preload took effect): leak it */
    uint64_t rec = h->rec;
    void *base = NULL; size_t maplen = 0;
    if (rec < __whyguard_count) {
        base = (void *)(uintptr_t)__whyguard_table[rec].base;
        maplen = (size_t)__whyguard_table[rec].maplen;
        __whyguard_table[rec].state = 2;
        __whyguard_table[rec].free_pc = (uint64_t)(uintptr_t)__builtin_return_address(0);
    }
    if (base) {
        mprotect(base, maplen, PROT_NONE); /* any later access now faults */
        quarantine_push(base, maplen, rec);
    }
}

void *calloc(size_t a, size_t b) {
    size_t n = a * b;
    if (a && n / a != b) return NULL;
    return wg_alloc(n ? n : 1); /* mmap pages are already zeroed */
}

void *realloc(void *p, size_t n) {
    if (!p) return malloc(n);
    if (!n) { free(p); return NULL; }
    struct hdr *h = wg_hdr(p);
    size_t old = 0;
    if (h && h->rec < __whyguard_count) old = (size_t)__whyguard_table[h->rec].size;
    void *np = wg_alloc(n);
    if (!np) return NULL;
    if (old) memcpy(np, p, old < n ? old : n);
    free(p);
    return np;
}

int posix_memalign(void **out, size_t align, size_t n) {
    if (align < sizeof(void *) || (align & (align - 1)) != 0) return 22; /* EINVAL */
    void *p = wg_alloc_aligned(n ? n : 1, align);
    if (!p) return 12; /* ENOMEM */
    *out = p; /* aligned AND backed by a header, so free() works */
    return 0;
}

void *memalign(size_t align, size_t n) {
    size_t a = sizeof(void *);
    while (a < align) a <<= 1; /* round up to a power of two */
    return wg_alloc_aligned(n ? n : 1, a);
}

void *aligned_alloc(size_t align, size_t n) { return memalign(align, n); }
