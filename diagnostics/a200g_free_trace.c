/*
 * A200G diagnostic allocator tracker.
 *
 * Diagnostic-only. Link an AC build with:
 *   -Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=free
 *
 * Every non-NULL free() is recorded BEFORE calling musl. Each record includes
 * the direct caller PC and, when known, the matching allocation PC. Therefore
 * the last FREE record survives even when the subsequent musl free() crashes.
 *
 * This file is intentionally not part of the normal production AC target.
 */
#include <stddef.h>
#include <stdint.h>
#include <signal.h>
#include <fcntl.h>
#include <unistd.h>

#define A200G_TRACK_CAP 8192U
#define A200G_TRACK_MASK (A200G_TRACK_CAP - 1U)

typedef struct {
    uintptr_t ptr;
    uintptr_t alloc_pc;
    uintptr_t first_free_pc;
    unsigned int state; /* 0 empty, 1 live, 2 tombstone/freed */
} A200GTrackEntry;

static A200GTrackEntry g_track[A200G_TRACK_CAP];
static volatile int g_track_lock;
static int g_trace_fd = -1;
static unsigned int g_tracker_full_logged;

extern void *__real_malloc(size_t size);
extern void *__real_calloc(size_t count, size_t size);
extern void __real_free(void *ptr);

static void a200g_block_signals(sigset_t *previous)
{
    sigset_t all_signals;
    (void)sigfillset(&all_signals);
    (void)sigprocmask(SIG_BLOCK, &all_signals, previous);
}

static void a200g_lock(void)
{
    while (__sync_lock_test_and_set(&g_track_lock, 1)) {
        while (g_track_lock) { }
    }
}

static void a200g_unlock(void)
{
    __sync_lock_release(&g_track_lock);
}

static void a200g_append_text(char *buf, size_t *used, const char *value)
{
    while (*value && *used < 190U) buf[(*used)++] = *value++;
}

static void a200g_append_hex(char *buf, size_t *used, uintptr_t value)
{
    static const char digits[] = "0123456789abcdef";
    int shift;

    a200g_append_text(buf, used, "0x");
    for (shift = (int)(sizeof(uintptr_t) * 8U) - 4; shift >= 0; shift -= 4) {
        if (*used < 190U)
            buf[(*used)++] = digits[(value >> shift) & 0xfU];
    }
}

static void a200g_log_event(const char *kind, uintptr_t ptr,
                            uintptr_t free_pc, uintptr_t alloc_pc,
                            uintptr_t first_free_pc, int sync_now)
{
    char line[192];
    size_t used = 0;

    if (g_trace_fd < 0)
        g_trace_fd = open("/tmp/a200g-free-trace.log",
                          O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (g_trace_fd < 0) return;

    a200g_append_text(line, &used, "A200G_FREE_TRACE ");
    a200g_append_text(line, &used, kind);
    a200g_append_text(line, &used, " ptr=");
    a200g_append_hex(line, &used, ptr);
    a200g_append_text(line, &used, " free_pc=");
    a200g_append_hex(line, &used, free_pc);
    a200g_append_text(line, &used, " alloc_pc=");
    a200g_append_hex(line, &used, alloc_pc);
    a200g_append_text(line, &used, " first_free_pc=");
    a200g_append_hex(line, &used, first_free_pc);
    if (used < sizeof(line)) line[used++] = '\n';

    (void)write(g_trace_fd, line, used);
    if (sync_now) (void)fsync(g_trace_fd);
}

static unsigned int a200g_hash_ptr(uintptr_t ptr)
{
    uintptr_t value = (ptr >> 4) * (uintptr_t)2654435761U;
    return (unsigned int)value & A200G_TRACK_MASK;
}

/*
 * On insertion, reuse the first tombstone if the key is not already present.
 * This bounds the table over long-running processes without discarding live
 * allocation provenance. A reused tombstone may turn a very old double-free
 * into UNTRACKED_FREE, which remains a diagnostic failure.
 */
static A200GTrackEntry *a200g_find_entry(uintptr_t ptr, int for_insert,
                                         int *found)
{
    unsigned int start = a200g_hash_ptr(ptr);
    A200GTrackEntry *first_tombstone = NULL;
    unsigned int n;

    for (n = 0; n < A200G_TRACK_CAP; ++n) {
        A200GTrackEntry *entry = &g_track[(start + n) & A200G_TRACK_MASK];

        if (entry->state == 0U) {
            *found = 0;
            if (for_insert && first_tombstone != NULL)
                return first_tombstone;
            return entry;
        }
        if (entry->ptr == ptr) {
            *found = 1;
            return entry;
        }
        if (for_insert && entry->state == 2U && first_tombstone == NULL)
            first_tombstone = entry;
    }

    *found = 0;
    return for_insert ? first_tombstone : NULL;
}

static void a200g_track_alloc(void *ptr, uintptr_t caller)
{
    A200GTrackEntry *entry;
    int found = 0;

    if (ptr == NULL) return;

    a200g_lock();
    entry = a200g_find_entry((uintptr_t)ptr, 1, &found);
    if (entry != NULL) {
        entry->ptr = (uintptr_t)ptr;
        entry->alloc_pc = caller;
        entry->first_free_pc = 0;
        entry->state = 1U;
    } else if (!g_tracker_full_logged) {
        g_tracker_full_logged = 1U;
        a200g_log_event("TRACKER_FULL", (uintptr_t)ptr, caller, 0, 0, 1);
    }
    a200g_unlock();
}

static void a200g_track_free(void *ptr, uintptr_t caller)
{
    A200GTrackEntry *entry;
    int found = 0;
    const char *kind;
    uintptr_t alloc_pc = 0;
    uintptr_t first_free_pc = 0;
    int sync_now = 0;

    if (ptr == NULL) return;

    a200g_lock();
    entry = a200g_find_entry((uintptr_t)ptr, 0, &found);

    if (entry == NULL || !found) {
        kind = "UNTRACKED_FREE";
        sync_now = 1;
    } else {
        alloc_pc = entry->alloc_pc;
        if (entry->state == 2U) {
            kind = "DOUBLE_FREE";
            first_free_pc = entry->first_free_pc;
            sync_now = 1;
        } else if (entry->state == 1U) {
            kind = "FREE";
            entry->state = 2U;
            entry->first_free_pc = caller;
        } else {
            kind = "BAD_TRACK_STATE";
            first_free_pc = entry->first_free_pc;
            sync_now = 1;
        }
    }

    /* Write every free before delegating to musl. */
    a200g_log_event(kind, (uintptr_t)ptr, caller, alloc_pc,
                    first_free_pc, sync_now);
    a200g_unlock();
}

__attribute__((constructor(101)))
static void a200g_free_trace_start(void)
{
    static const char start[] =
        "A200G_FREE_TRACE START; each FREE record is written before musl free()\n";

    g_trace_fd = open("/tmp/a200g-free-trace.log",
                      O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (g_trace_fd >= 0) {
        (void)write(g_trace_fd, start, sizeof(start) - 1U);
        (void)fsync(g_trace_fd);
    }
}

__attribute__((noinline))
void *__wrap_malloc(size_t size)
{
    sigset_t previous;
    void *ptr;
    uintptr_t caller = (uintptr_t)__builtin_return_address(0);

    a200g_block_signals(&previous);
    ptr = __real_malloc(size);
    a200g_track_alloc(ptr, caller);
    (void)sigprocmask(SIG_SETMASK, &previous, NULL);
    return ptr;
}

__attribute__((noinline))
void *__wrap_calloc(size_t count, size_t size)
{
    sigset_t previous;
    void *ptr;
    uintptr_t caller = (uintptr_t)__builtin_return_address(0);

    a200g_block_signals(&previous);
    ptr = __real_calloc(count, size);
    a200g_track_alloc(ptr, caller);
    (void)sigprocmask(SIG_SETMASK, &previous, NULL);
    return ptr;
}

__attribute__((noinline))
void __wrap_free(void *ptr)
{
    sigset_t previous;
    uintptr_t caller = (uintptr_t)__builtin_return_address(0);

    if (ptr == NULL) {
        __real_free(ptr);
        return;
    }

    a200g_block_signals(&previous);
    a200g_track_free(ptr, caller);
    __real_free(ptr);
    (void)sigprocmask(SIG_SETMASK, &previous, NULL);
}
