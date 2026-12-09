/*
 * A200G diagnostic allocator tracker.
 *
 * Build only with -Wl,--wrap=malloc,--wrap=calloc,--wrap=free.
 * This file is NOT part of the production AC binary.
 * It records an allocation/free call-site only when free() receives a pointer
 * that is unknown to this process's wrapped malloc/calloc calls, or has
 * already been freed. The log is written with write() to avoid allocator use.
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
    unsigned int state; /* 0 empty, 1 live, 2 freed */
} A200GTrackEntry;

static A200GTrackEntry g_track[A200G_TRACK_CAP];
static volatile int g_track_lock;
static int g_trace_fd = -1;
static unsigned int g_tracker_full_logged;

extern void *__real_malloc(size_t size);
extern void *__real_calloc(size_t count, size_t size);
extern void __real_free(void *ptr);

static __attribute__((noinline)) uintptr_t a200g_caller_pc(void)
{
    return (uintptr_t)__builtin_return_address(0);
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

static void a200g_append_text(char *buf, size_t *used, const char *text)
{
    while (*text && *used < 190U) buf[(*used)++] = *text++;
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
                            uintptr_t first_free_pc)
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
    (void)fsync(g_trace_fd);
}

static unsigned int a200g_hash_ptr(uintptr_t ptr)
{
    uintptr_t value = (ptr >> 4) * (uintptr_t)2654435761U;
    return (unsigned int)value & A200G_TRACK_MASK;
}

static A200GTrackEntry *a200g_find_entry(uintptr_t ptr, int *found)
{
    unsigned int start = a200g_hash_ptr(ptr);
    unsigned int n;

    for (n = 0; n < A200G_TRACK_CAP; ++n) {
        A200GTrackEntry *entry = &g_track[(start + n) & A200G_TRACK_MASK];
        if (entry->state == 0U) {
            *found = 0;
            return entry;
        }
        if (entry->ptr == ptr) {
            *found = 1;
            return entry;
        }
    }
    *found = 0;
    return NULL;
}

static void a200g_track_alloc(void *ptr, uintptr_t caller)
{
    A200GTrackEntry *entry;
    int found = 0;

    if (ptr == NULL) return;
    a200g_lock();
    entry = a200g_find_entry((uintptr_t)ptr, &found);
    if (entry != NULL) {
        entry->ptr = (uintptr_t)ptr;
        entry->alloc_pc = caller;
        entry->first_free_pc = 0;
        entry->state = 1U;
    } else if (!g_tracker_full_logged) {
        g_tracker_full_logged = 1U;
        a200g_log_event("TRACKER_FULL", (uintptr_t)ptr, caller, 0, 0);
    }
    a200g_unlock();
}

static void a200g_track_free(void *ptr, uintptr_t caller)
{
    A200GTrackEntry *entry;
    int found = 0;

    if (ptr == NULL) return;
    a200g_lock();
    entry = a200g_find_entry((uintptr_t)ptr, &found);
    if (entry == NULL || !found) {
        a200g_log_event("UNTRACKED_FREE", (uintptr_t)ptr, caller, 0, 0);
    } else if (entry->state == 2U) {
        a200g_log_event("DOUBLE_FREE", (uintptr_t)ptr, caller,
                        entry->alloc_pc, entry->first_free_pc);
    } else if (entry->state == 1U) {
        entry->state = 2U;
        entry->first_free_pc = caller;
    } else {
        a200g_log_event("BAD_TRACK_STATE", (uintptr_t)ptr, caller,
                        entry->alloc_pc, entry->first_free_pc);
    }
    a200g_unlock();
}

__attribute__((constructor))
static void a200g_free_trace_start(void)
{
    static const char start[] = "A200G_FREE_TRACE START; suspicious frees will include call-site PCs\n";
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
    void *ptr = __real_malloc(size);
    a200g_track_alloc(ptr, a200g_caller_pc());
    return ptr;
}

__attribute__((noinline))
void *__wrap_calloc(size_t count, size_t size)
{
    void *ptr = __real_calloc(count, size);
    a200g_track_alloc(ptr, a200g_caller_pc());
    return ptr;
}

__attribute__((noinline))
void __wrap_free(void *ptr)
{
    sigset_t all_signals, previous;
    uintptr_t caller;

    if (ptr == NULL) {
        __real_free(ptr);
        return;
    }

    caller = a200g_caller_pc();
    sigfillset(&all_signals);
    (void)sigprocmask(SIG_BLOCK, &all_signals, &previous);
    a200g_track_free(ptr, caller);
    __real_free(ptr);
    (void)sigprocmask(SIG_SETMASK, &previous, NULL);
}
