#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "ram_residency_observer.h"
#include "ram_residency_bridge.h"
#include "ram_observer_context.h"
#include <errno.h>
#include <stddef.h>
#include <string.h>

#if defined(__linux__) && defined(__x86_64__) && !defined(__ILP32__) && \
    defined(__GNUC__) && defined(__GLIBC__) && __GCC_ATOMIC_INT_LOCK_FREE == 2
#define RESIDENCY_NATIVE 1
#include <linux/magic.h>
#include <linux/nsfs.h>
#include <dirent.h>
#include <pthread.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <unistd.h>
/* 0 unused, 1 configuring, 2 default permanently selected, 3 owned, 4 refused.
 * The configuration capability is borrowed, never closed here. */
static unsigned selection, busy, terminal_state;
static int configured_fd = -1;
static uint64_t configured_dev, configured_ino, configured_pid;
static uint64_t terminal_words[128];
static uint64_t observations[5]; /* total, complete, empty, refused, terminal */
static struct roc_context configured_context;

static int residency_single_thread(void)
{
    DIR *directory;
    struct dirent *entry;
    unsigned count = 0;
    int read_error, closed;
    if (syscall(SYS_gettid) != (long)getpid()) return 0;
    directory = opendir("/proc/self/task");
    if (!directory) return 0;
    errno = 0;
    while ((entry = readdir(directory)) != NULL) {
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
        if (++count > 1) break;
    }
    read_error = errno;
    closed = closedir(directory); /* Exactly once, independent of enumeration. */
    return closed == 0 && read_error == 0 && count == 1;
}

static int residency_context(struct roc_context *out)
{
    struct stat ns;
    return (uint64_t)getpid() == configured_pid && residency_single_thread() &&
        fstat(configured_fd, &ns) == 0 && (uint64_t)ns.st_dev == configured_dev &&
        (uint64_t)ns.st_ino == configured_ino && roc_capture(out) &&
        out->userns_dev == configured_dev && out->userns_ino == configured_ino &&
        roc_same(out, &configured_context);
}

static void residency_latch(const uint64_t words[128])
{
    unsigned expected = 0;
    if (__atomic_compare_exchange_n(&terminal_state, &expected, 1U, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        memcpy(terminal_words, words, sizeof(terminal_words));
        __atomic_store_n(&terminal_state, 2U, __ATOMIC_RELEASE);
    }
}

static int residency_protocol(const uint64_t *w, int result)
{
    size_t i;
    if (w[0] != 1 || w[1] != 128 || (result != 0 && result != 1) ||
        w[RRB_W_SUCCESS] != (uint64_t)result || w[RRB_W_QUARANTINED] > 1 ||
        w[RRB_W_CLEANUP_COMPLETE] > 1 || w[79]) return 0;
    for (i = 118; i < 128; ++i) if (w[i]) return 0;
    return 1;
}

static int residency_complete(const uint64_t *w, uint64_t bytes)
{
    static const unsigned ones[] = {3,5,6,7,14,15,17,20,26,28,29,30,31,32,33,34,44,45,51,52,53,54,56};
    static const unsigned zeros[] = {4,8,9,10,11,12,13,16,18,19,27,46,47,48,49,55,57,61,62,63,64,65,66,67,68,69,70,71,72,73,74,77,78};
    size_t i;
    if (w[RRB_W_STATUS] != RRB_COMPLETE) return 0;
    for (i = 0; i < sizeof(ones)/sizeof(ones[0]); ++i) if (w[ones[i]] != 1) return 0;
    for (i = 0; i < sizeof(zeros)/sizeof(zeros[0]); ++i) if (w[zeros[i]]) return 0;
    return w[21] == bytes && w[39] == bytes && w[58] == bytes && w[41] &&
        w[42] == bytes / w[41] + (bytes % w[41] != 0) &&
        w[59] == w[42] && w[60] == w[42] &&
        w[22] == configured_dev && w[24] == configured_dev && w[35] == configured_dev &&
        w[23] == configured_ino && w[25] == configured_ino && w[36] == configured_ino &&
        w[75] == configured_pid && w[76] == configured_pid;
}

/* Empty-object metadata proof has no cachestat syscall/header dependency and
 * makes no payload or synthetic mincore-count claim. Called only after the
 * bridge's zero-length readiness refusal established nonterminal cleanup. */
static int residency_empty(int fd, struct cli_ram_residency_result *r)
{
    struct stat a, b;
    struct statfs fs;
    struct roc_context before, after;
    long page;
    if (!residency_context(&before) || fd < 0 || fstat(fd, &a) || fstatfs(fd, &fs) ||
        !S_ISREG(a.st_mode) || a.st_size != 0 || a.st_blocks != 0 ||
        (uint64_t)a.st_uid != before.fsuid ||
        fs.f_type != TMPFS_MAGIC || (page = sysconf(_SC_PAGESIZE)) <= 0 ||
        fstat(fd, &b)) return 0;
    if (a.st_dev != b.st_dev || a.st_ino != b.st_ino || b.st_size != 0 || b.st_blocks != 0 ||
        a.st_mode != b.st_mode || a.st_uid != b.st_uid || a.st_gid != b.st_gid ||
        a.st_nlink != b.st_nlink || a.st_mtim.tv_sec != b.st_mtim.tv_sec ||
        a.st_mtim.tv_nsec != b.st_mtim.tv_nsec || a.st_ctim.tv_sec != b.st_ctim.tv_sec ||
        a.st_ctim.tv_nsec != b.st_ctim.tv_nsec ||
        !residency_context(&after) || !roc_same(&before, &after)) return 0;
    r->page_size = (uint64_t)page;
    r->backend = CLI_RAM_RESIDENCY_EMPTY_TMPFS;
    return 1;
}
#else
#define RESIDENCY_NATIVE 0
#endif

int cli_ram_residency_configure_owned(int fd, uint64_t dev, uint64_t ino)
{
    int saved = errno, success = 0;
#if RESIDENCY_NATIVE
    unsigned expected = 0;
    struct stat ns;
    struct statfs fs;
    struct roc_context context;
    int previous, restore;
    if (!__atomic_compare_exchange_n(&selection, &expected, 1U, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) goto done;
    if (pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &previous)) {
        __atomic_store_n(&selection, 4U, __ATOMIC_RELEASE);
        goto done;
    }
    if (fd >= 0 && ino && !cli_ram_residency_is_terminal() &&
        residency_single_thread() &&
        fstat(fd, &ns) == 0 && fstatfs(fd, &fs) == 0 && fs.f_type == NSFS_MAGIC &&
        ioctl(fd, NS_GET_NSTYPE) == CLONE_NEWUSER &&
        (uint64_t)ns.st_dev == dev && (uint64_t)ns.st_ino == ino &&
        roc_capture(&context) && context.userns_dev == dev && context.userns_ino == ino) {
        configured_fd = fd;
        configured_dev = dev; configured_ino = ino;
        configured_pid = (uint64_t)getpid();
        configured_context = context;
        success = 1;
    }
    /* A cancelled restoration cannot publish usable configuration. */
    __atomic_store_n(&selection, 4U, __ATOMIC_RELEASE);
    restore = pthread_setcancelstate(previous, NULL);
    if (restore) success = 0;
    if (success) __atomic_store_n(&selection, 3U, __ATOMIC_RELEASE);
done:
#else
    (void)fd; (void)dev; (void)ino;
#endif
    errno = saved;
    return success;
}

int cli_ram_residency_is_terminal(void)
{
#if RESIDENCY_NATIVE
    return __atomic_load_n(&terminal_state, __ATOMIC_ACQUIRE) != 0;
#else
    return 0;
#endif
}

int cli_ram_residency_terminal_snapshot(uint64_t out[128])
{
    if (!out) return 0;
    memset(out, 0, 128 * sizeof(*out));
#if RESIDENCY_NATIVE
    if (__atomic_load_n(&terminal_state, __ATOMIC_ACQUIRE) == 2) {
        memcpy(out, terminal_words, sizeof(terminal_words));
        return 1;
    }
#endif
    return 0;
}

void cli_ram_residency_summary(struct cli_ram_residency_summary *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
#if RESIDENCY_NATIVE
    out->owned = __atomic_load_n(&selection, __ATOMIC_ACQUIRE) == 3;
    out->total = __atomic_load_n(&observations[0], __ATOMIC_RELAXED);
    out->complete = __atomic_load_n(&observations[1], __ATOMIC_RELAXED);
    out->empty = __atomic_load_n(&observations[2], __ATOMIC_RELAXED);
    out->refused = __atomic_load_n(&observations[3], __ATOMIC_RELAXED);
    out->terminal = __atomic_load_n(&observations[4], __ATOMIC_RELAXED);
#endif
}

enum cli_ram_residency_status cli_ram_residency_observe(
    int fd, uint64_t bytes, struct cli_ram_residency_result *out)
{
    struct cli_ram_residency_result r = {0};
    int saved = errno;
    r.status = CLI_RAM_RESIDENCY_REFUSED;
    r.backend = CLI_RAM_RESIDENCY_CACHESTAT;
    r.expected_bytes = bytes;
    if (!out) return r.status;
    if (cli_ram_residency_is_terminal()) {
        r.status = CLI_RAM_RESIDENCY_TERMINAL;
        r.backend = CLI_RAM_RESIDENCY_OWNED_MINCORE;
        (void)cli_ram_residency_terminal_snapshot(r.bridge);
        goto done;
    }
#if RESIDENCY_NATIVE
    {
        unsigned mode, expected = 0;
        (void)__atomic_compare_exchange_n(&selection, &expected, 2U, 0,
                                          __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
        mode = __atomic_load_n(&selection, __ATOMIC_ACQUIRE);
        if (mode == 1 || mode == 4) goto done;
        if (mode == 3) {
            int result, previous, restore;
            struct roc_context context;
            r.backend = CLI_RAM_RESIDENCY_OWNED_MINCORE;
            /* A non-main thread cannot invoke an observation. A fork child
             * reaches only the bridge's constructor-PID refusal, never mmap. */
            if ((uint64_t)getpid() == configured_pid && !residency_context(&context)) goto done;
            if (syscall(SYS_gettid) != (long)getpid()) goto done;
            expected = 0;
            if (!__atomic_compare_exchange_n(&busy, &expected, 1U, 0,
                                             __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) goto done;
            /* The scan owner disables cancellation across its wider lifetime.
             * Also protect this facade's publication/gate around the bridge. */
            if (pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &previous)) {
                __atomic_store_n(&busy, 0U, __ATOMIC_RELEASE);
                goto done;
            }
            memset(r.bridge, 0xa5, sizeof(r.bridge));
            result = rrb_observe_v1(fd, bytes, configured_fd, configured_dev,
                                     configured_ino, r.bridge, 128);
            if (!residency_protocol(r.bridge, result) || r.bridge[4] || !r.bridge[20] ||
                (result == 1 && !residency_complete(r.bridge, bytes))) {
                residency_latch(r.bridge);
                r.status = CLI_RAM_RESIDENCY_TERMINAL;
            } else if ((uint64_t)getpid() != configured_pid || syscall(SYS_gettid) != (long)getpid()) {
                r.status = CLI_RAM_RESIDENCY_REFUSED;
            } else if (result == 1) {
                r.status = CLI_RAM_RESIDENCY_COMPLETE;
                r.page_size = r.bridge[41]; r.expected_pages = r.bridge[42];
                r.resident_pages = r.bridge[60];
            } else if (!bytes && r.bridge[2] == RRB_INVALID &&
                       r.bridge[9] == 0 && r.bridge[10] == 0 &&
                       r.bridge[19] == 0 && residency_empty(fd, &r)) {
                r.status = CLI_RAM_RESIDENCY_EMPTY;
            }
            __atomic_store_n(&busy, 0U, __ATOMIC_RELEASE);
            restore = pthread_setcancelstate(previous, NULL);
            if (restore) {
                /* Preserve the original bridge receipt; facade restore failure
                 * is represented by TERMINAL, never invented bridge errors. */
                residency_latch(r.bridge);
                r.status = CLI_RAM_RESIDENCY_TERMINAL;
            }
            goto done;
        }
    }
#endif
    (void)cli_ram_cache_observe(fd, bytes, &r.cache);
    r.page_size = r.cache.page_size;
    r.expected_pages = r.cache.expected_pages;
    r.resident_pages = r.cache.nr_cache;
    if (r.cache.status == CLI_RAM_CACHE_COMPLETE) r.status = CLI_RAM_RESIDENCY_COMPLETE;
    else if (r.cache.status == CLI_RAM_CACHE_EMPTY) r.status = CLI_RAM_RESIDENCY_EMPTY;
done:
#if RESIDENCY_NATIVE
    if (r.backend != CLI_RAM_RESIDENCY_CACHESTAT) {
        unsigned index = (unsigned)r.status;
        /* Serialized one-scan caller; saturate diagnostics rather than wrap. */
        if (__atomic_load_n(&observations[0], __ATOMIC_RELAXED) != UINT64_MAX)
            (void)__atomic_add_fetch(&observations[0], UINT64_C(1), __ATOMIC_RELAXED);
        if (__atomic_load_n(&observations[index], __ATOMIC_RELAXED) != UINT64_MAX)
            (void)__atomic_add_fetch(&observations[index], UINT64_C(1), __ATOMIC_RELAXED);
    }
#endif
    *out = r;
    errno = saved;
    return r.status;
}
