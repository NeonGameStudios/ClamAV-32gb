/* SOURCE ONLY / REGISTERED IN CMAKE SOURCE / UNCOMPILED / UNRUN, 2026-10-28.
 * Header SHA-256: 99951b093e913c74440cf3879b5fa7795c9dff4949baa136d26abe1f1bfd992a
 * Independent header/UAPI authoring: no observer implementation inspected.
 * UAPI: Linux v6.8 include/uapi/linux/mman.h, struct cachestat_range/cachestat.
 * https://github.com/torvalds/linux/blob/v6.8/include/uapi/linux/mman.h
 *
 * Future standalone supported-platform linkage: real observer object and
 * GNU --wrap=syscall, separate objects without LTO across the wrap boundary.
 * Never hardcode a syscall number or supply a fallback UAPI definition.
 * Only SYS_cachestat is decoded/intercepted; unknown direct syscalls fail the
 * harness instead of unsafely forwarding an unknown variadic argument list.
 * Main's clarified variadic boundary is (unsigned int, void *, void *,
 * unsigned int). Opaque buffers are copied to/from local UAPI structs; they
 * are never dereferenced through incompatible UAPI struct pointers.
 * No wrapper fabricates a positive observation. Synthetic count responses
 * below are ONLY rejection tests and are never runtime cache evidence.
 *
 * Eight fixed cases, one process, no threads, no generic test framework.
 * At most one <=3-page owned memfd at a time; no fixture exists until a future
 * explicitly authorized execution. Requires swap disabled and stable backing
 * for positive observation. These prerequisites are not proved by this harness.
 * COMPLETE is an instantaneous count/change check, not full RAM admission,
 * scanner detection, continuous residency, cleanup or memory-budget evidence.
 * No mapped payload reads/mmap/mincore are used by this source. The single
 * syscall wrapper cannot prove absence of arbitrary operations in the helper.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/syscall.h>
#endif
#include "../libclamav/ram_cache_observer.h"

static void need(int condition, const char *message)
{
    if (!condition) {
        dprintf(STDERR_FILENO, "cache-observer source-test failure: %s errno=%d\n", message, errno);
        _exit(2);
    }
}

static void bounds(void)
{
    struct sigaction action;
    sigset_t signals;
    const struct rlimit core = {0, 0}, cpu = {5, 5};
    const struct rlimit as = {128U << 20, 128U << 20};
    const struct rlimit file = {256U * 1024U - 1, 256U * 1024U - 1};
    memset(&action, 0, sizeof(action));
    action.sa_handler = SIG_DFL;
    need(sigemptyset(&action.sa_mask) == 0 && sigaction(SIGALRM, &action, NULL) == 0 &&
         sigemptyset(&signals) == 0 && sigaddset(&signals, SIGALRM) == 0 &&
         sigprocmask(SIG_UNBLOCK, &signals, NULL) == 0, "default unblocked deadline signal");
    alarm(20); /* Any timeout/signal is failure, never a skip or expected result. */
    need(setrlimit(RLIMIT_CORE, &core) == 0 && setrlimit(RLIMIT_CPU, &cpu) == 0 &&
         setrlimit(RLIMIT_AS, &as) == 0 && setrlimit(RLIMIT_FSIZE, &file) == 0,
         "fixed process resource limits");
}

#if defined(__linux__) && defined(__x86_64__) && defined(__LP64__) && defined(SYS_cachestat)
#include <linux/magic.h>
#include <linux/mman.h>
#include <sys/mman.h> /* memfd_create declaration only; no mappings. */
#include <sys/vfs.h>

extern long __real_syscall(long, ...);
enum injection { REAL_QUERY, DENIED, NO_SYSCALL, IO_ERROR, BAD_COUNTS, CHANGE_MODE };
static enum injection injection;
static int active, target_fd, anomaly;
static uint64_t target_bytes, page_bytes;
static unsigned calls, real_calls, injected_calls, metadata_changes;
static struct cachestat returned_stats;

long __wrap_syscall(long number, ...)
{
    va_list arguments;
    void *range_buffer, *stats_buffer;
    struct cachestat_range range;
    struct cachestat stats;
    unsigned int fd, flags;
    uint64_t pages;
    int saved;
    long result;
    need(active && number == SYS_cachestat, "only active cachestat may enter wrapper");
    va_start(arguments, number);
    fd = va_arg(arguments, unsigned int);
    range_buffer = va_arg(arguments, void *);
    stats_buffer = va_arg(arguments, void *);
    flags = va_arg(arguments, unsigned int);
    va_end(arguments);
    need(++calls == 1 && fd == (unsigned int)target_fd && range_buffer != NULL && stats_buffer != NULL,
         "one cachestat call with expected descriptor and opaque buffers");
    memcpy(&range, range_buffer, sizeof(range));
    need(range.off == 0 && range.len == target_bytes && flags == 0,
         "one intercepted exact whole-file cachestat request with flags zero");
    if (injection == DENIED || injection == NO_SYSCALL || injection == IO_ERROR) {
        ++injected_calls;
        errno = injection == DENIED ? EPERM : (injection == NO_SYSCALL ? ENOSYS : EIO);
        return -1;
    }
    pages = (target_bytes + page_bytes - 1) / page_bytes;
    if (injection == BAD_COUNTS) {
        memset(&stats, 0, sizeof(stats));
        stats.nr_cache = pages;
        switch (anomaly) {
            case 0: stats.nr_cache = pages - 1; break;
            case 1: stats.nr_cache = pages + 1; break;
            case 2: stats.nr_dirty = pages + 1; break;
            case 3: stats.nr_writeback = 1; break;
            case 4: stats.nr_evicted = 1; break;
            case 5: stats.nr_recently_evicted = 1; break;
            default: need(0, "bounded anomaly selector");
        }
        memcpy(stats_buffer, &stats, sizeof(stats));
        returned_stats = stats;
        ++injected_calls;
        return 0; /* Synthetic malformed observation ONLY; must be rejected. */
    }
    ++real_calls;
    result = __real_syscall(number, fd, range_buffer, stats_buffer, flags);
    saved = errno;
    if (result == 0) {
        memcpy(&stats, stats_buffer, sizeof(stats));
        returned_stats = stats;
        if (injection == CHANGE_MODE) {
            struct stat before, after;
            /* Require a genuine otherwise-complete query before testing change. */
            need(stats.nr_cache == pages && stats.nr_dirty <= pages &&
                 stats.nr_writeback == 0 && stats.nr_evicted == 0 &&
                 stats.nr_recently_evicted == 0, "real complete query before metadata mutation");
            need(fstat((int)fd, &before) == 0 && (before.st_mode & 0777) == 0600 &&
                 fchmod((int)fd, 0400) == 0 && fstat((int)fd, &after) == 0 &&
                 (after.st_mode & 0777) == 0400, "real mode change after query before final stat");
            ++metadata_changes;
        }
    }
    errno = saved;
    return result;
}

static int fixture(uint64_t bytes)
{
    unsigned char buffer[4096];
    uint64_t offset = 0, rounded = ((bytes + page_bytes - 1) / page_bytes) * page_bytes;
    struct stat st;
    struct statfs fs;
    int fd, seals = F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL;
    need(rounded <= 3 * page_bytes && rounded < 256U * 1024U, "tiny allocation bound");
    fd = memfd_create("cache-observer-tiny", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    need(fd >= 0 && fchmod(fd, 0600) == 0, "owned real memfd");
    memset(buffer, 0x41, sizeof(buffer));
    while (offset < bytes) {
        size_t amount = bytes - offset > sizeof(buffer) ? sizeof(buffer) : (size_t)(bytes - offset);
        ssize_t written = pwrite(fd, buffer, amount, (off_t)offset);
        if (written < 0 && errno == EINTR)
            continue; /* Whole-process deadline is never extended. */
        need(written > 0 && (size_t)written <= amount, "write all fixture bytes");
        offset += (uint64_t)written;
    }
    need(fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
         st.st_nlink == 0 && st.st_size == (off_t)bytes && st.st_blocks >= 0 &&
         (uint64_t)st.st_blocks * 512 >= rounded &&
         (uint64_t)st.st_blocks * 512 < 256U * 1024U &&
         fstatfs(fd, &fs) == 0 && fs.f_type == TMPFS_MAGIC,
         "exact fully allocated own regular tmpfs backing");
    need(fcntl(fd, F_ADD_SEALS, seals) == 0 && fcntl(fd, F_GET_SEALS) == seals &&
         lseek(fd, 7, SEEK_SET) == 7, "seal fixture and establish distinctive offset");
    return fd;
}

static enum cli_ram_cache_status observe(int fd, uint64_t bytes, enum injection fault,
                                         struct cli_ram_cache_result *out)
{
    struct stat before, after;
    off_t offset = lseek(fd, 0, SEEK_CUR);
    int flags = fcntl(fd, F_GETFL), fdflags = fcntl(fd, F_GETFD);
    enum cli_ram_cache_status status;
    need(offset >= 0 && flags >= 0 && fdflags >= 0 && fstat(fd, &before) == 0,
         "capture FD metadata only, no payload read");
    if (out != NULL)
        memset(out, 0xa5, sizeof(*out));
    memset(&returned_stats, 0, sizeof(returned_stats));
    calls = real_calls = injected_calls = metadata_changes = 0;
    target_fd = fd;
    target_bytes = bytes;
    injection = fault;
    active = 1;
    errno = EDOM;
    status = cli_ram_cache_observe(fd, bytes, out);
    active = 0;
    need(errno == EDOM, "errno preserved across helper");
    need(lseek(fd, 0, SEEK_CUR) == offset && fcntl(fd, F_GETFL) == flags &&
         fcntl(fd, F_GETFD) == fdflags && fstat(fd, &after) == 0 &&
         before.st_dev == after.st_dev && before.st_ino == after.st_ino &&
         before.st_size == after.st_size && before.st_blocks == after.st_blocks &&
         before.st_uid == after.st_uid && before.st_gid == after.st_gid &&
         before.st_nlink == after.st_nlink &&
         (fault == CHANGE_MODE || before.st_mode == after.st_mode),
         "FD remains owned with unchanged offset, flags, identity and backing");
    if (out != NULL)
        need(out->status == status && out->expected_bytes == bytes && out->query_called == calls && calls <= 1,
             "initialized meaningful result fields agree with actual interception");
    return status;
}

static void zero_counts(const struct cli_ram_cache_result *r)
{
    need(r->nr_cache == 0 && r->nr_dirty == 0 && r->nr_writeback == 0 &&
         r->nr_evicted == 0 && r->nr_recently_evicted == 0, "no invented count data");
}

static void positive_case(void)
{
    uint64_t bytes = 2 * page_bytes + 17;
    struct cli_ram_cache_result r;
    int fd = fixture(bytes);
    need(observe(fd, bytes, REAL_QUERY, &r) == CLI_RAM_CACHE_COMPLETE &&
         calls == 1 && real_calls == 1 && injected_calls == 0 && r.os_errno == 0 &&
         r.page_size == page_bytes && r.expected_pages == 3 && r.nr_cache == 3 &&
         r.nr_dirty <= r.nr_cache && r.nr_writeback == 0 && r.nr_evicted == 0 &&
         r.nr_recently_evicted == 0 && r.nr_cache == returned_stats.nr_cache &&
         r.nr_dirty == returned_stats.nr_dirty,
         "real exact partial-page count; unavailable syscall FAILS, never skips");
    need(close(fd) == 0, "caller closes positive fixture");
}

static void empty_and_null_case(void)
{
    struct cli_ram_cache_result r;
    int fd = fixture(0);
    need(observe(fd, 0, REAL_QUERY, &r) == CLI_RAM_CACHE_EMPTY && calls == 0 &&
         r.expected_pages == 0 && r.os_errno == 0, "verified empty tmpfs without query");
    zero_counts(&r);
    need(observe(fd, 0, REAL_QUERY, NULL) == CLI_RAM_CACHE_INVALID && calls == 0,
         "null output refuses without a query");
    need(close(fd) == 0, "caller closes empty fixture");
}

static void rejected_source_case(void)
{
    struct cli_ram_cache_result r;
    struct stat st;
    struct statfs fs;
    uint64_t bytes = 2 * page_bytes + 17;
    int fd = fixture(bytes);
    need(observe(fd, bytes + 1, REAL_QUERY, &r) == CLI_RAM_CACHE_INVALID && calls == 0,
         "extent mismatch refuses before query");
    zero_counts(&r);
    need(close(fd) == 0, "caller closes mismatched fixture");
    /* Existing regular procfs metadata only: no disk-backed fixture creation. */
    fd = open("/proc/version", O_RDONLY | O_CLOEXEC);
    need(fd >= 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size >= 0 &&
         fstatfs(fd, &fs) == 0 && fs.f_type != TMPFS_MAGIC, "real non-tmpfs regular FD");
    need(observe(fd, (uint64_t)st.st_size, REAL_QUERY, &r) == CLI_RAM_CACHE_NOT_TMPFS && calls == 0,
         "non-tmpfs rejected even with exact extent, before empty/query acceptance");
    zero_counts(&r);
    need(close(fd) == 0, "caller closes procfs FD");
}

static void query_failure_case(enum injection fault, int expected_errno)
{
    struct cli_ram_cache_result r;
    enum cli_ram_cache_status status;
    uint64_t bytes = 2 * page_bytes + 17;
    int fd = fixture(bytes);
    status = observe(fd, bytes, fault, &r);
    /* Header does not prescribe runtime errno -> enum policy; both are closed.
     * Build/platform UNSUPPORTED is separately required below, without query. */
    need((status == CLI_RAM_CACHE_QUERY_FAILED || status == CLI_RAM_CACHE_UNSUPPORTED) &&
         r.os_errno == expected_errno && calls == 1 && injected_calls == 1 && real_calls == 0,
         "one intercepted syscall failure, exact errno, no success/fallback/retry");
    zero_counts(&r);
    need(close(fd) == 0, "caller closes rejected query fixture");
}

static void anomalous_counts_case(void)
{
    struct cli_ram_cache_result r;
    uint64_t bytes = 2 * page_bytes + 17;
    int fd = fixture(bytes);
    for (anomaly = 0; anomaly < 6; ++anomaly) {
        need(observe(fd, bytes, BAD_COUNTS, &r) == CLI_RAM_CACHE_INCOMPLETE &&
             calls == 1 && injected_calls == 1 && real_calls == 0 && r.os_errno == 0,
             "reject each synthetic under/over-cache, dirty, writeback, eviction anomaly");
    }
    need(close(fd) == 0, "caller closes rejection-only fixture");
}

static void changed_case(void)
{
    struct cli_ram_cache_result r;
    uint64_t bytes = 2 * page_bytes + 17;
    int fd = fixture(bytes);
    need(observe(fd, bytes, CHANGE_MODE, &r) == CLI_RAM_CACHE_CHANGED &&
         calls == 1 && real_calls == 1 && injected_calls == 0 && metadata_changes == 1,
         "real post-query mode change defeats otherwise-complete count");
    need(close(fd) == 0, "caller closes changed fixture; no recovery/retry");
}

int main(int argc, char **argv)
{
    long page;
    (void)argv;
    if (argc != 1)
        return 2;
    bounds();
    page = sysconf(_SC_PAGESIZE);
    need(page > 0 && page <= 65536, "three pages remain strictly below 256 KiB");
    page_bytes = (uint64_t)page;
    positive_case();
    empty_and_null_case();
    rejected_source_case();
    query_failure_case(DENIED, EPERM);
    query_failure_case(NO_SYSCALL, ENOSYS);
    query_failure_case(IO_ERROR, EIO);
    anomalous_counts_case();
    changed_case();
    return 0;
}
#else
/* This is ONLY the unsupported-contract branch, not a substitute positive run.
 * No Linux fixtures, hardcoded syscall number, or fallback definitions here. */
int main(int argc, char **argv)
{
    struct cli_ram_cache_result r;
    (void)argv;
    if (argc != 1)
        return 2;
    bounds();
    memset(&r, 0xa5, sizeof(r));
    errno = EDOM;
    need(cli_ram_cache_observe(0, 1, &r) == CLI_RAM_CACHE_UNSUPPORTED &&
         errno == EDOM && r.status == CLI_RAM_CACHE_UNSUPPORTED && r.query_called == 0 &&
         r.nr_cache == 0 && r.nr_dirty == 0 && r.nr_writeback == 0 &&
         r.nr_evicted == 0 && r.nr_recently_evicted == 0,
         "unsupported platform/header refuses without count data");
    errno = EDOM;
    need(cli_ram_cache_observe(0, 1, NULL) == CLI_RAM_CACHE_INVALID && errno == EDOM,
         "null output is invalid even on unsupported platform");
    return 77; /* CTest SKIPPED: unsupported assertions only, no positive coverage. */
}
#endif
