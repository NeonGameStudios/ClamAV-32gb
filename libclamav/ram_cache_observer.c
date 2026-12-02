#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#if HAVE_CONFIG_H
#include "clamav-config.h"
#endif
#include "ram_cache_observer.h"
#include <errno.h>

#if defined(__linux__) && defined(__x86_64__) && !defined(__ILP32__)
#include <sys/stat.h>
#include <sys/vfs.h>
#include <sys/syscall.h>
#include <linux/magic.h>
#include <unistd.h>
#endif

#if defined(__linux__) && defined(__x86_64__) && !defined(__ILP32__) && defined(SYS_cachestat)
/* Fixed Linux UAPI layout from include/uapi/linux/mman.h. Private names avoid
 * depending on the libc/kernel-header combination exposing those structures.
 * The syscall number must come from installed headers; never guess it. */
struct ram_cache_range_abi { uint64_t off, len; };
struct ram_cache_stats_abi {
    uint64_t nr_cache, nr_dirty, nr_writeback, nr_evicted, nr_recently_evicted;
};

static int ram_cache_same_file(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
        a->st_size == b->st_size && a->st_blocks == b->st_blocks &&
        a->st_mode == b->st_mode && a->st_uid == b->st_uid &&
        a->st_gid == b->st_gid && a->st_nlink == b->st_nlink &&
        a->st_mtim.tv_sec == b->st_mtim.tv_sec &&
        a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
        a->st_ctim.tv_sec == b->st_ctim.tv_sec &&
        a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}

static enum cli_ram_cache_status ram_cache_observe_impl(
    int fd, uint64_t bytes, struct cli_ram_cache_result *r)
{
    struct stat before, after;
    struct statfs filesystem;
    struct ram_cache_range_abi range = {0, bytes};
    struct ram_cache_stats_abi stats = {0};
    long page;
    if (fd < 0 || bytes > INT64_MAX)
        return CLI_RAM_CACHE_INVALID;
    if (sizeof(range) != 16 || sizeof(stats) != 40)
        return CLI_RAM_CACHE_UNSUPPORTED;
    if (fstat(fd, &before) != 0 || fstatfs(fd, &filesystem) != 0) {
        r->os_errno = errno;
        return CLI_RAM_CACHE_STAT_FAILED;
    }
    if (!S_ISREG(before.st_mode) || before.st_size < 0 ||
        (uint64_t)before.st_size != bytes)
        return CLI_RAM_CACHE_INVALID;
    if (filesystem.f_type != TMPFS_MAGIC)
        return CLI_RAM_CACHE_NOT_TMPFS;
    page = sysconf(_SC_PAGESIZE);
    if (page <= 0)
        return CLI_RAM_CACHE_UNSUPPORTED;
    r->page_size = (uint64_t)page;
    r->expected_pages = bytes / r->page_size + (bytes % r->page_size != 0);
    if (bytes) {
        r->query_called = 1;
        if (syscall(SYS_cachestat, (unsigned int)fd, (void *)&range, (void *)&stats, 0U) != 0) {
            r->os_errno = errno;
            return CLI_RAM_CACHE_QUERY_FAILED;
        }
        r->nr_cache = stats.nr_cache;
        r->nr_dirty = stats.nr_dirty;
        r->nr_writeback = stats.nr_writeback;
        r->nr_evicted = stats.nr_evicted;
        r->nr_recently_evicted = stats.nr_recently_evicted;
    }
    if (fstat(fd, &after) != 0) {
        r->os_errno = errno;
        return CLI_RAM_CACHE_STAT_FAILED;
    }
    if (!ram_cache_same_file(&before, &after))
        return CLI_RAM_CACHE_CHANGED;
    if (!bytes)
        return CLI_RAM_CACHE_EMPTY;
    if (r->nr_cache != r->expected_pages || r->nr_evicted ||
        r->nr_recently_evicted || r->nr_writeback || r->nr_dirty > r->nr_cache)
        return CLI_RAM_CACHE_INCOMPLETE;
    return CLI_RAM_CACHE_COMPLETE;
}
#endif

enum cli_ram_cache_status cli_ram_cache_observe(
    int fd, uint64_t expected_bytes, struct cli_ram_cache_result *out)
{
    struct cli_ram_cache_result r = {0};
    int saved = errno;
    if (!out)
        return CLI_RAM_CACHE_INVALID;
    r.expected_bytes = expected_bytes;
#if defined(__linux__) && defined(__x86_64__) && !defined(__ILP32__) && defined(SYS_cachestat)
    r.status = ram_cache_observe_impl(fd, expected_bytes, &r);
#else
    (void)fd;
    r.status = CLI_RAM_CACHE_UNSUPPORTED;
#endif
    *out = r;
    errno = saved;
    return r.status;
}
