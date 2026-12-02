/*
 *  Copyright (C) 2013-2025 Cisco Systems, Inc. and/or its affiliates. All rights reserved.
 *  Copyright (C) 2009-2013 Sourcefire, Inc.
 *
 *  Authors: aCaB <acab@clamav.net>
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License version 2 as
 *  published by the Free Software Foundation.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program; if not, write to the Free Software
 *  Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston,
 *  MA 02110-1301, USA.
 */

/* an mmap "replacement" which doesn't suck */

#if HAVE_CONFIG_H
#include "clamav-config.h"
#endif

#include <stdint.h>
#include <time.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <string.h>
#include <libgen.h>
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#ifdef ANONYMOUS_MAP
#ifdef HAVE_SYS_MMAN_H
#include <sys/mman.h>
#endif
#endif
#include <errno.h>
#include <stdlib.h>

#ifdef C_LINUX
#include <fcntl.h>
#include <dirent.h>
#include <poll.h>
#include <pthread.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <linux/magic.h>
#if defined(__has_include)
#if __has_include(<linux/userfaultfd.h>)
#include <linux/userfaultfd.h>
#define FMAP_HAVE_LINUX_USERFAULTFD_H 1
#endif
#else
#include <linux/userfaultfd.h>
#define FMAP_HAVE_LINUX_USERFAULTFD_H 1
#endif
#endif

#include "clamav.h"
#include "others.h"
#include "str.h"
#ifdef C_LINUX
#include "ram_owned_input.h"
#include "ram_residency_observer.h"
#include "ram_swap_check.h"
#endif

#include "r89-pcre-trace.h"
#define FM_MASK_COUNT 0x3fffffff
#define FM_MASK_PAGED 0x40000000
#define FM_MASK_SEEN 0x80000000
#define FM_MASK_LOCKED FM_MASK_SEEN
/* 2 high bits:
00 - not seen - not paged - N/A
01 -    N/A   -   paged   - not locked
10 -   seen   - not paged - N/A
11 -    N/A   -   paged   - locked
*/

/* FIXME: tune this stuff */
#define UNPAGE_THRSHLD_LO 4 * 1024 * 1024
#define UNPAGE_THRSHLD_HI 8 * 1024 * 1024
#define FMAP_AGING_SCAN_BUDGET 8192
#define FMAP_AGING_FREE_BUDGET 4096
#define READAHEAD_PAGES 8

#if defined(ANONYMOUS_MAP) && defined(C_LINUX) && defined(CL_THREAD_SAFE)
/*
   WORKAROUND
   Relieve some stress on mmap_sem.
   When mmap_sem is heavily hammered, the scheduler
   tends to fail to wake us up properly.
*/
pthread_mutex_t fmap_mutex = PTHREAD_MUTEX_INITIALIZER;
#define fmap_lock pthread_mutex_lock(&fmap_mutex)
#define fmap_unlock pthread_mutex_unlock(&fmap_mutex);
#else
#define fmap_lock
#define fmap_unlock
#endif

#ifndef MADV_DONTFORK
#define MADV_DONTFORK 0
#endif

#define fmap_bitmap (m->bitmap)

static inline uint64_t fmap_align_items(uint64_t sz, uint64_t al);
static inline uint64_t fmap_align_to(uint64_t sz, uint64_t al);
static inline uint64_t fmap_which_page(fmap_t *m, size_t at);
static inline fmap_t *fmap_aging_owner(fmap_t *m);

/* The public handle fmap stores its source position as size_t but passes it
 * to a callback whose coordinate type is off_t.  Require a round-trip so an
 * unrepresentable positive size_t cannot become a different, valid-looking
 * off_t coordinate on a narrower or differently signed build. */
static int fmap_offset_fits_off_t(size_t offset)
{
    off_t converted = (off_t)offset;

    return converted >= 0 && (size_t)converted == offset;
}

#ifdef ANONYMOUS_MAP
static void fmap_release_gets_pages(fmap_t *m, uint64_t first_page, uint64_t last_page);
#endif

static const void *handle_need(fmap_t *m, size_t at, size_t len, int lock);
static void handle_unneed_off(fmap_t *m, size_t at, size_t len);
static const void *handle_need_offstr(fmap_t *m, size_t at, size_t len_hint);
static const void *handle_gets(fmap_t *m, char *dst, size_t *at, size_t max_len);

static off_t consumed_ram_pread(void *handle, void *buffer, size_t count, off_t offset);
static void unmap_consumed_ram(fmap_t *map);
static void unmap_consumed_ram_history(fmap_t *map);
static cl_error_t close_consumed_ram_internal(fmap_t **map, bool through_parent, struct roi_teardown_receipt *out);
#ifdef C_LINUX
/* Actual process-local parent registration, not a fallback leak-root list. */
struct fmap_consumed_worker {
    struct fmap_consumed_worker **parent_slot;
    const void *profile;
    void *context;
    struct roi_input **input, **raw_cleanup;
    fmap_t **pending;
    cl_scan_report_t **report;
    int *caller_fd;
    pid_t pid;
    pthread_t thread;
    size_t maps;
    enum fmap_consumed_quarantine_reason fatal_reason;
};
static struct fmap_consumed_worker *consumed_worker;
struct fmap_consumed_ram {
    struct roi_input *input;
    struct roi_pin *pin;
    fmap_t *root;
    fmap_t *pending_child; /* Exclusive checked-cleanup custody, at most one. */
    fmap_t *pending_replay; /* Failed replay teardown; owns the counted alias. */
    struct fmap_consumed_ram *parent_owner; /* Exact owning slot, never a depth hint. */
    struct roi_input *pending_owner; /* Pre-fmap failure custody; never pinned here. */
    size_t references; /* Root + borrowed headers; lifecycle calls are serialized. */
    size_t length;
    uint64_t expected_epoch; /* Advanced only by a future checked mutation API. */
    const void *prepared_parent_slot; /* Serialized inert parent close reservation. */
    bool original_hashes_sealed;
    bool final_use;
    bool direct_alias; /* Root data aliases the ROI's sealed MAP_PRIVATE view. */
    uint64_t retired_prefix;
    unsigned int guard_failed;
    bool closing;
    struct roi_teardown_receipt teardown;
    enum fmap_original_ancestor_state original_state;
    struct roi_transform *transition; /* actual parent token slot BEFORE consumption */
    const void *transition_owner_slot;
    struct fmap_original_transition original_ledger;
    struct fmap_consumed_worker *worker;
    unsigned int quarantined; /* Sticky external metadata, NEVER an ROI field. */
};
static bool consumed_view_valid(const fmap_t *map);
static bool consumed_canonical_owner(const struct fmap_consumed_ram *owned);
#ifdef C_LINUX
static void r24_history_flush(void);
#endif

static bool consumed_health_allowed(const fmap_t *map);
static bool consumed_range_allowed(const fmap_t *map, size_t at, size_t len);
static bool consumed_identity_snapshot(const fmap_t *map, struct roi_stats *stats);
static void consumed_history_forget(uintptr_t root_id, uintptr_t owner_id,
                                     cl_error_t close_status);
#endif

static void unmap_mmap(fmap_t *m);
static void unmap_malloc(fmap_t *m);

/* Owned callback maps keep the complete replay dependency chain outside the
 * public fmap layout. Unowned callbacks must never be interpreted as leases. */
struct fmap_owned_handle {
    void *context;
    clcb_pread replay;
    cl_error_t (*release)(void *);
    fmap_t *source_root;
    fmap_t *source_slice;
    int fd;
    size_t length;
    cl_error_t (*read_guard)(void *, size_t, size_t);
    void *guard_context;
    unsigned int guard_failed;
    bool consumed_replay;
    uint64_t consumed_epoch;
};
/* A conservative whole-object lease. There is deliberately no page-release
 * operation. Generic fd maps keep a NULL lease and their existing semantics. */
struct fmap_private_ram_cleanup {
    unsigned int refs;
    unsigned int done;
    int result;
};

struct fmap_private_ram_lease {
    unsigned int refs;
    int fd;
    struct fmap_private_ram_cleanup *cleanup;
};

static void private_ram_cleanup_put(struct fmap_private_ram_cleanup *receipt)
{
#ifdef C_LINUX
    if (receipt && __atomic_sub_fetch(&receipt->refs, 1U, __ATOMIC_ACQ_REL) == 0)
        free(receipt);
#else
    UNUSEDPARAM(receipt);
#endif
}

struct fmap_private_ram_cleanup *fmap_private_ram_cleanup_observe(const fmap_t *map)
{
#ifdef C_LINUX
    struct fmap_private_ram_cleanup *receipt;
    unsigned int refs;
    if (!map || !map->private_ram_lease)
        return NULL;
    receipt = map->private_ram_lease->cleanup;
    refs = __atomic_load_n(&receipt->refs, __ATOMIC_RELAXED);
    do {
        if (refs == 0 || refs == UINT_MAX)
            return NULL;
    } while (!__atomic_compare_exchange_n(&receipt->refs, &refs, refs + 1U,
                                         true, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED));
    return receipt;
#else
    UNUSEDPARAM(map);
    return NULL;
#endif
}

cl_error_t fmap_private_ram_cleanup_result(const struct fmap_private_ram_cleanup *receipt,
                                          bool *done)
{
    if (done)
        *done = false;
#ifdef C_LINUX
    if (!receipt || !done)
        return CL_EARG;
    /* Closing a caller FD is not backing release when the proof is retained. */
    if (cli_ram_residency_is_terminal())
        return CL_ERESOURCE;
    *done = __atomic_load_n(&receipt->done, __ATOMIC_ACQUIRE) != 0;
    if (*done)
        return (cl_error_t)__atomic_load_n(&receipt->result, __ATOMIC_RELAXED);
#else
    UNUSEDPARAM(receipt);
#endif
    return receipt && done ? CL_SUCCESS : CL_EARG;
}

void fmap_private_ram_cleanup_release(struct fmap_private_ram_cleanup **receipt)
{
    if (receipt) {
        struct fmap_private_ram_cleanup *current = *receipt;
        *receipt = NULL;
        private_ram_cleanup_put(current);
    }
}


static void private_ram_lease_put(fmap_t *map)
{
#ifdef C_LINUX
    struct fmap_private_ram_lease *lease = map->private_ram_lease;
    map->private_ram_lease = NULL;
    if (lease && __atomic_sub_fetch(&lease->refs, 1U, __ATOMIC_ACQ_REL) == 0) {
        cl_error_t result = cli_ram_residency_is_terminal() ? CL_ERESOURCE : CL_SUCCESS;
        /* Never retry close: its fd number may already have been reused. */
        if (close(lease->fd) != 0) {
            result = CL_EREAD;
            cli_errmsg("fmap: private RAM descriptor close failed\n");
        }
        __atomic_store_n(&lease->cleanup->result, (int)result, __ATOMIC_RELAXED);
        __atomic_store_n(&lease->cleanup->done, 1U, __ATOMIC_RELEASE);
        private_ram_cleanup_put(lease->cleanup);
        free(lease);
    }
#else
    UNUSEDPARAM(map);
#endif
}

unsigned int fmap_private_ram_lease_refs(const fmap_t *map)
{
#ifdef C_LINUX
    if (map && map->private_ram_lease)
        return __atomic_load_n(&map->private_ram_lease->refs, __ATOMIC_ACQUIRE);
#else
    UNUSEDPARAM(map);
#endif
    return 0;
}

static bool private_ram_lease_get(fmap_t *target, const fmap_t *source)
{
#ifdef C_LINUX
    struct fmap_private_ram_lease *lease = source->private_ram_lease;
    unsigned int refs;
    target->private_ram_lease = NULL;
    if (!lease)
        return true;
    refs = __atomic_load_n(&lease->refs, __ATOMIC_RELAXED);
    do {
        if (refs == 0 || refs == UINT_MAX)
            return false;
    } while (!__atomic_compare_exchange_n(&lease->refs, &refs, refs + 1U,
                                         true, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED));
    target->private_ram_lease = lease;
#else
    UNUSEDPARAM(target); UNUSEDPARAM(source);
#endif
    return true;
}

#ifdef C_LINUX
static bool private_ram_identity_same(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
        a->st_size == b->st_size && a->st_blocks == b->st_blocks &&
        a->st_nlink == b->st_nlink && a->st_uid == b->st_uid &&
        a->st_mode == b->st_mode && a->st_mtim.tv_sec == b->st_mtim.tv_sec &&
        a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
        a->st_ctim.tv_sec == b->st_ctim.tv_sec && a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}
#endif

fmap_t *fmap_new_private_ram_fd(int fd, size_t len, const char *name,
                                const char *path, cl_error_t *status)
{
    fmap_t *map = NULL;
    if (status)
        *status = CL_EARG;
#ifdef C_LINUX
    struct fmap_private_ram_lease *lease = NULL;
    struct stat before, after;
    struct statfs filesystem;
    struct cli_ram_residency_result observed;
    struct cli_ram_swap_result swap_state;
    char procfd[64];
    int snapshot_fd = -1, private_fd = -1;
    cl_error_t error = CL_EREAD;

    if (cli_ram_residency_is_terminal()) {
        error = CL_ERESOURCE;
        goto done;
    }
    if (fd < 0 || len == 0)
        goto done;
    snapshot_fd = fcntl(fd, F_DUPFD_CLOEXEC, 0);
    if (snapshot_fd < 0 || fstat(snapshot_fd, &before) != 0 ||
        !S_ISREG(before.st_mode) || before.st_size < 0 ||
        (uint64_t)before.st_size != (uint64_t)len || before.st_blocks < 0 ||
        (uint64_t)before.st_blocks < len / 512U + (len % 512U != 0) ||
        before.st_nlink != 0 || before.st_uid != geteuid() ||
        (before.st_mode & 077U) != 0 || fstatfs(snapshot_fd, &filesystem) != 0 ||
        filesystem.f_type != TMPFS_MAGIC)
        goto done;
    /* Reopen our retained descriptor to obtain an independent file offset.
     * Never seek the caller's shared open-file description. */
    snprintf(procfd, sizeof(procfd), "/proc/self/fd/%d", snapshot_fd);
    private_fd = open(procfd, O_RDONLY | O_CLOEXEC);
    if (private_fd < 0 || fstat(private_fd, &after) != 0 ||
        !private_ram_identity_same(&before, &after))
        goto done;
    /* Close the temporary identity snapshot before any map can be published.
     * A failed close is admission failure, never a successful map plus a
     * silently discarded cleanup error. The private descriptor remains owned. */
    {
        int to_close = snapshot_fd;
        snapshot_fd = -1;
        if (close(to_close) != 0) {
            cli_errmsg("fmap: private RAM admission snapshot close failed\n");
            error = CL_EREAD;
            goto done;
        }
    }
#ifdef SEEK_HOLE
    if (lseek(private_fd, 0, SEEK_HOLE) != before.st_size)
        goto done;
#else
    goto done; /* No sparse-file proof available: fail closed. */
#endif
    if (!cli_ram_swap_check(&swap_state)) {
        if (swap_state.close_failed)
            cli_errmsg("fmap: private RAM swap-state stream cleanup failed\n");
        error = CL_ERESOURCE;
        goto done;
    }
    /* Residency and typed proof cleanup both precede payload access. */
    if (cli_ram_residency_observe(private_fd, (uint64_t)len, &observed) != CLI_RAM_RESIDENCY_COMPLETE) {
        error = CL_ERESOURCE;
        goto done;
    }
    if (fstat(private_fd, &after) != 0 || !private_ram_identity_same(&before, &after))
        goto done;
    lease = calloc(1, sizeof(*lease));
    if (!lease) {
        error = CL_EMEM;
        goto done;
    }
    lease->cleanup = calloc(1, sizeof(*lease->cleanup));
    if (!lease->cleanup) {
        error = CL_EMEM;
        goto done;
    }
    lease->cleanup->refs = 1; /* Lease owns this receipt until final map close. */
    map = fmap_new(private_fd, 0, len, name, path);
    if (!map) {
        error = CL_EMEM;
        goto done;
    }
    lease->refs = 1;
    lease->fd = private_fd;
    map->private_ram_lease = lease;
    private_fd = -1;
    lease = NULL;
    error = CL_SUCCESS;
done:
    if (lease)
        free(lease->cleanup);
    free(lease);
    if (private_fd >= 0) {
        int to_close = private_fd;
        private_fd = -1;
        if (close(to_close) != 0) {
            cli_errmsg("fmap: private RAM admission descriptor close failed\n");
            error = CL_EREAD;
        }
    }
    if (snapshot_fd >= 0) {
        int to_close = snapshot_fd;
        snapshot_fd = -1;
        if (close(to_close) != 0) {
            cli_errmsg("fmap: private RAM admission snapshot close failed\n");
            error = CL_EREAD;
        }
    }
    if (status)
        *status = error;
#else
    UNUSEDPARAM(fd); UNUSEDPARAM(len); UNUSEDPARAM(name); UNUSEDPARAM(path);
#endif
    return map;
}

static off_t owned_handle_pread(void *handle, void *buffer, size_t count, off_t offset);
static void unmap_owned_handle(fmap_t *map);

bool fmap_has_owned_source(const fmap_t *map)
{
    return map != NULL && map->handle != NULL &&
           map->pread_cb == owned_handle_pread && map->unmap == unmap_owned_handle;
}

bool fmap_has_consumed_ram(const fmap_t *map)
{
    return map != NULL && map->handle != NULL &&
           map->pread_cb == consumed_ram_pread &&
           (map->unmap == unmap_consumed_ram || map->unmap == unmap_consumed_ram_history);
}

bool fmap_owned_read_guard_failed(const fmap_t *map)
{
#ifdef C_LINUX
    /* Also used before/after returning a cached digest: this is an active
     * ROI snapshot/no-swap/epoch health check, not a byte-read permission. */
    if (fmap_has_consumed_ram(map))
        return !consumed_health_allowed(map);
#endif
    if (!fmap_has_owned_source(map))
        return false;
#if defined(C_LINUX)
    /* Pager workers can reject reads independently of the scanning thread. */
    return __atomic_load_n(&((struct fmap_owned_handle *)map->handle)->guard_failed,
                           __ATOMIC_RELAXED) != 0;
#else
    return false; /* Owned handles are unsupported on this platform. */
#endif
}

static void owned_guard_failed(struct fmap_owned_handle *owned)
{
#if defined(C_LINUX)
    __atomic_store_n(&owned->guard_failed, 1, __ATOMIC_RELAXED);
#else
    (void)owned;
#endif
}

static bool fmap_fd_source_valid(const fmap_t *map)
{
#if defined(C_LINUX)
    struct stat st;
    size_t end;

    if (map == NULL || !map->handle_is_fd || !map->source_stat_valid ||
        map->pread_cb == NULL || map->pcre_pager != NULL ||
        map->len > SIZE_MAX - map->nested_offset ||
        map->real_len != map->nested_offset + map->len ||
        map->nested_offset > SIZE_MAX - map->offset ||
        map->len > SIZE_MAX - (map->offset + map->nested_offset))
        return false;
    end = map->offset + map->nested_offset + map->len;
    if (FSTAT((int)(ssize_t)map->handle, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size < 0 || (uint64_t)end > (uint64_t)st.st_size)
        return false;
    return map->source_dev == (uint64_t)st.st_dev && map->source_ino == (uint64_t)st.st_ino &&
           map->source_size == (uint64_t)st.st_size &&
           map->source_mtime_sec == (int64_t)st.st_mtim.tv_sec &&
           map->source_mtime_nsec == (int64_t)st.st_mtim.tv_nsec &&
           map->source_ctime_sec == (int64_t)st.st_ctim.tv_sec &&
           map->source_ctime_nsec == (int64_t)st.st_ctim.tv_nsec;
#else
    UNUSEDPARAM(map);
    return false;
#endif
}

static const fmap_t *fmap_pcre_identity_source(const fmap_t *map)
{
    const struct fmap_owned_handle *owned;

    /* Consumed roots have an ROI health authority, never an fd identity. */
    if (fmap_has_consumed_ram(map))
        return NULL;
    if (!fmap_has_owned_source(map))
        return map;
    owned = map->handle;
    if (map->aging_owner != map || map->nested_offset != 0 ||
        map->offset != 0 || map->real_len != map->len ||
        map->handle_is_fd || !owned->source_root || !owned->source_slice ||
        !owned->replay || !owned->release || !owned->context ||
        owned->length != map->len || !fmap_fd_source_valid(owned->source_root))
        return NULL;
    return owned->source_root;
}

#ifndef _WIN32
/* pread proto here in order to avoid the use of XOPEN and BSD_SOURCE
   which may in turn prevent some mmap constants to be defined */
ssize_t pread(int fd, void *buf, size_t count, off_t offset);

/* vvvvv POSIX STUFF BELOW vvvvv */
static off_t pread_cb(void *handle, void *buf, size_t count, off_t offset)
{
    return pread((int)(ssize_t)handle, buf, count, offset);
}

fmap_t *fmap_check_empty(int fd, off_t offset, size_t len, int *empty, const char *name, const char *path)
{
    STATBUF st;
    fmap_t *m = NULL;

    *empty = 0;
    if (FSTAT(fd, &st)) {
        cli_warnmsg("fmap: fstat failed\n");
        return NULL;
    }

    if (!len) len = st.st_size - offset; /* bound checked later */
    if (!len) {
        cli_dbgmsg("fmap: attempted void mapping\n");
        *empty = 1;
        return NULL;
    }
    if (!CLI_ISCONTAINED_0_TO(st.st_size, offset, len)) {
        cli_warnmsg("fmap: attempted oof mapping\n");
        return NULL;
    }
    m = cl_fmap_open_handle((void *)(ssize_t)fd, offset, len, pread_cb, 1);
    if (!m)
        return NULL;
    m->handle_is_fd = true;
    m->mtime        = (uint64_t)st.st_mtime;
#ifdef C_LINUX
    m->source_dev        = (uint64_t)st.st_dev;
    m->source_ino        = (uint64_t)st.st_ino;
    m->source_size       = (uint64_t)st.st_size;
    m->source_mtime_sec  = (int64_t)st.st_mtim.tv_sec;
    m->source_mtime_nsec = (int64_t)st.st_mtim.tv_nsec;
    m->source_ctime_sec  = (int64_t)st.st_ctim.tv_sec;
    m->source_ctime_nsec = (int64_t)st.st_ctim.tv_nsec;
    m->source_stat_valid = true;
#endif

    if (NULL != name) {
        m->name = cli_safer_strdup(name);
        if (NULL == m->name) {
            fmap_free(m);
            return NULL;
        }
    }

    if (NULL != path) {
        m->path = cli_safer_strdup(path);
        if (NULL == m->path) {
            fmap_free(m);
            return NULL;
        }
    }

    return m;
}
#else
/* vvvvv WIN32 STUFF BELOW vvvvv */
static void unmap_win32(fmap_t *m)
{
    if (NULL != m) {
        if (NULL != m->data) {
            UnmapViewOfFile(m->data);
        }
        if (NULL != m->windows_map_handle) {
            CloseHandle(m->windows_map_handle);
        }
        if (NULL != m->name) {
            free(m->name);
        }
        if (NULL != m->path) {
            free(m->path);
        }
        free((void *)m);
    }
}

fmap_t *fmap_check_empty(int fd, off_t offset, size_t len, int *empty, const char *name, const char *path)
{ /* WIN32 */
    uint64_t pages, mapsz;
    int pgsz = cli_getpagesize();
    STATBUF st;
    fmap_t *m = NULL;
    const void *data;
    HANDLE windows_file_handle;
    HANDLE windows_map_handle;

    *empty = 0;
    if (FSTAT(fd, &st)) {
        cli_warnmsg("fmap: fstat failed\n");
        return NULL;
    }
    if (offset < 0 || offset != fmap_align_to(offset, pgsz)) {
        cli_warnmsg("fmap: attempted mapping with unaligned offset\n");
        return NULL;
    }
    if (!len) len = st.st_size - offset; /* bound checked later */
    if (!len) {
        cli_dbgmsg("fmap: attempted void mapping\n");
        *empty = 1;
        return NULL;
    }
    if (!CLI_ISCONTAINED_0_TO(st.st_size, offset, len)) {
        cli_warnmsg("fmap: attempted oof mapping\n");
        return NULL;
    }

    pages = fmap_align_items(len, pgsz);

    if ((windows_file_handle = (HANDLE)_get_osfhandle(fd)) == INVALID_HANDLE_VALUE) {
        cli_errmsg("fmap: cannot get a valid handle for descriptor %d\n", fd);
        return NULL;
    }
    if (!(windows_map_handle = CreateFileMapping(windows_file_handle, NULL, PAGE_READONLY, (DWORD)((len >> 31) >> 1), (DWORD)len, NULL))) {
        cli_errmsg("fmap: cannot create a map of descriptor %d\n", fd);
        return NULL;
    }
    if (!(data = MapViewOfFile(windows_map_handle, FILE_MAP_READ, (DWORD)((offset >> 31) >> 1), (DWORD)(offset), len))) {
        cli_errmsg("fmap: cannot map file descriptor %d\n", fd);
        CloseHandle(windows_map_handle);
        return NULL;
    }
    if (!(m = cl_fmap_open_memory(data, len))) {
        cli_errmsg("fmap: cannot allocate fmap_t\n", fd);
        UnmapViewOfFile(data);
        CloseHandle(windows_map_handle);
        return NULL;
    }
    m->handle              = (void *)(size_t)fd;
    m->handle_is_fd        = true;
    m->windows_file_handle = (void *)windows_file_handle;
    m->windows_map_handle  = (void *)windows_map_handle;
    m->unmap               = unmap_win32;

    if (NULL != name) {
        m->name = cli_safer_strdup(name);
        if (NULL == m->name) {
            fmap_free(m);
            return NULL;
        }
    }

    if (NULL != path) {
        m->path = cli_safer_strdup(path);
        if (NULL == m->path) {
            fmap_free(m);
            return NULL;
        }
    }

    return m;
}
#endif /* _WIN32 */

/* vvvvv SHARED STUFF BELOW vvvvv */

static bool fmap_add_size(size_t left, size_t right, size_t *result)
{
    if (NULL == result || right > SIZE_MAX - left)
        return false;

    *result = left + right;
    return true;
}

static bool fmap_range_contained(
    size_t base,
    size_t extent,
    size_t sub,
    size_t length,
    bool allow_empty)
{
    size_t end;

    if (extent == 0 || sub < base || base > SIZE_MAX - extent)
        return false;

    end = base + extent;
    if (length == 0)
        return allow_empty && sub <= end;

    if (length > extent || sub > SIZE_MAX - length)
        return false;

    return sub - base <= extent - length;
}

fmap_t *fmap_duplicate(cl_fmap_t *map, size_t offset, size_t length, const char *name)
{
    cl_error_t status        = CL_ERROR;
    cl_fmap_t *duplicate_map = NULL;
    size_t nested_offset;
    size_t real_len;

    if (NULL == map) {
        cli_warnmsg("fmap_duplicate: map is NULL!\n");
        goto done;
    }

    if (fmap_has_owned_source(map)) {
        cli_warnmsg("fmap_duplicate: owned replay maps are root-only\n");
        goto done;
    }

#ifdef C_LINUX
    if (fmap_has_consumed_ram(map)) {
        struct fmap_consumed_ram *owned = map->handle;
        if (owned->final_use || offset > map->len || length > map->len - offset ||
            !consumed_range_allowed(map, map->nested_offset, map->len) ||
            __atomic_load_n(&owned->references, __ATOMIC_RELAXED) == SIZE_MAX) {
            errno = EINVAL;
            goto done;
        }
    }
#endif

    duplicate_map = malloc(sizeof(cl_fmap_t));
    if (!duplicate_map) {
        cli_warnmsg("fmap_duplicate: map allocation failed\n");
        goto done;
    }

    /* Duplicate the state of the original map */
    memcpy(duplicate_map, map, sizeof(cl_fmap_t));
    if (NULL == duplicate_map->aging_owner)
        duplicate_map->aging_owner = map;
    /* Clear the pointers that need to be unique pointers. */
    duplicate_map->name = NULL;
    duplicate_map->path = NULL;
#ifdef C_LINUX
    duplicate_map->private_ram_lease = NULL;
    /* The worker names only its original consumer and the shared root.
     * A newly borrowed header must never inherit the consumer's pager link. */
    if (fmap_has_consumed_ram(map))
        duplicate_map->pcre_pager = NULL;
#endif

    if (offset > map->len) {
        /* invalid offset, exceeds length of map */
        cli_warnmsg("fmap_duplicate: requested offset exceeds end of map\n");
        goto done;
    }

    if (!fmap_add_size(map->nested_offset, map->len, &real_len)) {
        cli_warnmsg("fmap_duplicate: source nested length overflow\n");
        goto done;
    }
    duplicate_map->real_len = real_len;

    if (offset > 0 || length < map->len) {
        /*
         * Caller requested a window into the current map, not the whole map.
         */

        /* Set the new nested offset and (nested) length for the new map */
        /* Note: We can't change offset because then we'd have to discard/move cached
         * data, instead use nested_offset to reuse the already cached data */
        if (!fmap_add_size(duplicate_map->nested_offset, offset, &nested_offset)) {
            cli_warnmsg("fmap_duplicate: nested offset overflow\n");
            goto done;
        }
        duplicate_map->nested_offset = nested_offset;
        duplicate_map->len           = MIN(length, map->len - offset);

        /* The real_len is the nested_offset + the len of the nested fmap.
           real_len is mostly just a shorthand for when doing bounds checking.
           We do not need to keep track of the original length of the OG fmap */
        if (!fmap_add_size(duplicate_map->nested_offset, duplicate_map->len, &real_len)) {
            cli_warnmsg("fmap_duplicate: nested length overflow\n");
            goto done;
        }
        duplicate_map->real_len = real_len;

        if (!fmap_range_contained(map->nested_offset, map->len,
                                  duplicate_map->nested_offset, duplicate_map->len, true)) {
            cli_warnmsg("fmap_duplicate: internal map error: %zu, %zu; %zu, %zu\n",
                        map->nested_offset, map->real_len,
                        duplicate_map->nested_offset, duplicate_map->real_len);
        }

        /* This also means the hash will be different.
         * Clear the have_<hash> flags.
         * It will be calculated when next it is needed. */
        memset(duplicate_map->will_need_hash, 0, sizeof(duplicate_map->will_need_hash));
        memset(duplicate_map->have_hash, 0, sizeof(duplicate_map->have_hash));
    }

    if (NULL != name) {
        duplicate_map->name = cli_safer_strdup(name);
        if (NULL == duplicate_map->name) {
            status = CL_EMEM;
            goto done;
        }
    } else {
        duplicate_map->name = NULL;
    }

    /* Duplicate the path if it exists */
    if (NULL != map->path) {
        duplicate_map->path = cli_safer_strdup(map->path);
        if (NULL == duplicate_map->path) {
            status = CL_EMEM;
            goto done;
        }
    } else {
        duplicate_map->path = NULL;
    }

    if (!private_ram_lease_get(duplicate_map, map))
        goto done;

#ifdef C_LINUX
    if (fmap_has_consumed_ram(map))
        __atomic_add_fetch(&((struct fmap_consumed_ram *)map->handle)->references,
                           (size_t)1, __ATOMIC_RELAXED);
#endif
    status = CL_SUCCESS;

done:
    if (CL_SUCCESS != status) {
        if (NULL != duplicate_map) {
            if (NULL != duplicate_map->name) {
                free(duplicate_map->name);
                duplicate_map->name = NULL;
            }
            if (NULL != duplicate_map->path) {
                free(duplicate_map->path);
                duplicate_map->path = NULL;
            }
            free(duplicate_map);
            duplicate_map = NULL;
        }
    }

    return duplicate_map;
}

void free_duplicate_fmap(cl_fmap_t *map)
{
    if (fmap_has_owned_source(map)) {
        cli_errmsg("fmap: refusing duplicate-header free of an owned replay root\n");
        return;
    }
#ifdef C_LINUX
    if (fmap_has_consumed_ram(map)) {
        struct fmap_consumed_ram *owned = map->handle;
        if (map == owned->root) {
            cli_errmsg("fmap: refusing duplicate-header free of a consumed root\n");
            return;
        }
        if (fmap_close_consumed_ram(&map) != CL_SUCCESS)
            cli_errmsg("fmap: consumed slice close failed (header retained if worker is live)\n");
        return;
    }
#endif
    if (NULL != map) {
        if (map->pcre_pager != NULL &&
            fmap_pcre_subject_pager_end(map) != CL_SUCCESS &&
            map->pcre_pager != NULL) {
            /* Keep the consumer header alive if its pager worker could not be
             * joined. The pager retains this pointer until a safe teardown. */
            cli_errmsg("fmap: retaining duplicate map after unable to join PCRE pager\n");
            return;
        }
        if (NULL != map->name) {
            free(map->name);
            map->name = NULL;
        }
        if (NULL != map->path) {
            free(map->path);
            map->path = NULL;
        }
        private_ram_lease_put(map);
        free(map);
    }
}

static void unmap_handle(fmap_t *m)
{
    if (NULL != m) {
        if (m->pcre_pager != NULL &&
            fmap_pcre_subject_pager_end(m) != CL_SUCCESS &&
            m->pcre_pager != NULL) {
            /* Do not free the map out from under a pager thread that could
             * not be joined. The scan is already incomplete; leaking this
             * handle is safer than a worker use-after-free. */
            cli_errmsg("fmap: retaining map after unable to join PCRE pager\n");
            return;
        }
        if (NULL != m->data) {
            if (m->aging) {
                unmap_mmap(m);
            } else {
                free((void *)m->data);
            }
            m->data = NULL;
        }
        if (NULL != m->bitmap) {
            free(m->bitmap);
            m->bitmap = NULL;
        }
        if (NULL != m->name) {
            free(m->name);
        }
        if (NULL != m->path) {
            free(m->path);
        }
        private_ram_lease_put(m);
        free((void *)m);
    }
}

cl_fmap_t *fmap_open_handle(void *handle, size_t offset, size_t len,
                            clcb_pread pread_cb, int use_aging)
{
    cl_error_t status = CL_EMEM;
    uint64_t pages;
    size_t mapsz, bitmap_size;
    cl_fmap_t *m = NULL;
    int pgsz     = cli_getpagesize();

    if (pgsz <= 0) {
        cli_warnmsg("fmap: invalid page size\n");
        goto done;
    }
    if (pread_cb == NULL) {
        cli_warnmsg("fmap: attempted mapping without a read callback\n");
        goto done;
    }
    if (!fmap_offset_fits_off_t(offset)) {
        cli_warnmsg("fmap: source offset is not representable by off_t\n");
        goto done;
    }
    if (offset % (size_t)pgsz != 0) {
        cli_warnmsg("fmap: attempted mapping with unaligned offset\n");
        goto done;
    }
    if (!len) {
        cli_dbgmsg("fmap: attempted void mapping\n");
        goto done;
    }
    /* offset is the source-file position, while len is the amount exposed
     * through this fmap.  A valid tail window can therefore have
     * offset >= len (for example, a 4 KiB map at a 32 GiB source offset).
     * Only reject arithmetic that would make the source range wrap. */
    if (len > SIZE_MAX - offset) {
        cli_warnmsg("fmap: mapping range arithmetic overflow\n");
        goto done;
    }

    pages = fmap_align_items(len, pgsz);

    if (pages > SIZE_MAX / sizeof(uint32_t) || pages > SIZE_MAX / (uint64_t)pgsz) {
        cli_warnmsg("fmap: map size arithmetic overflow\n");
        goto done;
    }

    bitmap_size = pages * sizeof(uint32_t);
    mapsz       = pages * pgsz;

    m = calloc(1, sizeof(fmap_t));
    if (!m) {
        cli_warnmsg("fmap: map header allocation failed\n");
        goto done;
    }

    m->bitmap = cli_max_calloc(1, bitmap_size);
    if (!m->bitmap) {
        cli_warnmsg("fmap: map header allocation failed\n");
        goto done;
    }

#ifndef ANONYMOUS_MAP
    use_aging = 0;
#endif
#ifdef ANONYMOUS_MAP
    if (use_aging) {
        fmap_lock;
        if ((m->data = (fmap_t *)mmap(NULL,
                                      mapsz,
                                      PROT_READ | PROT_WRITE, MAP_PRIVATE | /* FIXME: MAP_POPULATE is ~8% faster but more memory intensive */ ANONYMOUS_MAP,
                                      -1,
                                      0)) == MAP_FAILED) {
            m->data = NULL;
        } else {
#if HAVE_MADVISE
            madvise((void *)m->data, mapsz, MADV_RANDOM | MADV_DONTFORK);
#endif /* madvise */
        }
        fmap_unlock;
    }
#endif /* ANONYMOUS_MAP */
    if (!use_aging) {
        m->data = (fmap_t *)cli_max_malloc(mapsz);
    }
    if (!m->data) {
        cli_warnmsg("fmap: map allocation failed\n");
        goto done;
    }
    m->handle          = handle;
    m->pread_cb        = pread_cb;
    m->aging           = use_aging != 0 ? true : false;
    m->offset          = offset;
    m->nested_offset   = 0;
    m->len             = len; /* m->nested_offset + m->len = m->real_len */
    m->real_len        = len;
    m->pages           = pages;
    m->pgsz            = pgsz;
    m->paged           = 0;
    m->aging_owner     = m;
    m->dont_cache_flag = false;
    m->unmap           = unmap_handle;
    m->need            = handle_need;
    m->need_offstr     = handle_need_offstr;
    m->gets            = handle_gets;
    m->unneed_off      = handle_unneed_off;
    m->handle_is_fd    = false;

    memset(m->will_need_hash, 0, sizeof(m->will_need_hash));
    memset(m->have_hash, 0, sizeof(m->have_hash));

    status = CL_SUCCESS;

done:
    if (CL_SUCCESS != status) {
        unmap_handle(m);
        m = NULL;
    }
    return m;
}

#ifdef C_LINUX
static bool consumed_worker_thread(void)
{
    return consumed_worker && consumed_worker->pid == getpid() &&
           pthread_equal(consumed_worker->thread, pthread_self());
}
#endif
cl_error_t fmap_consumed_worker_begin(struct fmap_consumed_worker **slot,
    const void *profile, void *context, struct roi_input **input,
    struct roi_input **raw_cleanup, fmap_t **pending, cl_scan_report_t **report, int *caller_fd)
{
    if (cli_ram_residency_is_terminal()) return CL_ERESOURCE;
#ifdef C_LINUX
    DIR *tasks;
    struct dirent *entry;
    size_t count = 0;
    int scan_error;
    struct fmap_consumed_worker *worker;
    if (!slot || *slot || !profile || !context || !input || *input ||
        !raw_cleanup || *raw_cleanup || raw_cleanup == input ||
        !pending || *pending || !report || *report || !caller_fd || *caller_fd < 0 ||
        consumed_worker || geteuid() == 0 || getpid() <= 1 || getppid() != 1)
        return CL_ERESOURCE;
    tasks = opendir("/proc/self/task");
    if (!tasks) return CL_ERESOURCE;
    errno = 0;
    while ((entry = readdir(tasks)) != NULL) {
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
        ++count;
        if (count > 1) break;
    }
    scan_error = errno;
    if (closedir(tasks) != 0 || scan_error || count != 1) return CL_ERESOURCE;
    worker = calloc(1, sizeof(*worker));
    if (!worker) return CL_EMEM;
    worker->parent_slot = slot; worker->profile = profile; worker->context = context;
    worker->input = input; worker->raw_cleanup = raw_cleanup;
    worker->pending = pending; worker->report = report;
    worker->caller_fd = caller_fd; worker->pid = getpid(); worker->thread = pthread_self();
    *slot = worker; consumed_worker = worker;
    return CL_SUCCESS;
#else
    UNUSEDPARAM(slot); UNUSEDPARAM(profile); UNUSEDPARAM(context); UNUSEDPARAM(input);
    UNUSEDPARAM(raw_cleanup); UNUSEDPARAM(pending); UNUSEDPARAM(report); UNUSEDPARAM(caller_fd);
    return CL_ERESOURCE;
#endif
}
bool fmap_consumed_worker_matches(const void *profile, void *context,
    struct roi_input **input, fmap_t **pending, cl_scan_report_t **report)
{
#ifdef C_LINUX
    return consumed_worker_thread() && profile == consumed_worker->profile &&
        context == consumed_worker->context && input == consumed_worker->input &&
        pending == consumed_worker->pending && report == consumed_worker->report;
#else
    UNUSEDPARAM(profile); UNUSEDPARAM(context); UNUSEDPARAM(input);
    UNUSEDPARAM(pending); UNUSEDPARAM(report); return false;
#endif
}
cl_error_t fmap_consumed_worker_quarantine(enum fmap_consumed_quarantine_reason why)
{
#ifdef C_LINUX
    if (consumed_worker && consumed_worker->pid == getpid()) {
        if (cli_ram_residency_is_terminal()) {
            /* The explicit CLI emits the immutable terminal report and exits
             * with all owners retained. Do not take legacy _exit(125) before
             * that report, or retry any ROI/map operation on this path. */
            consumed_worker->fatal_reason = why;
            if (consumed_worker->report)
                cli_scan_report_capture_ram_residency(*consumed_worker->report);
            return CL_ERESOURCE;
        }
        /* No logging, allocation, callback, report access or input-owner API.
         * Every active C frame remains alive until the kernel kills this worker.
         * Exit125 is failure/unsampled termination, NEVER a sanitizer waiver or
         * completed cleanup. Only this explicitly opted-in process is affected. */
        consumed_worker->fatal_reason = why;
        _exit(125);
    }
#else
    UNUSEDPARAM(why);
#endif
    return CL_ERESOURCE; /* No active boundary: NEVER terminate embedding host. */
}
cl_error_t fmap_consumed_worker_end(struct fmap_consumed_worker **slot)
{
#ifdef C_LINUX
    struct fmap_consumed_worker *worker;
    if (!slot || !*slot || *slot != consumed_worker ||
        (*slot)->parent_slot != slot || !consumed_worker_thread()) return CL_EARG;
    worker = *slot;
    if (worker->maps || *worker->input || *worker->raw_cleanup ||
        *worker->pending || *worker->caller_fd >= 0)
        return fmap_consumed_worker_quarantine(FMAP_Q_RETAINED_CUSTODY);
    consumed_worker = NULL; *slot = NULL; free(worker);
    return CL_SUCCESS;
#else
    UNUSEDPARAM(slot); return CL_ERESOURCE;
#endif
}

#ifdef C_LINUX
static cl_error_t consumed_roi_status(enum roi_status status)
{
    switch (status) {
        case ROI_OK: return CL_SUCCESS;
        case ROI_INVALID: return CL_EARG;
        case ROI_RESOURCE: return CL_ERESOURCE;
        case ROI_BUSY: return CL_EBUSY;
        case ROI_IO: return fmap_consumed_worker_quarantine(FMAP_Q_SCOPE_BREACH);
        default: return CL_EREAD;
    }
}

static void consumed_guard_fail(struct fmap_consumed_ram *owned)
{
    __atomic_store_n(&owned->guard_failed, 1, __ATOMIC_RELAXED);
}

static void consumed_quarantine_latch(struct fmap_consumed_ram *owned)
{
    __atomic_store_n(&owned->quarantined, 1, __ATOMIC_RELEASE);
    consumed_guard_fail(owned);
}

/* Interpret IO immediately, before another ROI API can be evaluated even in
 * a short-circuit guard. The latch is outside the uncertain ROI storage. */
static enum roi_status consumed_owner_result(struct fmap_consumed_ram *owned,
                                              enum roi_status status)
{
    if (status == ROI_IO) {
        consumed_quarantine_latch(owned);
        (void)fmap_consumed_worker_quarantine(FMAP_Q_SCOPE_BREACH);
    }
    return status;
}

/* Geometry and ownership are root-relative, including for aliases of aliases.
 * Lifecycle/header operations require caller serialization, just like borrowed
 * ordinary fmaps. The pager worker never changes references or header geometry. */
static bool consumed_view_valid(const fmap_t *map)
{
    const struct fmap_consumed_ram *owned;
    const fmap_t *root;
    if (!fmap_has_consumed_ram(map))
        return false;
    owned = map->handle;
    root = owned->root;
    return root && __atomic_load_n(&owned->references, __ATOMIC_RELAXED) != 0 &&
           !owned->closing && owned->original_state == FMAP_ORIGINAL_PHYSICAL &&
           __atomic_load_n(&owned->quarantined, __ATOMIC_ACQUIRE) == 0 &&
           consumed_worker && consumed_worker->pid == getpid() &&
           owned->worker == consumed_worker &&
           owned->input && (owned->pin || owned->final_use) &&
           (!owned->final_use || (map == root && owned->references == 1 &&
                                  owned->original_hashes_sealed && !owned->pin)) &&
           fmap_has_consumed_ram(root) &&
           root->handle == owned && root->aging_owner == root &&
           !root->handle_is_fd && root->offset == 0 && root->nested_offset == 0 &&
           root->len == owned->length && root->real_len == root->len &&
           map->aging_owner == root && !map->handle_is_fd && map->offset == 0 &&
           map->data == root->data && map->bitmap == root->bitmap &&
           map->pgsz == root->pgsz && map->pages == root->pages &&
           map->aging == root->aging && map->nested_offset <= owned->length &&
           map->len <= owned->length - map->nested_offset &&
           map->real_len == map->nested_offset + map->len;
}

/* Health is independent of byte availability: committed GONE pages are not
 * an identity failure. Never learn/rebaseline expected_epoch from stats. */
static bool consumed_health_allowed(const fmap_t *map)
{
    struct fmap_consumed_ram *owned = map->handle;
    if (owned->original_state != FMAP_ORIGINAL_PHYSICAL) {
        errno = EIO;
        return false; /* No generic byte/cache health from a metadata ledger. */
    }
    if (fmap_consumed_ram_quarantined(map) ||
        __atomic_load_n(&owned->guard_failed, __ATOMIC_RELAXED) != 0 ||
        !consumed_view_valid(map) ||
        consumed_owner_result(owned, roi_check_health(owned->input, owned->expected_epoch)) != ROI_OK) {
        consumed_guard_fail(owned);
        errno = EIO;
        return false;
    }
    return true;
}

/* at is already in root coordinates. Page fills may cover surrounding bytes
 * through consumed_ram_pread; user-visible requests stay within their slice. */
static bool consumed_range_allowed(const fmap_t *map, size_t at, size_t len)
{
    struct fmap_consumed_ram *owned = map->handle;
    if (__atomic_load_n(&owned->guard_failed, __ATOMIC_RELAXED) != 0) {
        errno = EIO;
        return false;
    }
    if (!consumed_health_allowed(map) || at < map->nested_offset ||
        at > map->real_len || len > map->real_len - at ||
        consumed_owner_result(owned, roi_check_live_range(owned->input, at, len)) != ROI_OK) {
        consumed_guard_fail(owned);
        errno = EIO;
        return false;
    }
    return true;
}

static bool consumed_identity_snapshot(const fmap_t *map, struct roi_stats *stats)
{
    struct fmap_consumed_ram *owned;
    if (!fmap_has_consumed_ram(map))
        return false;
    owned = map->handle;
    if (owned->final_use)
        return false; /* No new pager/whole-subject lease after transition. */
    if (!consumed_range_allowed(map, map->nested_offset, map->len))
        return false;
    if (consumed_owner_result(owned, roi_get_stats(owned->input, stats)) != ROI_OK || stats->poisoned ||
        stats->bytes != owned->length || stats->page_size != map->pgsz ||
        stats->retired_bytes != 0 || stats->released_backing_bytes != 0 ||
        stats->epoch != owned->expected_epoch || stats->pin_count == 0) {
        consumed_guard_fail(owned);
        return false;
    }
    return true;
}
#endif

static off_t consumed_ram_pread(void *handle, void *buffer, size_t count, off_t offset)
{
#ifdef C_LINUX
    struct fmap_consumed_ram *owned = handle;
    if (!owned || !consumed_worker || consumed_worker->pid != getpid() ||
        owned->worker != consumed_worker || owned->original_state != FMAP_ORIGINAL_PHYSICAL ||
        __atomic_load_n(&owned->quarantined, __ATOMIC_ACQUIRE) != 0 ||
        !owned->input || (!owned->pin && !owned->final_use) || owned->closing || offset < 0 ||
        (uint64_t)offset > owned->length || count > owned->length - (size_t)offset ||
        !fmap_offset_fits_off_t(count)) {
        if (owned)
            consumed_guard_fail(owned);
        errno = EIO;
        return -1;
    }
    if (__atomic_load_n(&owned->guard_failed, __ATOMIC_RELAXED) != 0 ||
        consumed_owner_result(owned, roi_check_health(owned->input, owned->expected_epoch)) != ROI_OK ||
        consumed_owner_result(owned, roi_check_live_range(owned->input, (uint64_t)offset, count)) != ROI_OK ||
        consumed_owner_result(owned, roi_read_copy(owned->input, (uint64_t)offset, buffer, count)) != ROI_OK ||
        consumed_owner_result(owned, roi_check_live_range(owned->input, (uint64_t)offset, count)) != ROI_OK) {
        consumed_guard_fail(owned);
        errno = EIO;
        return -1;
    }
    return (off_t)count;
#else
    UNUSEDPARAM(handle); UNUSEDPARAM(buffer); UNUSEDPARAM(count); UNUSEDPARAM(offset);
    errno = EIO;
    return -1;
#endif
}

fmap_t *fmap_open_consumed_ram(struct roi_input **input, cl_error_t *status)
{
#if defined(C_LINUX) && defined(ANONYMOUS_MAP)
    struct roi_stats stats;
    struct fmap_consumed_ram *owned;
    fmap_t *map;
    const void *readonly_mapping = NULL;
    enum roi_status roi_status;
    int page = cli_getpagesize();
    uint64_t pages;
    size_t bitmap_size;
    if (!status)
        return NULL;
    *status = CL_ENULLARG;
    if (!input || !*input)
        return NULL;
    if (!consumed_worker_thread() || consumed_worker->maps == SIZE_MAX) {
        *status = CL_ERESOURCE; return NULL;
    }
    roi_status = roi_get_stats(*input, &stats);
    *status = consumed_roi_status(roi_status);
    if (roi_status != ROI_OK)
        return NULL;
    *status = CL_EARG;
    if (page <= 0 || stats.bytes == 0 || stats.bytes > SIZE_MAX ||
        !fmap_offset_fits_off_t((size_t)stats.bytes) ||
        stats.page_size != (size_t)page || stats.poisoned || stats.epoch != 0 ||
        stats.retired_bytes != 0 || stats.released_backing_bytes != 0)
        return NULL;
    if (stats.pin_count != 0) {
        *status = CL_EBUSY;
        return NULL;
    }
    roi_status = roi_check_live_range(*input, 0, (size_t)stats.bytes);
    *status = consumed_roi_status(roi_status);
    if (roi_status != ROI_OK)
        return NULL;
    pages = fmap_align_items(stats.bytes, (size_t)page);
    if (pages == 0 || pages > SIZE_MAX / sizeof(uint32_t) ||
        pages > SIZE_MAX / (size_t)page) {
        *status = CL_EARG;
        return NULL;
    }
    bitmap_size = (size_t)pages * sizeof(uint32_t);
    owned = calloc(1, sizeof(*owned));
    if (!owned) {
        *status = CL_EMEM;
        return NULL;
    }
    owned->worker = consumed_worker;
    owned->input = *input; /* Borrowed until the final ownership commit. */
    owned->length = (size_t)stats.bytes;
    owned->expected_epoch = 0;
    owned->direct_alias = true;
    map = calloc(1, sizeof(*map));
    if (!map) {
        free(owned);
        *status = CL_EMEM;
        return NULL;
    }
    map->bitmap = cli_max_calloc(1, bitmap_size);
    if (!map->bitmap) {
        free(map);
        free(owned);
        *status = CL_EMEM;
        return NULL;
    }
    roi_status = roi_get_readonly_mapping(*input, 0, &readonly_mapping);
    if (roi_status != ROI_OK || !readonly_mapping) {
        free(map->bitmap);
        free(map);
        free(owned);
        *status = roi_status == ROI_OK ? CL_EREAD : consumed_roi_status(roi_status);
        return NULL;
    }
    map->handle = owned;
    map->pread_cb = consumed_ram_pread;
    map->data = readonly_mapping;
    map->aging = true;
    map->offset = 0;
    map->nested_offset = 0;
    map->len = owned->length;
    map->real_len = owned->length;
    map->pages = pages;
    map->pgsz = (size_t)page;
    map->paged = 0;
    map->aging_owner = map;
    map->dont_cache_flag = false;
    map->unmap = unmap_consumed_ram;
    map->need = handle_need;
    map->need_offstr = handle_need_offstr;
    map->gets = handle_gets;
    map->unneed_off = handle_unneed_off;
    map->handle_is_fd = false;
    memset(map->will_need_hash, 0, sizeof(map->will_need_hash));
    memset(map->have_hash, 0, sizeof(map->have_hash));
    /* No allocations/fallible publication work after pin acquisition. */
    roi_status = roi_pin_acquire(*input, &owned->pin);
    if (roi_status != ROI_OK) {
        map->data = NULL; /* ROI owns and later unmaps the private alias. */
        free(map->bitmap);
        free(map);
        free(owned);
        *status = consumed_roi_status(roi_status);
        return NULL;
    }
    owned->root = map;
    owned->references = 1;
    map->unmap = unmap_consumed_ram;
    *input = NULL;
    ++owned->worker->maps;
    *status = CL_SUCCESS;
    return map;
#else
    UNUSEDPARAM(input);
    if (status)
        *status = CL_ERESOURCE;
    return NULL;
#endif
}

bool fmap_observe_consumed_view(fmap_t *map, size_t offset, size_t length,
                               struct fmap_consumed_view_observation *out)
{
#ifdef C_LINUX
    struct fmap_consumed_ram *owned;
    struct roi_stats stats;
    struct fmap_consumed_view_observation observed = {0};
    if (!out || !fmap_has_consumed_ram(map) || offset > map->len || length > map->len - offset)
        return false;
    owned = map->handle;
    if (!consumed_view_valid(map) || owned->final_use || !owned->pin ||
        owned->expected_epoch != 0 || owned->prepared_parent_slot || owned->transition ||
        owned->pending_child || owned->pending_owner || map->pcre_pager || owned->root->pcre_pager)
        return false;
    if (!consumed_identity_snapshot(map, &stats) || stats.pin_count != 1 ||
        consumed_owner_result(owned, roi_observe_admission(owned->input,
            owned->expected_epoch, &observed.backing)) != ROI_OK ||
        observed.backing.bytes != owned->length || observed.backing.epoch != 0)
        return false;
    observed.root_offset = map->nested_offset + offset; /* checked by view_valid */
    observed.length = length;
    observed.references = __atomic_load_n(&owned->references, __ATOMIC_RELAXED);
    *out = observed;
    return true;
#else
    UNUSEDPARAM(map); UNUSEDPARAM(offset); UNUSEDPARAM(length); UNUSEDPARAM(out);
    return false;
#endif
}

/* Diagnostic refusal must not invoke guards that poison an owner/map. */
bool fmap_observe_consumed_root_admission(fmap_t *map,
                                          struct roi_admission_observation *out)
{
#ifdef C_LINUX
    int saved_errno = errno;
    bool ok = false;
    struct fmap_consumed_ram *owned;
    struct roi_admission_observation observed;
    if (!out || !fmap_has_consumed_ram(map))
        goto done;
    owned = map->handle;
    if (!consumed_canonical_owner(owned) || map != owned->root ||
        owned->parent_owner || owned->pending_child || owned->pending_owner ||
        owned->closing || owned->final_use || !owned->pin || owned->expected_epoch != 0 ||
        __atomic_load_n(&owned->references, __ATOMIC_RELAXED) != 1 ||
        __atomic_load_n(&owned->guard_failed, __ATOMIC_RELAXED) != 0 || map->pcre_pager != NULL)
        goto done;
    if (consumed_owner_result(owned, roi_observe_admission(owned->input, owned->expected_epoch, &observed)) != ROI_OK ||
        observed.bytes != owned->length || observed.epoch != 0)
        goto done;
    *out = observed;
    ok = true;
done:
    errno = saved_errno;
    return ok;
#else
    UNUSEDPARAM(map); UNUSEDPARAM(out);
    return false;
#endif
}

/* Optional preparation only. Caller serializes lifecycle and quiesces all
 * borrowed pointer users; the whole-input pin remains owned throughout. */
cl_error_t fmap_seal_consumed_ram_original_hashes(fmap_t *map)
{
#ifdef C_LINUX
    struct fmap_consumed_ram *owned;
    enum roi_status result;
    struct roi_stats stats;
    if (!map)
        return CL_ENULLARG;
    if (!fmap_has_consumed_ram(map))
        return CL_EARG;
    owned = map->handle;
    if (map != owned->root)
        return CL_EARG;
    if (owned->pending_child || owned->pending_owner)
        return CL_EBUSY;
    if (!consumed_health_allowed(map))
        return CL_EREAD;
    if (owned->final_use || owned->expected_epoch != 0)
        return CL_EARG;
    if (__atomic_load_n(&owned->references, __ATOMIC_RELAXED) != 1 ||
        map->pcre_pager != NULL)
        return CL_EBUSY;
    if (!consumed_identity_snapshot(map, &stats))
        return CL_EREAD;
    result = consumed_owner_result(owned, roi_seal_original_hashes(owned->input));
    if (result != ROI_OK) {
        /* Optional algorithm/allocation failure is retryable, not a new
         * admission requirement. A concurrent health failure is still sticky. */
        if (result == ROI_RESOURCE) {
            if (!consumed_health_allowed(map))
                return CL_EREAD;
        } else {
            consumed_guard_fail(owned);
        }
        return consumed_roi_status(result);
    }
    if (!consumed_health_allowed(map))
        return CL_EREAD;
    owned->original_hashes_sealed = true;
    return CL_SUCCESS;
#else
    UNUSEDPARAM(map);
    return CL_ERESOURCE;
#endif
}

/* This is an explicit caller-owned protocol, not a discovered scanner reader
 * certificate. No lifecycle/read/pointer user may run concurrently here. */
cl_error_t fmap_consumed_ram_enter_final_use(fmap_t *map, bool readers_finished)
{
#ifdef C_LINUX
    struct fmap_consumed_ram *owned;
    enum roi_status result;
    uint64_t page;
    if (!map)
        return CL_ENULLARG;
    if (!fmap_has_consumed_ram(map) || !readers_finished)
        return CL_EARG;
    owned = map->handle;
    if (map != owned->root)
        return CL_EARG;
    if (owned->direct_alias)
        return CL_EARG; /* The sealed resident backing stays pinned for the scan. */
    if (owned->prepared_parent_slot || owned->pending_child || owned->pending_owner)
        return CL_EBUSY;
    if (owned->teardown.required || owned->final_use || !owned->original_hashes_sealed)
        return CL_EARG;
    if (!consumed_health_allowed(map))
        return CL_EREAD;
    if (__atomic_load_n(&owned->references, __ATOMIC_RELAXED) != 1 ||
        map->pcre_pager != NULL)
        return CL_EBUSY;
    for (page = 0; page < map->pages; ++page) {
        /* SEEN on a nonpresent page shares the LOCKED bit. */
        if ((map->bitmap[page] & (FM_MASK_PAGED | FM_MASK_LOCKED)) ==
            (FM_MASK_PAGED | FM_MASK_LOCKED))
            return CL_EBUSY;
    }
    if (owned->expected_epoch != 0 || !owned->pin)
        return CL_EARG;
    result = consumed_owner_result(owned, roi_pin_release(&owned->pin));
    if (result != ROI_OK) {
        consumed_guard_fail(owned);
        return consumed_roi_status(result);
    }
    owned->final_use = true;
    if (!consumed_health_allowed(map))
        return CL_EREAD;
    return CL_SUCCESS;
#else
    UNUSEDPARAM(map); UNUSEDPARAM(readers_finished);
    return CL_ERESOURCE;
#endif
}

cl_error_t fmap_consumed_ram_retire_prefix(fmap_t *map, uint64_t offset,
                                           size_t length, bool final_use_ack)
{
#if defined(C_LINUX) && defined(ANONYMOUS_MAP)
    struct fmap_consumed_ram *owned;
    enum roi_status result;
    uint64_t first, count, page, present = 0;
    if (!map)
        return CL_ENULLARG;
    if (!fmap_has_consumed_ram(map) || !final_use_ack)
        return CL_EARG;
    owned = map->handle;
    if (map != owned->root)
        return CL_EARG;
    if (owned->direct_alias)
        return CL_EARG; /* Never punch or retire the shared sealed backing. */
    if (owned->pending_child || owned->pending_owner)
        return CL_EBUSY;
    if (!owned->final_use || !owned->original_hashes_sealed)
        return CL_EARG;
    if (!consumed_health_allowed(map))
        return CL_EREAD;
    if (owned->pin || owned->references != 1 || map->pcre_pager != NULL)
        return CL_EBUSY;
    if (!length || !map->pgsz || offset != owned->retired_prefix ||
        offset > owned->length || length > owned->length - (size_t)offset ||
        offset % map->pgsz || length % map->pgsz)
        return CL_EARG;
    if (owned->expected_epoch == UINT64_MAX) {
        consumed_guard_fail(owned);
        return CL_ERESOURCE;
    }
    first = offset / map->pgsz;
    count = length / map->pgsz;
    for (page = first; page < first + count; ++page) {
        if (map->bitmap[page] & FM_MASK_PAGED) {
            if (map->bitmap[page] & FM_MASK_LOCKED)
                return CL_EBUSY;
            ++present;
        }
    }
    if (present > map->paged) {
        consumed_guard_fail(owned);
        return CL_EREAD;
    }
    /* Discard the entire selected anonymous range, including nonpresent pages.
     * No best-effort helper: a failed/uncertain discard prohibits any punch. */
    if (madvise((char *)map->data + (size_t)offset, length, MADV_DONTNEED) != 0) {
        consumed_guard_fail(owned);
        return CL_EREAD;
    }
    for (page = first; page < first + count; ++page)
        map->bitmap[page] = FM_MASK_SEEN;
    map->paged -= present;
    /* ROI independently requires every page COPIED and revalidates witnesses.
     * A refusal after cache invalidation is terminal for this bridge too. */
    result = consumed_owner_result(owned, roi_retire_after_final_use(owned->input, offset, length,
                                       owned->expected_epoch));
    if (result != ROI_OK) {
        consumed_guard_fail(owned);
        return consumed_roi_status(result);
    }
    ++owned->expected_epoch;
    owned->retired_prefix += length;
    if (!consumed_health_allowed(map))
        return CL_EREAD;
    return CL_SUCCESS;
#else
    UNUSEDPARAM(map); UNUSEDPARAM(offset); UNUSEDPARAM(length); UNUSEDPARAM(final_use_ack);
    return CL_ERESOURCE;
#endif
}

/* Final content verification is distinct from readable-range checks and close.
 * Caller serializes all pointer/read/lifecycle users, including a final-use root. */
cl_error_t fmap_consumed_ram_reserve_prepared(fmap_t *map, const void *owner_slot)
{
#ifdef C_LINUX
    struct fmap_consumed_ram *owned;
    struct roi_stats stats;
    if (!map || !owner_slot) return CL_ENULLARG;
    if (!fmap_has_consumed_ram(map)) return CL_EARG;
    owned = map->handle;
    if (owned->original_state != FMAP_ORIGINAL_PHYSICAL) return CL_ERESOURCE;

    if (!consumed_canonical_owner(owned) || map != owned->root) return CL_EARG;
    if (owned->prepared_parent_slot || owned->closing || owned->pending_child ||
        owned->pending_owner || map->pcre_pager ||
        __atomic_load_n(&owned->references, __ATOMIC_RELAXED) != 1)
        return CL_EBUSY;
    if (!owned->pin || owned->expected_epoch != 0 || owned->final_use ||
        !owned->original_hashes_sealed) return CL_EARG;
    if (!consumed_identity_snapshot(map, &stats)) return CL_EREAD;
    if (stats.pin_count != 1) return CL_EBUSY;
    if (owned->teardown.required) return CL_EARG;
    owned->prepared_parent_slot = owner_slot;
    return CL_SUCCESS;
#else
    UNUSEDPARAM(map); UNUSEDPARAM(owner_slot); return CL_ERESOURCE;
#endif
}
cl_error_t fmap_consumed_ram_release_prepared(fmap_t *map, const void *owner_slot)
{
#ifdef C_LINUX
    struct fmap_consumed_ram *owned;
    if (!map || !owner_slot) return CL_ENULLARG;
    if (!fmap_has_consumed_ram(map)) return CL_EARG;
    owned = map->handle;
    /* Geometry only: failure cleanup must also work on poisoned owners. */
    if (!consumed_canonical_owner(owned) || map != owned->root) return CL_EARG;
    if (owned->prepared_parent_slot != owner_slot) return CL_EARG;
    owned->prepared_parent_slot = NULL;
    return CL_SUCCESS;
#else
    UNUSEDPARAM(map); UNUSEDPARAM(owner_slot); return CL_ERESOURCE;
#endif
}

cl_error_t fmap_observe_consumed_prepared_ancestor(fmap_t *root,
    const void *owner_slot, const fmap_t *member,
    struct roi_admission_observation *out)
{
#ifdef C_LINUX
    struct fmap_consumed_ram *owned;
    struct roi_admission_observation observed;
    enum roi_status result;
    if (!root || !owner_slot || !member || !out) return CL_ENULLARG;
    if (!fmap_has_consumed_ram(root)) return CL_EARG;
    owned = root->handle;
    if (!consumed_worker_thread() || owned->worker != consumed_worker)
        return CL_ERESOURCE;
    if (fmap_consumed_ram_quarantined(root))
        return fmap_consumed_worker_quarantine(FMAP_Q_RETAINED_CUSTODY);
    if (!consumed_canonical_owner(owned) || root != owned->root ||
        owned->parent_owner || owned->prepared_parent_slot != owner_slot ||
        !owned->pin || !owned->original_hashes_sealed || owned->final_use ||
        owned->expected_epoch != 0 || owned->closing || owned->pending_owner)
        return CL_EARG;
    if (__atomic_load_n(&owned->references, __ATOMIC_RELAXED) != 1 || root->pcre_pager)
        return CL_EBUSY;
    if (!owned->pending_child) {
        if (fmap_has_consumed_ram(member)) return CL_EARG; /* Untracked owned child is not ordinary. */
        return CL_BREAK; /* Internal source-selection NONE; no output/scan disposition. */
    }
    if (!fmap_consumed_ram_is_tracked_child(root, member)) return CL_EARG;
    if (!consumed_health_allowed(root)) return CL_EREAD;
    result = consumed_owner_result(owned,
        roi_observe_admission(owned->input, 0, &observed));
    if (result != ROI_OK) return consumed_roi_status(result);
    if (observed.bytes != owned->length || observed.epoch != 0)
        return CL_EREAD;
    if (!consumed_health_allowed(root)) return CL_EREAD;
    *out = observed;
    return CL_SUCCESS;
#else
    UNUSEDPARAM(root); UNUSEDPARAM(owner_slot); UNUSEDPARAM(member); UNUSEDPARAM(out);
    return CL_ERESOURCE;
#endif
}

cl_error_t fmap_verify_consumed_ram_remaining(fmap_t *map)
{
#ifdef C_LINUX
    struct fmap_consumed_ram *owned;
    enum roi_status result;
    if (!map)
        return CL_ENULLARG;
    if (!fmap_has_consumed_ram(map))
        return CL_EARG;
    owned = map->handle;
    if (owned->original_state != FMAP_ORIGINAL_PHYSICAL) {
        cl_error_t checked;
        struct fmap_original_transition observed;
        if (map != owned->root) return CL_EARG;
        checked = fmap_original_transition_snapshot(owned->root, owned->transition_owner_slot, &observed);
        if (checked != CL_SUCCESS) return checked;
        /* No live child / descendant exemption at final root verification.
         * Actual parent-owned checked close already verified remaining member
         * witnesses and preserved any prior required cleanup failure. */
        return observed.member_state == FMAP_TRANSITION_MEMBER_CLOSED_VERIFIED ?
            CL_SUCCESS : CL_EBUSY;
    }

    if (map != owned->root)
        return CL_EARG;
    /* Busy is a refusal, not poison: retain aliases/worker for checked cleanup. */
    if (owned->pending_child || owned->pending_owner ||
        __atomic_load_n(&owned->references, __ATOMIC_RELAXED) != 1 ||
        map->pcre_pager != NULL)
        return CL_EBUSY;
    if (!consumed_health_allowed(map))
        return CL_EREAD;
    result = consumed_owner_result(owned, roi_verify_remaining(owned->input));
    if (result != ROI_OK) {
        consumed_guard_fail(owned);
        return consumed_roi_status(result);
    }
    if (!consumed_health_allowed(map))
        return CL_EREAD;
    return CL_SUCCESS;
#else
    UNUSEDPARAM(map);
    return CL_ERESOURCE;
#endif
}

#ifdef C_LINUX
static bool consumed_custody_valid(struct fmap_consumed_ram *owned);
#endif

/* Verify the complete resident owner's remaining witnesses while a checked
 * source slice is borrowed. The caller serializes lifecycle and pointer use,
 * and no source pager may run during this observation. Unlike root teardown,
 * this is an intermediate boundary and does not release or retire anything. */
cl_error_t fmap_verify_consumed_replay_source(fmap_t *map)
{
#ifdef C_LINUX
    struct fmap_consumed_ram *owned;
    struct roi_stats before, after;
    enum roi_status result;
    if (!map || !fmap_has_consumed_ram(map))
        return CL_EARG;
    owned = map->handle;
    if (!consumed_worker_thread() || owned->worker != consumed_worker ||
        owned->pending_child || owned->pending_owner || owned->pending_replay ||
        map->pcre_pager || owned->root->pcre_pager || owned->closing ||
        !consumed_custody_valid(owned))
        return CL_EBUSY;
    if (!consumed_identity_snapshot(map, &before))
        return CL_EREAD;
    result = consumed_owner_result(owned, roi_verify_remaining(owned->input));
    if (result != ROI_OK) {
        consumed_guard_fail(owned);
        return consumed_roi_status(result);
    }
    if (!consumed_identity_snapshot(map, &after) || before.epoch != after.epoch) {
        consumed_guard_fail(owned);
        return CL_EREAD;
    }
    return CL_SUCCESS;
#else
    UNUSEDPARAM(map);
    return CL_ERESOURCE;
#endif
}

#ifdef C_LINUX
/* Geometry only: failure-path custody/close must also work on poisoned owners.
 * All referenced headers/owners must be live under caller serialization. */
static bool consumed_canonical_owner(const struct fmap_consumed_ram *owned)
{
    const fmap_t *root;
    if (!owned || (!owned->input && owned->original_state != FMAP_ORIGINAL_METADATA))
        return false;
    root = owned->root;
    return fmap_has_consumed_ram(root) && root->handle == owned &&
           root->aging_owner == root && root->offset == 0 &&
           root->nested_offset == 0 && root->len == owned->length &&
           root->real_len == root->len;
}

/* Fixed diagnostic storage; nothing is appended to either owner allocation.
 * IDs are numeric correlation keys only. No arena entry retains a capability.
 * All record access is under this guard; sticky failure uses native unsigned
 * atomics, not an added 64-bit libatomic dependency. */
#define CONSUMED_HISTORY_SLOTS 1024
struct consumed_history_slot {
    uintptr_t root_id, owner_id;
    struct fmap_history_record record;
    bool used, attempted, failed;
};
static struct consumed_history_slot consumed_history_slots[CONSUMED_HISTORY_SLOTS];
static pthread_mutex_t consumed_history_mutex = PTHREAD_MUTEX_INITIALIZER;
static unsigned int consumed_history_bad;
static uint64_t consumed_history_sequence; /* Guarded; no wrap/reuse. */
static struct fmap_history_evidence consumed_history_evidence[FMAP_HISTORY_EVIDENCE_CAPACITY];
static uint64_t consumed_history_evidence_sequence; /* Guarded append cursor; never reset. */
enum { HISTORY_EVIDENCE_OFF = 0, HISTORY_EVIDENCE_ON = 1, HISTORY_EVIDENCE_MISSED = 2 };
/* OFF->ON or OFF->MISSED only; native unsigned atomics, never reset. */
static unsigned int consumed_history_evidence_state;
#define CONSUMED_HISTORY_BYTES (sizeof(consumed_history_slots) + sizeof(consumed_history_mutex) + sizeof(consumed_history_bad) + sizeof(consumed_history_sequence) + sizeof(consumed_history_evidence) + sizeof(consumed_history_evidence_sequence) + sizeof(consumed_history_evidence_state))
typedef char consumed_history_bounded[(CONSUMED_HISTORY_BYTES <= 1024 * 1024) ? 1 : -1];

static void consumed_history_fail(void)
{
    __atomic_store_n(&consumed_history_bad, 1U, __ATOMIC_RELAXED);
}
static bool consumed_history_enter(void)
{
    if (pthread_mutex_trylock(&consumed_history_mutex) != 0) {
        consumed_history_fail();
        return false;
    }
    return true;
}
static bool consumed_history_leave(void)
{
    if (pthread_mutex_unlock(&consumed_history_mutex) != 0) {
        consumed_history_fail();
        return false;
    }
    return true;
}
/* Called only with the global guard and live caller-serialized map lifetime.
 * This is diagnostic geometry, never a poisoning health/snapshot helper. */
static struct consumed_history_slot *consumed_history_find(fmap_t *map)
{
    struct fmap_consumed_ram *owned;
    size_t i;
    if (!map || map->unmap != unmap_consumed_ram_history || !fmap_has_consumed_ram(map))
        return NULL;
    owned = map->handle;
    if (!consumed_canonical_owner(owned) || owned->closing ||
        map->aging_owner != owned->root || map->offset != 0 ||
        map->nested_offset > owned->length || map->len > owned->length - map->nested_offset)
        return NULL;
    for (i = 0; i < CONSUMED_HISTORY_SLOTS; ++i) {
        struct consumed_history_slot *slot = &consumed_history_slots[i];
        if (slot->used && slot->root_id == (uintptr_t)owned->root &&
            slot->owner_id == (uintptr_t)owned)
            return slot;
    }
    return NULL;
}
static bool consumed_history_copy(fmap_t *map, struct fmap_history_record *out)
{
    struct consumed_history_slot *slot = consumed_history_find(map);
    if (!slot || slot->failed)
        return false;
    *out = slot->record;
    out->output.map_id = (uintptr_t)map;
    out->output.view_offset = map->nested_offset;
    out->output.view_bytes = map->len;
    return true;
}
static bool consumed_history_same_origin(const struct fmap_history_origin *a,
                                          const struct fmap_history_origin *b)
{
    return a->generation == b->generation && a->device == b->device &&
           a->inode == b->inode && a->bytes == b->bytes &&
           a->admitted_epoch == b->admitted_epoch && a->root_id == b->root_id &&
           a->map_id == b->map_id && a->view_offset == b->view_offset &&
           a->view_bytes == b->view_bytes && a->role == b->role &&
           memcmp(a->sha256, b->sha256, 32) == 0;
}
/* Guard is already held. No allocation/file IO/callback/pin/owner work.
 * Capacity/clock failure refuses diagnostics only; source cleanup must proceed. */
static bool consumed_history_append(enum fmap_history_evidence_kind kind,
                                      const struct fmap_history_record *record,
                                      cl_error_t result)
{
    struct timespec stamp;
    struct fmap_history_evidence *entry;
    uint64_t now;
    /* Default-OFF foundation APIs keep original diagnostic semantics: no
     * capacity consumption, clock calls or new failures for ordinary recycling. */
    if (__atomic_load_n(&consumed_history_evidence_state, __ATOMIC_RELAXED) != HISTORY_EVIDENCE_ON)
        return true;
    if (__atomic_load_n(&consumed_history_bad, __ATOMIC_RELAXED) || !record ||
        !record->output.generation ||
        consumed_history_evidence_sequence >= FMAP_HISTORY_EVIDENCE_CAPACITY ||
        (kind == FMAP_HISTORY_EVIDENCE_BIND &&
         (!record->bound || record->output.role == FMAP_HISTORY_UNKNOWN))) {
        consumed_history_fail();
        return false;
    }
    if (clock_gettime(CLOCK_MONOTONIC, &stamp) != 0 || stamp.tv_sec < 0 ||
        stamp.tv_nsec < 0 || stamp.tv_nsec >= 1000000000L ||
        (uint64_t)stamp.tv_sec > (UINT64_MAX - (uint64_t)stamp.tv_nsec) / 1000000000u) {
        consumed_history_fail();
        return false;
    }
    now = (uint64_t)stamp.tv_sec * 1000000000u + (uint64_t)stamp.tv_nsec;
    if (consumed_history_evidence_sequence &&
        now < consumed_history_evidence[consumed_history_evidence_sequence - 1].monotonic_ns) {
        consumed_history_fail();
        return false;
    }
    entry = &consumed_history_evidence[(size_t)consumed_history_evidence_sequence];
    memset(entry, 0, sizeof(*entry));
    entry->sequence = consumed_history_evidence_sequence + 1;
    entry->monotonic_ns = now;
    entry->kind = kind;
    entry->result = result;
    entry->record = *record;
    ++consumed_history_evidence_sequence;
    return true;
}
/* Only after ordinary ROI/cache/owner free committed. No map/owner dereference
 * here. Failed lock leaves a tombstone, invalidates diagnostics and never delays
 * or reverses scanner cleanup. A colliding new constructor may not overwrite it.
 */
static void consumed_history_forget(uintptr_t root_id, uintptr_t owner_id,
                                     cl_error_t close_status)
{
    int saved_errno = errno;
    size_t i;
    bool found = false;
    if (!consumed_history_enter())
        goto done;
    for (i = 0; i < CONSUMED_HISTORY_SLOTS; ++i) {
        struct consumed_history_slot *slot = &consumed_history_slots[i];
        if (slot->used && slot->root_id == root_id && slot->owner_id == owner_id) {
            /* Actual ordinary frees already committed. Slot still holds VALUE
             * identity; never dereference root_id/owner_id. Always clear even
             * if append fails/full/clock error/global diagnostics already bad. */
            (void)consumed_history_append(FMAP_HISTORY_EVIDENCE_OWNER_CLOSE,
                                          &slot->record, close_status);
            memset(slot, 0, sizeof(*slot));
            found = true;
            break;
        }
    }
    /* No-slot capture failures already made global diagnostics sticky. */
    if (!found && !__atomic_load_n(&consumed_history_bad, __ATOMIC_RELAXED))
        consumed_history_fail();
    (void)consumed_history_leave();
done:
    r24_history_flush(); /* copied post-free evidence only, never owner access */
    errno = saved_errno;
}

static bool consumed_custody_next(struct fmap_consumed_ram *owned,
                                  struct fmap_consumed_ram **next)
{
    struct fmap_consumed_ram *parent;
    if (!consumed_canonical_owner(owned))
        return false;
    parent = owned->parent_owner;
    if (parent && (!consumed_canonical_owner(parent) ||
                   parent->pending_child != owned->root || parent->pending_owner))
        return false;
    *next = parent;
    return true;
}

/* Validate every upward owning edge and reject cycles without allocations or
 * an arbitrary maximum nesting depth. No content-health requirement here. */
static bool consumed_custody_valid(struct fmap_consumed_ram *owned)
{
    struct fmap_consumed_ram *slow = owned, *fast = owned;
    while (fast) {
        if (!consumed_custody_next(fast, &fast))
            return false;
        if (!fast)
            return true;
        if (!consumed_custody_next(fast, &fast) ||
            !consumed_custody_next(slow, &slow))
            return false;
        if (fast && fast == slow)
            return false;
    }
    return true;
}
#endif

bool fmap_consumed_ram_quarantined(const fmap_t *map)
{
    if (cli_ram_residency_is_terminal()) return true;
#ifdef C_LINUX
    struct fmap_consumed_ram *owned;
    if (!fmap_has_consumed_ram(map)) return false;
    owned = map->handle;
    if (!consumed_custody_valid(owned)) return true;
    for (;;) {
        if (__atomic_load_n(&owned->quarantined, __ATOMIC_ACQUIRE) != 0) return true;
        if (!owned->pending_child) return false;
        if (!fmap_has_consumed_ram(owned->pending_child)) return true;
        if (((struct fmap_consumed_ram *)owned->pending_child->handle)->parent_owner != owned)
            return true;
        owned = owned->pending_child->handle;
        if (!consumed_custody_valid(owned)) return true;
    }
#else
    UNUSEDPARAM(map); return false;
#endif
}

size_t fmap_consumed_history_arena_bytes(void)
{
#ifdef C_LINUX
    return CONSUMED_HISTORY_BYTES;
#else
    return 0;
#endif
}
bool fmap_consumed_history_failed(void)
{
#ifdef C_LINUX
    return __atomic_load_n(&consumed_history_bad, __ATOMIC_RELAXED) != 0;
#else
    return true;
#endif
}

bool fmap_consumed_history_evidence_enabled(void)
{
#ifdef C_LINUX
    return __atomic_load_n(&consumed_history_evidence_state, __ATOMIC_RELAXED) == HISTORY_EVIDENCE_ON;
#else
    return false;
#endif
}

bool fmap_consumed_history_evidence_enable(void)
{
    int saved_errno = errno;
    bool ok = false;
#ifdef C_LINUX
    unsigned int expected;
    if (fmap_consumed_history_failed() || !consumed_history_enter())
        goto done;
    if (fmap_consumed_history_failed())
        goto unlock;
    expected = __atomic_load_n(&consumed_history_evidence_state, __ATOMIC_RELAXED);
    if (expected == HISTORY_EVIDENCE_ON) {
        ok = true; /* Irreversible mode already selected, no counter reset. */
        goto unlock;
    }
    if (expected != HISTORY_EVIDENCE_OFF || consumed_history_sequence != 0 ||
        consumed_history_evidence_sequence != 0) {
        consumed_history_fail();
        goto unlock;
    }
    /* Constructor-entry CAS competes with activation even before it can take
     * the arena guard. Whichever wins defines the scope; no unlogged request
     * may later masquerade as covered. No blocking/probing of a live owner. */
    if (!__atomic_compare_exchange_n(&consumed_history_evidence_state, &expected,
            HISTORY_EVIDENCE_ON, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
        consumed_history_fail();
        goto unlock;
    }
    ok = true;
unlock:
    if (!consumed_history_leave())
        ok = false;
    if (fmap_consumed_history_failed())
        ok = false;
done:
#endif
    errno = saved_errno;
    return ok;
}

bool fmap_consumed_history_evidence_next(uint64_t after_sequence,
                                          struct fmap_history_evidence *out)
{
    int saved_errno = errno;
    bool ok = false;
#ifdef C_LINUX
    struct fmap_history_evidence copy;
    if (!out)
        goto done;
    if (!fmap_consumed_history_evidence_enabled()) {
        if (after_sequence != 0)
            consumed_history_fail();
        goto done;
    }
    if (fmap_consumed_history_failed() || !consumed_history_enter())
        goto done;
    if (fmap_consumed_history_failed())
        goto unlock;
    if (consumed_history_evidence_sequence > FMAP_HISTORY_EVIDENCE_CAPACITY ||
        after_sequence > consumed_history_evidence_sequence) {
        consumed_history_fail();
        goto unlock;
    }
    if (after_sequence == consumed_history_evidence_sequence)
        goto unlock; /* No event, not an accepted observation. */
    copy = consumed_history_evidence[(size_t)after_sequence];
    if (copy.sequence != after_sequence + 1 || !copy.record.output.generation ||
        (copy.kind != FMAP_HISTORY_EVIDENCE_BIND &&
         copy.kind != FMAP_HISTORY_EVIDENCE_OWNER_CLOSE &&
         copy.kind != FMAP_HISTORY_TRANSFORM_PREPARED &&
         copy.kind != FMAP_HISTORY_TRANSFORM_DETACHED &&
         copy.kind != FMAP_HISTORY_TRANSFORM_COMPACTED &&
         copy.kind != FMAP_HISTORY_TRANSFORM_ADMITTED) ||
        (copy.kind >= FMAP_HISTORY_TRANSFORM_PREPARED &&
         copy.transform.format != FMAP_HISTORY_TRANSFORM_FORMAT) ||
        (copy.kind == FMAP_HISTORY_EVIDENCE_BIND &&
         (!copy.record.bound || copy.record.output.role == FMAP_HISTORY_UNKNOWN))) {
        consumed_history_fail();
        goto unlock;
    }
    ok = true;
unlock:
    if (!consumed_history_leave())
        ok = false;
    if (ok && !fmap_consumed_history_failed())
        *out = copy;
    else
        ok = false;
done:
#else
    UNUSEDPARAM(after_sequence); UNUSEDPARAM(out);
#endif
    errno = saved_errno;
    return ok;
}

bool fmap_consumed_history_requested(const fmap_t *map)
{
#ifdef C_LINUX
    return map != NULL && map->handle != NULL &&
           map->pread_cb == consumed_ram_pread && map->unmap == unmap_consumed_ram_history;
#else
    UNUSEDPARAM(map);
    return false;
#endif
}

void fmap_consumed_history_invalidate(void)
{
    int saved_errno = errno;
#ifdef C_LINUX
    consumed_history_fail();
#endif
    errno = saved_errno;
}

fmap_t *fmap_open_consumed_ram_with_history(struct roi_input **input, cl_error_t *status)
{
    fmap_t *map;
#ifdef C_LINUX
    int saved_errno;
    unsigned int evidence_expected = HISTORY_EVIDENCE_OFF;
    size_t i;
    struct consumed_history_slot *free_slot = NULL;
    struct fmap_consumed_ram *owned;
    struct roi_admission_observation observed;
    /* No failure/status/errno change when recording stays OFF. Mark even a
     * rejected history request as preceding scope, BEFORE ordinary allocation,
     * so late/concurrent enable cannot accept missing earlier construction. */
    (void)__atomic_compare_exchange_n(&consumed_history_evidence_state, &evidence_expected,
        HISTORY_EVIDENCE_MISSED, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED);
#endif
    /* Existing constructor/allocations/pin/transfer run exactly once. */
    map = fmap_open_consumed_ram(input, status);
#ifdef C_LINUX
    saved_errno = errno;
    if (!map)
        goto done;
    map->unmap = unmap_consumed_ram_history; /* Diagnostic-attempt tag, not owner growth. */
    owned = map->handle;
    if (fmap_consumed_history_failed() || !consumed_history_enter())
        goto done;
    if (fmap_consumed_history_failed())
        goto unlock;
    for (i = 0; i < CONSUMED_HISTORY_SLOTS; ++i) {
        struct consumed_history_slot *slot = &consumed_history_slots[i];
        if (slot->used && (slot->root_id == (uintptr_t)map || slot->owner_id == (uintptr_t)owned)) {
            consumed_history_fail(); /* Pointer reuse cannot overwrite a tombstone. */
            goto unlock;
        }
        if (!slot->used && !free_slot)
            free_slot = slot;
    }
    if (!free_slot || consumed_history_sequence == UINT64_MAX ||
        consumed_owner_result(owned, roi_observe_admission(owned->input, 0, &observed)) != ROI_OK ||
        observed.bytes != owned->length || observed.epoch != 0) {
        consumed_history_fail();
        goto unlock;
    }
    memset(free_slot, 0, sizeof(*free_slot));
    free_slot->root_id = (uintptr_t)map;
    free_slot->owner_id = (uintptr_t)owned;
    free_slot->record.output.generation = ++consumed_history_sequence;
    free_slot->record.output.device = observed.device;
    free_slot->record.output.inode = observed.inode;
    free_slot->record.output.bytes = observed.bytes;
    free_slot->record.output.admitted_epoch = observed.epoch;
    free_slot->record.output.root_id = (uintptr_t)map;
    free_slot->record.output.map_id = (uintptr_t)map;
    free_slot->record.output.view_bytes = observed.bytes;
    memcpy(free_slot->record.output.sha256, observed.admitted_sha256, 32);
    free_slot->record.diagnostic_arena_bytes = CONSUMED_HISTORY_BYTES;
    free_slot->used = true; /* Publication while guarded, role UNKNOWN. */
unlock:
    (void)consumed_history_leave();
done:
    errno = saved_errno;
#endif
    return map; /* Diagnostic failure never changes status/transfer/cleanup. */
}

bool fmap_consumed_history_snapshot(fmap_t *map, struct fmap_history_record *out)
{
    int saved_errno = errno;
    bool ok = false;
#ifdef C_LINUX
    struct fmap_history_record copy;
    if (!out || fmap_consumed_history_failed() || !consumed_history_enter())
        goto done;
    if (!fmap_consumed_history_failed())
        ok = consumed_history_copy(map, &copy);
    if (!consumed_history_leave())
        ok = false;
    if (ok && !fmap_consumed_history_failed())
        *out = copy;
    else
        ok = false;
done:
#else
    UNUSEDPARAM(map); UNUSEDPARAM(out);
#endif
    errno = saved_errno;
    return ok;
}

bool fmap_consumed_history_prepare(fmap_t *source, fmap_t *cleanup_parent,
                                    struct fmap_history_derivation *ticket)
{
    int saved_errno = errno;
    bool ok = false;
#ifdef C_LINUX
    struct fmap_history_record s, p;
    struct fmap_history_derivation copy;
    struct fmap_consumed_ram *owned;
    if (!ticket || !fmap_has_consumed_ram(source) || fmap_consumed_history_failed() ||
        !consumed_history_enter())
        goto done;
    owned = source->handle;
    if (!fmap_consumed_history_failed() && !owned->final_use && owned->pin &&
        consumed_history_copy(source, &s) && s.bound &&
        consumed_history_copy(cleanup_parent, &p) && p.bound &&
        p.output.map_id == p.output.root_id) {
        copy.source = s.output;
        copy.cleanup_parent = p.output;
        ok = true;
    }
    if (!consumed_history_leave())
        ok = false;
    if (ok && !fmap_consumed_history_failed())
        *ticket = copy;
    else
        ok = false;
done:
#else
    UNUSEDPARAM(source); UNUSEDPARAM(cleanup_parent); UNUSEDPARAM(ticket);
#endif
    errno = saved_errno;
    return ok;
}

bool fmap_consumed_history_bind(fmap_t *map, enum fmap_history_role role,
                                 const struct fmap_history_derivation *ticket,
                                 const unsigned char expected_sha[32])
{
    int saved_errno = errno;
    bool ok = false;
#ifdef C_LINUX
    struct consumed_history_slot *slot;
    struct fmap_consumed_ram *owned;
    struct fmap_history_record parent;
    if (fmap_consumed_history_failed() || !consumed_history_enter())
        goto done;
    slot = consumed_history_find(map);
    if (!slot) {
        consumed_history_fail();
        goto unlock;
    }
    if (slot->failed || slot->attempted)
        goto failed;
    slot->attempted = true;
    owned = map->handle;
    if (map != owned->root || owned->final_use || !owned->pin || !expected_sha ||
        memcmp(slot->record.output.sha256, expected_sha, 32) != 0)
        goto failed;
    if (role == FMAP_HISTORY_ORIGINAL_ROOT) {
        if (ticket || owned->parent_owner)
            goto failed;
    } else if (role == FMAP_HISTORY_ZIP_MEMBER || role == FMAP_HISTORY_NORMALIZED) {
        if (!ticket || !owned->parent_owner ||
            !fmap_consumed_ram_is_tracked_child(owned->parent_owner->root, map) ||
            !consumed_history_copy(owned->parent_owner->root, &parent) || !parent.bound ||
            !consumed_history_same_origin(&ticket->cleanup_parent, &parent.output) ||
            !ticket->source.generation || ticket->source.admitted_epoch != 0 ||
            ticket->source.role < FMAP_HISTORY_ORIGINAL_ROOT ||
            ticket->source.role > FMAP_HISTORY_NORMALIZED ||
            ticket->source.view_offset > ticket->source.bytes ||
            ticket->source.view_bytes > ticket->source.bytes - ticket->source.view_offset)
            goto failed;
        if (role == FMAP_HISTORY_ZIP_MEMBER &&
            (ticket->source.generation != parent.output.generation ||
             ticket->source.map_id != parent.output.map_id))
            goto failed;
    } else
        goto failed;
    if (ticket)
        slot->record.derivation = *ticket;
    slot->record.output.role = role;
    slot->record.bound = 1;
    if (!consumed_history_append(FMAP_HISTORY_EVIDENCE_BIND, &slot->record, CL_SUCCESS))
        goto failed;
    ok = true;
    goto unlock;
failed:
    slot->failed = true;
    consumed_history_fail();
unlock:
    if (!consumed_history_leave())
        ok = false;
    if (fmap_consumed_history_failed())
        ok = false;
done:
    r24_history_flush();
#else
    UNUSEDPARAM(map); UNUSEDPARAM(role); UNUSEDPARAM(ticket); UNUSEDPARAM(expected_sha);
#endif
    errno = saved_errno;
    return ok;
}

bool fmap_consumed_ram_is_tracked_child(const fmap_t *parent, const fmap_t *child)
{
#ifdef C_LINUX
    struct fmap_consumed_ram *parent_owned, *child_owned;
    if (!fmap_has_consumed_ram(parent) || !fmap_has_consumed_ram(child) || parent == child)
        return false;
    parent_owned = parent->handle;
    child_owned = child->handle;
    return parent == parent_owned->root && child == child_owned->root &&
           consumed_custody_valid(parent_owned) && consumed_custody_valid(child_owned) &&
           parent_owned->pending_child == child && child_owned->parent_owner == parent_owned;
#else
    UNUSEDPARAM(parent); UNUSEDPARAM(child);
    return false;
#endif
}

enum fmap_original_ancestor_state fmap_original_ancestor_state(const fmap_t *map)
{
#ifdef C_LINUX
    if (fmap_has_consumed_ram(map))
        return ((const struct fmap_consumed_ram *)map->handle)->original_state;
#else
    UNUSEDPARAM(map);
#endif
    return FMAP_ORIGINAL_UNOWNED;
}
#ifdef C_LINUX
/* Geometry/value checks only. No ROI access, allocation or borrowed frame read.
 * Private enum writers are actual transaction completion/checked child close. */
static bool consumed_metadata_shape(const struct fmap_consumed_ram *owned)
{
    const struct fmap_original_transition *v = &owned->original_ledger;
    const struct roi_transform_stats *t = &v->transaction;
    uint64_t pages;
    if (owned->original_state != FMAP_ORIGINAL_METADATA || !owned->root ||
        owned->input || owned->pin || owned->pending_owner || owned->transition ||
        !owned->transition_owner_slot || v->state != FMAP_ORIGINAL_METADATA ||
        v->owner_slot_id != (uintptr_t)owned->transition_owner_slot ||
        v->root_id != (uintptr_t)owned->root ||
        (owned->prepared_parent_slot && owned->prepared_parent_slot != owned->transition_owner_slot) ||
        !owned->root->pgsz || owned->expected_epoch != 0 || owned->final_use ||
        t->phase != ROI_TRANSFORM_ADMITTED || t->descriptor_state != ROI_TRANSFORM_FD_NEW_OWNER ||
        !t->input_consumed || !t->pin_consumed || !t->post_hash_verified ||
        t->original_bytes != owned->length || t->original_verified_pages != owned->root->pages ||
        !t->member_bytes || t->copied_bytes != t->member_bytes ||
        t->source_offset > t->original_bytes || t->member_bytes > t->original_bytes - t->source_offset ||
        t->member.format != ROI_VERIFIED_RANGE_FORMAT || t->member.root_epoch != 0 ||
        t->member.root_bytes != t->original_bytes || t->member.offset != t->source_offset ||
        t->member.bytes != t->member_bytes || t->root_device != t->member.root_device ||
        t->root_inode != t->member.root_inode ||
        memcmp(t->original_sha256, t->member.root_admission_sha256, 32) != 0 ||
        v->admitted_member.bytes != t->member_bytes || v->admitted_member.epoch != 0 ||
        v->admitted_member.device != t->root_device || v->admitted_member.inode != t->root_inode ||
        memcmp(v->admitted_member.admitted_sha256, t->member.sha256, 32) != 0)
        return false;
    pages = t->member_bytes / owned->root->pgsz + (t->member_bytes % owned->root->pgsz != 0);
    if (t->resident_pages != pages) return false;
    if (v->member_state == FMAP_TRANSITION_MEMBER_LIVE)
        return owned->pending_child && v->member_id == (uintptr_t)owned->pending_child;
    return !owned->pending_child &&
        (v->member_state == FMAP_TRANSITION_MEMBER_CLOSED_VERIFIED ||
         v->member_state == FMAP_TRANSITION_MEMBER_CLOSED_FAILED);
}
static cl_error_t consumed_metadata_verify(struct fmap_consumed_ram *owned,
    const void *slot, struct fmap_original_transition *out)
{
    struct fmap_consumed_ram *member;
    enum roi_status result;
    if (!slot || slot != owned->transition_owner_slot || !consumed_metadata_shape(owned))
        return CL_EARG;
    if (!consumed_worker_thread() || owned->worker != consumed_worker) return CL_ERESOURCE;
    if (fmap_consumed_ram_quarantined(owned->root))
        return fmap_consumed_worker_quarantine(FMAP_Q_RETAINED_CUSTODY);
    if (__atomic_load_n(&owned->guard_failed, __ATOMIC_RELAXED) != 0) return CL_EREAD;
    if (owned->root->pcre_pager ||
        __atomic_load_n(&owned->references, __ATOMIC_RELAXED) != 1)
        return CL_EBUSY;
    if (owned->original_ledger.member_state == FMAP_TRANSITION_MEMBER_CLOSED_FAILED)
        return CL_EREAD;
    if (owned->original_ledger.member_state == FMAP_TRANSITION_MEMBER_LIVE) {
        if (!fmap_consumed_ram_is_tracked_child(owned->root, owned->pending_child)) return CL_EARG;
        member = owned->pending_child->handle;
        if (member->original_state != FMAP_ORIGINAL_PHYSICAL ||
            member->length != owned->original_ledger.admitted_member.bytes ||
            member->pending_child || member->pending_owner || member->root->pcre_pager ||
            __atomic_load_n(&member->references, __ATOMIC_RELAXED) != 1)
            return CL_EBUSY;
        if (!consumed_health_allowed(member->root)) return CL_EREAD;
        result = consumed_owner_result(member, roi_verify_remaining(member->input));
        if (result != ROI_OK) return consumed_roi_status(result);
        if (!consumed_health_allowed(member->root)) return CL_EREAD;
    }
    if (out) *out = owned->original_ledger;
    return CL_SUCCESS; /* Integrity/custody ONLY; never source scan coverage. */
}
#endif
cl_error_t fmap_original_transition_snapshot(fmap_t *root, const void *slot,
    struct fmap_original_transition *out)
{
#ifdef C_LINUX
    struct fmap_consumed_ram *owned;
    if (!root || !slot || !out) return CL_ENULLARG;
    if (!fmap_has_consumed_ram(root)) return CL_EARG;
    owned = root->handle;
    if (root != owned->root) return CL_EARG;
    return consumed_metadata_verify(owned, slot, out);
#else
    UNUSEDPARAM(root); UNUSEDPARAM(slot); UNUSEDPARAM(out); return CL_ERESOURCE;
#endif
}
/* This is the same immutable-original hash provenance role as R16's live
 * ancestor observer, NOT R17 remaining-member verification. A descendant can
 * legitimately be active during its FP walk; it cannot reopen original bytes. */
cl_error_t fmap_observe_consumed_metadata_ancestor(fmap_t *root,
    const void *slot, const fmap_t *first_member,
    struct roi_admission_observation *out)
{
#ifdef C_LINUX
    struct fmap_consumed_ram *owned, *member;
    struct roi_admission_observation value;
    const struct roi_transform_stats *facts;
    if (!root || !slot || !first_member || !out) return CL_ENULLARG;
    if (!fmap_has_consumed_ram(root)) return CL_EARG;
    owned = root->handle;
    if (!consumed_worker_thread() || owned->worker != consumed_worker) return CL_ERESOURCE;
    if (fmap_consumed_ram_quarantined(root))
        return fmap_consumed_worker_quarantine(FMAP_Q_RETAINED_CUSTODY);
    if (root != owned->root || owned->parent_owner || owned->closing ||
        owned->prepared_parent_slot != slot || owned->transition_owner_slot != slot ||
        !consumed_metadata_shape(owned) ||
        owned->original_ledger.member_state != FMAP_TRANSITION_MEMBER_LIVE ||
        !fmap_consumed_ram_is_tracked_child(root, first_member)) return CL_EARG;
    if (root->pcre_pager || __atomic_load_n(&owned->references, __ATOMIC_RELAXED) != 1)
        return CL_EBUSY;
    if (__atomic_load_n(&owned->guard_failed, __ATOMIC_RELAXED) != 0) return CL_EREAD;
    member = first_member->handle;
    if (member->original_state != FMAP_ORIGINAL_PHYSICAL || member->closing ||
        member->worker != owned->worker || member->pending_owner ||
        member->length != owned->original_ledger.admitted_member.bytes)
        return CL_EARG;
    if (first_member->pcre_pager) return CL_EBUSY;
    /* Checks current expected member epoch, including intentionally GONE, and
     * the member's sticky guard. This does not certify descendant integrity.
     * Never touches the old input. */
    if (!consumed_health_allowed(first_member)) return CL_EREAD;
    facts = &owned->original_ledger.transaction;
    memset(&value, 0, sizeof(value));
    value.bytes = facts->original_bytes; value.device = facts->root_device;
    value.inode = facts->root_inode; value.epoch = facts->member.root_epoch;
    memcpy(value.admitted_sha256, facts->original_sha256, 32);
    if (__atomic_load_n(&owned->guard_failed, __ATOMIC_RELAXED) != 0) return CL_EREAD;
    *out = value;
    return CL_SUCCESS;
#else
    UNUSEDPARAM(root); UNUSEDPARAM(slot); UNUSEDPARAM(first_member); UNUSEDPARAM(out);
    return CL_ERESOURCE;
#endif
}
#ifdef C_LINUX
/* Called only by the actual transform transaction, AFTER inspecting its
 * actual token and BEFORE freeing it. No owner API while history lock held.
 * In MOVING state normal history_find cannot inspect old consumed input;
 * compare the retained original slot by its live parent identity and genuine
 * generation instead. Never manufacture a root PCRE event or a new inode. */
static bool consumed_history_transform_emit(struct fmap_consumed_ram *owned,
    enum fmap_history_evidence_kind kind, struct fmap_history_transform *value,
    const struct roi_transform_stats *facts)
{
    size_t i;
    struct consumed_history_slot *found = NULL;
    enum roi_transform_phase expected;
    int saved_errno = errno;
    bool ok = false;
    switch (kind) {
        case FMAP_HISTORY_TRANSFORM_PREPARED: expected = ROI_TRANSFORM_PREPARED; break;
        case FMAP_HISTORY_TRANSFORM_DETACHED: expected = ROI_TRANSFORM_DETACHED; break;
        case FMAP_HISTORY_TRANSFORM_COMPACTED: expected = ROI_TRANSFORM_COMPACTED; break;
        case FMAP_HISTORY_TRANSFORM_ADMITTED: expected = ROI_TRANSFORM_ADMITTED; break;
        default: consumed_history_fail(); goto done;
    }
    if (!facts || facts->phase != expected || !value ||
        value->format != FMAP_HISTORY_TRANSFORM_FORMAT ||
        value->original.role != FMAP_HISTORY_ORIGINAL_ROOT ||
        !value->original.generation || !fmap_consumed_history_evidence_enabled() ||
        fmap_consumed_history_failed() || !consumed_history_enter()) goto done;
    for (i = 0; i < CONSUMED_HISTORY_SLOTS; ++i) {
        struct consumed_history_slot *entry = &consumed_history_slots[i];
        if (entry->used && entry->root_id == (uintptr_t)owned->root &&
            entry->owner_id == (uintptr_t)owned) { found = entry; break; }
    }
    if (!found || found->failed || !found->record.bound ||
        !consumed_history_same_origin(&found->record.output, &value->original)) {
        consumed_history_fail(); goto unlock;
    }
    value->facts = *facts;
    if (!consumed_history_append(kind, &found->record, CL_SUCCESS)) goto unlock;
    consumed_history_evidence[consumed_history_evidence_sequence - 1].transform = *value;
    ok = true;
unlock:
    if (!consumed_history_leave()) ok = false;
    if (fmap_consumed_history_failed()) ok = false;
done:
    if (ok) r24_history_flush(); /* outside history mutex, actual phase completed */
    errno = saved_errno;
    return ok;
}
#endif
fmap_t *fmap_prototype_consume_prepared_stored(fmap_t *root, const void *slot,
    uint64_t offset, uint64_t bytes, uint32_t crc, size_t transform_cap,
    size_t member_cap, cl_error_t *status)
{
#if defined(C_LINUX) && defined(ANONYMOUS_MAP)
    struct fmap_consumed_ram *owned, *child_owned;
    struct roi_verified_range_digest range;
    struct roi_stats before;
    struct fmap_original_transition value;
    struct fmap_history_record root_history, member_history;
    struct fmap_history_derivation history_ticket;
    struct fmap_history_transform history;
    struct roi_transform_stats phase_facts;
    bool history_requested;
    enum roi_status result;
    fmap_t *child;
    size_t page, mapsz;
    if (!status) return NULL;
    *status = CL_EARG;
    if (!root || !slot || !fmap_has_consumed_ram(root)) return NULL;
    owned = root->handle;
    if (!consumed_worker_thread() || owned->worker != consumed_worker) { *status = CL_ERESOURCE; return NULL; }
    if (owned->original_state != FMAP_ORIGINAL_PHYSICAL || root != owned->root ||
        owned->parent_owner || owned->prepared_parent_slot != slot || !owned->pin ||
        !owned->original_hashes_sealed || owned->expected_epoch != 0 || owned->final_use ||
        owned->closing || owned->pending_child || owned->pending_owner || owned->transition)
        return NULL;
    history_requested = fmap_consumed_history_requested(root);
    if ((root->unmap != unmap_consumed_ram && !history_requested) ||
        !root->aging || !root->data || !root->bitmap ||
        !root->pgsz || root->pages > SIZE_MAX / root->pgsz ||
        root->pages > SIZE_MAX / sizeof(uint32_t) || (uintptr_t)root->data % root->pgsz != 0) { *status = CL_ERESOURCE; return NULL; }
    if (root->pcre_pager || __atomic_load_n(&owned->references, __ATOMIC_RELAXED) != 1) {
        *status = CL_EBUSY; return NULL;
    }
    for (page = 0; page < root->pages; ++page)
        if ((root->bitmap[page] & (FM_MASK_PAGED | FM_MASK_LOCKED)) ==
            (FM_MASK_PAGED | FM_MASK_LOCKED)) { *status = CL_EBUSY; return NULL; }
    if (!consumed_health_allowed(root)) { *status = CL_EREAD; return NULL; }
    result = consumed_owner_result(owned, roi_get_stats(owned->input, &before));
    if (result != ROI_OK) { *status = consumed_roi_status(result); return NULL; }
    if (before.poisoned || before.bytes != owned->length || before.page_size != root->pgsz ||
        before.pin_count != 1 || before.epoch != 0 || before.retired_bytes || before.released_backing_bytes ||
        root->pages != before.bytes / before.page_size + (before.bytes % before.page_size != 0))
        return NULL;
    result = consumed_owner_result(owned, roi_seal_verified_range(owned->input, 0, offset, bytes, &range));
    if (result != ROI_OK) { *status = consumed_roi_status(result); return NULL; }
    if (range.crc32 != crc) { *status = CL_EUNPACK; return NULL; }
    memset(&history, 0, sizeof(history));
    if (history_requested) {
        if (!fmap_consumed_history_evidence_enabled() || fmap_consumed_history_failed() ||
            !fmap_consumed_history_snapshot(root, &root_history) || !root_history.bound ||
            root_history.output.role != FMAP_HISTORY_ORIGINAL_ROOT ||
            root_history.output.bytes != range.root_bytes || root_history.output.admitted_epoch != 0 ||
            root_history.output.device != range.root_device || root_history.output.inode != range.root_inode ||
            root_history.output.view_offset != 0 || root_history.output.view_bytes != range.root_bytes ||
            memcmp(root_history.output.sha256, range.root_admission_sha256, 32) ||
            !fmap_consumed_history_prepare(root, root, &history_ticket)) {
            fmap_consumed_history_invalidate(); *status = CL_ERESOURCE; return NULL;
        }
        history.format = FMAP_HISTORY_TRANSFORM_FORMAT;
        history.original = root_history.output; history.range = range;
        history.parent_slot_id = (uintptr_t)slot;
        history.token_slot_id = (uintptr_t)&owned->transition;
        history.input_slot_id = (uintptr_t)&owned->input;
        history.pin_slot_id = (uintptr_t)&owned->pin;
        history.new_owner_slot_id = (uintptr_t)&owned->pending_owner;
    }
    result = roi_transform_prepare(&owned->transition, &owned->input, &owned->pin,
        &owned->pending_owner, transform_cap);
    if (result != ROI_OK) { *status = consumed_roi_status(result); return NULL; }
    if (history_requested) {
        history.token_id = (uintptr_t)owned->transition;
        if (roi_transform_inspect(&owned->transition, &phase_facts) != ROI_OK ||
            !consumed_history_transform_emit(owned, FMAP_HISTORY_TRANSFORM_PREPARED,
                &history, &phase_facts)) goto fatal;
    }
    owned->original_state = FMAP_ORIGINAL_MOVING;
    /* Parent token already exists. No callbacks, original owner use or normal
     * return after any failure from this point. No reader-done Boolean exists. */
    result = roi_transform_begin(&owned->transition, &range);
    if (result != ROI_OK) goto fatal;
    if (history_requested &&
        (roi_transform_inspect(&owned->transition, &phase_facts) != ROI_OK ||
         !consumed_history_transform_emit(owned, FMAP_HISTORY_TRANSFORM_DETACHED,
            &history, &phase_facts))) goto fatal;
    mapsz = root->pages * root->pgsz;
    if (madvise((void *)root->data, mapsz, MADV_DONTNEED) != 0 ||
        mprotect((void *)root->data, mapsz, PROT_NONE) != 0) goto fatal;
    memset(root->bitmap, 0, root->pages * sizeof(uint32_t)); root->paged = 0;
    result = roi_transform_compact(&owned->transition);
    if (result != ROI_OK) goto fatal;
    if (history_requested &&
        (roi_transform_inspect(&owned->transition, &phase_facts) != ROI_OK ||
         !consumed_history_transform_emit(owned, FMAP_HISTORY_TRANSFORM_COMPACTED,
            &history, &phase_facts))) goto fatal;
    result = roi_transform_admit(&owned->transition, member_cap);
    if (result != ROI_OK) goto fatal;
    memset(&value, 0, sizeof(value));
    if (roi_transform_inspect(&owned->transition, &value.transaction) != ROI_OK) goto fatal;
    /* Capture immutable transaction facts BEFORE token free, not from caller
     * input or a same-size inode guess. R13 token was bound to these exact slots. */
    child = history_requested ? fmap_open_consumed_ram_with_history(&owned->pending_owner, status) :
        fmap_open_consumed_ram(&owned->pending_owner, status);
    if (!child) goto fatal;
    owned->pending_child = child; /* actual parent slot BEFORE fallible observation */
    if (!fmap_observe_consumed_root_admission(child, &value.admitted_member)) goto fatal;
    child_owned = child->handle;
    child_owned->parent_owner = owned;
    value.state = FMAP_ORIGINAL_METADATA; value.member_state = FMAP_TRANSITION_MEMBER_LIVE;
    value.owner_slot_id = (uintptr_t)slot; value.root_id = (uintptr_t)root;
    value.member_id = (uintptr_t)child;
    if (roi_transform_close(&owned->transition) != ROI_OK) goto fatal;
    owned->transition_owner_slot = slot; owned->original_ledger = value;
    owned->original_state = FMAP_ORIGINAL_METADATA;
    if (__atomic_load_n(&owned->guard_failed, __ATOMIC_RELAXED) != 0 ||
        !consumed_metadata_shape(owned)) goto fatal;
    if (history_requested) {
        if (!fmap_consumed_history_bind(child, FMAP_HISTORY_ZIP_MEMBER, &history_ticket, range.sha256) ||
            !fmap_consumed_history_snapshot(child, &member_history) || !member_history.bound)
            goto fatal;
        history.member = member_history.output;
        if (!consumed_history_transform_emit(owned, FMAP_HISTORY_TRANSFORM_ADMITTED,
                &history, &value.transaction)) goto fatal;
    }
    *status = CL_SUCCESS;
    return child; /* borrowed, root owns fresh same-inode canonical member */
fatal:
    consumed_quarantine_latch(owned);
    *status = fmap_consumed_worker_quarantine(FMAP_Q_RETAINED_CUSTODY);
    return NULL;
#else
    UNUSEDPARAM(root); UNUSEDPARAM(slot); UNUSEDPARAM(offset); UNUSEDPARAM(bytes); UNUSEDPARAM(crc);
    UNUSEDPARAM(transform_cap); UNUSEDPARAM(member_cap);
    if (status) *status = CL_ERESOURCE;
    return NULL;
#endif
}

/* Verify a complete, exact outermost-to-leaf active ownership chain, never a
 * guessed recursion depth or an unchecked exception to ordinary EBUSY. */
cl_error_t fmap_verify_consumed_ram_active_chain(fmap_t *const *owners, size_t count)
{
#ifdef C_LINUX
    struct fmap_consumed_ram *owned, *previous = NULL;
    enum roi_status result;
    size_t i, j;
    uint64_t page;
    if (!owners || !count)
        return CL_ENULLARG;
    /* Check the complete custody/quiescence shape before reading any content. */
    for (i = 0; i < count; ++i) {
        if (!fmap_has_consumed_ram(owners[i]))
            return CL_EARG;
        owned = owners[i]->handle;
        if (fmap_consumed_ram_quarantined(owners[i]))
            return fmap_consumed_worker_quarantine(FMAP_Q_RETAINED_CUSTODY);
        if (owned->original_state == FMAP_ORIGINAL_METADATA) {
            /* Original root is metadata; every PHYSICAL descendant must still
             * be present below and be witness-verified by the second pass. */
            if (i != 0 || owners[i] != owned->root || owned->parent_owner ||
                !consumed_worker_thread() || owned->worker != consumed_worker ||
                !consumed_metadata_shape(owned)) return CL_EARG;
            if (__atomic_load_n(&owned->guard_failed, __ATOMIC_RELAXED) != 0)
                return CL_EREAD;
            if (owned->original_ledger.member_state == FMAP_TRANSITION_MEMBER_CLOSED_FAILED)
                return CL_EREAD;
            if (owned->original_ledger.member_state == FMAP_TRANSITION_MEMBER_LIVE && count < 2)
                return CL_EBUSY;
        } else {
            if (owned->original_state != FMAP_ORIGINAL_PHYSICAL ||
                owners[i] != owned->root || !consumed_custody_valid(owned) ||
                owned->parent_owner != previous)
                return CL_EARG;
        }
        for (j = 0; j < i; ++j) {
            if (owners[j] == owners[i])
                return CL_EARG;
        }
        if (owned->pending_owner || owners[i]->pcre_pager != NULL ||
            __atomic_load_n(&owned->references, __ATOMIC_RELAXED) != 1)
            return CL_EBUSY;
        for (page = 0; page < owners[i]->pages; ++page) {
            if ((owners[i]->bitmap[page] & (FM_MASK_PAGED | FM_MASK_LOCKED)) ==
                (FM_MASK_PAGED | FM_MASK_LOCKED))
                return CL_EBUSY;
        }
        if (i + 1 < count) {
            if (owned->pending_child != owners[i + 1])
                return CL_EARG;
        } else if (owned->pending_child) {
            return CL_EBUSY; /* Omitted/unrelated retained child is not active. */
        }
        previous = owned;
    }
    for (i = 0; i < count; ++i) {
        owned = owners[i]->handle;
        if (owned->original_state == FMAP_ORIGINAL_METADATA) {
            if (!consumed_metadata_shape(owned) ||
                __atomic_load_n(&owned->guard_failed, __ATOMIC_RELAXED) != 0)
                return CL_EREAD;
            continue; /* No original ROI exists; physical chain still verified. */
        }
        if (!consumed_health_allowed(owners[i]))
            return CL_EREAD;
        result = consumed_owner_result(owned, roi_verify_remaining(owned->input));
        if (result != ROI_OK) {
            consumed_guard_fail(owned);
            return consumed_roi_status(result);
        }
        if (!consumed_health_allowed(owners[i]))
            return CL_EREAD;
    }
    /* Keep all already-verified owners healthy at the publication boundary. */
    for (i = 0; i < count; ++i) {
        owned = owners[i]->handle;
        if (owned->original_state == FMAP_ORIGINAL_METADATA) {
            if (!consumed_metadata_shape(owned) ||
                __atomic_load_n(&owned->guard_failed, __ATOMIC_RELAXED) != 0)
                return CL_EREAD;
        } else if (!consumed_health_allowed(owners[i])) {
            return CL_EREAD;
        }
    }
    return CL_SUCCESS;
#else
    UNUSEDPARAM(owners); UNUSEDPARAM(count);
    return CL_ERESOURCE;
#endif
}

/* Admit directly into parent custody. Successful fmap construction consumes
 * that raw slot; publication afterward is pointer assignment only. */
fmap_t *fmap_consumed_ram_create_child(fmap_t *parent, int *fd, uint64_t bytes,
                                      const unsigned char sha256[32],
                                      size_t metadata_cap, cl_error_t *status)
{
#if defined(C_LINUX) && defined(ANONYMOUS_MAP)
    struct fmap_consumed_ram *owned;
    enum roi_status result;
    fmap_t *child;
    if (!status)
        return NULL;
    *status = CL_ENULLARG;
    if (!parent || !fd || !sha256)
        return NULL;
    *status = CL_EARG;
    if (!fmap_has_consumed_ram(parent))
        return NULL;
    owned = parent->handle;
    if (owned->original_state != FMAP_ORIGINAL_PHYSICAL) { *status = CL_ERESOURCE; return NULL; }

    if (!consumed_worker_thread() || owned->worker != consumed_worker ||
        fmap_consumed_ram_quarantined(parent)) {
        *status = CL_ERESOURCE;
        return NULL; /* Unsupported profile/thread: no FD/owner admission work. */
    }

    if (parent != owned->root || parent->aging_owner != parent ||
        parent->offset != 0 || parent->nested_offset != 0 ||
        parent->len != owned->length || parent->real_len != parent->len ||
        !owned->input)
        return NULL;
    if (owned->pending_child || owned->pending_owner) {
        *status = CL_EBUSY;
        return NULL;
    }
    if (!consumed_custody_valid(owned))
        return NULL;
    if (__atomic_load_n(&owned->references, __ATOMIC_RELAXED) != 1 ||
        parent->pcre_pager != NULL) {
        *status = CL_EBUSY;
        return NULL;
    }
    if (!consumed_health_allowed(parent)) {
        *status = CL_EREAD;
        return NULL;
    }
    result = roi_take_fd(fd, bytes, sha256, metadata_cap, &owned->pending_owner);
    if (result == ROI_IO) {
        consumed_quarantine_latch(owned);
        *status = fmap_consumed_worker_quarantine(FMAP_Q_ADMISSION);
        return NULL; /* Inactive/misused boundary cannot trigger host exit. */
    }
    *status = consumed_roi_status(result);
    if (result != ROI_OK)
        return NULL; /* Rejected admission never takes caller's fd. */
    child = parent->unmap == unmap_consumed_ram_history
                ? fmap_open_consumed_ram_with_history(&owned->pending_owner, status)
                : fmap_open_consumed_ram(&owned->pending_owner, status);
    if (!child) {
        /* Required construction failure: raw custody remains reachable, with
         * no fallible local cleanup/adoption gap. Caller must close parent. */
        consumed_guard_fail(owned);
        return NULL;
    }
    ((struct fmap_consumed_ram *)child->handle)->parent_owner = owned;
    owned->pending_child = child;
    *status = CL_SUCCESS;
    return child; /* BORROWED: only the parent slot owns this child. */
#else
    UNUSEDPARAM(parent); UNUSEDPARAM(fd); UNUSEDPARAM(bytes);
    UNUSEDPARAM(sha256); UNUSEDPARAM(metadata_cap);
    if (status)
        *status = CL_ERESOURCE;
    return NULL;
#endif
}

/* Failure-path custody does not depend on either owner's content health.
 * Caller transfers exclusive lifecycle ownership and must retain *child itself
 * on any refusal. Leaf-only adoption excludes cycles under that contract. */
cl_error_t fmap_consumed_ram_retain_pending_child(fmap_t *parent, fmap_t **child)
{
#ifdef C_LINUX
    struct fmap_consumed_ram *parent_owned, *child_owned;
    fmap_t *candidate;
    if (!parent || !child || !*child)
        return CL_ENULLARG;
    candidate = *child;
    if (!fmap_has_consumed_ram(parent) || !fmap_has_consumed_ram(candidate))
        return CL_EARG;
    parent_owned = parent->handle;
    if (parent_owned->original_state != FMAP_ORIGINAL_PHYSICAL) return CL_ERESOURCE;

    child_owned = candidate->handle;
    if (parent == candidate || parent_owned == child_owned ||
        parent != parent_owned->root || candidate != child_owned->root ||
        parent->aging_owner != parent || candidate->aging_owner != candidate ||
        parent->offset != 0 || parent->nested_offset != 0 ||
        candidate->offset != 0 || candidate->nested_offset != 0 ||
        parent->len != parent_owned->length || parent->real_len != parent->len ||
        candidate->len != child_owned->length || candidate->real_len != candidate->len ||
        !parent_owned->input || !child_owned->input ||
        parent_owned->input == child_owned->input)
        return CL_EARG;
    if (!consumed_custody_valid(parent_owned) || !consumed_custody_valid(child_owned) ||
        parent_owned->parent_owner)
        return CL_EARG; /* Borrowed parents may construct, not adopt existing roots. */
    if (child_owned->parent_owner || parent_owned->pending_child || parent_owned->pending_owner ||
        child_owned->pending_child || child_owned->pending_owner)
        return CL_EBUSY;
    child_owned->parent_owner = parent_owned;
    parent_owned->pending_child = candidate;
    *child = NULL;
    return CL_SUCCESS;
#else
    UNUSEDPARAM(parent); UNUSEDPARAM(child);
    return CL_ERESOURCE;
#endif
}

/* Custody only: do not inspect/hash/pin an owner whose cleanup just failed. */
cl_error_t fmap_consumed_ram_retain_pending_owner(fmap_t *parent,
                                                 struct roi_input **owner)
{
#ifdef C_LINUX
    struct fmap_consumed_ram *owned;
    if (!parent || !owner || !*owner)
        return CL_ENULLARG;
    if (!fmap_has_consumed_ram(parent))
        return CL_EARG;
    owned = parent->handle;
    if (owned->original_state != FMAP_ORIGINAL_PHYSICAL) return CL_ERESOURCE;

    if (parent != owned->root || parent->aging_owner != parent ||
        parent->offset != 0 || parent->nested_offset != 0 ||
        parent->len != owned->length || parent->real_len != parent->len ||
        !owned->input || *owner == owned->input)
        return CL_EARG;
    if (!consumed_custody_valid(owned))
        return CL_EARG;
    if (owned->pending_owner || owned->pending_child)
        return CL_EBUSY;
    owned->pending_owner = *owner;
    *owner = NULL;
    /* This API is only for an already failed required close. Successful
     * custody/retry must not erase the failure which necessitated adoption. */
    consumed_guard_fail(owned);
    return CL_SUCCESS;
#else
    UNUSEDPARAM(parent); UNUSEDPARAM(owner);
    return CL_ERESOURCE;
#endif
}

/* Close the parent's actual slot, never a borrowed copy of its ownership. */
cl_error_t fmap_consumed_ram_close_tracked_child(fmap_t *parent,
                                                 fmap_t **borrowed_child)
{
#ifdef C_LINUX
    struct fmap_consumed_ram *owned;
    cl_error_t status;
    if (!parent || !borrowed_child || !*borrowed_child)
        return CL_ENULLARG;
    if (!fmap_has_consumed_ram(parent))
        return CL_EARG;
    owned = parent->handle;
    if (fmap_consumed_ram_quarantined(parent))
        return fmap_consumed_worker_quarantine(FMAP_Q_RETAINED_CUSTODY);
    if (!fmap_consumed_ram_is_tracked_child(parent, *borrowed_child))
        return CL_EARG;
    if (owned->original_state == FMAP_ORIGINAL_METADATA &&
        (!consumed_metadata_shape(owned) || owned->original_ledger.member_id != (uintptr_t)*borrowed_child))
        return fmap_consumed_worker_quarantine(FMAP_Q_RETAINED_CUSTODY);
    status = close_consumed_ram_internal(&owned->pending_child, true, NULL);
    if (owned->original_state == FMAP_ORIGINAL_METADATA && !owned->pending_child)
        owned->original_ledger.member_state = status == CL_SUCCESS ?
            FMAP_TRANSITION_MEMBER_CLOSED_VERIFIED : FMAP_TRANSITION_MEMBER_CLOSED_FAILED;
    if (!owned->pending_child)
        *borrowed_child = NULL;
    else if (status == CL_SUCCESS)
        status = CL_EREAD; /* Retention can never masquerade as completed close. */
    /* Busy only refuses quiescence and leaves custody intact. Actual required
     * cleanup failures stay visible even if a later checked retry succeeds. */
    if (status != CL_SUCCESS && (status != CL_EBUSY || !owned->pending_child))
        consumed_guard_fail(owned);
    return status;
#else
    UNUSEDPARAM(parent); UNUSEDPARAM(borrowed_child);
    return CL_ERESOURCE;
#endif
}

cl_error_t fmap_consumed_ram_require_terminal(fmap_t *map)
{
#ifdef C_LINUX
    struct fmap_consumed_ram *owned;
    if (!map || !fmap_has_consumed_ram(map)) return CL_EARG;
    owned = map->handle;
    if (!consumed_worker_thread() || owned->worker != consumed_worker ||
        map != owned->root || owned->parent_owner || owned->prepared_parent_slot ||
        owned->pending_child || owned->pending_owner || owned->transition ||
        owned->closing || owned->final_use || !owned->pin || owned->expected_epoch != 0 ||
        owned->original_state != FMAP_ORIGINAL_PHYSICAL || owned->teardown.required ||
        owned->references != 1 || !consumed_health_allowed(map)) return CL_ERESOURCE;
    owned->teardown.required = 1;
    owned->teardown.scan_started = 1;
    return CL_SUCCESS;
#else
    UNUSEDPARAM(map); return CL_ERESOURCE;
#endif
}
cl_error_t fmap_consumed_ram_scan_returned(fmap_t *map)
{
#ifdef C_LINUX
    struct fmap_consumed_ram *owned;
    if (!map || !fmap_has_consumed_ram(map)) return CL_EARG;
    owned = map->handle;
    if (!consumed_worker_thread() || owned->worker != consumed_worker || map != owned->root ||
        !owned->teardown.required || !owned->teardown.scan_started || owned->teardown.scan_returned ||
        owned->closing || owned->teardown.observations_started) return CL_ERESOURCE;
    owned->teardown.scan_returned = 1;
    return CL_SUCCESS;
#else
    UNUSEDPARAM(map); return CL_ERESOURCE;
#endif
}
cl_error_t fmap_close_consumed_ram_observed(fmap_t **map, struct roi_teardown_receipt *out)
{
    if (!out) return CL_ENULLARG;
    memset(out, 0, sizeof(*out));
    return close_consumed_ram_internal(map, false, out);
}

cl_error_t fmap_close_consumed_ram(fmap_t **map)
{
    return close_consumed_ram_internal(map, false, NULL);
}

#ifdef C_LINUX
static cl_error_t close_consumed_metadata(fmap_t **map, struct fmap_consumed_ram *owned)
{
    fmap_t *current = *map, *borrowed;
    cl_error_t status = CL_SUCCESS, checked;
    size_t mapsz;
    uintptr_t root_id = (uintptr_t)current, owner_id = (uintptr_t)owned;
    bool history_requested = fmap_consumed_history_requested(current);
    if (!consumed_metadata_shape(owned))
        return fmap_consumed_worker_quarantine(FMAP_Q_RETAINED_CUSTODY);
    if (__atomic_load_n(&owned->references, __ATOMIC_RELAXED) != 1 || current->pcre_pager)
        return CL_EBUSY;
    if (owned->pending_child) {
        borrowed = owned->pending_child;
        status = fmap_consumed_ram_close_tracked_child(current, &borrowed);
        if (owned->pending_child) return status == CL_SUCCESS ? CL_EREAD : status;
    }
    checked = consumed_metadata_verify(owned, owned->transition_owner_slot, NULL);
    if (status == CL_SUCCESS) status = checked;
    if (!owned->worker->maps || !current->pgsz || current->pages > SIZE_MAX/current->pgsz)
        return fmap_consumed_worker_quarantine(FMAP_Q_SCOPE_BREACH);
    mapsz = current->pages * current->pgsz;
    if (munmap((void *)current->data, mapsz) != 0)
        return fmap_consumed_worker_quarantine(FMAP_Q_RETAINED_CUSTODY); /* no retry */
    current->data = NULL; /* Known successful unmap only. */
    --owned->worker->maps;
    unmap_handle(current); *map = NULL; free(owned);
    if (history_requested) consumed_history_forget(root_id, owner_id, status);
    return status; /* required errors remain errors even with known cleanup */
}
#endif

static cl_error_t close_consumed_ram_internal(fmap_t **map, bool through_parent, struct roi_teardown_receipt *out)
{
    /* Terminal proof custody has a separate process-life owner. Retain this
     * tree too; the CLI reports/exits without interpreting it as backing freed. */
    if (cli_ram_residency_is_terminal()) return CL_ERESOURCE;
#ifdef C_LINUX
    fmap_t *current;
    struct fmap_consumed_ram *owned;
    enum roi_status roi_status;
    cl_error_t status;
    if (!map)
        return CL_ENULLARG;
    current = *map;
    if (!current)
        return CL_SUCCESS;
    if (!fmap_has_consumed_ram(current))
        return CL_EARG;
    owned = current->handle;
    if (fmap_consumed_ram_quarantined(current))
        return fmap_consumed_worker_quarantine(FMAP_Q_RETAINED_CUSTODY);
    if (!consumed_worker_thread() || owned->worker != consumed_worker)
        return CL_ERESOURCE; /* Unsupported lifecycle caller; no owner API. */
    if (owned->original_state == FMAP_ORIGINAL_MOVING)
        return fmap_consumed_worker_quarantine(FMAP_Q_RETAINED_CUSTODY);
    if (current == owned->root && owned->prepared_parent_slot)
        return CL_EBUSY; /* Retain exact root, original pin and capsule custody. */
    if (current == owned->root && owned->original_state == FMAP_ORIGINAL_METADATA)
        return close_consumed_metadata(map, owned);
    if (current == owned->root) {
        if (!consumed_custody_valid(owned))
            return CL_EARG;
        if (owned->parent_owner && !through_parent)
            return CL_EBUSY; /* Borrowed roots cannot detach their owning slot. */
    }
    /* An adopted failed replay owns exactly one counted alias. Drain only
     * when it is the sole alias; a failed join or retained close leaves the
     * owner slot intact for the next checked cleanup attempt. */
    if (current == owned->root && owned->pending_replay) {
        cl_error_t replay_status;
        if (__atomic_load_n(&owned->references, __ATOMIC_RELAXED) != 2)
            return CL_EBUSY;
        replay_status = fmap_close_owned_handle(&owned->pending_replay);
        if (owned->pending_replay != NULL)
            return replay_status == CL_SUCCESS ? CL_EREAD : replay_status;
        /* Adoption already latched failure on the consumed owner; successful
         * retry must not convert an incomplete scan into a clean verdict. */
    }
    /* In particular, do not end an alias's worker via the root, release its
     * pin, or enter closing state on a busy-root close attempt. */
    if (current == owned->root &&
        __atomic_load_n(&owned->references, __ATOMIC_RELAXED) != 1)
        return CL_EBUSY;
    if (current != owned->root &&
        (current->aging_owner != owned->root ||
         __atomic_load_n(&owned->references, __ATOMIC_RELAXED) <= 1))
        return CL_EARG;
    /* Root aliases retain their existing busy precedence above. Once sole,
     * drain child custody before touching this root's worker/ROI/pin. */
    if (current == owned->root && owned->pending_child) {
        fmap_t *borrowed_child = owned->pending_child;
        status = fmap_consumed_ram_close_tracked_child(current, &borrowed_child);
        if (owned->pending_child != NULL)
            return status == CL_SUCCESS ? CL_EREAD : status;
    }
    if (current == owned->root && owned->pending_owner) {
        roi_status = roi_close(&owned->pending_owner);
        if (roi_status == ROI_IO) {
            consumed_quarantine_latch(owned);
            return fmap_consumed_worker_quarantine(FMAP_Q_PENDING_CLOSE);
        }
        if (roi_status != ROI_OK)
            consumed_guard_fail(owned); /* Required failure survives retries. */
        if (owned->pending_owner != NULL) {
            /* A retained pointer is never successful cleanup, even if the
             * lower layer were to report success inconsistently. */
            if (roi_status == ROI_OK)
                consumed_guard_fail(owned);
            return roi_status == ROI_OK ? CL_EREAD : consumed_roi_status(roi_status);
        }
    }
    status = fmap_pcre_subject_pager_end(current);
    if (current->pcre_pager != NULL) {
        consumed_guard_fail(owned);
        return CL_EREAD; /* Worker still owns all of map/ROI/pin. */
    }
    if (current != owned->root) {
        if (!consumed_health_allowed(current))
            status = CL_EREAD;
        /* Only a header is borrowed: never unmap the shared cache or close ROI. */
        free(current->name);
        free(current->path);
        __atomic_sub_fetch(&owned->references, (size_t)1, __ATOMIC_RELAXED);
        free(current);
        *map = NULL;
        return status;
    }
    if (owned->teardown.required) {
        size_t page;
        /* A live borrowed pointer is not quiescent merely because no header
         * alias/pager remains. SEEN without PAGED shares the LOCKED bit. */
        for (page = 0; page < current->pages; ++page)
            if ((current->bitmap[page] & (FM_MASK_PAGED | FM_MASK_LOCKED)) ==
                (FM_MASK_PAGED | FM_MASK_LOCKED)) return CL_EBUSY;
    }
    if (!owned->closing && !consumed_health_allowed(current))
        status = CL_EREAD;
    owned->closing = true;
    if (__atomic_load_n(&owned->guard_failed, __ATOMIC_RELAXED) != 0)
        status = CL_EREAD;
    if (owned->teardown.required) {
        if (!owned->teardown.observations_started) {
            owned->teardown.observations_started = 1;
            if (!owned->teardown.scan_started || !owned->teardown.scan_returned) {
                consumed_guard_fail(owned); status = CL_ERESOURCE;
            } else {
                roi_status = consumed_owner_result(owned,
                    roi_observe_residency(owned->input, owned->expected_epoch, &owned->teardown.before));
                if (roi_status == ROI_OK) {
                    owned->teardown.verification_attempted = 1;
                    roi_status = consumed_owner_result(owned, roi_verify_remaining(owned->input));
                    owned->teardown.verification_status = roi_status;
                    if (roi_status != ROI_OK) { consumed_guard_fail(owned); status = consumed_roi_status(roi_status); }
                    roi_status = consumed_owner_result(owned,
                        roi_observe_residency(owned->input, owned->expected_epoch, &owned->teardown.after));
                }
                if (roi_status != ROI_OK) { consumed_guard_fail(owned); status = consumed_roi_status(roi_status); }
            }
        }
        if (out) *out = owned->teardown;
        if (cli_ram_residency_is_terminal())
            return fmap_consumed_worker_quarantine(FMAP_Q_RETAINED_CUSTODY);
        if (!owned->teardown.before.successful || !owned->teardown.after.successful ||
            !owned->teardown.verification_attempted || owned->teardown.verification_status != ROI_OK)
            status = CL_EREAD;
    } else {
        roi_status = consumed_owner_result(owned, roi_verify_remaining(owned->input));
        if (status == CL_SUCCESS) status = consumed_roi_status(roi_status);
    }
    if (owned->pin) {
        roi_status = consumed_owner_result(owned, roi_pin_release(&owned->pin));
        if (roi_status != ROI_OK)
            return consumed_roi_status(roi_status); /* Keep object for cleanup retry. */
    }
    if (owned->direct_alias)
        current->data = NULL; /* roi_close owns the private alias's sole unmap. */
    roi_status = roi_close(&owned->input);
    if (roi_status == ROI_IO) {
        consumed_quarantine_latch(owned);
        return fmap_consumed_worker_quarantine(FMAP_Q_OWNER_CLOSE);
    }
    if (owned->input != NULL)
        return roi_status == ROI_BUSY ? CL_EBUSY : CL_EREAD; /* Object retained. */
    if (status == CL_SUCCESS)
        status = consumed_roi_status(roi_status);
    if (!owned->worker->maps)
        return fmap_consumed_worker_quarantine(FMAP_Q_SCOPE_BREACH);
    --owned->worker->maps;
    if (current->unmap == unmap_consumed_ram_history) {
        uintptr_t root_id = (uintptr_t)current;
        uintptr_t owner_id = (uintptr_t)owned;
        unmap_handle(current);
        *map = NULL;
        free(owned);
        /* Both ordinary frees have committed. Keys only; no freed dereference.
         * No early-error/alias/retained-worker close reaches this hook. */
        consumed_history_forget(root_id, owner_id, status);
    } else {
        unmap_handle(current);
        *map = NULL;
        free(owned);
    }
    return status;
#else
    UNUSEDPARAM(map); UNUSEDPARAM(through_parent);
    return CL_ERESOURCE;
#endif
}

static void unmap_consumed_ram(fmap_t *map)
{
    if (fmap_close_consumed_ram(&map) != CL_SUCCESS)
        cli_errmsg("fmap: consumed RAM close failed (retained worker or required verification/cleanup error)\n");
}

static void unmap_consumed_ram_history(fmap_t *map)
{
    unmap_consumed_ram(map); /* Exact checked close, not a new ownership path. */
}

/* The consumed variant holds a counted source alias.  Its caller must serialize
 * acquisition and close against source teardown and retirement. */
static bool owned_replay_source_valid(const struct fmap_owned_handle *owned)
{
#if defined(C_LINUX)
    struct roi_stats stats;
    if (owned && owned->consumed_replay)
        return owned->source_slice &&
               consumed_identity_snapshot(owned->source_slice, &stats) &&
               stats.epoch == owned->consumed_epoch;
#endif
    return owned && fmap_fd_source_valid(owned->source_root);
}

static off_t owned_handle_pread(void *handle, void *buffer, size_t count, off_t offset)
{
    struct fmap_owned_handle *owned = handle;
    off_t got;

    if (!owned || !owned->context || !owned->replay || offset < 0 ||
        (uint64_t)offset > owned->length || count > owned->length - (size_t)offset) {
        errno = EINVAL;
        return -1;
    }
    if (owned->read_guard &&
        owned->read_guard(owned->guard_context, (size_t)offset, count) != CL_SUCCESS) {
        owned_guard_failed(owned);
        errno = EIO;
        return -1;
    }
    if (!owned_replay_source_valid(owned)) {
        errno = ESTALE;
        return -1;
    }
    got = owned->replay(owned->context, buffer, count, offset);
    if (got < 0)
        return got;
    if ((uint64_t)got != count || !owned_replay_source_valid(owned)) {
        errno = EIO;
        return -1;
    }
    return got;
}

fmap_t *fmap_open_owned_handle(void *context, size_t length, clcb_pread replay,
                              void (*bind_source)(void *, fmap_t *),
                              cl_error_t (*release)(void *), const fmap_t *source)
{
    return fmap_open_owned_handle_guarded(context, length, replay, bind_source,
                                          release, NULL, NULL, source);
}

fmap_t *fmap_open_owned_handle_guarded(void *context, size_t length, clcb_pread replay,
                                      void (*bind_source)(void *, fmap_t *),
                                      cl_error_t (*release)(void *),
                                      cl_error_t (*read_guard)(void *, size_t, size_t),
                                      void *guard_context, const fmap_t *source)
{
#if defined(C_LINUX)
    struct fmap_owned_handle *owned = NULL;
    fmap_t *map = NULL;
    size_t absolute, base, delta, extent;
    int page = cli_getpagesize();

    if (!context || !replay || !bind_source || !release || !length || page <= 0 ||
        !fmap_fd_source_valid(source) || ((read_guard == NULL) != (guard_context == NULL)))
        return NULL;
    absolute = source->offset + source->nested_offset; /* validated above */
    base = absolute - absolute % (size_t)page;
    delta = absolute - base;
    if (source->len > SIZE_MAX - delta)
        return NULL;
    extent = delta + source->len;
    owned = calloc(1, sizeof(*owned));
    if (!owned)
        return NULL;
    owned->fd = -1;
    owned->fd = dup((int)(ssize_t)source->handle);
    if (owned->fd < 0 || fcntl(owned->fd, F_SETFD, FD_CLOEXEC) != 0)
        goto fail;
    owned->source_root = fmap_new(owned->fd, base, extent, NULL, NULL);
    if (!owned->source_root || !fmap_fd_source_valid(source) ||
        !fmap_fd_source_valid(owned->source_root))
        goto fail;
    /* Both snapshots must name the original source, not a re-baselined file
     * changed while the normalization index or this private map was built. */
    if (owned->source_root->source_dev != source->source_dev ||
        owned->source_root->source_ino != source->source_ino ||
        owned->source_root->source_size != source->source_size ||
        owned->source_root->source_mtime_sec != source->source_mtime_sec ||
        owned->source_root->source_mtime_nsec != source->source_mtime_nsec ||
        owned->source_root->source_ctime_sec != source->source_ctime_sec ||
        owned->source_root->source_ctime_nsec != source->source_ctime_nsec)
        goto fail;
    owned->source_slice = fmap_duplicate(owned->source_root, delta, source->len, NULL);
    if (!owned->source_slice)
        goto fail;
    owned->context = context;
    owned->replay = replay;
    owned->release = release;
    owned->length = length;
    owned->read_guard = read_guard;
    owned->guard_context = guard_context;
    map = fmap_open_handle(owned, 0, length, owned_handle_pread, 1);
    if (!map)
        goto fail;
    map->unmap = unmap_owned_handle;
    bind_source(context, owned->source_slice);
    return map;

fail:
    if (owned->source_slice)
        free_duplicate_fmap(owned->source_slice);
    fmap_free(owned->source_root);
    if (owned->fd >= 0)
        close(owned->fd);
    free(owned);
    return NULL;
#else
    UNUSEDPARAM(context); UNUSEDPARAM(length); UNUSEDPARAM(replay);
    UNUSEDPARAM(bind_source); UNUSEDPARAM(release); UNUSEDPARAM(source);
    UNUSEDPARAM(read_guard); UNUSEDPARAM(guard_context);
    return NULL;
#endif
}

/* Experimental consumed-source constructor.  Ownership of context transfers
 * only on success.  The bound source is valid until checked map close succeeds. */
fmap_t *fmap_open_owned_consumed_replay(void *context, size_t length, clcb_pread replay,
                                        void (*bind_source)(void *, fmap_t *),
                                        cl_error_t (*release)(void *), fmap_t *source)
{
#if defined(C_LINUX)
    struct fmap_owned_handle *owned;
    struct roi_stats stats;
    fmap_t *map;
    if (!context || !length || !replay || !bind_source || !release ||
        !fmap_has_consumed_ram(source) || !consumed_identity_snapshot(source, &stats))
        return NULL;
    owned = calloc(1, sizeof(*owned));
    if (!owned)
        return NULL;
    owned->fd = -1;
    owned->context = context;
    owned->replay = replay;
    owned->release = release;
    owned->length = length;
    owned->consumed_replay = true;
    owned->consumed_epoch = stats.epoch;
    /* Allocate the callback map before taking a lease so an allocation failure
     * cannot strand a counted alias with no returned custody. */
    map = fmap_open_handle(owned, 0, length, owned_handle_pread, 1);
    if (!map) {
        free(owned);
        return NULL;
    }
    if (fmap_consumed_replay_lease_open(source, &owned->source_slice) != CL_SUCCESS) {
        fmap_free(map);
        free(owned);
        return NULL;
    }
    map->unmap = unmap_owned_handle;
    bind_source(context, owned->source_slice);
    return map;
#else
    UNUSEDPARAM(context); UNUSEDPARAM(length); UNUSEDPARAM(replay);
    UNUSEDPARAM(bind_source); UNUSEDPARAM(release); UNUSEDPARAM(source);
    return NULL;
#endif
}

cl_error_t fmap_close_owned_handle(fmap_t **map)
{
    struct fmap_owned_handle *owned;
    fmap_t *current;
    cl_error_t status, released;

    if (!map)
        return CL_ENULLARG;
    current = *map;
    if (!current)
        return CL_SUCCESS;
    if (!fmap_has_owned_source(current))
        return CL_EARG;
    owned = current->handle;
    if (current->aging_owner != current || current->nested_offset != 0 ||
        current->offset != 0 || current->real_len != current->len ||
        current->handle_is_fd || owned->length != current->len)
        return CL_EARG;
    status = fmap_pcre_subject_pager_end(current);
    if (current->pcre_pager != NULL)
        return CL_EREAD; /* Entire map, callback, raw maps and fd remain live. */
    if (!owned_replay_source_valid(owned))
        status = CL_EREAD;
    if (fmap_owned_read_guard_failed(current))
        status = CL_EREAD;
    if (owned->consumed_replay) {
        cl_error_t lease_status = fmap_consumed_replay_lease_close(&owned->source_slice);
        if (owned->source_slice != NULL)
            return lease_status == CL_SUCCESS ? CL_EREAD : lease_status;
        if (status == CL_SUCCESS)
            status = lease_status;
    }
    /* No map access after unmap_handle: it frees the header. Worker teardown
     * is already definitive, even if source validation returned an error. */
    unmap_handle(current);
    *map = NULL;
    released = owned->release(owned->context);
    if (status == CL_SUCCESS)
        status = released;
    if (!owned->consumed_replay) {
        free_duplicate_fmap(owned->source_slice);
        fmap_free(owned->source_root);
    }
    if (owned->fd >= 0 && close(owned->fd) != 0 && status == CL_SUCCESS)
        status = CL_EREAD;
    free(owned);
    return status;
}

/* Transfer exclusive cleanup custody only after the scanner has stopped
 * submitting new reads and a checked close retained the replay map. Parent
 * and replay lifecycle transitions must be serialized by the caller. */
cl_error_t fmap_consumed_ram_retain_pending_replay(fmap_t *parent, fmap_t **replay)
{
#ifdef C_LINUX
    struct fmap_consumed_ram *owner;
    struct fmap_owned_handle *view;
    fmap_t *candidate;
    if (!parent || !replay || !*replay)
        return CL_ENULLARG;
    candidate = *replay;
    if (!fmap_has_consumed_ram(parent) || !fmap_has_owned_source(candidate))
        return CL_EARG;
    owner = parent->handle;
    view = candidate->handle;
    if (parent != owner->root || parent->aging_owner != parent ||
        owner->original_state != FMAP_ORIGINAL_PHYSICAL || owner->closing ||
        !consumed_worker_thread() || owner->worker != consumed_worker ||
        !view->consumed_replay || !view->source_slice ||
        !fmap_has_consumed_ram(view->source_slice) ||
        view->source_slice->aging_owner != parent ||
        candidate->aging_owner != candidate || candidate->nested_offset ||
        candidate->offset || candidate->real_len != candidate->len)
        return CL_EARG;
    if (owner->pending_replay)
        return CL_EBUSY;
    owner->pending_replay = candidate;
    *replay = NULL;
    consumed_guard_fail(owner); /* Preserve original required-cleanup failure. */
    return CL_SUCCESS;
#else
    UNUSEDPARAM(parent); UNUSEDPARAM(replay);
    return CL_ERESOURCE;
#endif
}

static void unmap_owned_handle(fmap_t *map)
{
    if (fmap_close_owned_handle(&map) != CL_SUCCESS)
        cli_errmsg("fmap: owned replay close failed (retained worker or cleanup/source error)\n");
}

#ifdef ANONYMOUS_MAP
static int fmap_unpage_range(fmap_t *m, uint64_t first_page, uint64_t last_page)
{
    char *first;
    size_t len;
    uint64_t page_count;
    uint64_t page;
    void *replacement;

    if (!m->pgsz || last_page < first_page || last_page >= m->pages)
        return -1;
    page_count = last_page - first_page + 1;
    if (first_page > SIZE_MAX / m->pgsz || page_count > SIZE_MAX / m->pgsz)
        return -1;
    if (page_count > m->paged) {
        cli_errmsg("fmap_aging: resident page accounting is inconsistent\n");
        return -1;
    }

    first = (char *)m->data + first_page * m->pgsz;
    len   = (size_t)(page_count * m->pgsz);

#ifdef C_LINUX
    if (fmap_has_consumed_ram(m) &&
        ((struct fmap_consumed_ram *)m->handle)->direct_alias) {
        /* Drop only this process's shared-map PTEs. The sealed memfd remains
         * the sole backing; later access faults the same bytes back from it. */
        if (madvise(first, len, MADV_DONTNEED) != 0)
            return -1;
        for (page = 0; page < page_count; page++)
            fmap_bitmap[first_page + page] = FM_MASK_SEEN;
        m->paged -= page_count;
        return 0;
    }
#endif

    fmap_lock;
    replacement = mmap(first, len, PROT_READ | PROT_WRITE, MAP_FIXED | MAP_PRIVATE | ANONYMOUS_MAP, -1, 0);
    if (replacement == MAP_FAILED)
        cli_dbgmsg("fmap_aging: unable to release an anonymous page range\n");
    fmap_unlock;

    if (replacement == MAP_FAILED)
        return -1;

    for (page = 0; page < page_count; page++)
        fmap_bitmap[first_page + page] = FM_MASK_SEEN;
    m->paged -= page_count;
    return 0;
}

/*
 * fmap_gets() copies its result into caller-owned storage before returning.
 * Release the pages that were only needed for that copy instead of waiting
 * for the normal scan-window aging high-water mark. This matters for
 * line-oriented consumers such as the mail parser: a multi-gigabyte message
 * can otherwise keep every page resident even though it retains no fmap
 * pointer after each call.
 */
static void fmap_release_gets_pages(fmap_t *m, uint64_t first_page, uint64_t last_page)
{
    fmap_t *owner = fmap_aging_owner(m);
    uint64_t page;
    uint64_t range_first = 0;
    uint64_t range_last  = 0;
    int have_range       = 0;

    if (!owner->aging || first_page > last_page || last_page >= owner->pages)
        return;

    for (page = first_page;; page++) {
        uint64_t state = owner->bitmap[page];

        if ((state & (FM_MASK_PAGED | FM_MASK_LOCKED)) == FM_MASK_PAGED) {
            if (have_range && page != range_last + 1) {
                if (fmap_unpage_range(owner, range_first, range_last) != 0)
                    return;
                have_range = 0;
            }
            if (!have_range)
                range_first = page;
            range_last = page;
            have_range = 1;
        } else if (have_range) {
            if (fmap_unpage_range(owner, range_first, range_last) != 0)
                return;
            have_range = 0;
        }

        if (page == last_page)
            break;
    }

    if (have_range)
        (void)fmap_unpage_range(owner, range_first, range_last);
}
#endif


/* R89 evidence transport is deliberately independent of cli_ctx and public ABI.
 * Bound regular append-only inherited metadata FD; no open/dup/input reads.
 * Bytes/count are bounded. Regular-file write latency is NOT a proven bound;
 * an external deadline/custody observer is still mandatory. Diagnostic failure
 * is sticky evidence failure and never changes scanner return/cleanup paths. */
#ifdef C_LINUX
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <limits.h>
static uint64_t r89_tokens, r89_records, r89_written, r89_bytes, r89_closed, r89_sessions, r89_entered, r89_returned, r89_unsupported;
static int r89_session_busy;
static __thread struct r89_pcre_session *r89_current_session;
static __thread int r24_active;
static __thread uint64_t r24_start_cursor, r24_cursor;

static int r89_failed;
static uint64_t r89_next(uint64_t *counter, uint64_t cap)
{
    uint64_t n = __atomic_load_n(counter, __ATOMIC_RELAXED);
    while (n < cap) {
        if (__atomic_compare_exchange_n(counter, &n, n + 1, false,
                                         __ATOMIC_RELAXED, __ATOMIC_RELAXED))
            return n + 1;
    }
    return 0;
}
/* R97 optional metadata-only observer. All newly introduced I/O is on the
 * inherited NONBLOCK AF_UNIX SEQPACKET endpoint; never open/dup/close payload
 * or observer FDs, never wait on a regular ACK file. Existing R89 trace writes
 * retain their documented external-supervision requirement. */
#include <sys/socket.h>
#define R97_PACKET 2048
#define R97_BARRIER_NS 250000000ULL
#define R97_SESSION_NS 2000000000ULL
#define R97_MAX_BARRIERS 256
#define R97_GLOBAL_BARRIERS 4096
struct r97_cred { pid_t pid; uid_t uid; gid_t gid; };
struct r97_observer {
    int requested, failed, reason, fd, fl, fdfl;
    uint64_t session, dev, ino, cookie, waited, attempts, acked, before, post;
    uint64_t last_token, last_call;
    uintptr_t last_actual;
    size_t last_length, last_start;
    int last_options;
    mode_t mode;
    struct r97_cred peer;
    char nonce[33];
};
static __thread struct r97_observer r97;
static uint64_t r97_global_barriers;
/* reason: 1=config,2=identity,3=scope,4=budget,5=cancel/deadline,
 * 6=send/poll,7=ACK grammar/stale,8=peer cancel,9=closure/coverage,10=transport.
 * Only diagnostic state changes. Do NOT set token.failed: retain R89 transcript. */
static void r97_fail(int reason)
{
    if(!r97.failed) r97.reason=reason;
    r97.failed=1;
    __atomic_store_n(&r89_failed,1,__ATOMIC_RELAXED);
}
static int r97_requested(void)
{
    const char *p=getenv("CLAMAV_RAM_PCRE_OBSERVER");
    return p && !strcmp(p,"1");
}
static int r97_clock(uint64_t *ns)
{
    struct timespec t;
    if(clock_gettime(CLOCK_MONOTONIC,&t) || t.tv_sec<0 || t.tv_nsec<0 ||
       t.tv_nsec>=1000000000L || (uint64_t)t.tv_sec>(UINT64_MAX-999999999ULL)/1000000000ULL)
        return 0;
    *ns=(uint64_t)t.tv_sec*1000000000ULL+(uint64_t)t.tv_nsec;
    return 1;
}
static int r97_endpoint(int initial)
{
#if defined(SO_COOKIE) && defined(SO_DOMAIN)
    struct stat st; struct r97_cred peer;
    uint64_t cookie=0;
    int type=0,domain=0,fl,fdfl,passcred=0;
    socklen_t length;
    fl=fcntl(r97.fd,F_GETFL); fdfl=fcntl(r97.fd,F_GETFD);
    if(fl<0 || fdfl<0 || (fl&O_ACCMODE)!=O_RDWR || !(fl&O_NONBLOCK) ||
       fstat(r97.fd,&st) || !S_ISSOCK(st.st_mode) || st.st_uid!=geteuid()) return 0;
    length=sizeof(type);
    if(getsockopt(r97.fd,SOL_SOCKET,SO_TYPE,&type,&length) || length!=sizeof(type) || type!=SOCK_SEQPACKET) return 0;
    length=sizeof(domain);
    if(getsockopt(r97.fd,SOL_SOCKET,SO_DOMAIN,&domain,&length) || length!=sizeof(domain) || domain!=AF_UNIX) return 0;
    length=sizeof(peer);
    if(getsockopt(r97.fd,SOL_SOCKET,SO_PEERCRED,&peer,&length) || length!=sizeof(peer) ||
       peer.uid!=geteuid() || peer.gid!=getegid() || peer.pid<=0 || peer.pid==getpid()) return 0;
    length=sizeof(cookie);
    if(getsockopt(r97.fd,SOL_SOCKET,SO_COOKIE,&cookie,&length) || length!=sizeof(cookie) || !cookie) return 0;
    length=sizeof(passcred);
    if(getsockopt(r97.fd,SOL_SOCKET,SO_PASSCRED,&passcred,&length) || length!=sizeof(passcred) || passcred) return 0;
    if(initial) {
        r97.fl=fl; r97.fdfl=fdfl; r97.dev=(uint64_t)st.st_dev; r97.ino=(uint64_t)st.st_ino;
        r97.mode=st.st_mode; r97.cookie=cookie; r97.peer=peer;
        return 1;
    }
    return fl==r97.fl && fdfl==r97.fdfl && st.st_mode==r97.mode &&
        (uint64_t)st.st_dev==r97.dev && (uint64_t)st.st_ino==r97.ino && cookie==r97.cookie &&
        peer.pid==r97.peer.pid && peer.uid==r97.peer.uid && peer.gid==r97.peer.gid;
#else
    (void)initial;
    return 0; /* Unsupported headers are explicit observer refusal. */
#endif
}
/* No ancillary buffer: SCM_RIGHTS capabilities are never requested/returned.
 * Ancillary truncation, extra packets and zero-length/closed peers all refuse. */
static ssize_t r97_receive(char *buffer,size_t bytes,int *flags)
{
    struct msghdr message; struct iovec vector; ssize_t got;
    memset(&message,0,sizeof(message)); vector.iov_base=buffer; vector.iov_len=bytes;
    message.msg_iov=&vector; message.msg_iovlen=1;
    got=recvmsg(r97.fd,&message,MSG_DONTWAIT|MSG_CMSG_CLOEXEC);
    *flags=message.msg_flags;
    return got;
}
static int r97_empty(void)
{
    char byte; int flags=0; ssize_t n=r97_receive(&byte,1,&flags);
    return n<0 && (errno==EAGAIN || errno==EWOULDBLOCK);
}
static int r97_context(const struct cli_ctx_tag *ctx,uint64_t now,uint64_t end)
{
    return ctx && !ctx->abort_scan && !ctx->scan_timed_out &&
        ctx->monotonic_time_limit_set && ctx->monotonic_time_limit_ns>now && now<end;
}
static void r97_session_begin(struct r89_pcre_session *s)
{
    const char *fdtext,*nonce;
    unsigned long fd=0; size_t i,n;
    memset(&r97,0,sizeof(r97)); r97.fd=-1;
    if(!r97_requested()) return;
    r97.requested=1; r97.session=s->summary.session;
    if(!s->owns_scope || s!=r89_current_session || !s->summary.enabled || s->summary.failed ||
       getenv("CLAMAV_LARGEFILE_RESOURCE_PHASE_ACK_FILE")) { r97_fail(1); return; }
    fdtext=getenv("CLAMAV_RAM_PCRE_OBSERVER_FD"); nonce=getenv("CLAMAV_RAM_PCRE_OBSERVER_NONCE");
    if(!fdtext || !*fdtext || !nonce || strnlen(nonce,33)!=32) {r97_fail(1);return;}
    n=strnlen(fdtext,11);
    if(!n || n>10 || (n>1 && fdtext[0]=='0')) {r97_fail(1);return;}
    for(i=0;i<n;i++) {
        unsigned digit=(unsigned char)fdtext[i]-(unsigned)'0';
        if(digit>9 || fd>((unsigned long)INT_MAX-digit)/10UL) {r97_fail(1);return;}
        fd=fd*10UL+digit;
    }
    for(i=0;i<32;i++) if(!((nonce[i]>='0' && nonce[i]<='9') || (nonce[i]>='a' && nonce[i]<='f'))) {r97_fail(1);return;}
    memcpy(r97.nonce,nonce,32);r97.nonce[32]=0;r97.fd=(int)fd;
    if(r97.fd==s->summary.fd || !r97_endpoint(1) || !r97_empty() || !r97_endpoint(0)) r97_fail(2);
}
/* A barrier transcript is REQ -> byte-exact ACK -> source GOT. CAN is a
 * byte-exact cancellation packet. No ACK has payload or final-use authority. */
static void r97_barrier(struct r89_pcre_trace *t,const struct cli_ctx_tag *ctx,
    int post,uintptr_t actual,size_t length,size_t start,int options,int actual_known)
{
    int saved=errno, n,flags,ready,sent=0,ok=0;
    uint64_t begin=0,now=0,end=0,allowance=0,global=0,elapsed=0;
    char request[R97_PACKET],reply[R97_PACKET],expected[R97_PACKET],result[R97_PACKET],hex[65];
    size_t i; ssize_t io; struct pollfd pfd;
    if(!t || !t->enabled || !r97.requested) goto out;
    if(r97.failed) goto out;
    r97.attempts++;
    if(post) r97.post++; else r97.before++;
    global=r89_next(&r97_global_barriers,R97_GLOBAL_BARRIERS);
    if(r97.attempts>R97_MAX_BARRIERS || !global || r97.waited>=R97_SESSION_NS) {r97_fail(4);goto out;}
    if(!r89_current_session || !r89_current_session->owns_scope ||
       r89_current_session->summary.session!=r97.session || t->session!=r97.session ||
       t->failed || !t->source_valid || !t->object_context_valid ||
       __atomic_load_n(&r89_failed,__ATOMIC_RELAXED) || !r97_clock(&begin)) {r97_fail(3);goto out;}
    if(!ctx || !ctx->monotonic_time_limit_set || ctx->abort_scan || ctx->scan_timed_out ||
       ctx->monotonic_time_limit_ns<=begin || ctx->monotonic_time_limit_ns-begin<=1000000ULL) {r97_fail(5);goto out;}
    allowance=R97_SESSION_NS-r97.waited;
    if(allowance>R97_BARRIER_NS) allowance=R97_BARRIER_NS;
    if(allowance>ctx->monotonic_time_limit_ns-begin-1000000ULL)
        allowance=ctx->monotonic_time_limit_ns-begin-1000000ULL;
    if(allowance<1000000ULL || allowance>UINT64_MAX-begin) {r97_fail(4);goto out;}
    end=begin+allowance;
    if(!r97_endpoint(0) || !r97_empty() || !r97_endpoint(0)) {r97_fail(2);goto finish;}
    for(i=0;i<32;i++) {
        static const char digits[]="0123456789abcdef";
        hex[2*i]=digits[t->history.output.sha256[i]>>4];hex[2*i+1]=digits[t->history.output.sha256[i]&15];
    }
    hex[64]=0;
    n=snprintf(request,sizeof(request),
        "R97v1 REQ nonce=%s session=%llu token=%llu call=%llu ordinal=%llu barrier=%llu global=%llu phase=%s pid=%ld tid=%ld object=%llu depth=%u map=%llu owner=%llu base=%llu bytes=%zu actual_known=%u actual=%llu length=%zu start=%zu options=%u generation=%llu role=%u device=%llu inode=%llu admitted_epoch=%llu sha256=%s source_generation=%llu cleanup_generation=%llu request_ns=%llu deadline_ns=%llu cookie=%llu\n",
        r97.nonce,(unsigned long long)t->session,(unsigned long long)t->token,(unsigned long long)t->call,
        (unsigned long long)t->events,(unsigned long long)r97.attempts,(unsigned long long)global,
        post?"post-release":"before-match",(long)getpid(),(long)syscall(SYS_gettid),
        (unsigned long long)t->object,t->depth,(unsigned long long)t->map,(unsigned long long)t->owner,
        (unsigned long long)t->base,t->bytes,(unsigned)actual_known,(unsigned long long)actual,length,start,(unsigned)options,
        (unsigned long long)t->history.output.generation,(unsigned)t->history.output.role,
        (unsigned long long)t->history.output.device,(unsigned long long)t->history.output.inode,
        (unsigned long long)t->history.output.admitted_epoch,hex,
        (unsigned long long)t->history.derivation.source.generation,(unsigned long long)t->history.derivation.cleanup_parent.generation,
        (unsigned long long)begin,(unsigned long long)end,(unsigned long long)r97.cookie);
    if(n<=0 || (size_t)n>=sizeof(request)-96) {r97_fail(10);goto finish;}
    memcpy(expected,request,(size_t)n);memcpy(expected+6,"ACK",3);
    for(;;) {
        int milliseconds;
        if(!r97_clock(&now) || !r97_context(ctx,now,end)) {r97_fail(5);break;}
        if(!r97_endpoint(0)) {r97_fail(2);break;}
        if(!sent) {
            io=send(r97.fd,request,(size_t)n,MSG_DONTWAIT|MSG_NOSIGNAL);
            if(io==n) sent=1;
            else if(io>=0 || (errno!=EAGAIN && errno!=EWOULDBLOCK)) {r97_fail(6);break;}
        }
        if(sent) {
            flags=0;io=r97_receive(reply,sizeof(reply),&flags);
            if(io>=0) {
                if(!r97_endpoint(0) || flags&(MSG_TRUNC|MSG_CTRUNC) || io!=n) {r97_fail(7);break;}
                if(!memcmp(reply,expected,(size_t)n)) {
                    if(!r97_empty() || !r97_endpoint(0) || !r97_clock(&now) || !r97_context(ctx,now,end)) {r97_fail(7);break;}
                    r97.acked++;ok=1;break;
                }
                memcpy(expected+6,"CAN",3);
                r97_fail(!memcmp(reply,expected,(size_t)n)?8:7);break;
            }
            if(errno!=EAGAIN && errno!=EWOULDBLOCK) {r97_fail(6);break;}
        }
        if(!r97_clock(&now) || !r97_context(ctx,now,end) || end-now<1000000ULL) {r97_fail(5);break;}
        milliseconds=(int)((end-now)/1000000ULL);
        if(milliseconds>10) milliseconds=10;
        memset(&pfd,0,sizeof(pfd));pfd.fd=r97.fd;pfd.events=sent?POLLIN:POLLOUT;
        ready=poll(&pfd,1,milliseconds);
        /* EINTR is cancellation, never an unbounded retry. */
        if(ready<0 || (ready>0 && (pfd.revents&(POLLERR|POLLHUP|POLLNVAL)))) {r97_fail(6);break;}
    }
    if(sent && r97_clock(&now)) {
        int size=snprintf(result,sizeof(result),"%.*s ack_ns=%llu accepted=%u reason=%d\n",
            n-1,request,(unsigned long long)now,(unsigned)ok,r97.reason);
        if(size<=0 || (size_t)size>=sizeof(result)) r97_fail(10);
        else {
            memcpy(result+6,ok?"GOT":"BAD",3);
            if(!r97_endpoint(0) || send(r97.fd,result,(size_t)size,MSG_DONTWAIT|MSG_NOSIGNAL)!=size ||
               !r97_endpoint(0)) r97_fail(10);
        }
    }
finish:
    if(begin) {
        if(!r97_clock(&now) || now<begin) r97_fail(5);
        else {
            elapsed=now-begin;
            if(elapsed>allowance) r97_fail(4); /* Late scheduling is not a timely barrier. */
            if(elapsed>R97_SESSION_NS-r97.waited) {r97.waited=R97_SESSION_NS;r97_fail(4);}
            else r97.waited+=elapsed;
        }
    }
out:
    errno=saved;
}
void r97_pcre_observer_before(struct r89_pcre_trace *t,const struct cli_ctx_tag *ctx,
    const unsigned char *actual,size_t length,size_t start,int options)
{
    int saved=errno;uintptr_t p=(uintptr_t)actual;
    if(!t || !t->enabled || !r97.requested) return;
    if(!t->base || p<t->base || p-t->base>t->bytes || length>t->bytes-(p-t->base) ||
       start>length || !t->call) {r97_fail(3);errno=saved;return;}
    r97.last_token=t->token;r97.last_call=t->call;r97.last_actual=p;
    r97.last_length=length;r97.last_start=start;r97.last_options=options;
    r97_barrier(t,ctx,0,p,length,start,options,1);errno=saved;
}
void r97_pcre_observer_post(struct r89_pcre_trace *t,const struct cli_ctx_tag *ctx,
    const fmap_t *map,uint64_t reservation_before)
{
    int saved=errno,known;
    if(!t || !t->enabled || !r97.requested) return;
    if(!map || (uintptr_t)map!=t->map || !ctx || !t->closed || map->pcre_pager || map->paged ||
       !ctx->largefile_pcre_subject_released || reservation_before<map->len ||
       ctx->contiguous_bytes!=reservation_before-map->len) {r97_fail(3);errno=saved;return;}
    known=t->call!=0;
    if(known && (r97.last_token!=t->token || r97.last_call!=t->call)) {r97_fail(3);errno=saved;return;}
    r97_barrier(t,ctx,1,known?r97.last_actual:0,known?r97.last_length:0,
        known?r97.last_start:0,known?r97.last_options:0,known);
    errno=saved;
}
static void r97_session_end(struct r89_pcre_session *s)
{
    if(!r97.requested || !s->owns_scope || s!=r89_current_session) return;
    if(s->summary.session!=r97.session || r97.before!=__atomic_load_n(&r89_entered,__ATOMIC_RELAXED)-s->entered_before ||
       r97.post!=__atomic_load_n(&r89_closed,__ATOMIC_RELAXED)-s->closed_before ||
       r97.attempts!=r97.acked || r97.failed || !r97_endpoint(0) || !r97_empty() || !r97_endpoint(0)) r97_fail(9);
}

static void r89_failure(struct r89_pcre_trace *t)
{
    if (t) t->failed = 1;
    __atomic_store_n(&r89_failed, 1, __ATOMIC_RELAXED);
}
void r89_pcre_note(struct r89_pcre_trace *t, const char *event, int result, const char *fmt, ...)
{
    int saved = errno, n, m;
    ssize_t wrote;
    struct stat st;
    struct timespec now;
    char body[1200], line[2048];
    va_list ap;
    if (!t || !t->enabled) return;
    if (t->failed || ++t->events > 256 || !r89_next(&r89_records, 8192)) {
        r89_failure(t); errno = saved; return;
    }
    if (fstat(t->fd, &st) || !S_ISREG(st.st_mode) || st.st_uid!=geteuid() || st.st_nlink!=1 || (st.st_mode&07777)!=0600 ||
        (uint64_t)st.st_dev != t->fd_dev || (uint64_t)st.st_ino != t->fd_ino ||
        clock_gettime(CLOCK_MONOTONIC, &now) || now.tv_sec < 0) {
        r89_failure(t); errno = saved; return;
    }
    va_start(ap, fmt); m = vsnprintf(body, sizeof(body), fmt, ap); va_end(ap);
    if (m < 0 || (size_t)m >= sizeof(body)) {
        r89_failure(t); errno = saved; return;
    }
    n = snprintf(line, sizeof(line),
        "R89v2 event=%s token=%llu ordinal=%llu pid=%ld tid=%ld ns=%llu object=%llu depth=%u map=%llu owner=%llu base=%llu bytes=%zu budget=%llu source_valid=%d object_context_valid=%d session=%llu result=%d global_failed=%d %s\n",
        event, (unsigned long long)t->token, (unsigned long long)t->events,
        (long)getpid(), (long)syscall(SYS_gettid),
        (unsigned long long)now.tv_sec * 1000000000ULL + (unsigned long long)now.tv_nsec,
        (unsigned long long)t->object, t->depth, (unsigned long long)t->map,
        (unsigned long long)t->owner, (unsigned long long)t->base, t->bytes,
        (unsigned long long)t->budget, t->source_valid, t->object_context_valid, (unsigned long long)t->session, result,
        __atomic_load_n(&r89_failed, __ATOMIC_RELAXED), body);
    if (m < 0 || (size_t)m >= sizeof(body) || n <= 0 || (size_t)n >= sizeof(line)) {
        r89_failure(t); errno = saved; return;
    }
    wrote = write(t->fd, line, (size_t)n); /* exactly one bounded append, no retry */
    if (wrote != n) r89_failure(t);
    else {
        __atomic_add_fetch(&r89_written,1,__ATOMIC_RELAXED);
        __atomic_add_fetch(&r89_bytes,(uint64_t)n,__ATOMIC_RELAXED);
        if (t->token && !strcmp(event,"match-enter")) __atomic_add_fetch(&r89_entered,1,__ATOMIC_RELAXED);
        if (t->token && !strcmp(event,"match-return")) __atomic_add_fetch(&r89_returned,1,__ATOMIC_RELAXED);
        if (t->token && !strcmp(event,"release-complete")) {
            if (t->closed) r89_failure(t);
            else { t->closed=1; __atomic_add_fetch(&r89_closed,1,__ATOMIC_RELAXED); }
        }
    }
    errno = saved;
}
static void r89_origin(struct r89_pcre_trace *t, const char *which,
                        const struct fmap_history_origin *o)
{
    char hex[65]; size_t i;
    for (i=0;i<32;i++) snprintf(hex+2*i,3,"%02x",o->sha256[i]);
    r89_pcre_note(t, which, 0,
        "generation=%llu role=%u device=%llu inode=%llu logical=%llu admitted_epoch=%llu root=%llu history_map=%llu view_offset=%llu view_bytes=%llu sha256=%s",
        (unsigned long long)o->generation, (unsigned)o->role,
        (unsigned long long)o->device, (unsigned long long)o->inode,
        (unsigned long long)o->bytes, (unsigned long long)o->admitted_epoch,
        (unsigned long long)o->root_id, (unsigned long long)o->map_id,
        (unsigned long long)o->view_offset, (unsigned long long)o->view_bytes, hex);
}
/* R24v1 extension of session CONTROL records. No synthetic token/call or
 * summary source-valid/object-valid bits. Context validity has its own fields
 * sampled at actual root/stack-push sites. Existing bounds/writer unchanged. */
static void r24_hex_bytes(const unsigned char *bytes, size_t count, char *out)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;
    for (i=0; i<count; ++i) { out[2*i]=digits[bytes[i]>>4]; out[2*i+1]=digits[bytes[i]&15]; }
    out[2*count]=0;
}
static void r24_origin(const char *event, const struct fmap_history_origin *o)
{
    r89_origin(&r89_current_session->summary,event,o);
}
static void r24_range(const char *event, const struct roi_verified_range_digest *range)
{
    char rootsha[65],md5[33],sha1[41],sha256[65];
    r24_hex_bytes(range->root_admission_sha256,32,rootsha);
    r24_hex_bytes(range->md5,16,md5);r24_hex_bytes(range->sha1,20,sha1);
    r24_hex_bytes(range->sha256,32,sha256);
    r89_pcre_note(&r89_current_session->summary,event,0,
        "format=%u root_bytes=%llu range_offset=%llu range_bytes=%llu device=%llu inode=%llu epoch=%llu crc32=%u root_sha256=%s md5=%s sha1=%s sha256=%s",
        (unsigned)range->format,(unsigned long long)range->root_bytes,
        (unsigned long long)range->offset,(unsigned long long)range->bytes,
        (unsigned long long)range->root_device,(unsigned long long)range->root_inode,
        (unsigned long long)range->root_epoch,(unsigned)range->crc32,rootsha,md5,sha1,sha256);
}
static void r24_history_flush(void)
{
    int saved=errno;
    struct fmap_history_evidence e;
    const struct fmap_history_transform *t;
    const struct roi_transform_stats *f;
    struct r89_pcre_trace *w;
    char md5[33],sha1[41],sha256[65];
    if (!r24_active) { errno=saved; return; }
    if (!r89_current_session || !r89_current_session->owns_scope) {
        __atomic_store_n(&r89_failed,1,__ATOMIC_RELAXED); errno=saved; return;
    }
    w=&r89_current_session->summary;
    while (!w->failed && fmap_consumed_history_evidence_next(r24_cursor,&e)) {
        r89_pcre_note(w,"history-event",e.result,
            "history_sequence=%llu history_ns=%llu kind=%u bound=%u arena=%llu",
            (unsigned long long)e.sequence,(unsigned long long)e.monotonic_ns,
            (unsigned)e.kind,(unsigned)e.record.bound,(unsigned long long)e.record.diagnostic_arena_bytes);
        r24_origin("history-output",&e.record.output);
        if (e.record.output.role==FMAP_HISTORY_ZIP_MEMBER || e.record.output.role==FMAP_HISTORY_NORMALIZED) {
            r24_origin("history-source",&e.record.derivation.source);
            r24_origin("history-parent",&e.record.derivation.cleanup_parent);
        }
        if (e.kind>=FMAP_HISTORY_TRANSFORM_PREPARED && e.kind<=FMAP_HISTORY_TRANSFORM_ADMITTED) {
            t=&e.transform; f=&t->facts;
            r89_pcre_note(w,"history-slots",0,
                "format=%llu parent_slot=%llu token_slot=%llu input_slot=%llu pin_slot=%llu new_owner_slot=%llu token_id=%llu",
                (unsigned long long)t->format,(unsigned long long)t->parent_slot_id,
                (unsigned long long)t->token_slot_id,(unsigned long long)t->input_slot_id,
                (unsigned long long)t->pin_slot_id,(unsigned long long)t->new_owner_slot_id,
                (unsigned long long)t->token_id);
            r24_origin("history-original",&t->original);
            r24_range("history-range",&t->range);
            r89_pcre_note(w,"history-facts",0,
                "phase=%u fd_state=%u original_bytes=%llu member_bytes=%llu source_offset=%llu copied_bytes=%llu original_verified_pages=%llu resident_pages=%llu device=%llu inode=%llu metadata_bytes=%llu input_consumed=%u pin_consumed=%u post_hash_verified=%u close_attempted=%u close_completed=%u close_uncertain=%u",
                (unsigned)f->phase,(unsigned)f->descriptor_state,(unsigned long long)f->original_bytes,
                (unsigned long long)f->member_bytes,(unsigned long long)f->source_offset,
                (unsigned long long)f->copied_bytes,(unsigned long long)f->original_verified_pages,
                (unsigned long long)f->resident_pages,(unsigned long long)f->root_device,
                (unsigned long long)f->root_inode,(unsigned long long)f->metadata_bytes,
                (unsigned)f->input_consumed,(unsigned)f->pin_consumed,(unsigned)f->post_hash_verified,
                (unsigned)f->close_attempted,(unsigned)f->close_completed,(unsigned)f->close_uncertain);
            r24_hex_bytes(f->original_md5,16,md5);r24_hex_bytes(f->original_sha1,20,sha1);
            r24_hex_bytes(f->original_sha256,32,sha256);
            r89_pcre_note(w,"history-hashes",0,"md5=%s sha1=%s sha256=%s",md5,sha1,sha256);
            if (e.kind!=FMAP_HISTORY_TRANSFORM_PREPARED) r24_range("history-fact-range",&f->member);
            if (e.kind==FMAP_HISTORY_TRANSFORM_ADMITTED) r24_origin("history-member",&t->member);
        }
        r89_pcre_note(w,"history-event-end",0,"history_sequence=%llu kind=%u",
            (unsigned long long)e.sequence,(unsigned)e.kind);
        if (!w->failed) r24_cursor=e.sequence;
    }
    if (fmap_consumed_history_failed()) r89_failure(w);
    errno=saved;
}
static void r24_history_begin(void)
{
    /* Diagnostic streaming is independent of parser/Stored selection.
     * Absent/0 is off; malformed explicit opt-in is a sticky trace failure.
     * Existing attribution scope, history admission and writer checks below
     * remain mandatory. This option grants no scan/retirement authority. */
    const char *mode=getenv("CLAMAV_RAM_HISTORY_STREAM");
    const char *history=getenv("CLAMAV_RAM_HISTORY_BIND");
    int saved=errno;
    r24_active=0;r24_start_cursor=r24_cursor=0;
    if (!mode || !strcmp(mode,"0")) goto done;
    if (!r89_current_session || !r89_current_session->owns_scope) {
        __atomic_store_n(&r89_failed,1,__ATOMIC_RELAXED);goto done;
    }
    if (strcmp(mode,"1")) {
        r89_failure(&r89_current_session->summary);goto done;
    }
    r24_active=1;
    if (!history || strcmp(history,"1") ||
        getenv("CLAMAV_LARGEFILE_RESOURCE_PHASE_ACK_FILE") || !consumed_history_enter()) {
        r89_failure(&r89_current_session->summary);goto done;
    }
    r24_start_cursor=r24_cursor=consumed_history_evidence_sequence;
    if (!consumed_history_leave()) { r89_failure(&r89_current_session->summary);goto done; }
    r89_pcre_note(&r89_current_session->summary,"history-begin",0,
        "history_schema=1 history_start=%llu",(unsigned long long)r24_start_cursor);
done:
    errno=saved;
}
static void r24_history_end(void)
{
    int saved=errno;
    if (r24_active) {
        r24_history_flush();
        r89_pcre_note(&r89_current_session->summary,"history-end",0,
            "history_start=%llu history_last=%llu history_records=%llu history_failed=%u",
            (unsigned long long)r24_start_cursor,(unsigned long long)r24_cursor,
            (unsigned long long)(r24_cursor-r24_start_cursor),(unsigned)fmap_consumed_history_failed());
    }
    r24_active=0;errno=saved;
}
void r24_source_history_context(const struct cli_ctx_tag *ctx)
{
    int saved=errno;
    struct fmap_history_record record;
    if (!r24_active) { errno=saved;return; }
    if (!r89_current_session || !r89_current_session->owns_scope) {
        __atomic_store_n(&r89_failed,1,__ATOMIC_RELAXED);errno=saved;return;
    }
    r24_history_flush();
    if (!ctx || !ctx->report || !ctx->fmap || !ctx->recursion_stack || !ctx->recursion_stack_size ||
        ctx->recursion_level>=ctx->recursion_stack_size ||
        ctx->recursion_stack[ctx->recursion_level].fmap!=ctx->fmap ||
        !fmap_consumed_history_requested(ctx->fmap) ||
        !fmap_consumed_history_snapshot(ctx->fmap,&record) || !record.bound ||
        record.output.map_id!=(uintptr_t)ctx->fmap || record.output.root_id!=(uintptr_t)ctx->fmap) {
        r89_failure(&r89_current_session->summary);errno=saved;return;
    }
    r89_pcre_note(&r89_current_session->summary,"history-context",0,
        "context_valid=1 context_object=%llu context_depth=%u context_map=%llu context_generation=%llu context_role=%u context_parent_slot=%llu",
        (unsigned long long)ctx->recursion_stack[ctx->recursion_level].object_id,ctx->recursion_level,
        (unsigned long long)(uintptr_t)ctx->fmap,(unsigned long long)record.output.generation,
        (unsigned)record.output.role,(unsigned long long)(uintptr_t)&ctx->report->deferred_root_binding);
    errno=saved;
}
void r89_pcre_begin(struct r89_pcre_trace *t, fmap_t *map, uint64_t object,
                     unsigned depth, uint64_t budget, int object_context_valid)
{
    int saved = errno, flags;
    const char *option = getenv("CLAMAV_RAM_PCRE_ATTRIBUTION");
    const char *value; char *end; long fd; struct stat st;
    memset(t, 0, sizeof(*t)); t->fd = -1;
    if (!option || strcmp(option,"1")) { errno = saved; return; }
    t->enabled=1; t->object_context_valid=object_context_valid; t->object=object; t->depth=depth; t->budget=budget;
    t->map=(uintptr_t)map; t->owner=(uintptr_t)fmap_aging_owner(map); t->bytes=map->len;
    t->token=r89_next(&r89_tokens,512);
    value=getenv("CLAMAV_RAM_PCRE_ATTRIBUTION_FD");
    errno=0; fd=value && *value ? strtol(value,&end,10) : -1;
    if (!t->token || !value || !*value || fd<0 || fd>INT_MAX || errno || *end) {
        r89_failure(t); errno=saved; return;
    }
    t->fd=(int)fd; flags=fcntl(t->fd,F_GETFL);
    if (flags<0 || !(flags&O_APPEND) || (flags&O_ACCMODE)!=O_WRONLY ||
        fstat(t->fd,&st) || !S_ISREG(st.st_mode) || st.st_uid!=geteuid() ||
        st.st_nlink!=1 || (st.st_mode&07777)!=0600) {
        r89_failure(t); errno=saved; return;
    }
    t->fd_dev=(uint64_t)st.st_dev; t->fd_ino=(uint64_t)st.st_ino;
    if (r89_current_session && r89_current_session->owns_scope) {
        t->session=r89_current_session->summary.session;
        if (t->fd!=r89_current_session->summary.fd ||
            t->fd_dev!=r89_current_session->summary.fd_dev || t->fd_ino!=r89_current_session->summary.fd_ino)
            r89_failure(t);
    } else r89_failure(t); /* No lifetime capture claim outside actual root entry. */
    /* No inference from object number, extent, path, parent stack or pointers.
     * Unknown/ordinary sources are an explicit unqualified diagnostic scope. */
    if (t->object_context_valid && fmap_consumed_history_requested(map) && fmap_consumed_history_evidence_enabled() &&
        !fmap_consumed_history_failed() && fmap_consumed_history_snapshot(map,&t->history) &&
        t->history.bound && t->history.output.map_id==(uintptr_t)map &&
        t->history.output.root_id==(uintptr_t)map && t->history.output.view_offset==0 &&
        t->history.output.bytes==map->len && t->history.output.view_bytes==map->len &&
        (t->history.output.role==FMAP_HISTORY_ORIGINAL_ROOT ||
         t->history.output.role==FMAP_HISTORY_ZIP_MEMBER ||
         t->history.output.role==FMAP_HISTORY_NORMALIZED) &&
        (t->history.output.role!=FMAP_HISTORY_ZIP_MEMBER ||
         consumed_history_same_origin(&t->history.derivation.source,
                                       &t->history.derivation.cleanup_parent))) t->source_valid=1;
    if (!t->source_valid) __atomic_add_fetch(&r89_unsupported,1,__ATOMIC_RELAXED);
    r89_pcre_note(t,"request",0,"history_bound=%d reason=%s",t->history.bound,
                  !t->object_context_valid ? "object-context-unsupported" :
                  t->source_valid ? "bound-canonical-history" : "source-history-unavailable-or-unsupported");
    if (t->history.output.generation) {
        r89_origin(t,"origin",&t->history.output);
        if (t->history.bound && (t->history.output.role==FMAP_HISTORY_ZIP_MEMBER ||
                                 t->history.output.role==FMAP_HISTORY_NORMALIZED)) {
            r89_origin(t,"derivation-source",&t->history.derivation.source);
            r89_origin(t,"derivation-cleanup-parent",&t->history.derivation.cleanup_parent);
        }
    }
    if (getenv("CLAMAV_LARGEFILE_RESOURCE_PHASE_ACK_FILE")) {
        if (t->source_valid)
            __atomic_add_fetch(&r89_unsupported,1,__ATOMIC_RELAXED);
        t->source_valid=0;
        __atomic_store_n(&r89_failed,1,__ATOMIC_RELAXED);
        r89_pcre_note(t,"refused-legacy-ack",-1,"legacy_ack_configured=1");
    }
    errno=saved;
}
static int r89_hex(const char *text, char out[513])
{
    size_t i,n;
    if (!text) { out[0]=0; return 1; }
    n=strnlen(text,257); if(n>256) return 0;
    for(i=0;i<n;i++) snprintf(out+2*i,3,"%02x",(unsigned char)text[i]);
    out[2*n]=0; return 1;
}
void r89_pcre_match_enter(struct r89_pcre_trace *t,unsigned index,const uint32_t *lsig,
                           uint32_t flags,uint32_t compiled_options,const char *name,const char *expr,
                           const unsigned char *actual,size_t bytes,size_t start,int options)
{
    int saved=errno;
    uintptr_t p=(uintptr_t)actual;
    char nh[513],eh[513];
    if(!t || !t->enabled || t->failed) return;
    if (++t->call>128 || p<t->base || p-t->base>t->bytes || bytes>t->bytes-(p-t->base) ||
        start>bytes || !expr || !r89_hex(name,nh) || !r89_hex(expr,eh)) {
        r89_failure(t); errno=saved; return;
    }
    r89_pcre_note(t,"signature",0,"call=%llu index=%u lsig_valid=%u lsig=%u subsig=%u flags=%u compiled_options=%u name_available=%u name_hex=%s expression_hex=%s",
        (unsigned long long)t->call,index,lsig[0],lsig[1],lsig[2],flags,compiled_options,name!=NULL,nh,eh);
    r89_pcre_note(t,"match-enter",0,"call=%llu actual=%llu length=%zu start=%zu options=%u",
        (unsigned long long)t->call,(unsigned long long)p,bytes,start,(unsigned)options);
    errno=saved;
}
void r89_pcre_match_exit(struct r89_pcre_trace *t,int rc)
{
    if(t && t->enabled) r89_pcre_note(t,"match-return",rc,"call=%llu",(unsigned long long)t->call);
}
#else
void r97_pcre_observer_before(struct r89_pcre_trace *t,const struct cli_ctx_tag *c,const unsigned char *p,size_t n,size_t o,int f)
{ (void)t;(void)c;(void)p;(void)n;(void)o;(void)f; }
void r97_pcre_observer_post(struct r89_pcre_trace *t,const struct cli_ctx_tag *c,const fmap_t *m,uint64_t b)
{ (void)t;(void)c;(void)m;(void)b; }
void r89_pcre_note(struct r89_pcre_trace *t,const char *e,int r,const char *f,...)
{ (void)t;(void)e;(void)r;(void)f; }
void r89_pcre_begin(struct r89_pcre_trace *t,fmap_t *m,uint64_t o,unsigned d,uint64_t b,int v)
{ memset(t,0,sizeof(*t));(void)m;(void)o;(void)d;(void)b;(void)v; }
void r89_pcre_match_enter(struct r89_pcre_trace *t,unsigned i,const uint32_t *l,uint32_t f,uint32_t c,const char *n,const char *e,const unsigned char *p,size_t b,size_t s,int o)
{ (void)t;(void)i;(void)l;(void)f;(void)c;(void)n;(void)e;(void)p;(void)b;(void)s;(void)o; }
void r89_pcre_match_exit(struct r89_pcre_trace *t,int r) { (void)t;(void)r; }
#endif


#ifdef C_LINUX
/* Private per-root session. No public ABI, no scanner result/ownership changes.
 * Reject concurrent/reentrant scopes rather than claiming their mixed capture.
 * TLS points only at this thread's live stack; no cross-thread stack pointer. */
void r89_pcre_session_begin(struct r89_pcre_session *s)
{
    int saved=errno,flags,expected=0;
    long fd; char *end; struct stat st;
    const char *mode=getenv("CLAMAV_RAM_PCRE_ATTRIBUTION"),*value;
    memset(s,0,sizeof(*s)); s->summary.fd=-1;
    if (!mode || strcmp(mode,"1")) {
        if(r97_requested()) __atomic_store_n(&r89_failed,1,__ATOMIC_RELAXED);
        errno=saved; return;
    }
    s->summary.enabled=1;
    s->summary.session=r89_next(&r89_sessions,512);
    value=getenv("CLAMAV_RAM_PCRE_ATTRIBUTION_FD"); errno=0;
    fd=value && *value ? strtol(value,&end,10) : -1;
    if (!s->summary.session || !value || !*value || fd<0 || fd>INT_MAX || errno || *end) {
        r89_failure(&s->summary); errno=saved; return;
    }
    s->summary.fd=(int)fd; flags=fcntl((int)fd,F_GETFL);
    if(flags<0 || !(flags&O_APPEND) || (flags&O_ACCMODE)!=O_WRONLY || fstat((int)fd,&st) ||
       !S_ISREG(st.st_mode) || st.st_uid!=geteuid() || st.st_nlink!=1 || (st.st_mode&07777)!=0600 || st.st_size<0) {
        r89_failure(&s->summary); errno=saved; return;
    }
    s->summary.fd_dev=(uint64_t)st.st_dev; s->summary.fd_ino=(uint64_t)st.st_ino;
    s->file_size_before=(uint64_t)st.st_size;
    s->tokens_before=__atomic_load_n(&r89_tokens,__ATOMIC_RELAXED);
    s->records_before=__atomic_load_n(&r89_records,__ATOMIC_RELAXED);
    s->written_before=__atomic_load_n(&r89_written,__ATOMIC_RELAXED);
    s->bytes_before=__atomic_load_n(&r89_bytes,__ATOMIC_RELAXED);
    s->closed_before=__atomic_load_n(&r89_closed,__ATOMIC_RELAXED);
    s->entered_before=__atomic_load_n(&r89_entered,__ATOMIC_RELAXED);
    s->returned_before=__atomic_load_n(&r89_returned,__ATOMIC_RELAXED);
    s->unsupported_before=__atomic_load_n(&r89_unsupported,__ATOMIC_RELAXED);
    if(r89_current_session || !__atomic_compare_exchange_n(&r89_session_busy,&expected,1,false,
                                                           __ATOMIC_ACQ_REL,__ATOMIC_RELAXED)) {
        __atomic_store_n(&r89_failed,1,__ATOMIC_RELAXED);
        r89_pcre_note(&s->summary,"session-refused",-1,"reason=concurrent-or-reentrant-root");
        errno=saved; return;
    }
    s->owns_scope=1; r89_current_session=s;
    r97_session_begin(s);
    r89_pcre_note(&s->summary,"session-begin",0,"file_start=%llu counters_cumulative=1",
                  (unsigned long long)s->file_size_before);
    r24_history_begin();
    errno=saved;
}
void r89_pcre_session_end(struct r89_pcre_session *s,cl_error_t status,int scan_called,
    int cleanup_checked,int cleanup_attempted,cl_error_t cleanup_status,int input_known,
    struct roi_input **input,int pending_known,fmap_t **pending,int report_present)
{
    int saved=errno, pending_live=0, input_live=0, counts_complete, stream_complete;
    uint64_t tokens,records,written,bytes,closed,entered,returned,unsupported; struct stat st;
    if(!s->summary.enabled) return; /* No added default-off pointer dereferences. */
    if (s->owns_scope) r24_history_end();
    r97_session_end(s);
    if(input_known) input_live=input && *input!=NULL;
    if(pending_known) pending_live=pending && *pending!=NULL;
    tokens=__atomic_load_n(&r89_tokens,__ATOMIC_RELAXED)-s->tokens_before;
    records=__atomic_load_n(&r89_records,__ATOMIC_RELAXED)-s->records_before;
    written=__atomic_load_n(&r89_written,__ATOMIC_RELAXED)-s->written_before;
    bytes=__atomic_load_n(&r89_bytes,__ATOMIC_RELAXED)-s->bytes_before;
    closed=__atomic_load_n(&r89_closed,__ATOMIC_RELAXED)-s->closed_before;
    entered=__atomic_load_n(&r89_entered,__ATOMIC_RELAXED)-s->entered_before;
    returned=__atomic_load_n(&r89_returned,__ATOMIC_RELAXED)-s->returned_before;
    unsupported=__atomic_load_n(&r89_unsupported,__ATOMIC_RELAXED)-s->unsupported_before;
    counts_complete=tokens==closed && records==written && entered==returned;
    stream_complete=s->owns_scope && !s->summary.failed &&
        !fstat(s->summary.fd,&st) && S_ISREG(st.st_mode) && st.st_size>=0 &&
        (uint64_t)st.st_dev==s->summary.fd_dev && (uint64_t)st.st_ino==s->summary.fd_ino &&
        bytes<=UINT64_MAX-s->file_size_before && (uint64_t)st.st_size==s->file_size_before+bytes;
    if(!counts_complete || !stream_complete || unsupported ||
       (cleanup_attempted && cleanup_status!=CL_SUCCESS) || !cleanup_checked ||
       !pending_known || pending_live || !input_known || input_live ||
       fmap_consumed_history_failed()) __atomic_store_n(&r89_failed,1,__ATOMIC_RELAXED);
    r89_pcre_note(&s->summary,"session-end",status,
        "scan_called=%u report_present=%u cleanup_checked=%u cleanup_attempted=%u cleanup_status_known=%u cleanup_status=%d input_known=%u input_live=%u pending_known=%u pending_live=%u tokens_started=%llu tokens_released=%llu calls_entered=%llu calls_returned=%llu unsupported_subjects=%llu records_attempted_prior=%llu records_written_prior=%llu bytes_written_prior=%llu file_start=%llu capture_prior_complete=%u summary_records_expected=1 history_failed=%u observer_requested=%u observer_session=%llu observer_failed=%u observer_reason=%d observer_attempts=%llu observer_before=%llu observer_post=%llu observer_acked=%llu observer_waited_ns=%llu observer_cap_ns=2000000000",
        (unsigned)scan_called,(unsigned)report_present,(unsigned)cleanup_checked,
        (unsigned)cleanup_attempted,(unsigned)cleanup_attempted,(int)cleanup_status,
        (unsigned)input_known,(unsigned)input_live,(unsigned)pending_known,(unsigned)pending_live,
        (unsigned long long)tokens,(unsigned long long)closed,(unsigned long long)entered,
        (unsigned long long)returned,(unsigned long long)unsupported,(unsigned long long)records,
        (unsigned long long)written,(unsigned long long)bytes,(unsigned long long)s->file_size_before,
        (unsigned)(counts_complete && stream_complete), (unsigned)fmap_consumed_history_failed(),
        (unsigned)r97.requested,(unsigned long long)r97.session,(unsigned)r97.failed,r97.reason,
        (unsigned long long)r97.attempts,(unsigned long long)r97.before,(unsigned long long)r97.post,
        (unsigned long long)r97.acked,(unsigned long long)r97.waited);
    /* The checked write above is the final scope append. Its complete bytes,
     * ordinal, final global_failed and prior counts must be checked by custody;
     * this is not a claim that a file is already durable on external storage. */
    if(s->owns_scope) {
        r89_current_session=NULL;
        __atomic_store_n(&r89_session_busy,0,__ATOMIC_RELEASE);
        s->owns_scope=0;
    }
    errno=saved;
}
#else
void r24_source_history_context(const struct cli_ctx_tag *ctx) { (void)ctx; }
void r89_pcre_session_begin(struct r89_pcre_session *s) { memset(s,0,sizeof(*s)); }
void r89_pcre_session_end(struct r89_pcre_session *s,cl_error_t r,int a,int b,int c,cl_error_t d,
 int e,struct roi_input **i,int f,fmap_t **p,int h)
{ (void)s;(void)r;(void)a;(void)b;(void)c;(void)d;(void)e;(void)i;(void)f;(void)p;(void)h; }
#endif

#if defined(C_LINUX) && defined(ANONYMOUS_MAP) && defined(HAVE_PTHREAD_H) && \
    defined(FMAP_HAVE_LINUX_USERFAULTFD_H) && \
    defined(SYS_userfaultfd) && defined(UFFD_USER_MODE_ONLY)
#define FMAP_HAVE_PCRE_PAGER 1
#define FMAP_PCRE_PAGER_BATCH_BYTES (1024U * 1024U)

typedef struct fmap_pcre_pager {
    fmap_t *map;   /* Fmap passed to the full-subject matcher. */
    fmap_t *owner; /* Shared root map that owns the data, bitmap, and counters. */
    int uffd;
    pthread_t thread;
    pthread_mutex_t mutex;
    bool stop;
    bool thread_started;
    bool registered;
    bool minor_shmem; /* Direct sealed-memfd view; resolve via UFFDIO_CONTINUE. */
    int error;
    uint64_t budget_pages;
    uint64_t resident_pages; /* Private subject pages charged to the residency budget. */
    uint64_t mapped_pages;   /* All pages represented as present in the fmap bitmap. */
    uint64_t eviction_cursor;
    uint64_t batch_pages;
    size_t mapsz;
    size_t zero_pages_size;
    size_t scratchsz;
    unsigned char *zero_pages;
    unsigned char *scratch;
    struct stat source_stat; /* Ordinary/owned-derived fd sources only. */
    bool consumed_source;
    uint64_t consumed_epoch;
} fmap_pcre_pager_t;

/* syscall() is hidden by some strict libc feature profiles. */
extern long int syscall(long int number, ...);

static bool fmap_pcre_source_stat_equal(const struct stat *left, const struct stat *right)
{
    return left->st_dev == right->st_dev &&
           left->st_ino == right->st_ino &&
           left->st_size == right->st_size &&
           left->st_mtim.tv_sec == right->st_mtim.tv_sec &&
           left->st_mtim.tv_nsec == right->st_mtim.tv_nsec &&
           left->st_ctim.tv_sec == right->st_ctim.tv_sec &&
           left->st_ctim.tv_nsec == right->st_ctim.tv_nsec;
}

static bool fmap_pcre_source_stat_matches_map(const fmap_t *m,
                                             const struct stat *source_stat)
{
    return m->source_stat_valid &&
           m->source_dev == (uint64_t)source_stat->st_dev &&
           m->source_ino == (uint64_t)source_stat->st_ino &&
           m->source_size == (uint64_t)source_stat->st_size &&
           m->source_mtime_sec == (int64_t)source_stat->st_mtim.tv_sec &&
           m->source_mtime_nsec == (int64_t)source_stat->st_mtim.tv_nsec &&
           m->source_ctime_sec == (int64_t)source_stat->st_ctim.tv_sec &&
           m->source_ctime_nsec == (int64_t)source_stat->st_ctim.tv_nsec;
}

static void fmap_pcre_pager_set_error(fmap_pcre_pager_t *pager, int error)
{
    if (pager->error == 0)
        pager->error = error ? error : EIO;
}

static int fmap_pcre_pager_unregister_range(fmap_pcre_pager_t *pager)
{
    struct uffdio_range range;

    if (!pager->registered)
        return 0;
    if (pager->uffd < 0) {
        pager->registered = false;
        return 0;
    }

    range.start = (unsigned long)pager->owner->data;
    range.len   = (unsigned long)pager->mapsz;
    if (ioctl(pager->uffd, UFFDIO_UNREGISTER, &range) != 0) {
        fmap_pcre_pager_set_error(pager, errno);
        return -1;
    }
    pager->registered = false;
    return 0;
}

/* A page fault that cannot be resolved must not strand PCRE's thread. Removing
 * the registration wakes pending userfaultfd waiters; closing the fd is the
 * fallback because Linux releases the registration and wakes those waiters
 * when the last userfaultfd reference is closed. The scan remains incomplete
 * through pager->error even if PCRE continues over ordinary zero-filled pages. */
static void fmap_pcre_pager_abort_worker(fmap_pcre_pager_t *pager, int error)
{
    fmap_pcre_pager_set_error(pager, error);
    if (fmap_pcre_pager_unregister_range(pager) != 0 && pager->uffd >= 0) {
        if (close(pager->uffd) != 0)
            fmap_pcre_pager_set_error(pager, errno);
        pager->uffd = -1;
        pager->registered = false;
    }

    pthread_mutex_lock(&pager->mutex);
    pager->stop = true;
    pthread_mutex_unlock(&pager->mutex);
}

static bool fmap_pcre_pager_page_is_zero(const fmap_pcre_pager_t *pager,
                                         uint64_t page)
{
    return (pager->zero_pages[page / 8] & (unsigned char)(1U << (page % 8))) != 0;
}

static void fmap_pcre_pager_set_zero_page(fmap_pcre_pager_t *pager,
                                          uint64_t page,
                                          bool is_zero)
{
    unsigned char mask = (unsigned char)(1U << (page % 8));

    if (is_zero)
        pager->zero_pages[page / 8] |= mask;
    else
        pager->zero_pages[page / 8] &= (unsigned char)~mask;
}

static int fmap_pcre_pager_evict_one(fmap_pcre_pager_t *pager)
{
    fmap_t *m = pager->owner;
    uint64_t scanned;

    for (scanned = 0; scanned < m->pages; scanned++) {
        uint64_t page = pager->eviction_cursor;
        uint32_t state;
        bool zero_page;
        void *address;

        pager->eviction_cursor++;
        if (pager->eviction_cursor == m->pages)
            pager->eviction_cursor = 0;

        state = m->bitmap[page];
        if ((state & (FM_MASK_PAGED | FM_MASK_LOCKED)) != FM_MASK_PAGED)
            continue;
        zero_page = fmap_pcre_pager_page_is_zero(pager, page);

        address = (char *)m->data + (size_t)(page * m->pgsz);
        if (madvise(address, (size_t)m->pgsz, MADV_DONTNEED) != 0) {
            fmap_pcre_pager_set_error(pager, errno);
            continue;
        }

        m->bitmap[page] = FM_MASK_SEEN;
        fmap_pcre_pager_set_zero_page(pager, page, false);
        if (pager->mapped_pages == 0 || m->paged == 0 ||
            (!zero_page && pager->resident_pages == 0)) {
            fmap_pcre_pager_set_error(pager, EPROTO);
            return -1;
        }
        pager->mapped_pages--;
        if (!zero_page)
            pager->resident_pages--;
        m->paged--;
        pager->map->paged = m->paged;
        return 0;
    }

    fmap_pcre_pager_set_error(pager, ENOSPC);
    return -1;
}

static int fmap_pcre_pager_make_room(fmap_pcre_pager_t *pager, uint64_t pages)
{
    if (pages == 0 || pages > pager->budget_pages)
        return -1;
    while (pager->resident_pages > pager->budget_pages - pages) {
        if (fmap_pcre_pager_evict_one(pager) != 0)
            return -1;
    }
    return 0;
}

static void fmap_pcre_pager_record_pages(fmap_pcre_pager_t *pager,
                                         uint64_t first_page,
                                         uint64_t page_count,
                                         bool zero_page)
{
    fmap_t *m = pager->owner;
    uint64_t i;

    for (i = 0; i < page_count; i++) {
        m->bitmap[first_page + i] = FM_MASK_PAGED | FM_MASK_COUNT;
        fmap_pcre_pager_set_zero_page(pager, first_page + i, zero_page);
    }
    pager->mapped_pages += page_count;
    if (!zero_page)
        pager->resident_pages += page_count;
    m->paged += page_count;
    pager->map->paged = m->paged;
    if (pager->resident_pages > m->pcre_pager_peak_pages)
        m->pcre_pager_peak_pages = pager->resident_pages;
    pager->map->pcre_pager_peak_pages = m->pcre_pager_peak_pages;
}

static bool fmap_pcre_pager_read_source(fmap_pcre_pager_t *pager,
                                        uint64_t first_page,
                                        size_t read_bytes)
{
    fmap_t *m = pager->owner;
    size_t done = 0;
    uint64_t page_offset;
    uint64_t source_offset;

    if (first_page > UINT64_MAX / m->pgsz)
        return false;
    page_offset = first_page * m->pgsz;
    if ((uint64_t)m->offset > UINT64_MAX - page_offset)
        return false;
    source_offset = (uint64_t)m->offset + page_offset;

    while (done < read_bytes) {
        uint64_t at = source_offset + done;
        off_t target = (off_t)at;
        ssize_t got;

        if (at < source_offset || target < 0 || (uint64_t)target != at) {
            errno = EOVERFLOW;
            return false;
        }
        got = (ssize_t)m->pread_cb(m->handle,
                                   pager->scratch + done,
                                   read_bytes - done,
                                   target);
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0 || (size_t)got > read_bytes - done) {
            if (got == 0)
                errno = EIO;
            return false;
        }
        done += (size_t)got;
    }

    return true;
}

static int fmap_pcre_pager_continue_range(fmap_pcre_pager_t *pager,
                                          uint64_t first_page,
                                          uint64_t page_count)
{
#if defined(_UFFDIO_CONTINUE) && defined(UFFDIO_CONTINUE)
    fmap_t *m = pager->owner;
    struct uffdio_continue continuation;
    uint64_t bytes, mapped_pages;
    unsigned int retry;
    unsigned long address;
    int ioctl_status, saved_errno;

    if (page_count == 0 || first_page >= m->pages ||
        page_count > m->pages - first_page ||
        first_page > SIZE_MAX / m->pgsz ||
        page_count > SIZE_MAX / m->pgsz) {
        fmap_pcre_pager_set_error(pager, EOVERFLOW);
        return -1;
    }
    bytes = page_count * m->pgsz;
    address = (unsigned long)((char *)m->data + (size_t)(first_page * m->pgsz));
    memset(&continuation, 0, sizeof(continuation));
    continuation.range.start = address;
    continuation.range.len = (unsigned long)bytes;
    ioctl_status = ioctl(pager->uffd, UFFDIO_CONTINUE, &continuation);
    saved_errno = errno;
    mapped_pages = continuation.mapped > 0
                       ? (uint64_t)continuation.mapped / m->pgsz : 0;
    if (continuation.mapped > 0 &&
        (uint64_t)continuation.mapped % m->pgsz != 0)
        fmap_pcre_pager_set_error(pager, EPROTO);
    if (mapped_pages > page_count) {
        fmap_pcre_pager_set_error(pager, EPROTO);
        mapped_pages = page_count;
    }
    if (ioctl_status == 0 && continuation.mapped == (long)bytes) {
        fmap_pcre_pager_record_pages(pager, first_page, page_count, false);
        return 0;
    }
    fmap_pcre_pager_set_error(pager,
                              ioctl_status != 0 ? saved_errno : EIO);
    if (mapped_pages != 0) {
        fmap_pcre_pager_record_pages(pager, first_page, mapped_pages, false);
        return 0; /* The faulting first page is in the continued prefix. */
    }

    /* Keep the faulting reader able to return so cleanup can report failure. */
    for (retry = 0; retry < 3; retry++) {
        memset(&continuation, 0, sizeof(continuation));
        continuation.range.start = address;
        continuation.range.len = (unsigned long)m->pgsz;
        ioctl_status = ioctl(pager->uffd, UFFDIO_CONTINUE, &continuation);
        saved_errno = errno;
        if (ioctl_status == 0 && continuation.mapped == (long)m->pgsz) {
            fmap_pcre_pager_record_pages(pager, first_page, 1, false);
            return 0;
        }
        fmap_pcre_pager_set_error(pager,
                                  ioctl_status != 0 ? saved_errno : EIO);
        if (continuation.mapped > 0 &&
            (uint64_t)continuation.mapped >= m->pgsz) {
            fmap_pcre_pager_record_pages(pager, first_page, 1, false);
            return 0;
        }
        (void)poll(NULL, 0, 10);
    }
    return -1;
#else
    UNUSEDPARAM(pager);
    UNUSEDPARAM(first_page);
    UNUSEDPARAM(page_count);
    return -1;
#endif
}

static int fmap_pcre_pager_zeropage(fmap_pcre_pager_t *pager,
                                    uint64_t first_page,
                                    uint64_t page_count)
{
    fmap_t *m = pager->owner;
    struct uffdio_zeropage zero;
    struct uffdio_copy fallback;
    uint64_t bytes;
    uint64_t mapped_pages;
    unsigned int retry;
    unsigned long address;
    int ioctl_status;
    int saved_errno;

    if (pager->minor_shmem) {
        if (page_count > pager->budget_pages ||
            fmap_pcre_pager_make_room(pager, page_count) != 0)
            return -1;
        return fmap_pcre_pager_continue_range(pager, first_page, page_count);
    }

    if (page_count == 0 || first_page >= m->pages ||
        page_count > m->pages - first_page ||
        first_page > SIZE_MAX / m->pgsz ||
        page_count > SIZE_MAX / m->pgsz) {
        fmap_pcre_pager_set_error(pager, EOVERFLOW);
        return -1;
    }
    bytes = page_count * m->pgsz;
    address = (unsigned long)((char *)m->data + (size_t)(first_page * m->pgsz));
    memset(&zero, 0, sizeof(zero));
    zero.range.start = address;
    zero.range.len   = (unsigned long)bytes;
    ioctl_status = ioctl(pager->uffd, UFFDIO_ZEROPAGE, &zero);
    saved_errno  = errno;
    mapped_pages = zero.zeropage > 0 ?
                       (uint64_t)zero.zeropage / m->pgsz :
                       0;
    if (zero.zeropage > 0 && (uint64_t)zero.zeropage % m->pgsz != 0)
        fmap_pcre_pager_set_error(pager, EPROTO);
    if (mapped_pages > page_count) {
        fmap_pcre_pager_set_error(pager, EPROTO);
        mapped_pages = page_count;
    }
    if (ioctl_status != 0 || zero.zeropage != (long)bytes) {
        fmap_pcre_pager_set_error(pager,
                                  ioctl_status != 0 ? saved_errno : EIO);
        if (mapped_pages != 0) {
            fmap_pcre_pager_record_pages(pager, first_page, mapped_pages, true);
            /* Zeropage fills a prefix; that prefix includes the fault that
             * woke this worker. Other pages in the range fault independently
             * if and when the matcher reaches them. */
            return 0;
        }

        /* A transient short range operation can otherwise leave the original
         * faulting thread parked forever. Retry just that faulting page with
         * a single-page request; a permanent kernel/allocation failure still
         * remains an incomplete pager error. */
        for (retry = 0; retry < 3; retry++) {
            memset(&zero, 0, sizeof(zero));
            zero.range.start = address;
            zero.range.len   = (unsigned long)m->pgsz;
            ioctl_status = ioctl(pager->uffd, UFFDIO_ZEROPAGE, &zero);
            saved_errno  = errno;
            if (ioctl_status == 0 && zero.zeropage == (long)m->pgsz) {
                fmap_pcre_pager_record_pages(pager, first_page, 1, true);
                return 0;
            }
            fmap_pcre_pager_set_error(pager,
                                      ioctl_status != 0 ? saved_errno : EIO);
            if (zero.zeropage > 0 && (uint64_t)zero.zeropage >= m->pgsz) {
                fmap_pcre_pager_record_pages(pager, first_page, 1, true);
                return 0;
            }
            (void)poll(NULL, 0, 10);
        }

        /* Some kernels/configurations may reject zero-page installation but
         * still accept a copied page. Use the private-page budget before this
         * last-resort wakeup so even the incomplete-result path stays bounded. */
        if (fmap_pcre_pager_make_room(pager, 1) == 0) {
            memset(pager->scratch, 0, (size_t)m->pgsz);
            memset(&fallback, 0, sizeof(fallback));
            fallback.dst  = address;
            fallback.src  = (unsigned long)pager->scratch;
            fallback.len  = (unsigned long)m->pgsz;
            fallback.mode = 0;
            ioctl_status = ioctl(pager->uffd, UFFDIO_COPY, &fallback);
            saved_errno  = errno;
            if (ioctl_status == 0 && fallback.copy == (long)m->pgsz) {
                fmap_pcre_pager_record_pages(pager, first_page, 1, false);
                return 0;
            }
            if (fallback.copy > 0 && (uint64_t)fallback.copy >= m->pgsz) {
                fmap_pcre_pager_set_error(pager, EPROTO);
                fmap_pcre_pager_record_pages(pager, first_page, 1, false);
                return 0;
            }
            fmap_pcre_pager_set_error(pager,
                                      ioctl_status != 0 ? saved_errno : EIO);
        }
        return -1;
    }

    /* UFFDIO_ZEROPAGE maps the kernel's shared zero page for this anonymous
     * VMA. It resolves the blocked fault without allocating a private subject
     * page, so it remains available after a source or eviction error. */
    fmap_pcre_pager_record_pages(pager, first_page, page_count, true);
    return 0;
}

static int fmap_pcre_pager_resolve(fmap_pcre_pager_t *pager, uint64_t page)
{
    fmap_t *m = pager->owner;
    uint64_t count = 0;
    uint64_t max_count = MIN(pager->batch_pages, pager->budget_pages);
    uint64_t first_offset;
    uint64_t batch_bytes_u64;
    size_t batch_bytes;
    size_t valid_bytes;
    size_t remaining;
    unsigned long destination;
    struct uffdio_copy copy;
    uint64_t copied_pages;

    if (page >= m->pages) {
        fmap_pcre_pager_set_error(pager, EFAULT);
        return -1;
    }
    if (fmap_has_consumed_ram(m)) {
        uint64_t at;
        size_t span;
        if (m->pgsz == 0 || page > UINT64_MAX / m->pgsz) {
            consumed_guard_fail(m->handle);
            fmap_pcre_pager_set_error(pager, EOVERFLOW);
            return -1;
        }
        at = page * m->pgsz;
        if (at >= m->real_len) {
            consumed_guard_fail(m->handle);
            fmap_pcre_pager_set_error(pager, EIO);
            return -1;
        }
        span = MIN((size_t)m->pgsz, m->real_len - (size_t)at);
        if (!consumed_range_allowed(m, (size_t)at, span)) {
            fmap_pcre_pager_set_error(pager, EIO);
            if (m->bitmap[page] & FM_MASK_PAGED)
                return 0; /* Already resolved, but the scan must fail at end. */
            return fmap_pcre_pager_zeropage(pager, page, 1);
        }
    }
    if (m->bitmap[page] & FM_MASK_PAGED)
        return 0; /* A concurrent fault for a page already supplied by the batch. */

    while (count < max_count && page + count < m->pages &&
           !(m->bitmap[page + count] & FM_MASK_PAGED))
        count++;
    if (count == 0 || count > UINT64_MAX / m->pgsz) {
        fmap_pcre_pager_set_error(pager, EPROTO);
        return fmap_pcre_pager_zeropage(pager, page, 1);
    }

    batch_bytes_u64 = count * m->pgsz;
    if (batch_bytes_u64 > SIZE_MAX || batch_bytes_u64 > pager->scratchsz) {
        fmap_pcre_pager_set_error(pager, EOVERFLOW);
        return fmap_pcre_pager_zeropage(pager, page, 1);
    }
    batch_bytes = (size_t)batch_bytes_u64;

    if (page > UINT64_MAX / m->pgsz) {
        fmap_pcre_pager_set_error(pager, EOVERFLOW);
        return fmap_pcre_pager_zeropage(pager, page, 1);
    }
    first_offset = page * m->pgsz;
    if (first_offset >= m->real_len) {
        fmap_pcre_pager_set_error(pager, EIO);
        return fmap_pcre_pager_zeropage(pager, page, 1);
    }
    remaining   = m->real_len - (size_t)first_offset;
    valid_bytes = MIN(batch_bytes, remaining);
    memset(pager->scratch, 0, batch_bytes);

    if (pager->error != 0)
        return fmap_pcre_pager_zeropage(pager, page, count);
    if (!fmap_pcre_pager_read_source(pager, page, valid_bytes)) {
        fmap_pcre_pager_set_error(pager, errno ? errno : EIO);
        return fmap_pcre_pager_zeropage(pager, page, count);
    }

    if (fmap_pcre_pager_make_room(pager, count) != 0) {
        /* Resolve the fault with a zero page so PCRE can return and the caller
         * can report an incomplete scan rather than accepting partial input. */
        return fmap_pcre_pager_zeropage(pager, page, count);
    }

    if (pager->minor_shmem)
        return fmap_pcre_pager_continue_range(pager, page, count);

    destination = (unsigned long)((char *)m->data + (size_t)first_offset);
    memset(&copy, 0, sizeof(copy));
    copy.dst  = destination;
    copy.src  = (unsigned long)pager->scratch;
    copy.len  = (unsigned long)batch_bytes;
    copy.mode = 0;
    {
        int ioctl_status = ioctl(pager->uffd, UFFDIO_COPY, &copy);

        if (ioctl_status != 0 || copy.copy != (long)batch_bytes) {
            int saved_errno = ioctl_status != 0 ? errno : EIO;

            fmap_pcre_pager_set_error(pager, saved_errno);
            copied_pages = copy.copy > 0 ?
                               ((uint64_t)copy.copy + m->pgsz - 1) / m->pgsz :
                               0;
            if (copied_pages > count) {
                fmap_pcre_pager_set_error(pager, EPROTO);
                copied_pages = count;
            }
            if (copied_pages != 0) {
                /* UFFDIO_COPY may report a partial prefix. Account for those
                 * installed pages before allowing later faults to evict them. */
                fmap_pcre_pager_record_pages(pager, page, copied_pages, false);
                return 0;
            }
            return fmap_pcre_pager_zeropage(pager, page, count);
        }
    }

    fmap_pcre_pager_record_pages(pager, page, count, false);
    return 0;
}

static void *fmap_pcre_pager_worker(void *argument)
{
    fmap_pcre_pager_t *pager = (fmap_pcre_pager_t *)argument;
    struct pollfd descriptor;

    descriptor.fd     = pager->uffd;
    descriptor.events = POLLIN;
    descriptor.revents = 0;

    for (;;) {
        struct uffd_msg message;
        bool stop;
        int ready;

        pthread_mutex_lock(&pager->mutex);
        stop = pager->stop;
        pthread_mutex_unlock(&pager->mutex);
        if (stop)
            break;

        descriptor.revents = 0;
        ready = poll(&descriptor, 1, 100);
        if (ready < 0 && errno == EINTR)
            continue;
        if (ready < 0) {
            fmap_pcre_pager_abort_worker(pager, errno);
            break;
        }
        if (ready == 0)
            continue;
        if (descriptor.revents & (POLLERR | POLLHUP | POLLNVAL)) {
            fmap_pcre_pager_abort_worker(pager, EIO);
            break;
        }
        if (!(descriptor.revents & POLLIN)) {
            fmap_pcre_pager_abort_worker(pager, EIO);
            break;
        }

        for (;;) {
            ssize_t bytes = read(pager->uffd, &message, sizeof(message));
            uint64_t address;
            uint64_t page;

            if (bytes < 0 && errno == EINTR)
                continue;
            if (bytes < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
                break;
            if (bytes != (ssize_t)sizeof(message)) {
                fmap_pcre_pager_abort_worker(pager, bytes < 0 ? errno : EIO);
                return NULL;
            }
            if (message.event != UFFD_EVENT_PAGEFAULT) {
                fmap_pcre_pager_abort_worker(pager, EPROTO);
                return NULL;
            }

            address = message.arg.pagefault.address;
            if (address < (uint64_t)(uintptr_t)pager->owner->data ||
                address - (uint64_t)(uintptr_t)pager->owner->data >= pager->mapsz) {
                fmap_pcre_pager_abort_worker(pager, EFAULT);
                return NULL;
            }
            page = (address - (uint64_t)(uintptr_t)pager->owner->data) / pager->owner->pgsz;
            if (fmap_pcre_pager_resolve(pager, page) != 0) {
                fmap_pcre_pager_abort_worker(pager,
                                             pager->error ? pager->error : EIO);
                return NULL;
            }
        }
    }

    return NULL;
}

bool fmap_pcre_subject_pager_eligible(const fmap_t *m)
{
    const fmap_t *owner;

    if (m == NULL)
        return false;
    owner = m->aging_owner != NULL ? m->aging_owner : m;

    if (fmap_has_consumed_ram(m)) {
        struct roi_stats stats;
        return consumed_view_valid(m) && m->data != NULL && m->bitmap != NULL &&
               m->aging && m->pgsz != 0 && m->pages != 0 &&
               owner->pcre_pager == NULL && m->pcre_pager == NULL &&
               consumed_identity_snapshot(m, &stats);
    }

    if (fmap_has_owned_source(m)) {
        struct fmap_owned_handle *owned = m->handle;
        return owner == m && m->data != NULL && m->bitmap != NULL &&
               m->aging && m->pgsz != 0 && m->pages != 0 && m->pcre_pager == NULL &&
               (owned->consumed_replay ? owned_replay_source_valid(owned) :
                                         fmap_pcre_identity_source(m) != NULL);
    }

    return m->data != NULL && owner->data == m->data &&
           owner->bitmap == m->bitmap && owner->aging && m->aging &&
           owner->handle_is_fd && m->handle_is_fd &&
           owner->handle == m->handle && owner->pread_cb != NULL &&
           owner->pread_cb == m->pread_cb && owner->offset == m->offset &&
           owner->pages == m->pages && owner->pgsz == m->pgsz &&
           owner->nested_offset == 0 && owner->real_len == owner->len &&
           m->nested_offset <= owner->len &&
           m->len <= owner->len - m->nested_offset &&
           m->len <= SIZE_MAX - m->nested_offset &&
           m->real_len == m->nested_offset + m->len &&
           owner->source_stat_valid && m->source_stat_valid &&
           owner->pcre_pager == NULL && m->pcre_pager == NULL &&
           owner->pgsz != 0 && owner->pages != 0;
}

cl_error_t fmap_pcre_subject_pager_begin(fmap_t *m, uint64_t budget_bytes, const unsigned char **subject)
{
    fmap_pcre_pager_t *pager = NULL;
    fmap_t *owner;
    const fmap_t *identity_source;
    struct uffdio_api api;
    struct uffdio_register registration;
    struct stat source_stat;
    struct roi_stats consumed_stats;
    uint64_t source_end;
    uint64_t batch_bytes;
    const char *failure_stage = "pager-allocation";
    int fd;
    int rc;
    bool mutex_initialized = false;
    bool registered = false;
    bool direct_shmem = false;

    if (subject != NULL)
        *subject = NULL;
    if (m == NULL || subject == NULL || budget_bytes == 0)
        return CL_ENULLARG;
    owner = fmap_aging_owner(m);
    if (!fmap_pcre_subject_pager_eligible(m))
        return CL_EARG;
#ifdef C_LINUX
    if (fmap_has_consumed_ram(owner))
        direct_shmem = ((struct fmap_consumed_ram *)owner->handle)->direct_alias;
#endif
#if !defined(UFFD_FEATURE_MINOR_SHMEM) || !defined(UFFDIO_REGISTER_MODE_MINOR) || \
    !defined(_UFFDIO_CONTINUE) || !defined(UFFDIO_CONTINUE)
    if (direct_shmem)
        return CL_ERESOURCE;
#endif

    pager = (fmap_pcre_pager_t *)calloc(1, sizeof(*pager));
    if (pager == NULL)
        return CL_EMEM;
    pager->map = m;
    pager->owner = owner;
    pager->uffd = -1;
    pager->minor_shmem = direct_shmem;
    pager->mapsz = (size_t)(owner->pages * owner->pgsz);
    pager->budget_pages = budget_bytes / owner->pgsz;
    if (pager->budget_pages == 0 || owner->pages == 0) {
        free(pager);
        return CL_EARG;
    }
    pager->zero_pages_size = (size_t)(owner->pages / 8 + (owner->pages % 8 != 0));
    pager->zero_pages = (unsigned char *)calloc(1, pager->zero_pages_size);
    if (pager->zero_pages == NULL) {
        free(pager);
        return CL_EMEM;
    }

    pager->batch_pages = FMAP_PCRE_PAGER_BATCH_BYTES / owner->pgsz;
    if (pager->batch_pages == 0)
        pager->batch_pages = 1;
    if (pager->batch_pages > pager->budget_pages)
        pager->batch_pages = pager->budget_pages;
    if (pager->batch_pages > SIZE_MAX / owner->pgsz) {
        free(pager->zero_pages);
        free(pager);
        return CL_EARG;
    }
    batch_bytes = pager->batch_pages * owner->pgsz;
    pager->scratchsz = (size_t)batch_bytes;
    pager->scratch = (unsigned char *)malloc(pager->scratchsz);
    if (pager->scratch == NULL) {
        free(pager->zero_pages);
        free(pager);
        return CL_EMEM;
    }

    rc = pthread_mutex_init(&pager->mutex, NULL);
    if (rc != 0) {
        free(pager->scratch);
        free(pager->zero_pages);
        free(pager);
        return CL_EREAD;
    }
    mutex_initialized = true;

    if (fmap_has_consumed_ram(owner) ||
        (fmap_has_owned_source(owner) && ((struct fmap_owned_handle *)owner->handle)->consumed_replay)) {
        fmap_t *identity = fmap_has_consumed_ram(owner) ? owner :
            ((struct fmap_owned_handle *)owner->handle)->source_slice;
        failure_stage = "consumed-source-identity";
        if (!consumed_identity_snapshot(identity, &consumed_stats) ||
            (identity != owner && !owned_replay_source_valid(owner->handle))) {
            rc = ESTALE;
            goto fail;
        }
        pager->consumed_source = true;
        pager->consumed_epoch = consumed_stats.epoch;
    } else {
        failure_stage = "identity-source-select";
        identity_source = fmap_pcre_identity_source(owner);
        if (identity_source == NULL) {
            rc = ESTALE;
            goto fail;
        }
        fd = (int)(ssize_t)identity_source->handle;
        failure_stage = "identity-source-stat";
        if (FSTAT(fd, &source_stat) != 0) {
            rc = errno;
            goto fail;
        }
        if (!S_ISREG(source_stat.st_mode) || source_stat.st_size < 0 ||
            (uint64_t)identity_source->offset > UINT64_MAX - identity_source->real_len) {
            rc = EINVAL;
            goto fail;
        }
        if (!fmap_pcre_source_stat_matches_map(identity_source, &source_stat)) {
            rc = ESTALE;
            goto fail;
        }
        source_end = (uint64_t)identity_source->offset + identity_source->real_len;
        if (source_end > (uint64_t)source_stat.st_size) {
            rc = EIO;
            goto fail;
        }
        pager->source_stat = source_stat;
    }

    /* The full-subject pager starts from an empty anonymous VMA. A remaining
     * locked page means another fmap consumer still owns a pointer, so fail
     * closed instead of evicting underneath it. */
    failure_stage = "release-unlocked-mapping";
    fmap_release_unlocked(owner);
    if (owner->paged != 0) {
        rc = EBUSY;
        goto fail;
    }
    m->paged = owner->paged;

    failure_stage = "userfaultfd-create";
    pager->uffd = (int)syscall(SYS_userfaultfd,
                               O_CLOEXEC | O_NONBLOCK | UFFD_USER_MODE_ONLY);
    if (pager->uffd < 0) {
        rc = errno;
        goto fail;
    }

    memset(&api, 0, sizeof(api));
    api.api = UFFD_API;
#ifdef UFFD_FEATURE_MINOR_SHMEM
    if (pager->minor_shmem)
        api.features = UFFD_FEATURE_MINOR_SHMEM;
#endif
    failure_stage = "userfaultfd-api";
    if (ioctl(pager->uffd, UFFDIO_API, &api) != 0) {
        rc = errno;
        goto fail;
    }
#ifdef UFFD_FEATURE_MINOR_SHMEM
    failure_stage = "minor-shmem-feature-check";
    if (pager->minor_shmem && !(api.features & UFFD_FEATURE_MINOR_SHMEM)) {
        rc = ENOTSUP;
        goto fail;
    }
#endif

    memset(&registration, 0, sizeof(registration));
    registration.range.start = (unsigned long)owner->data;
    registration.range.len   = (unsigned long)pager->mapsz;
#ifdef UFFDIO_REGISTER_MODE_MINOR
    registration.mode = pager->minor_shmem ? UFFDIO_REGISTER_MODE_MINOR
                                           : UFFDIO_REGISTER_MODE_MISSING;
#else
    registration.mode = UFFDIO_REGISTER_MODE_MISSING;
#endif
    failure_stage = "userfaultfd-register";
    if (ioctl(pager->uffd, UFFDIO_REGISTER, &registration) != 0) {
        rc = errno;
        goto fail;
    }
    registered = true;
    pager->registered = true;
    failure_stage = "registered-ioctl-validation";
    if (pager->minor_shmem) {
#if defined(_UFFDIO_CONTINUE)
        if (!(registration.ioctls & (1ULL << _UFFDIO_CONTINUE))) {
            rc = ENOTSUP;
            goto fail;
        }
#else
        rc = ENOTSUP;
        goto fail;
#endif
    } else if (!(registration.ioctls & (1ULL << _UFFDIO_COPY)) ||
               !(registration.ioctls & (1ULL << _UFFDIO_ZEROPAGE))) {
        rc = ENOTSUP;
        goto fail;
    }

    owner->pcre_pager_peak_pages = 0;
    m->pcre_pager_peak_pages = 0;
    failure_stage = "pager-thread-create";
    rc = pthread_create(&pager->thread, NULL, fmap_pcre_pager_worker, pager);
    if (rc != 0)
        goto fail;
    pager->thread_started = true;
    owner->pcre_pager = pager;
    m->pcre_pager = pager;
    *subject = (const unsigned char *)m->data + m->nested_offset;
    cli_dbgmsg("FMAP_PCRE_PAGER event=start backing=%s minor_shmem=%u budget_pages=%llu batch_pages=%llu\n",
               pager->minor_shmem ? "consumed-direct-alias" : "file-backed",
               pager->minor_shmem,
               (unsigned long long)pager->budget_pages,
               (unsigned long long)pager->batch_pages);
    return CL_SUCCESS;

fail:
    {
        char errtxt[256];
        cli_strerror(rc, errtxt, sizeof(errtxt));
        cli_warnmsg("fmap: unable to start bounded PCRE subject pager at stage=%s (error=%d): %s\n",
                    failure_stage, rc, errtxt);
    }
    if (registered) {
        struct uffdio_range range;
        range.start = (unsigned long)owner->data;
        range.len   = (unsigned long)pager->mapsz;
        (void)ioctl(pager->uffd, UFFDIO_UNREGISTER, &range);
    }
    if (pager->uffd >= 0)
        close(pager->uffd);
    if (mutex_initialized)
        pthread_mutex_destroy(&pager->mutex);
    free(pager->scratch);
    free(pager->zero_pages);
    free(pager);
    return CL_EREAD;
}

cl_error_t fmap_pcre_subject_pager_end(fmap_t *m)
{
    return fmap_pcre_subject_pager_end_trace(m,NULL);
}

cl_error_t fmap_pcre_subject_pager_end_trace(fmap_t *m, struct r89_pcre_trace *trace)
{
    fmap_pcre_pager_t *pager;
    fmap_t *consumer;
    fmap_t *owner;
    const fmap_t *identity_source;
    struct stat after_stat;
    struct roi_stats consumed_stats;
    uint64_t page;
    bool dropped = false;
    int trace_rc, trace_identity_ok;
    cl_error_t status = CL_SUCCESS;

    if (m == NULL || m->pcre_pager == NULL)
        return CL_SUCCESS;
    pager = (fmap_pcre_pager_t *)m->pcre_pager;
    consumer = pager->map;
    owner = pager->owner;
    r89_pcre_note(trace,"pager-end-begin",0,"thread_started=%u",pager->thread_started);

    pthread_mutex_lock(&pager->mutex);
    pager->stop = true;
    pthread_mutex_unlock(&pager->mutex);
    if (pager->thread_started) {
        int join_status = pthread_join(pager->thread, NULL);
        r89_pcre_note(trace,"pager-join",join_status,"attempted=1");

        if (join_status != 0) {
            fmap_pcre_pager_set_error(pager, join_status);
            return CL_EREAD;
        }
        pager->thread_started = false;
    }

    if (pager->consumed_source) {
        fmap_t *identity = fmap_has_consumed_ram(owner) ? owner :
            (fmap_has_owned_source(owner) ? ((struct fmap_owned_handle *)owner->handle)->source_slice : NULL);
        trace_identity_ok = identity && consumed_identity_snapshot(identity, &consumed_stats) &&
                            consumed_stats.epoch == pager->consumed_epoch &&
                            (identity == owner || owned_replay_source_valid(owner->handle));
        if (!trace_identity_ok) {
            if (fmap_has_consumed_ram(owner))
                consumed_guard_fail(owner->handle);
            fmap_pcre_pager_set_error(pager, ESTALE);
        }
    } else {
        identity_source = fmap_pcre_identity_source(owner);
        trace_identity_ok = identity_source != NULL &&
            FSTAT((int)(ssize_t)identity_source->handle, &after_stat) == 0 &&
            fmap_pcre_source_stat_equal(&pager->source_stat, &after_stat);
        if (!trace_identity_ok) {
            fmap_pcre_pager_set_error(pager, ESTALE);
        }
    }
    r89_pcre_note(trace,"pager-identity",trace_identity_ok ? 0 : -1,"consumed=%u expected_epoch=%llu",
                  pager->consumed_source,(unsigned long long)pager->consumed_epoch);
    if (pager->consumed_source && trace_identity_ok)
        r89_pcre_note(trace,"pager-epoch-confirmed",0,"observed_epoch=%llu",(unsigned long long)consumed_stats.epoch);
    if (pager->mapped_pages != owner->paged ||
        consumer->paged != owner->paged)
        fmap_pcre_pager_set_error(pager, EPROTO);

    if (madvise((void *)owner->data, pager->mapsz, MADV_DONTNEED) == 0)
        dropped = true;
    else
        fmap_pcre_pager_set_error(pager, errno);

    r89_pcre_note(trace,"pager-drop",dropped ? 0 : -1,"madvise_succeeded=%u",dropped);
    trace_rc=fmap_pcre_pager_unregister_range(pager);
    r89_pcre_note(trace,"pager-unregister",trace_rc,"registered_remaining=%u",pager->registered);
    if (pager->uffd >= 0) {
        trace_rc=close(pager->uffd);
        if (trace_rc != 0) fmap_pcre_pager_set_error(pager, errno);
        r89_pcre_note(trace,"pager-close",trace_rc,"attempted=1");
    } else r89_pcre_note(trace,"pager-close",-1,"attempted=0");
    pager->uffd = -1;
    pager->registered = false;

    if (dropped) {
        for (page = 0; page < owner->pages; page++) {
            if (owner->bitmap[page] & FM_MASK_PAGED)
                owner->bitmap[page] = FM_MASK_SEEN;
        }
        owner->paged = 0;
        consumer->paged = 0;
    } else {
        fmap_release_gets_pages(owner, 0, owner->pages - 1);
        consumer->paged = owner->paged;
        if (owner->paged != 0)
            fmap_pcre_pager_set_error(pager, EIO);
    }

    if (dropped) {
        pager->resident_pages = 0;
        pager->mapped_pages = 0;
        owner->paged = 0;
        consumer->paged = 0;
    }
    if (owner->paged == 0) {
        pager->resident_pages = 0;
        pager->mapped_pages = 0;
    }
    if (pager->resident_pages != 0 || pager->mapped_pages != 0 ||
        owner->paged != 0 || consumer->paged != 0)
        fmap_pcre_pager_set_error(pager, EPROTO);
    if (pager->error != 0)
        status = CL_EREAD;

    cli_dbgmsg("FMAP_PCRE_PAGER event=end backing=%s minor_shmem=%u peak_pages=%llu budget_pages=%llu"
               " owner_paged=%llu consumer_paged=%llu error=%d status=%d\n",
               pager->minor_shmem ? "consumed-direct-alias" : "file-backed",
               pager->minor_shmem,
               (unsigned long long)consumer->pcre_pager_peak_pages,
               (unsigned long long)pager->budget_pages,
               (unsigned long long)owner->paged,
               (unsigned long long)consumer->paged,
               pager->error,
               status);
    owner->pcre_pager = NULL;
    consumer->pcre_pager = NULL;
    pthread_mutex_destroy(&pager->mutex);
    free(pager->scratch);
    free(pager->zero_pages);
    free(pager);
    r89_pcre_note(trace,"pager-end",status,"owner_paged=%llu consumer_paged=%llu",
                  (unsigned long long)owner->paged,(unsigned long long)consumer->paged);
    return status;
}

#else

bool fmap_pcre_subject_pager_eligible(const fmap_t *m)
{
#if defined(C_LINUX)
    if (fmap_has_consumed_ram(m)) {
        struct roi_stats stats;
        return consumed_view_valid(m) && m->data != NULL && m->bitmap != NULL && m->aging &&
               m->pgsz != 0 && m->pages != 0 && m->pcre_pager == NULL &&
               m->aging_owner->pcre_pager == NULL &&
               consumed_identity_snapshot(m, &stats);
    }
    if (fmap_has_owned_source(m))
        return m->data != NULL && m->bitmap != NULL && m->aging &&
               m->pgsz != 0 && m->pages != 0 && m->pcre_pager == NULL &&
               fmap_pcre_identity_source(m) != NULL;
    return m != NULL && m->data != NULL && m->handle_is_fd &&
           m->pread_cb != NULL && m->aging_owner == m && m->nested_offset == 0 &&
           m->real_len == m->len && m->pgsz != 0 && m->pages != 0 &&
           m->source_stat_valid;
#else
    UNUSEDPARAM(m);
    return false;
#endif
}

cl_error_t fmap_pcre_subject_pager_begin(fmap_t *m, uint64_t budget_bytes, const unsigned char **subject)
{
    UNUSEDPARAM(m);
    UNUSEDPARAM(budget_bytes);
    if (subject != NULL)
        *subject = NULL;
    return CL_EARG;
}

cl_error_t fmap_pcre_subject_pager_end(fmap_t *m)
{
    return fmap_pcre_subject_pager_end_trace(m,NULL);
}

cl_error_t fmap_pcre_subject_pager_end_trace(fmap_t *m, struct r89_pcre_trace *trace)
{
    (void)trace;
    UNUSEDPARAM(m);
    return CL_SUCCESS;
}

#endif

static void fmap_aging(fmap_t *m)
{
#ifdef ANONYMOUS_MAP
    fmap_t *owner = fmap_aging_owner(m);
    uint64_t target_pages;
    uint64_t pages_to_free;
    uint64_t scan_limit;
    uint64_t scanned     = 0;
    uint64_t selected    = 0;
    uint64_t released    = 0;
    uint64_t range_first = 0;
    uint64_t range_last  = 0;
    uint64_t page;
    uint64_t state;
    uint64_t range_count;
    int have_range = 0;

    owner->aging_scanned_last  = 0;
    owner->aging_released_last = 0;

    if (!owner->aging || !owner->pages || !owner->pgsz)
        return;
    if (owner->paged <= UNPAGE_THRSHLD_HI / owner->pgsz)
        return;

    target_pages = UNPAGE_THRSHLD_LO / owner->pgsz;
    if (!target_pages)
        target_pages = 1;
    if (owner->paged <= target_pages)
        return;

    pages_to_free = MIN(owner->paged - target_pages, (uint64_t)FMAP_AGING_FREE_BUDGET);

    /* Both work limits are constants. The prior implementation walked every
     * page in the fmap on every request, making a sequential large-file scan
     * quadratic in the file size. */
    scan_limit = MIN(owner->pages, (uint64_t)FMAP_AGING_SCAN_BUDGET);

    if (owner->aging_cursor >= owner->pages)
        owner->aging_cursor = 0;

    while (scanned < scan_limit && selected < pages_to_free) {
        page = owner->aging_cursor;

        owner->aging_cursor++;
        if (owner->aging_cursor == owner->pages)
            owner->aging_cursor = 0;
        scanned++;

        state = owner->bitmap[page];
        if ((state & (FM_MASK_PAGED | FM_MASK_LOCKED)) == FM_MASK_PAGED) {
            if (have_range && (range_last == UINT64_MAX || page != range_last + 1)) {
                range_count = range_last - range_first + 1;
                if (fmap_unpage_range(owner, range_first, range_last) != 0) {
                    have_range = 0;
                    break;
                }
                released += range_count;
                have_range = 0;
            }
            if (!have_range) {
                range_first = page;
                have_range  = 1;
            }
            range_last = page;
            selected++;
        } else if (have_range) {
            range_count = range_last - range_first + 1;
            if (fmap_unpage_range(owner, range_first, range_last) != 0) {
                have_range = 0;
                break;
            }
            released += range_count;
            have_range = 0;
        }
    }

    if (have_range) {
        range_count = range_last - range_first + 1;
        if (fmap_unpage_range(owner, range_first, range_last) == 0)
            released += range_count;
    }

    owner->aging_scanned_last  = scanned;
    owner->aging_released_last = released;
#else
    UNUSEDPARAM(m);
#endif
}

void r89_pcre_ready(struct r89_pcre_trace *t, fmap_t *map, const unsigned char *buffer)
{
    if (!t || !t->enabled) return;
    t->base=(uintptr_t)buffer;
    r89_pcre_note(t,"mapped-ready",0,"paged=%llu pager_present=%u nested_offset=%zu map_offset=%zu",
                  (unsigned long long)map->paged,map->pcre_pager!=NULL,map->nested_offset,map->offset);
#ifdef FMAP_HAVE_PCRE_PAGER
    if (map->pcre_pager) {
        fmap_pcre_pager_t *p=(fmap_pcre_pager_t *)map->pcre_pager;
        r89_pcre_note(t,"pager-ready",0,
            "pager_map=%llu pager_owner=%llu registered_base=%llu registered_bytes=%zu budget_pages=%llu page_size=%llu consumed=%u expected_epoch=%llu registered=%u thread_started=%u scratch_bytes=%zu zero_metadata_bytes=%zu",
            (unsigned long long)(uintptr_t)p->map,(unsigned long long)(uintptr_t)p->owner,
            (unsigned long long)(uintptr_t)p->owner->data,p->mapsz,
            (unsigned long long)p->budget_pages,(unsigned long long)p->owner->pgsz,
            p->consumed_source,(unsigned long long)p->consumed_epoch,p->registered,p->thread_started,p->scratchsz,p->zero_pages_size);
    }
#endif
}

void fmap_release_unlocked(fmap_t *m)
{
#ifdef ANONYMOUS_MAP
    fmap_t *owner;

    if (NULL == m) {
        return;
    }

    owner = fmap_aging_owner(m);
    if (!owner->aging || owner->pages == 0) {
        /* Duplicate maps snapshot this scalar when they are created, but the
         * bitmap and resident-page count belong to the aging owner. Keep the
         * caller's view current even when no release pass is needed. */
        if (m != owner)
            m->paged = owner->paged;
        return;
    }

    /* Unlike normal aging, this pass intentionally scans the complete
     * bitmap. It is called only after a whole-subject consumer has released
     * its pointer, so retaining those unlocked pages would defeat the
     * contiguous-subject residency contract. */
    fmap_release_gets_pages(owner, 0, owner->pages - 1);
    /* fmap_duplicate() copies paged by value. Release updates the shared
     * owner, so refresh this consumer before callers inspect its snapshot. */
    if (m != owner)
        m->paged = owner->paged;
#else
    UNUSEDPARAM(m);
#endif
}

static void fmap_readpage_rollback(fmap_t *owner, uint64_t first_page, uint64_t end_page)
{
    uint64_t page_count;
    uint64_t page;

    if (end_page <= first_page)
        return;

    page_count = end_page - first_page;
#ifdef ANONYMOUS_MAP
    if (owner->aging && fmap_unpage_range(owner, first_page, end_page - 1) == 0)
        return;
#endif

    for (page = first_page; page < end_page; page++)
        owner->bitmap[page] = FM_MASK_SEEN;
    if (page_count > owner->paged) {
        cli_errmsg("fmap_readpage: resident page accounting underflow after a read failure\n");
        owner->paged = 0;
    } else {
        owner->paged -= page_count;
    }
}

static bool consumed_replay_make_room(fmap_t *m, uint64_t first, uint64_t last);

static int fmap_readpage(fmap_t *m, uint64_t first_page, uint64_t count, uint64_t lock_count)
{
    size_t readsz = 0, eintr_off;
    char *pptr    = NULL, errtxt[256];
    uint64_t sbitmap;
    uint64_t i, page = first_page, force_read = 0;
    fmap_t *owner = fmap_aging_owner(m);
#ifdef C_LINUX
    struct fmap_consumed_ram *direct_owned = NULL;
#endif

#ifdef C_LINUX
    if (fmap_has_consumed_ram(m)) {
        if (!consumed_view_valid(m)) {
            consumed_guard_fail(m->handle);
            return 1;
        }
        /* A slice can end inside the root's final physical page. Always fill
         * the shared page using the root extent, never the slice's remainder;
         * otherwise a later root/neighbor read could reuse a partial cache. */
        m = owner;
        if (((struct fmap_consumed_ram *)m->handle)->direct_alias) {
            uint64_t offset, span;
            if (!m->pgsz || !count || first_page >= m->pages || count > m->pages - first_page ||
                first_page > UINT64_MAX / m->pgsz ||
                count > UINT64_MAX / m->pgsz) {
                consumed_guard_fail(m->handle);
                return 1;
            }
            offset = first_page * m->pgsz;
            span = count * m->pgsz;
            if (offset >= ((struct fmap_consumed_ram *)m->handle)->length) {
                consumed_guard_fail(m->handle);
                return 1;
            }
            if (span > ((struct fmap_consumed_ram *)m->handle)->length - offset)
                span = ((struct fmap_consumed_ram *)m->handle)->length - offset;
            if (!consumed_range_allowed(m, (size_t)offset, (size_t)span) ||
                m->pcre_pager != NULL)
                return 1;
            direct_owned = m->handle;
        }
    }
#endif
    if (fmap_has_owned_source(m) &&
        ((struct fmap_owned_handle *)m->handle)->consumed_replay &&
        (!count || first_page >= m->pages || count > m->pages - first_page ||
         !consumed_replay_make_room(m, first_page, first_page + count - 1)))
        return 1;
    if (!m->pgsz || fmap_align_items((uint64_t)m->real_len, m->pgsz) > m->pages) {
        cli_dbgmsg("fmap_readpage: size of file exceeds total prefaultible page size (unpacked file is too large)\n");
        return 1;
    }

    fmap_lock;
    for (i = 0; i < count; i++) { /* prefault */
        /* Not worth checking if the page is already paged, just ping each */
        /* Also not worth reusing the loop below */
        volatile char faultme;
        faultme = ((char *)m->data)[(first_page + i) * m->pgsz];
        (void)faultme; // silence "warning: variable ‘faultme’ set but not used"
    }
    fmap_unlock;
#ifdef C_LINUX
    if (direct_owned != NULL) {
        for (i = 0, page = first_page; i < count; i++, page++) {
            int lock = lock_count != 0;
            if (lock_count)
                lock_count--;
            sbitmap = m->bitmap[page];
            if (sbitmap & FM_MASK_PAGED) {
                if (lock) {
                    if (sbitmap & FM_MASK_LOCKED) {
                        if ((sbitmap & FM_MASK_COUNT) == FM_MASK_COUNT) {
                            cli_errmsg("fmap_readpage: lock count exceeded\n");
                            return 1;
                        }
                        m->bitmap[page]++;
                    } else {
                        m->bitmap[page] = FM_MASK_PAGED | FM_MASK_LOCKED | 1;
                    }
                } else if (!(sbitmap & FM_MASK_LOCKED)) {
                    m->bitmap[page] = FM_MASK_PAGED | FM_MASK_COUNT;
                }
            } else {
                m->bitmap[page] = lock ? (FM_MASK_PAGED | FM_MASK_LOCKED | 1)
                                       : (FM_MASK_PAGED | FM_MASK_COUNT);
                m->paged++;
            }
        }
        UNUSEDPARAM(direct_owned);
        return 0;
    }
#endif
    for (i = 0; i <= count; i++, page++) {
        int lock;
        if (lock_count) {
            lock_count--;
            lock = 1;
        } else
            lock = 0;
        if (i == count) {
            /* we count one page too much to flush pending reads */
            if (!pptr) return 0; /* if we have any */
            force_read = 1;
        } else if ((sbitmap = fmap_bitmap[page]) & FM_MASK_PAGED) {
            /* page already paged */
            if (lock) {
                /* we want locking */
                if (sbitmap & FM_MASK_LOCKED) {
                    /* page already locked */
                    sbitmap &= FM_MASK_COUNT;
                    if (sbitmap == FM_MASK_COUNT) { /* lock count already at max: fial! */
                        cli_errmsg("fmap_readpage: lock count exceeded\n");
                        return 1;
                    }
                    /* acceptable lock count: inc lock count */
                    fmap_bitmap[page]++;
                } else /* page not currently locked: set lock count = 1 */
                    fmap_bitmap[page] = 1 | FM_MASK_LOCKED | FM_MASK_PAGED;
            } else {
                /* we don't want locking */
                if (!(sbitmap & FM_MASK_LOCKED)) {
                    /* page is not locked: we reset aging to max */
                    fmap_bitmap[page] = FM_MASK_PAGED | FM_MASK_COUNT;
                }
            }
            if (!pptr) continue;
            force_read = 1;
        }

        if (force_read) {
            /* we have some pending reads to perform */
            if (m->handle_is_fd) {
                uint64_t j;
                int _fd = (int)(ptrdiff_t)m->handle;
                for (j = first_page; j < page; j++) {
                    if (fmap_bitmap[j] & FM_MASK_SEEN) {
                        /* page we've seen before: check mtime */
                        STATBUF st;
                        if (FSTAT(_fd, &st)) {
                            cli_strerror(errno, errtxt, sizeof(errtxt));
                            cli_warnmsg("fmap_readpage: fstat failed: %s\n", errtxt);
                            fmap_readpage_rollback(owner, first_page, page);
                            return 1;
                        }
                        if (m->mtime != (uint64_t)st.st_mtime) {
                            cli_warnmsg("fmap_readpage: file changed as we read it\n");
                            fmap_readpage_rollback(owner, first_page, page);
                            return 1;
                        }
                        break;
                    }
                }
            }

            eintr_off = 0;
            while (readsz) {
                ssize_t got;
                uint64_t page_offset;
                uint64_t target_offset;

                if (first_page > UINT64_MAX / m->pgsz) {
                    cli_errmsg("fmap_readpage: page offset overflow\n");
                    fmap_readpage_rollback(owner, first_page, page);
                    return 1;
                }
                page_offset = first_page * m->pgsz;
                if ((uint64_t)m->offset > UINT64_MAX - page_offset ||
                    eintr_off > UINT64_MAX - page_offset - (uint64_t)m->offset) {
                    cli_errmsg("fmap_readpage: read offset overflow\n");
                    fmap_readpage_rollback(owner, first_page, page);
                    return 1;
                }
                target_offset = page_offset + (uint64_t)m->offset + eintr_off;
                if ((off_t)target_offset < 0 || (uint64_t)(off_t)target_offset != target_offset) {
                    cli_errmsg("fmap_readpage: read offset is not representable by off_t\n");
                    fmap_readpage_rollback(owner, first_page, page);
                    return 1;
                }
                got = m->pread_cb(m->handle, pptr, readsz, (off_t)target_offset);

                if (got < 0 && errno == EINTR)
                    continue;

                if (got > 0) {
                    pptr += got;
                    eintr_off += got;
                    readsz -= got;
                    continue;
                }

                if (got < 0) {
                    cli_strerror(errno, errtxt, sizeof(errtxt));
                    cli_errmsg("fmap_readpage: pread error: %s\n", errtxt);
                } else {
                    cli_warnmsg("fmap_readpage: pread fail: asked for %zu bytes @ offset " STDu64 ", got %zd\n", readsz, target_offset, got);
                }
                fmap_readpage_rollback(owner, first_page, page);
                return 1;
            }

            pptr       = NULL;
            force_read = 0;
            readsz     = 0;
            continue;
        }

        /* page is not already paged */
        if (!pptr) {
            /* set a new start for pending reads if we don't have one */
            pptr       = (char *)m->data + page * m->pgsz;
            first_page = page;
        }
        if ((page == m->pages - 1) && (m->real_len % m->pgsz))
            readsz += m->real_len % m->pgsz;
        else
            readsz += m->pgsz;
        if (lock) /* lock requested: set paged, lock page and set lock count to 1 */
            fmap_bitmap[page] = FM_MASK_PAGED | FM_MASK_LOCKED | 1;
        else /* no locking: set paged and set aging to max */
            fmap_bitmap[page] = FM_MASK_PAGED | FM_MASK_COUNT;
        owner->paged++;
    }
    return 0;
}

/* Experimental hard cap for ordinary consumed-source replay reads. Unlike
 * aging thresholds, this reserves room for the entire requested page range
 * before the callback can populate any new page. Callers must serialize map
 * accesses and must not use this path concurrently with the PCRE pager. */
static uint64_t replay_room_calls, replay_room_scanned, replay_room_evictions;
static bool consumed_replay_make_room(fmap_t *m, uint64_t first, uint64_t last)
{
#ifdef ANONYMOUS_MAP
    const uint64_t budget_bytes = (uint64_t)64 * 1024 * 1024;
    struct fmap_owned_handle *owned = m->handle;
    uint64_t budget, missing = 0, page, scanned = 0, evicted = 0, call_number;
    if (!m->aging || m->aging_owner != m || m->pcre_pager || !m->pgsz ||
        !m->pages || first > last || last >= m->pages)
        goto refuse;
    budget = budget_bytes / m->pgsz;
    if (!budget || last - first + 1 > budget || m->paged > budget)
        goto refuse;
    for (page = first; page <= last; ++page)
        if (!(m->bitmap[page] & FM_MASK_PAGED))
            ++missing;
    if (missing > budget)
        goto refuse;
    /* Bounded memory, not bounded work: inspect at most the complete bitmap.
     * Never evict the requested range or a locked page. */
    while (m->paged > budget - missing && scanned < m->pages) {
        uint64_t candidate = m->aging_cursor;
        uint32_t state;
        if (candidate >= m->pages) candidate = 0;
        m->aging_cursor = candidate + 1 == m->pages ? 0 : candidate + 1;
        ++scanned;
        if (candidate >= first && candidate <= last)
            continue;
        state = m->bitmap[candidate];
        if ((state & (FM_MASK_PAGED | FM_MASK_LOCKED)) == FM_MASK_PAGED) {
            if (fmap_unpage_range(m, candidate, candidate) != 0)
                goto refuse;
            ++evicted;
        }
    }
    if (m->paged <= budget - missing) {
        __atomic_add_fetch(&replay_room_scanned, scanned, __ATOMIC_RELAXED);
        __atomic_add_fetch(&replay_room_evictions, evicted, __ATOMIC_RELAXED);
        call_number = __atomic_add_fetch(&replay_room_calls, 1, __ATOMIC_RELAXED);
        if ((call_number & 4095U) == 0)
            cli_dbgmsg("RAM_REPLAY_ROOM calls=" STDu64 " scanned=" STDu64 " evictions=" STDu64 "\n",
                       call_number, __atomic_load_n(&replay_room_scanned, __ATOMIC_RELAXED),
                       __atomic_load_n(&replay_room_evictions, __ATOMIC_RELAXED));
        return true;
    }
refuse:
    owned_guard_failed(owned);
    errno = ENOSPC;
    return false;
#else
    UNUSEDPARAM(m); UNUSEDPARAM(first); UNUSEDPARAM(last);
    errno = ENOTSUP;
    return false;
#endif
}

static bool owned_range_allowed(fmap_t *m, size_t at, size_t len)
{
    struct fmap_owned_handle *owned;
    if (cli_ram_residency_is_terminal()) return false;
#ifdef C_LINUX
    if (fmap_has_consumed_ram(m))
        return consumed_range_allowed(m, at, len);
#endif
    if (!fmap_has_owned_source(m))
        return true;
    owned = m->handle;
    if (owned->consumed_replay && !owned_replay_source_valid(owned)) {
        owned_guard_failed(owned);
        errno = ESTALE;
        return false;
    }
    if (owned->read_guard &&
        owned->read_guard(owned->guard_context, at, len) != CL_SUCCESS) {
        owned_guard_failed(owned);
        errno = EIO;
        return false;
    }
    return true;
}

static const void *handle_need(fmap_t *m, size_t at, size_t len, int lock)
{
    uint64_t first_page, last_page, lock_count;
    char *ret;

    if (cli_ram_residency_is_terminal()) return NULL;
    if (!len)
        return NULL;

    if (!fmap_add_size(at, m->nested_offset, &at) ||
        !fmap_range_contained(m->nested_offset, m->len, at, len, false))
        return NULL;

    if (!owned_range_allowed(m, at, len))
        return NULL;

    fmap_aging(m);

    first_page = fmap_which_page(m, at);
    last_page  = fmap_which_page(m, at + (len - 1));
    lock_count = (lock != 0) * (last_page - first_page + 1);
#ifdef READAHED_PAGES
    /* A guarded owner may have retired a neighboring page. Do not fetch it
     * speculatively when the requested range itself is still live. */
    if (!fmap_has_consumed_ram(m) &&
        (!fmap_has_owned_source(m) ||
         (!((struct fmap_owned_handle *)m->handle)->consumed_replay &&
          ((struct fmap_owned_handle *)m->handle)->read_guard == NULL))) {
        last_page += READAHED_PAGES;
        if (last_page >= m->pages) last_page = m->pages - 1;
    }
#endif

    if (fmap_readpage(m, first_page, last_page - first_page + 1, lock_count))
        return NULL;

    ret = (char *)m->data + at;
    return (void *)ret;
}

static void fmap_unneed_page(fmap_t *m, uint64_t page)
{
    uint64_t s = fmap_bitmap[page];

    if ((s & (FM_MASK_PAGED | FM_MASK_LOCKED)) == (FM_MASK_PAGED | FM_MASK_LOCKED)) {
        /* page is paged and locked: check lock count */
        s &= FM_MASK_COUNT;
        if (s > 1) /* locked more than once: dec lock count */
            fmap_bitmap[page]--;
        else if (s == 1) /* only one lock left: unlock and begin aging */
            fmap_bitmap[page] = FM_MASK_COUNT | FM_MASK_PAGED;
        else
            cli_errmsg("fmap_unneed: inconsistent map state\n");
        return;
    }
    cli_warnmsg("fmap_unneed: unneed on a unlocked page\n");
    return;
}

static void handle_unneed_off(fmap_t *m, size_t at, size_t len)
{
    uint64_t i, first_page, last_page;
    if (!m->aging) return;
    if (!len) {
        cli_warnmsg("fmap_unneed: attempted void unneed\n");
        return;
    }

    if (!fmap_add_size(at, m->nested_offset, &at) ||
        !fmap_range_contained(m->nested_offset, m->len, at, len, false)) {
        cli_warnmsg("fmap: attempted oof unneed\n");
        return;
    }

    first_page = fmap_which_page(m, at);
    last_page  = fmap_which_page(m, at + (len - 1));

    for (i = first_page; i <= last_page; i++) {
        fmap_unneed_page(m, i);
    }
}

static void unmap_mmap(fmap_t *m)
{
#ifdef ANONYMOUS_MAP
    size_t len = m->pages * m->pgsz;
    fmap_lock;
    if (munmap((void *)m->data, len) == -1) /* munmap() failed */
        cli_warnmsg("fmap_free: unable to unmap memory segment at address: %p with length: %zu\n", (void *)m->data, len);
    fmap_unlock;
#else
    UNUSEDPARAM(m);
#endif
}

static void unmap_malloc(fmap_t *m)
{
    if (NULL != m) {
        if (NULL != m->name) {
            free(m->name);
        }
        if (NULL != m->path) {
            free(m->path);
        }
        free((void *)m);
    }
}

static const void *handle_need_offstr(fmap_t *m, size_t at, size_t len_hint)
{
    uint64_t i, first_page, last_page;
    void *ptr;

    if (cli_ram_residency_is_terminal()) return NULL;
    if (!fmap_add_size(at, m->nested_offset, &at) || at > m->real_len)
        return NULL;

    if (!len_hint || len_hint > m->real_len - at)
        len_hint = m->real_len - at;

    if (!fmap_range_contained(m->nested_offset, m->len, at, len_hint, false))
        return NULL;

    if (!owned_range_allowed(m, at, len_hint))
        return NULL;

    ptr = (void *)((char *)m->data + at);

    fmap_aging(m);

    first_page = fmap_which_page(m, at);
    last_page  = fmap_which_page(m, at + (len_hint - 1));

    for (i = first_page; i <= last_page; i++) {
        char *thispage = (char *)m->data + i * m->pgsz;
        uint64_t scanat, scansz;

        if (fmap_readpage(m, i, 1, 1)) {
            last_page = i - 1;
            break;
        }
        if (i == first_page) {
            scanat = at % m->pgsz;
            scansz = MIN(len_hint, m->pgsz - scanat);
        } else {
            scanat = 0;
            scansz = MIN(len_hint, m->pgsz);
        }
        len_hint -= scansz;
        if (memchr(&thispage[scanat], 0, scansz))
            return ptr;
    }
    for (i = first_page; i <= last_page; i++)
        fmap_unneed_page(m, i);
    return NULL;
}

static const void *handle_gets(fmap_t *m, char *dst, size_t *at, size_t max_len)
{
    uint64_t i, first_page, last_page;
    size_t start_at;
    size_t real_start;
    char *src;
    char *endptr = NULL;
    size_t len;
    size_t fullen;

    if (cli_ram_residency_is_terminal()) return NULL;
    if (NULL == m || NULL == dst || NULL == at || max_len == 0 ||
        *at > m->len || *at == m->len ||
        !fmap_add_size(*at, m->nested_offset, &real_start))
        return NULL;

    len = MIN(max_len - 1, m->len - *at);
    if (len == 0) {
        dst[0] = '\0';
        return dst;
    }
    if (!fmap_range_contained(m->nested_offset, m->len, real_start, len, false))
        return NULL;

    if (!owned_range_allowed(m, real_start, len))
        return NULL;

    start_at = *at;
    fullen   = len;
    src      = (char *)m->data + real_start;

    fmap_aging(m);

    first_page = fmap_which_page(m, real_start);
    last_page  = fmap_which_page(m, real_start + (len - 1));

    for (i = first_page; i <= last_page; i++) {
        char *thispage = (char *)m->data + i * m->pgsz;
        uint64_t scanat, scansz;

        if (fmap_readpage(m, i, 1, 0)) {
#ifdef ANONYMOUS_MAP
            if (m->aging)
                fmap_release_gets_pages(m, first_page, i);
#endif
            return NULL;
        }

        if (i == first_page) {
            scanat = real_start % m->pgsz;
            scansz = MIN(len, m->pgsz - scanat);
        } else {
            scanat = 0;
            scansz = MIN(len, m->pgsz);
        }
        len -= scansz;

        if ((endptr = memchr(&thispage[scanat], '\n', scansz))) {
            endptr++;
            break;
        }
    }
    if (endptr) {
        memcpy(dst, src, endptr - src);
        dst[endptr - src] = '\0';
        *at += endptr - src;
    } else {
        memcpy(dst, src, fullen);
        dst[fullen] = '\0';
        *at += fullen;
    }

#ifdef ANONYMOUS_MAP
    if (m->aging && *at > start_at) {
        size_t release_start;
        size_t release_end;

        if (fmap_add_size(start_at, m->nested_offset, &release_start) &&
            fmap_add_size(*at, m->nested_offset, &release_end)) {
            uint64_t release_first = fmap_which_page(m, release_start);
            uint64_t release_last  = fmap_which_page(m, release_end - 1);

            fmap_release_gets_pages(m, release_first, release_last);
        }
    }
#endif

    return dst;
}

/* vvvvv MEMORY STUFF BELOW vvvvv */

static const void *mem_need(fmap_t *m, size_t at, size_t len, int lock);
static void mem_unneed_off(fmap_t *m, size_t at, size_t len);
static const void *mem_need_offstr(fmap_t *m, size_t at, size_t len_hint);
static const void *mem_gets(fmap_t *m, char *dst, size_t *at, size_t max_len);

fmap_t *fmap_open_memory(const void *start, size_t len, const char *name)
{
    cl_error_t status = CL_ERROR;

    if (start == NULL && len != 0) {
        cli_warnmsg("fmap: attempted non-empty mapping without backing memory\n");
        return NULL;
    }

    int pgsz     = cli_getpagesize();
    cl_fmap_t *m = calloc(1, sizeof(*m));
    if (!m) {
        cli_warnmsg("fmap: map allocation failed\n");
        goto done;
    }
    m->data        = start;
    m->len         = len;
    m->real_len    = len;
    m->pgsz        = pgsz;
    m->pages       = fmap_align_items(len, pgsz);
    m->aging_owner = m;
    m->unmap       = unmap_malloc;
    m->need        = mem_need;
    m->need_offstr = mem_need_offstr;
    m->gets        = mem_gets;
    m->unneed_off  = mem_unneed_off;

    if (NULL != name) {
        /* Copy the name, if one is given */
        m->name = cli_safer_strdup(name);
        if (NULL == m->name) {
            cli_warnmsg("fmap: failed to duplicate map name\n");
            goto done;
        }
    }

    status = CL_SUCCESS;

done:
    if (CL_SUCCESS != status) {
        if (NULL != m) {
            if (NULL != m->name) {
                free(m->name);
            }
            free(m);
            m = NULL;
        }
    }

    return m;
}

static const void *mem_need(fmap_t *m, size_t at, size_t len, int lock)
{
    UNUSEDPARAM(lock);
    if (cli_ram_residency_is_terminal()) return NULL;
    if (!len) {
        return NULL;
    }
    if (!fmap_add_size(at, m->nested_offset, &at) ||
        !fmap_range_contained(m->nested_offset, m->len, at, len, false)) {
        return NULL;
    }

    return (void *)((char *)m->data + at);
}

static void mem_unneed_off(fmap_t *m, size_t at, size_t len)
{
    UNUSEDPARAM(m);
    UNUSEDPARAM(at);
    UNUSEDPARAM(len);
}

static const void *mem_need_offstr(fmap_t *m, size_t at, size_t len_hint)
{
    char *ptr;

    if (cli_ram_residency_is_terminal()) return NULL;
    if (!fmap_add_size(at, m->nested_offset, &at) || at > m->real_len)
        return NULL;

    if (!len_hint || len_hint > m->real_len - at)
        len_hint = m->real_len - at;

    if (!fmap_range_contained(m->nested_offset, m->len, at, len_hint, false))
        return NULL;

    ptr = (char *)m->data + at;

    if (memchr(ptr, 0, len_hint))
        return (void *)ptr;
    return NULL;
}

static const void *mem_gets(fmap_t *m, char *dst, size_t *at, size_t max_len)
{
    size_t real_start;
    char *src;
    char *endptr = NULL;
    size_t len;

    if (cli_ram_residency_is_terminal()) return NULL;
    if (NULL == m || NULL == dst || NULL == at || max_len == 0 ||
        *at > m->len || *at == m->len ||
        !fmap_add_size(*at, m->nested_offset, &real_start))
        return NULL;

    len = MIN(max_len - 1, m->len - *at);
    if (len == 0) {
        dst[0] = '\0';
        return dst;
    }
    if (!fmap_range_contained(m->nested_offset, m->len, real_start, len, false))
        return NULL;

    src = (char *)m->data + real_start;

    if ((endptr = memchr(src, '\n', len))) {
        endptr++;
        memcpy(dst, src, endptr - src);
        dst[endptr - src] = '\0';
        *at += endptr - src;
    } else {
        memcpy(dst, src, len);
        dst[len] = '\0';
        *at += len;
    }
    return dst;
}

fmap_t *fmap_new(int fd, off_t offset, size_t len, const char *name, const char *path)
{
    int unused;
    return fmap_check_empty(fd, offset, len, &unused, name, path);
}

static inline uint64_t fmap_align_items(uint64_t sz, uint64_t al)
{
    return sz / al + (sz % al != 0);
}

static inline uint64_t fmap_align_to(uint64_t sz, uint64_t al)
{
    return al * fmap_align_items(sz, al);
}

static inline fmap_t *fmap_aging_owner(fmap_t *m)
{
    return m->aging_owner ? m->aging_owner : m;
}

static inline uint64_t fmap_which_page(fmap_t *m, size_t at)
{
    return at / m->pgsz;
}

static cl_error_t fmap_dump_cleanup(int *tmpfd, char **tmpname, cl_error_t status)
{
    cl_error_t cleanup_status = CL_SUCCESS;

    if (tmpfd != NULL && *tmpfd >= 0) {
        if (close(*tmpfd) == -1)
            cleanup_status = CL_EWRITE;
        *tmpfd = -1;
    }

    if (tmpname != NULL && *tmpname != NULL) {
        if (cli_unlink(*tmpname) != 0 && cleanup_status == CL_SUCCESS)
            cleanup_status = CL_EUNLINK;
        free(*tmpname);
        *tmpname = NULL;
    }

    if (cleanup_status == CL_SUCCESS)
        return status;
    if (status == CL_SUCCESS || status == CL_VERIFIED || status == CL_BREAK)
        return cleanup_status;
    return status;
}

cl_error_t fmap_dump_to_file(fmap_t *map, const char *filepath, const char *tmpdir, char **outname, int *outfd, size_t start_offset, size_t end_offset)
{
    cl_error_t ret = CL_EARG;

    char *filebase = NULL;
    char *prefix   = NULL;

    char *tmpname = NULL;
    int tmpfd     = -1;

    size_t pos = 0, len = 0, bytes_remaining = 0, write_size = 0;

    if (map == NULL || outname == NULL || outfd == NULL)
        return CL_ENULLARG;

    /* Never leave caller-visible output state ambiguous when admission or
     * staging fails. The caller owns any prior outputs and must release them
     * before starting another dump. */
    *outname = NULL;
    *outfd   = -1;

    /* The public offsets are relative to the accessible fmap.  Use map->len
     * so nested and sliced maps cannot stage bytes outside their visible range. */
    if ((start_offset > map->len) || (end_offset < start_offset)) {
        cli_dbgmsg("fmap_dump_to_file: Invalid offset arguments: start %zu, end %zu\n", start_offset, end_offset);
        return ret;
    }

    pos = start_offset;
    if (end_offset == SIZE_MAX)
        end_offset = map->len;
    else
        end_offset = MIN(end_offset, map->len);
    bytes_remaining = end_offset - start_offset;

    /* Create a filename prefix that includes the original filename, if available */
    if (filepath != NULL) {
        if (CL_SUCCESS != cli_basename(filepath, strlen(filepath), &filebase, true /* posix_support_backslash_pathsep */)) {
            cli_dbgmsg("fmap_dump_to_file: Unable to determine basename from filepath.\n");
        } else if ((start_offset != 0) && (end_offset != map->len)) {
            /* If we're only dumping a portion of the file, include the offsets in the prefix,...
             * e.g. tmp filename will become something like:  filebase.500-1200.<randhex> */
            size_t prefix_len = strlen(filebase) + 1 + SIZE_T_CHARLEN + 1 + SIZE_T_CHARLEN + 1;
            prefix            = malloc(prefix_len);
            if (NULL == prefix) {
                cli_errmsg("fmap_dump_to_file: Failed to allocate memory for tempfile prefix.\n");
                free(filebase);
                return CL_EMEM;
            }
            snprintf(prefix, prefix_len, "%s.%zu-%zu", filebase, start_offset, end_offset);

            free(filebase);
            filebase = NULL;
        } else {
            /* Else if we're dumping the whole thing, use the filebase as the prefix */
            prefix   = filebase;
            filebase = NULL;
        }
    }

    cli_dbgmsg("fmap_dump_to_file: dumping fmap not backed by file...\n");
    ret = cli_gentempfd_with_prefix(tmpdir, prefix, &tmpname, &tmpfd);
    if (ret != CL_SUCCESS) {
        cli_dbgmsg("fmap_dump_to_file: failed to generate temporary file.\n");
        if (NULL != prefix) {
            free(prefix);
            prefix = NULL;
        }
        return ret;
    }

    if (NULL != prefix) {
        free(prefix);
        prefix = NULL;
    }

    do {
        const char *b;
        len        = 0;
        write_size = MIN(BUFSIZ, bytes_remaining);

        b = fmap_need_off_once_len(map, pos, write_size, &len);
        pos += len;
        if (b && (len > 0)) {
            if (cli_writen(tmpfd, b, len) != len) {
                cli_warnmsg("fmap_dump_to_file: write failed to %s!\n", tmpname);
                return fmap_dump_cleanup(&tmpfd, &tmpname, CL_EWRITE);
            }
        }
        if (len <= bytes_remaining) {
            bytes_remaining -= len;
        } else {
            bytes_remaining = 0;
        }
    } while ((len > 0) && (bytes_remaining > 0));

    if (bytes_remaining != 0) {
        cli_warnmsg("fmap_dump_to_file: mapped read ended before the requested range was copied\n");
        return fmap_dump_cleanup(&tmpfd, &tmpname, CL_EREAD);
    }

    if (lseek(tmpfd, 0, SEEK_SET) == -1) {
        cli_warnmsg("fmap_dump_to_file: lseek failed for staged fmap %s\n", tmpname);
        return fmap_dump_cleanup(&tmpfd, &tmpname, CL_ESEEK);
    }

    *outname = tmpname;
    *outfd   = tmpfd;
    return CL_SUCCESS;
}

int fmap_fd(fmap_t *m)
{
    int fd;
    if (NULL == m) {
        cli_errmsg("fmap_fd: Attempted to get fd for NULL fmap\n");
        return -1;
    }
    if (!m->handle_is_fd) {
        return -1;
    }
    fd = (int)(ptrdiff_t)m->handle;
    if (lseek(fd, 0, SEEK_SET) == (off_t)-1)
        return -1;
    return fd;
}

static bool fmap_hash_to_hex(const uint8_t *hash, size_t hash_len,
                             char *output, size_t output_size)
{
    static const char hex_digits[] = "0123456789abcdef";
    size_t i;

    if (NULL == hash || NULL == output || 0 == output_size ||
        hash_len > (output_size - 1) / 2) {
        return false;
    }

    for (i = 0; i < hash_len; i++) {
        output[i * 2]     = hex_digits[(hash[i] >> 4) & 0x0f];
        output[i * 2 + 1] = hex_digits[hash[i] & 0x0f];
    }
    output[hash_len * 2] = '\0';
    return true;
}

cl_error_t fmap_set_hash(fmap_t *map, const uint8_t *hash, cli_hash_type_t type)
{
    cl_error_t status = CL_ERROR;

    if (NULL == map) {
        cli_errmsg("fmap_set_hash: Attempted to set hash for NULL fmap\n");
        status = CL_EARG;
        goto done;
    }
    if (NULL == hash) {
        cli_errmsg("fmap_set_hash: Attempted to set hash to NULL\n");
        status = CL_EARG;
        goto done;
    }

    if (type >= CLI_HASH_AVAIL_TYPES) {
        cli_errmsg("fmap_set_hash: Unsupported hash type %u\n", type);
        status = CL_EARG;
        goto done;
    }

    memcpy(map->hash[type], hash, cli_hash_len(type));
    map->have_hash[type] = true;
    status               = CL_SUCCESS;

    if (cli_debug_flag) {
        // Convert the hash to a hex string for logging
        char hash_string[CLI_HASHLEN_MAX * 2 + 1] = {0};
        size_t hash_len                           = cli_hash_len(type);

        if (!fmap_hash_to_hex(map->hash[type], hash_len, hash_string, sizeof(hash_string))) {
            cli_errmsg("fmap_set_hash: hash length %zu exceeds debug buffer\n", hash_len);
        } else {
            cli_dbgmsg("fmap_set_hash: set %s hash: %s\n", cli_hash_name(type), hash_string);
        }
    }

done:
    return status;
}

cl_error_t fmap_will_need_hash_later(fmap_t *map, cli_hash_type_t type)
{
    cl_error_t status = CL_ERROR;

    if (NULL == map) {
        cli_errmsg("fmap_will_need_hash_later: Attempted to set hash for NULL fmap\n");
        status = CL_EARG;
        goto done;
    }

    if (type >= CLI_HASH_AVAIL_TYPES) {
        cli_errmsg("fmap_will_need_hash_later: Unsupported hash type %u\n", type);
        status = CL_EARG;
        goto done;
    }

    /* set flags */
    map->will_need_hash[type] = true;
    status                    = CL_SUCCESS;

done:
    return status;
}

cl_error_t fmap_get_hash_ctx(fmap_t *map, unsigned char **hash, cli_hash_type_t type, cli_ctx *ctx)
{
    cl_error_t status = CL_ERROR;
    size_t todo, at = 0;
    void *hashctx[CLI_HASH_AVAIL_TYPES] = {NULL};
    cli_hash_type_t hash_type;

    if (NULL == map || NULL == hash) {
        cli_errmsg("fmap_get_hash: NULL argument\n");
        return CL_ENULLARG;
    }

    if (type >= CLI_HASH_AVAIL_TYPES) {
        cli_errmsg("fmap_get_hash: Unsupported hash type %u\n", type);
        status = CL_EARG;
        goto done;
    }

    if (ctx && cli_checktimelimit(ctx) != CL_SUCCESS) {
        cli_mark_scan_incomplete(ctx, "fmap hash calculation reached the configured time limit");
        status = CL_ETIMEOUT;
        goto done;
    }

#ifdef C_LINUX
    if (fmap_original_ancestor_state(map) != FMAP_ORIGINAL_UNOWNED &&
        fmap_original_ancestor_state(map) != FMAP_ORIGINAL_PHYSICAL) {
        struct fmap_consumed_ram *owned = map->handle;
        struct fmap_original_transition observed;
        const unsigned char *original = NULL;
        size_t original_size = 0;
        if (map != owned->root) { status = CL_EARG; goto done; }
        status = fmap_original_transition_snapshot(owned->root, owned->transition_owner_slot, &observed);
        if (status == CL_SUCCESS && observed.member_state != FMAP_TRANSITION_MEMBER_CLOSED_VERIFIED)
            status = CL_EBUSY;
        if (status != CL_SUCCESS) {
            if (ctx) cli_mark_scan_incomplete(ctx, "metadata original output integrity unavailable");
            goto done;
        }
        switch (type) {
            case CLI_HASH_MD5: original = observed.transaction.original_md5; original_size = 16; break;
            case CLI_HASH_SHA1: original = observed.transaction.original_sha1; original_size = 20; break;
            case CLI_HASH_SHA2_256: original = observed.transaction.original_sha256; original_size = 32; break;
            default: status = CL_EARG; goto done;
        }
        /* Authentic transaction carries the pre-mutation sealed ORIGINAL R
         * digests, not fresh admitted member N or normalized same-length bytes.
         * No cached-value shortcut, no raw/FD fallback, output only on success. */
        memcpy(map->hash[type], original, original_size);
        map->have_hash[type] = true;
        *hash = map->hash[type];
        status = CL_SUCCESS;
        goto done;
    }
#endif
    if (fmap_owned_read_guard_failed(map)) {
        if (ctx)
            cli_mark_scan_incomplete(ctx, "owned fmap read guard rejected a required read");
        status = CL_EREAD;
        goto done;
    }

#ifdef C_LINUX
    if (fmap_has_consumed_ram(map)) {
        struct fmap_consumed_ram *owned = map->handle;
        if (map == owned->root && owned->original_hashes_sealed) {
            enum roi_hash_kind kind;
            enum roi_status result;
            unsigned char digest[32];
            size_t length;
            switch (type) {
                case CLI_HASH_MD5: kind = ROI_HASH_MD5; length = 16; break;
                case CLI_HASH_SHA1: kind = ROI_HASH_SHA1; length = 20; break;
                case CLI_HASH_SHA2_256: kind = ROI_HASH_SHA256; length = 32; break;
                default: status = CL_EARG; goto done;
            }
            result = consumed_owner_result(owned, roi_get_original_hash(owned->input, owned->expected_epoch,
                                           kind, digest, length));
            if (result != ROI_OK) {
                consumed_guard_fail(owned);
                if (ctx)
                    cli_mark_scan_incomplete(ctx, "sealed original fmap digest unavailable");
                status = consumed_roi_status(result);
                goto done;
            }
            memcpy(map->hash[type], digest, length);
            map->have_hash[type] = true;
            goto complete;
        }
        /* Aliases, including full-extent aliases, never use the root seal.
         * Even their cached hashes require their complete slice to be live. */
        if (!consumed_range_allowed(map, map->nested_offset, map->len)) {
            if (ctx)
                cli_mark_scan_incomplete(ctx, "owned fmap hash range is unavailable");
            status = CL_EREAD;
            goto done;
        }
    }
#endif

    /* If we already have the hash, just return it */
    if (map->have_hash[type]) {
        goto complete;
    }

    /* Metadata-only maps are used for fail-closed preflight results. They
     * carry the subject size but intentionally have no data-access callback,
     * so hashing them would otherwise call through a NULL function pointer. */
    if (NULL == map->need) {
        cli_dbgmsg("fmap_get_hash: map has no data-access callback\n");
        cli_mark_scan_incomplete(ctx, "fmap hash input could not be read completely");
        return CL_EREAD;
    }

    todo = map->len;

    map->will_need_hash[type] = true;

    /*
     * Need to calculate the requested hash and maybe others, as well.
     */

    /* Initialize hash contexts for all needed hash types */
    for (hash_type = CLI_HASH_MD5; hash_type < CLI_HASH_AVAIL_TYPES; hash_type++) {
        if (map->will_need_hash[hash_type] && !map->have_hash[hash_type]) {
            const char *hash_name = cli_hash_name(hash_type);

            hashctx[hash_type] = cl_hash_init(hash_name);
            if (NULL == hashctx[hash_type]) {
                cli_errmsg("fmap_get_hash: error initializing %s hash context\n", hash_name);
                cli_mark_scan_incomplete(ctx, "fmap hash digest could not be initialized");
                status = CL_EARG;
                goto done;
            }
        }
    }

    while (todo) {
        const void *buf;
        size_t readme = todo < 1024 * 1024 * 10 ? todo : 1024 * 1024 * 10;

        if (ctx && cli_checktimelimit(ctx) != CL_SUCCESS) {
            cli_mark_scan_incomplete(ctx, "fmap hash calculation reached the configured time limit");
            status = CL_ETIMEOUT;
            goto done;
        }

        if (!(buf = fmap_need_off_once(map, at, readme))) {
            cli_errmsg("fmap_get_hash: error reading while generating hash!\n");
            cli_mark_scan_incomplete(ctx, "fmap hash input could not be read completely");
            status = CL_EREAD;
            goto done;
        }

        todo -= readme;
        at += readme;

        for (hash_type = CLI_HASH_MD5; hash_type < CLI_HASH_AVAIL_TYPES; hash_type++) {
            if (map->will_need_hash[hash_type] && !map->have_hash[hash_type]) {
                if (cl_update_hash(hashctx[hash_type], buf, readme)) {
                    const char *hash_name = cli_hash_name(hash_type);
                    cli_errmsg("fmap_get_hash: error calculating %s hash!\n", hash_name);
                    cli_mark_scan_incomplete(ctx, "fmap hash digest could not be calculated completely");
                    status = CL_EREAD;
                    goto done;
                }
            }
        }
    }

    for (hash_type = CLI_HASH_MD5; hash_type < CLI_HASH_AVAIL_TYPES; hash_type++) {
        if (map->will_need_hash[hash_type] && !map->have_hash[hash_type]) {
            if (cl_finish_hash(hashctx[hash_type], map->hash[hash_type]) != 0) {
                /* cl_finish_hash() consumes the context even when the digest
                 * finalization fails. Do not let cleanup reuse it or publish
                 * the untrusted output as a cached hash. */
                hashctx[hash_type] = NULL;
                cli_mark_scan_incomplete(ctx, "fmap hash digest could not be finalized completely");
                status = CL_EREAD;
                goto done;
            }

            hashctx[hash_type] = NULL;
            map->have_hash[hash_type] = true;

            /* hashctx is finished, don't need to destroy it later */

            if (cli_debug_flag) {
                // Convert the hash to a hex string for logging
                char hash_string[CLI_HASHLEN_MAX * 2 + 1] = {0};
                size_t hash_len                           = cli_hash_len(hash_type);

                if (!fmap_hash_to_hex(map->hash[hash_type], hash_len, hash_string, sizeof(hash_string))) {
                    cli_errmsg("fmap_get_hash: hash length %zu exceeds debug buffer\n", hash_len);
                } else {
                    cli_dbgmsg("fmap_get_hash: calculated %s hash: %s\n", cli_hash_name(hash_type), hash_string);
                }
            }
        }
    }

complete:

#ifdef C_LINUX
    if (fmap_has_consumed_ram(map)) {
        struct fmap_consumed_ram *owned = map->handle;
        if (!(map == owned->root && owned->original_hashes_sealed) &&
            !consumed_range_allowed(map, map->nested_offset, map->len)) {
            if (ctx)
                cli_mark_scan_incomplete(ctx, "owned fmap hash range is unavailable");
            status = CL_EREAD;
            goto done;
        }
    }
#endif
    if (fmap_owned_read_guard_failed(map)) {
        if (ctx)
            cli_mark_scan_incomplete(ctx, "owned fmap read guard rejected a required read");
        status = CL_EREAD;
        goto done;
    }
    *hash  = map->hash[type];
    status = CL_SUCCESS;

done:

    for (hash_type = CLI_HASH_MD5; hash_type < CLI_HASH_AVAIL_TYPES; hash_type++) {
        if (NULL != hashctx[hash_type]) {
            cl_hash_destroy(hashctx[hash_type]);
        }
    }

    return status;
}

cl_error_t fmap_get_hash(fmap_t *map, unsigned char **hash, cli_hash_type_t type)
{
    return fmap_get_hash_ctx(map, hash, type, NULL);
}

/*
 * Public API functions.
 */

extern cl_fmap_t *cl_fmap_open_handle(
    void *handle,
    size_t offset,
    size_t len,
    clcb_pread pread_cb,
    int use_aging)
{
    return fmap_open_handle(handle, offset, len, pread_cb, use_aging);
}

extern cl_fmap_t *cl_fmap_open_memory(const void *start, size_t len)
{
    return (cl_fmap_t *)fmap_open_memory(start, len, NULL);
}

extern cl_error_t cl_fmap_set_name(cl_fmap_t *map, const char *name)
{
    cl_error_t status = CL_ERROR;

    if (!map || !name) {
        status = CL_ENULLARG;
        goto done;
    }

    free(map->name);

    map->name = cli_safer_strdup(name);
    if (!map->name) {
        status = CL_EMEM;
        goto done;
    }

    status = CL_SUCCESS;

done:
    return status;
}

extern cl_error_t cl_fmap_get_name(cl_fmap_t *map, const char **name_out)
{
    cl_error_t status = CL_ERROR;

    if (!map || !name_out) {
        status = CL_ENULLARG;
        goto done;
    }

    *name_out = map->name;
    status    = CL_SUCCESS;

done:
    return status;
}

extern cl_error_t cl_fmap_set_path(cl_fmap_t *map, const char *path)
{
    cl_error_t status = CL_ERROR;

    if (!map || !path) {
        status = CL_ENULLARG;
        goto done;
    }

    free(map->path);

    map->path = cli_safer_strdup(path);
    if (!map->path) {
        status = CL_EMEM;
        goto done;
    }

    status = CL_SUCCESS;

done:
    return status;
}

extern cl_error_t cl_fmap_get_path(cl_fmap_t *map, const char **path_out, size_t *offset_out, size_t *len_out)
{
    cl_error_t status = CL_ERROR;

    if (!map || !path_out) {
        status = CL_ENULLARG;
        goto done;
    }

    *path_out = map->path;
    if (NULL == *path_out) {
        status = CL_EACCES;
        goto done;
    }

    if (offset_out) {
        *offset_out = map->offset;
    }

    if (len_out) {
        *len_out = map->len;
    }

    status = CL_SUCCESS;

done:
    return status;
}

extern cl_error_t cl_fmap_get_fd(const cl_fmap_t *map, int *fd_out, size_t *offset_out, size_t *len_out)
{
    cl_error_t status = CL_ERROR;

    if (!map || !fd_out) {
        status = CL_ENULLARG;
        goto done;
    }

    *fd_out = fmap_fd((fmap_t *)map);
    if (*fd_out == -1) {
        status = CL_EACCES;
        goto done;
    }

    if (offset_out) {
        *offset_out = map->offset;
    }

    if (len_out) {
        *len_out = map->len;
    }

    status = CL_SUCCESS;

done:
    return status;
}

extern cl_error_t cl_fmap_get_size(const cl_fmap_t *map, size_t *size_out)
{
    cl_error_t status = CL_ERROR;

    if (!map || !size_out) {
        status = CL_ENULLARG;
        goto done;
    }

    *size_out = map->len;
    status    = CL_SUCCESS;

done:
    return status;
}

extern cl_error_t cl_fmap_set_hash(const cl_fmap_t *map, const char *hash_alg, const unsigned char *hash)
{
    cl_error_t status = CL_ERROR;
    cli_hash_type_t type;

    if (!map || !hash_alg) {
        status = CL_ENULLARG;
        goto done;
    }

    status = cli_hash_type_from_name(hash_alg, &type);
    if (status != CL_SUCCESS) {
        cli_errmsg("cl_fmap_set_hash: Unknown hash algorithm: %s\n", hash_alg);
        goto done;
    }

    if (type >= CLI_HASH_AVAIL_TYPES) {
        cli_errmsg("cl_fmap_set_hash: Unsupported hash algorithm: %s\n", hash_alg);
        status = CL_EARG;
        goto done;
    }

    status = fmap_set_hash((fmap_t *)map, hash, type);
    if (status != CL_SUCCESS) {
        cli_errmsg("cl_fmap_set_hash: Failed to set hash for algorithm: %s\n", hash_alg);
        goto done;
    }

done:
    return status;
}

extern cl_error_t cl_fmap_have_hash(const cl_fmap_t *map, const char *hash_alg, bool *have_hash_out)
{
    cl_error_t status = CL_ERROR;
    cli_hash_type_t type;

    if (!map || !hash_alg || !have_hash_out) {
        status = CL_ENULLARG;
        goto done;
    }

    status = cli_hash_type_from_name(hash_alg, &type);
    if (status != CL_SUCCESS) {
        cli_errmsg("cl_fmap_have_hash: Unknown hash algorithm: %s\n", hash_alg);
        goto done;
    }

    if (type >= CLI_HASH_AVAIL_TYPES) {
        cli_errmsg("cl_fmap_have_hash: Unsupported hash algorithm: %s\n", hash_alg);
        status = CL_EARG;
        goto done;
    }

    *have_hash_out = map->have_hash[type];
    status         = CL_SUCCESS;

done:
    return status;
}

extern cl_error_t cl_fmap_will_need_hash_later(const cl_fmap_t *map, const char *hash_alg)
{
    cl_error_t status = CL_ERROR;
    cli_hash_type_t type;

    if (!map || !hash_alg) {
        status = CL_ENULLARG;
        goto done;
    }

    status = cli_hash_type_from_name(hash_alg, &type);
    if (status != CL_SUCCESS) {
        cli_errmsg("cl_fmap_will_need_hash_later: Unknown hash algorithm: %s\n", hash_alg);
        goto done;
    }

    if (type >= CLI_HASH_AVAIL_TYPES) {
        cli_errmsg("cl_fmap_will_need_hash_later: Unsupported hash algorithm: %s\n", hash_alg);
        status = CL_EARG;
        goto done;
    }

    status = fmap_will_need_hash_later((fmap_t *)map, type);
    if (status != CL_SUCCESS) {
        cli_errmsg("cl_fmap_will_need_hash_later: Failed to indicate need for hash algorithm: %s\n", hash_alg);
        goto done;
    }

    status = CL_SUCCESS;

done:
    return status;
}

extern cl_error_t cl_fmap_get_hash(const cl_fmap_t *map, const char *hash_alg, char **hash_out)
{
    cl_error_t status = CL_ERROR;
    cli_hash_type_t type;
    unsigned char *hash;
    char *hash_string = NULL;
    size_t hash_len;

    if (!map || !hash_alg || !hash_out) {
        status = CL_ENULLARG;
        goto done;
    }

    status = cli_hash_type_from_name(hash_alg, &type);
    if (status != CL_SUCCESS) {
        cli_errmsg("cl_fmap_get_hash: Unknown hash algorithm: %s\n", hash_alg);
        goto done;
    }

    if (type >= CLI_HASH_AVAIL_TYPES) {
        cli_errmsg("cl_fmap_get_hash: Unsupported hash algorithm: %s\n", hash_alg);
        status = CL_EARG;
        goto done;
    }

    status = fmap_get_hash((fmap_t *)map, &hash, type);
    if (status != CL_SUCCESS) {
        cli_errmsg("cl_fmap_get_hash: Failed to get hash for algorithm: %s\n", hash_alg);
        goto done;
    }

    hash_len = cli_hash_len(type);
    if (hash_len > CLI_HASHLEN_MAX) {
        cli_errmsg("cl_fmap_get_hash: invalid hash length %zu\n", hash_len);
        status = CL_EARG;
        goto done;
    }

    /* Convert hash to string */
    hash_string = malloc(hash_len * 2 + 1);
    if (!hash_string) {
        cli_errmsg("cl_fmap_get_hash: Failed to allocate memory for hash string\n");
        status = CL_EMEM;
        goto done;
    }

    if (!fmap_hash_to_hex(hash, hash_len, hash_string, hash_len * 2 + 1)) {
        cli_errmsg("cl_fmap_get_hash: failed to encode hash string\n");
        status = CL_EARG;
        goto done;
    }

    *hash_out   = hash_string;
    hash_string = NULL; /* transfer ownership to *hash_out */

    status = CL_SUCCESS;

done:
    if (NULL != hash_string) {
        free(hash_string);
        hash_string = NULL;
    }

    return status;
}

extern cl_error_t cl_fmap_get_data(const cl_fmap_t *map, size_t offset, size_t len, const uint8_t **data_out, size_t *data_len_out)
{
    cl_error_t status = CL_ERROR;
    const uint8_t *data;

    if (!map || !data_out) {
        status = CL_ENULLARG;
        goto done;
    }

    if (offset > map->len) {
        cli_errmsg("cl_fmap_get_data: Offset %zu is beyond end of file (file length %zu)\n", offset, map->len);
        status = CL_EARG;
        goto done;
    }

    if (len == 0) {
        // If len is 0, we want to read to the end of the file.
        len = map->len - offset;
    }

    if (len > map->len - offset) {
        // Adjust len to read only to the end of the file if they asked for too much.
        len = map->len - offset;
    }

    data = fmap_need_off_once_len((fmap_t *)map, offset, len, &len);
    if (!data) {
        cli_errmsg("cl_fmap_get_data: Failed to get data from fmap\n");
        status = CL_EREAD;
        goto done;
    }

    *data_out = data;
    if (data_len_out) {
        *data_len_out = len;
    }

    status = CL_SUCCESS;

done:
    return status;
}

extern void cl_fmap_close(cl_fmap_t *map)
{
    fmap_free(map);
}

/* Experimental checked borrowed-source lease for normalized replay.
 * Lifecycle and callbacks must be quiesced by the caller before close. */
cl_error_t fmap_consumed_replay_lease_open(fmap_t *source, fmap_t **lease)
{
    if (!source || !lease)
        return CL_ENULLARG;
    if (*lease || !fmap_has_consumed_ram(source))
        return CL_EARG;
    *lease = fmap_duplicate(source, 0, source->len, NULL);
    return *lease ? CL_SUCCESS : CL_ERESOURCE;
}

cl_error_t fmap_consumed_replay_lease_close(fmap_t **lease)
{
#ifdef C_LINUX
    struct fmap_consumed_ram *owned;
    if (!lease)
        return CL_ENULLARG;
    if (!*lease)
        return CL_SUCCESS;
    if (!fmap_has_consumed_ram(*lease))
        return CL_EARG;
    owned = (*lease)->handle;
    if (*lease == owned->root)
        return CL_EARG;
    return fmap_close_consumed_ram(lease);
#else
    UNUSEDPARAM(lease);
    return CL_ERESOURCE;
#endif
}
