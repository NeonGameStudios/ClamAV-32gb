#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "ram_residency_proof.h"
#include <errno.h>
#include <limits.h>

#if defined(__linux__) && defined(__x86_64__) && !defined(__ILP32__) && \
    defined(__GNUC__) && defined(__GLIBC__)
#include <linux/magic.h>
#include <linux/nsfs.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

static int rro_same_file(const struct stat *a, const struct stat *b)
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

static void rro_observe(int fd, uint64_t bytes, int namespace_fd,
                        struct rrp_owned_result *r)
{
    struct stat ns, ns_after, before, after;
    struct statfs nsfs, filesystem, filesystem_after;
    long page;
    if (fd < 0 || namespace_fd < 0 || !bytes || bytes > RPC_OBLIGATION_CAP ||
        bytes > INT64_MAX || bytes > SIZE_MAX || sizeof(uid_t) != 4) {
        r->owner_status = RRP_OWNER_INVALID;
        return;
    }
    /* Namespace authority comes from the launcher's verified host provenance.
     * Type/identity checks here reject wrong handles, not dishonest launchers. */
    if (fstat(namespace_fd, &ns) != 0 || fstatfs(namespace_fd, &nsfs) != 0) {
        r->os_errno = errno;
        r->owner_status = RRP_OWNER_METADATA_FAILED;
        return;
    }
    if (nsfs.f_type != NSFS_MAGIC) {
        r->owner_status = RRP_OWNER_NAMESPACE_REFUSED;
        return;
    }
    errno = 0;
    if (ioctl(namespace_fd, NS_GET_NSTYPE) != CLONE_NEWUSER) {
        r->os_errno = errno;
        r->owner_status = RRP_OWNER_NAMESPACE_REFUSED;
        return;
    }
    r->namespace_dev = (uint64_t)ns.st_dev;
    r->namespace_ino = (uint64_t)ns.st_ino;
    r->namespace_checked = 1;
    if (!roc_capture(&r->before)) {
        r->owner_status = RRP_OWNER_CONTEXT_UNAVAILABLE;
        return;
    }
    r->before_valid = 1;
    if (r->before.userns_dev != r->namespace_dev ||
        r->before.userns_ino != r->namespace_ino) {
        r->owner_status = RRP_OWNER_NAMESPACE_REFUSED;
        return;
    }
    if (fstat(fd, &before) != 0 || fstatfs(fd, &filesystem) != 0) {
        r->os_errno = errno;
        r->owner_status = RRP_OWNER_METADATA_FAILED;
        return;
    }
    if (!S_ISREG(before.st_mode) || before.st_size < 0 ||
        (uint64_t)before.st_size != bytes || before.st_blocks < 0 ||
        (uint64_t)before.st_blocks > UINT64_MAX / 512) {
        r->owner_status = RRP_OWNER_INVALID;
        return;
    }
    r->file_checked = 1;
    r->device = (uint64_t)before.st_dev;
    r->inode = (uint64_t)before.st_ino;
    r->inode_uid = (uint32_t)before.st_uid;
    r->allocated_bytes = (uint64_t)before.st_blocks * 512;
    if (filesystem.f_type != TMPFS_MAGIC) {
        r->owner_status = RRP_OWNER_NOT_TMPFS;
        return;
    }
    if (r->before.fsuid == UINT32_MAX || r->inode_uid == UINT32_MAX ||
        r->before.fsuid != r->inode_uid) {
        r->owner_status = RRP_OWNER_MISMATCH;
        return;
    }
    page = sysconf(_SC_PAGESIZE);
    if (page <= 0) {
        r->owner_status = RRP_OWNER_UNSUPPORTED;
        return;
    }
    r->page_size = (uint64_t)page;
    r->expected_pages = bytes / r->page_size + (bytes % r->page_size != 0);
    r->owner_status = RRP_OWNER_ELIGIBLE;
    r->observation_called = 1;
    (void)rrp_observe_file(fd, bytes, &r->proof);
    /* No further mapped access. Even on failed observation, preserve typed
     * proof cleanup and independently check the context/descriptor boundary. */
    if (!roc_capture(&r->after)) {
        r->owner_status = RRP_OWNER_CONTEXT_UNAVAILABLE;
        return;
    }
    r->after_valid = 1;
    r->context_stable = roc_same(&r->before, &r->after);
    if (fstat(fd, &after) != 0 || fstatfs(fd, &filesystem_after) != 0 ||
        fstat(namespace_fd, &ns_after) != 0) {
        r->os_errno = errno;
        r->owner_status = RRP_OWNER_METADATA_FAILED;
        return;
    }
    r->metadata_stable = rro_same_file(&before, &after) &&
        filesystem_after.f_type == TMPFS_MAGIC &&
        ns_after.st_dev == ns.st_dev && ns_after.st_ino == ns.st_ino;
    if (!r->context_stable || !r->metadata_stable)
        r->owner_status = RRP_OWNER_CHANGED;
}
#endif

int rrp_observe_owned_file(int fd, uint64_t expected_bytes, int initial_userns_fd,
                           struct rrp_owned_result *out)
{
    struct rrp_owned_result r = {0};
    int saved = errno;
    int success;
    if (!out) return 0;
    r.bytes = expected_bytes;
    r.proof.map_status = RPC_INVALID;
    r.proof.borrow_status = RPC_INVALID;
    r.proof.return_status = RPC_INVALID;
    r.proof.finish_status = RPC_INVALID;
    r.proof.handoff_status = RPC_INVALID;
#if defined(__linux__) && defined(__x86_64__) && !defined(__ILP32__) && \
    defined(__GNUC__) && defined(__GLIBC__)
    rro_observe(fd, expected_bytes, initial_userns_fd, &r);
#else
    (void)fd; (void)initial_userns_fd;
    r.owner_status = RRP_OWNER_UNSUPPORTED;
#endif
    success = r.owner_status == RRP_OWNER_ELIGIBLE && r.context_stable &&
        r.metadata_stable && r.proof.observation == RRP_ALL_RESIDENCY_BITS_SET &&
        r.proof.cleanup == RRP_RELEASED &&
        r.proof.inspected_pages == r.expected_pages &&
        r.proof.resident_pages == r.expected_pages;
    *out = r;
    errno = saved;
    return success;
}

