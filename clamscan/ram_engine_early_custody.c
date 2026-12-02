/* Experimental helper: disabled unless explicitly built for diagnostics.
 * This file is not linked into clamscan and must not be used for admission. */
#define _GNU_SOURCE
#include "ram_engine_early_custody.h"

#include <errno.h>
#include <limits.h>
#include <stddef.h>
#include <unistd.h>

#if defined(__linux__) && defined(CLAMAV_EXPERIMENTAL_ENGINE_EARLY_CUSTODY) && CLAMAV_EXPERIMENTAL_ENGINE_EARLY_CUSTODY
#include <fcntl.h>
#include <linux/magic.h>
#include <sys/stat.h>
#include <sys/vfs.h>

static int check_empty_fd(int fd, uint64_t device, uint64_t inode)
{
    struct stat st;
    struct statfs fs;
    int flags, seals;

    if (fd <= 2 || inode == 0 || fstat(fd, &st) != 0 ||
        !S_ISREG(st.st_mode) || st.st_nlink != 0 || st.st_size != 0 ||
        st.st_blocks != 0 || (uint64_t)st.st_dev != device ||
        (uint64_t)st.st_ino != inode || fstatfs(fd, &fs) != 0 ||
        (unsigned long)fs.f_type != (unsigned long)TMPFS_MAGIC) {
        errno = EINVAL;
        return -1;
    }
    flags = fcntl(fd, F_GETFL);
    seals = fcntl(fd, F_GET_SEALS);
    /* A future producer must still be able to grow, write and apply seals. */
    if (flags < 0 || (flags & O_ACCMODE) != O_RDWR || seals != 0) {
        errno = EINVAL;
        return -1;
    }
    return 0;
}

int ram_engine_early_claim(ram_engine_early_custody *state, int source_fd,
                           uint64_t expected_device, uint64_t expected_inode)
{
    int duplicate;
    if (!state || state->fd != -1 || state->device != 0 || state->inode != 0 || state->quarantined ||
        source_fd <= 2 || expected_inode == 0) {
        errno = EINVAL;
        return -1;
    }
    duplicate = fcntl(source_fd, F_DUPFD_CLOEXEC, 3);
    if (duplicate < 0)
        return -1;
    if (check_empty_fd(duplicate, expected_device, expected_inode) != 0) {
        int saved = errno;
        (void)close(duplicate);
        errno = saved;
        return -1;
    }
    state->fd = duplicate;
    state->device = expected_device;
    state->inode = expected_inode;
    return 0;
}

int ram_engine_early_check_empty(const ram_engine_early_custody *state)
{
    if (!state || state->fd <= 2 || state->quarantined) {
        errno = EINVAL;
        return -1;
    }
    return check_empty_fd(state->fd, state->device, state->inode);
}

int ram_engine_early_close(ram_engine_early_custody *state)
{
    int fd;
    struct stat st;
    if (!state || state->fd <= 2 || state->quarantined) {
        errno = EINVAL;
        return -1;
    }
    /* A mismatched slot is not ours to close. This is only a best-effort
     * diagnostic under the required single-owner invariant; fstat followed by
     * close cannot prevent a concurrent close/reuse or same-inode reuse. */
    if (fstat(state->fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        (uint64_t)st.st_dev != state->device || (uint64_t)st.st_ino != state->inode) {
        state->fd = -1;
        state->quarantined = 1;
        errno = ESTALE;
        return -1;
    }
    fd = state->fd;
    state->fd = -1;
    state->device = 0;
    state->inode = 0;
    if (close(fd) != 0) {
        state->quarantined = 1;
        return -1;
    }
    return 0;
}
#else
/* Deliberately fail closed on ordinary builds and unsupported platforms. */
int ram_engine_early_claim(ram_engine_early_custody *state, int source_fd,
                           uint64_t expected_device, uint64_t expected_inode)
{
    (void)state; (void)source_fd; (void)expected_device; (void)expected_inode;
    errno = ENOTSUP;
    return -1;
}
int ram_engine_early_check_empty(const ram_engine_early_custody *state)
{
    (void)state;
    errno = ENOTSUP;
    return -1;
}
int ram_engine_early_close(ram_engine_early_custody *state)
{
    (void)state;
    errno = ENOTSUP;
    return -1;
}
#endif
