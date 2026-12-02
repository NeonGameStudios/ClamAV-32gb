#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "ram_observer_context.h"
#include <errno.h>

#if defined(__linux__) && defined(__x86_64__) && !defined(__ILP32__) && defined(__GLIBC__)
#include <fcntl.h>
#include <limits.h>
#include <linux/capability.h>
#include <stddef.h>
#include <string.h>
#include <sys/fsuid.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#if defined(SYS_capget)
#define ROC_NATIVE 1
#endif
#endif
#ifndef ROC_NATIVE
#define ROC_NATIVE 0
#endif

#if ROC_NATIVE
#define ROC_STATUS_BYTES 16384U
#define ROC_READ_CALLS 128U

static int roc_space(char c)
{
    return c == ' ' || c == '\t';
}

/* All pointers are bounded by one complete status line, excluding newline. */
static int roc_decimal(const char *p, const char *end, uint32_t *out,
                       size_t count, uint32_t maximum, unsigned max_digits)
{
    size_t i;
    for (i = 0; i < count; ++i) {
        uint32_t value = 0;
        unsigned digits = 0;
        if (p == end || !roc_space(*p)) return 0;
        while (p < end && roc_space(*p)) ++p;
        while (p < end && *p >= '0' && *p <= '9') {
            uint32_t digit = (uint32_t)(*p - '0');
            if (++digits > max_digits || value > maximum / 10U ||
                (value == maximum / 10U && digit > maximum % 10U)) return 0;
            value = value * 10U + digit;
            ++p;
        }
        if (!digits || (p < end && !roc_space(*p))) return 0;
        out[i] = value;
    }
    while (p < end && roc_space(*p)) ++p;
    return p == end;
}

static int roc_hex_mask(const char *p, const char *end, uint64_t *out)
{
    uint64_t value = 0;
    unsigned digits;
    if (p == end || !roc_space(*p)) return 0;
    while (p < end && roc_space(*p)) ++p;
    /* Linux status renders capability masks with exactly sixteen hex digits. */
    for (digits = 0; digits < 16U; ++digits) {
        unsigned digit;
        if (p == end) return 0;
        if (*p >= '0' && *p <= '9') digit = (unsigned)(*p - '0');
        else if (*p >= 'a' && *p <= 'f') digit = (unsigned)(*p - 'a') + 10U;
        else if (*p >= 'A' && *p <= 'F') digit = (unsigned)(*p - 'A') + 10U;
        else return 0;
        value = (value << 4) | digit;
        ++p;
    }
    while (p < end && roc_space(*p)) ++p;
    if (p != end) return 0;
    *out = value;
    return 1;
}

static int roc_prefix(const char *line, size_t bytes, const char *key, size_t length)
{
    return bytes >= length && memcmp(line, key, length) == 0;
}

static int roc_parse_status(const char *buffer, size_t bytes, struct roc_context *r)
{
    const char *line = buffer, *end = buffer + bytes;
    unsigned found = 0;
    if (!bytes || buffer[bytes - 1] != '\n' || memchr(buffer, 0, bytes)) return 0;
    while (line < end) {
        const char *next = memchr(line, '\n', (size_t)(end - line));
        uint64_t *mask = NULL;
        uint32_t scalar;
        unsigned bit = 0;
        size_t length;
        if (!next) return 0;
        length = (size_t)(next - line);
        if (roc_prefix(line, length, "Uid:", 4)) bit = 1U;
        else if (roc_prefix(line, length, "CapEff:", 7)) {
            bit = 2U; mask = &r->cap_effective;
        } else if (roc_prefix(line, length, "CapPrm:", 7)) {
            bit = 4U; mask = &r->cap_permitted;
        } else if (roc_prefix(line, length, "CapInh:", 7)) {
            bit = 8U; mask = &r->cap_inheritable;
        } else if (roc_prefix(line, length, "CapBnd:", 7)) {
            bit = 16U; mask = &r->cap_bounding;
        } else if (roc_prefix(line, length, "CapAmb:", 7)) {
            bit = 32U; mask = &r->cap_ambient;
        } else if (roc_prefix(line, length, "NoNewPrivs:", 11)) bit = 64U;
        else if (roc_prefix(line, length, "Seccomp:", 8)) bit = 128U;
        if (found & bit) return 0;
        if (bit == 1U) {
            if (!roc_decimal(line + 4, next, r->uid, 4, UINT32_MAX - 1U, 10)) return 0;
        } else if (mask) {
            if (!roc_hex_mask(line + 7, next, mask)) return 0;
        } else if (bit == 64U) {
            if (!roc_decimal(line + 11, next, &scalar, 1, 1, 1)) return 0;
            r->no_new_privs = (unsigned)scalar;
        } else if (bit == 128U) {
            if (!roc_decimal(line + 8, next, &scalar, 1, 2, 1)) return 0;
            r->seccomp = (unsigned)scalar;
        }
        found |= bit;
        line = next + 1;
    }
    return found == 255U;
}

static int roc_status(struct roc_context *r)
{
    char buffer[ROC_STATUS_BYTES], extra;
    size_t used = 0;
    unsigned calls;
    int fd, eof = 0;
    fd = open("/proc/thread-self/status", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        r->io_errno = errno ? errno : EPROTO;
        return 0;
    }
    for (calls = 0; calls < ROC_READ_CALLS; ++calls) {
        size_t room = sizeof(buffer) - used;
        size_t request = room ? room : 1U;
        ssize_t got = read(fd, room ? buffer + used : &extra, request);
        if (got < 0) {
            if (errno == EINTR) continue;
            r->io_errno = errno ? errno : EPROTO;
            break;
        }
        if (got == 0) {
            eof = 1;
            break;
        }
        if ((size_t)got > request) {
            r->io_errno = EPROTO;
            break;
        }
        if (!room) {
            r->io_errno = EOVERFLOW;
            break;
        }
        used += (size_t)got;
    }
    if (!r->io_errno && !eof) r->io_errno = EAGAIN;
    if (!r->io_errno && !roc_parse_status(buffer, used, r)) r->io_errno = EINVAL;
    /* Independent checked close, including parse/read/size/budget failures.
     * No retry after EINTR: the number may already have been released. */
    if (close(fd) != 0) r->close_errno = errno ? errno : EPROTO;
    return r->io_errno == 0 && r->close_errno == 0;
}

static void roc_capture_native(struct roc_context *r)
{
    struct __user_cap_header_struct header = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct caps[2];
    struct stat ns;
    long result;
    if (CHAR_BIT != 8 || sizeof(int) != 4 || sizeof(unsigned) != 4 ||
        INT_MAX != 2147483647 || INT_MIN != (-2147483647 - 1) ||
        UINT_MAX != UINT32_MAX || sizeof(uid_t) != 4 ||
        (uintmax_t)((uid_t)-1) != (uintmax_t)UINT32_MAX ||
        sizeof(long) != 8 || sizeof(void *) != 8 ||
        sizeof(size_t) != 8 || sizeof(uint32_t) != 4 || sizeof(uint64_t) != 8 ||
        sizeof(header) != 8 || sizeof(caps[0]) != 12) {
        r->io_errno = ENOTSUP;
        return;
    }
    errno = 0;
    r->query_raw = setfsuid((uid_t)-1);
    r->query_errno = errno;
    r->fsuid = (uint32_t)r->query_raw;
    if (r->query_errno) return;
    if (r->fsuid == UINT32_MAX) {
        r->io_errno = EPROTO;
        return;
    }
    if (!roc_status(r)) return;
    if (r->uid[3] != r->fsuid) {
        r->io_errno = EPROTO;
        return;
    }
    memset(caps, 0xa5, sizeof(caps));
    errno = 0;
    result = syscall(SYS_capget, &header, caps);
    if (result != 0) {
        r->io_errno = result == -1 && errno ? errno : EPROTO;
        return;
    }
    if (header.version != _LINUX_CAPABILITY_VERSION_3 || header.pid != 0 ||
        r->cap_effective != ((uint64_t)caps[0].effective | ((uint64_t)caps[1].effective << 32)) ||
        r->cap_permitted != ((uint64_t)caps[0].permitted | ((uint64_t)caps[1].permitted << 32)) ||
        r->cap_inheritable != ((uint64_t)caps[0].inheritable | ((uint64_t)caps[1].inheritable << 32))) {
        r->io_errno = EPROTO;
        return;
    }
    memset(&ns, 0, sizeof(ns));
    if (stat("/proc/thread-self/ns/user", &ns) != 0) {
        r->io_errno = errno ? errno : EPROTO;
        return;
    }
    r->userns_dev = (uint64_t)ns.st_dev;
    r->userns_ino = (uint64_t)ns.st_ino;
    if ((dev_t)r->userns_dev != ns.st_dev || (ino_t)r->userns_ino != ns.st_ino) {
        r->io_errno = EOVERFLOW;
        return;
    }
    if (!r->userns_ino) {
        r->io_errno = EPROTO;
        return;
    }
    r->valid = 1;
}
#endif

int roc_capture(struct roc_context *out)
{
    struct roc_context r = {0};
    int saved = errno;
    if (!out) return 0;
    r.query_raw = -1;
#if ROC_NATIVE
    roc_capture_native(&r);
#else
    r.io_errno = ENOTSUP;
#endif
    *out = r;
    errno = saved;
    return r.valid;
}

int roc_same(const struct roc_context *a, const struct roc_context *b)
{
    int saved = errno, same = 0;
#if ROC_NATIVE
    size_t i;
    if (a && b && a->valid == 1 && b->valid == 1 &&
        !a->query_errno && !b->query_errno && !a->io_errno && !b->io_errno &&
        !a->close_errno && !b->close_errno &&
        a->fsuid != UINT32_MAX && a->fsuid == a->uid[3] && b->fsuid == b->uid[3] &&
        a->fsuid == (uint32_t)a->query_raw && b->fsuid == (uint32_t)b->query_raw &&
        a->no_new_privs <= 1U && b->no_new_privs <= 1U &&
        a->seccomp <= 2U && b->seccomp <= 2U && a->userns_ino && b->userns_ino) {
        same = a->fsuid == b->fsuid && a->query_raw == b->query_raw &&
            a->cap_effective == b->cap_effective && a->cap_permitted == b->cap_permitted &&
            a->cap_inheritable == b->cap_inheritable && a->cap_bounding == b->cap_bounding &&
            a->cap_ambient == b->cap_ambient && a->userns_dev == b->userns_dev &&
            a->userns_ino == b->userns_ino && a->no_new_privs == b->no_new_privs &&
            a->seccomp == b->seccomp;
        for (i = 0; i < 4; ++i)
            if (a->uid[i] == UINT32_MAX || b->uid[i] == UINT32_MAX || a->uid[i] != b->uid[i])
                same = 0;
    }
#else
    (void)a;
    (void)b;
#endif
    errno = saved;
    return same;
}
