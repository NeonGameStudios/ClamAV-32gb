/* Private observing-thread metadata snapshot. Not an installed/public ABI. */
#ifndef CLAMAV_RAM_OBSERVER_CONTEXT_H
#define CLAMAV_RAM_OBSERVER_CONTEXT_H
#include <stdint.h>

struct roc_context {
    uint32_t uid[4], fsuid; /* real, effective, saved, filesystem UID */
    uint64_t cap_effective, cap_permitted, cap_inheritable;
    uint64_t cap_bounding, cap_ambient, userns_dev, userns_ino;
    unsigned no_new_privs, seccomp;
    int query_raw, query_errno, io_errno, close_errno, valid;
};

/* GNU libc, native Linux x86-64 LP64 only. Captures calling-thread metadata
 * from /proc/thread-self/status and /proc/thread-self/ns/user, with independent
 * query-only setfsuid((uid_t)-1) and capget(pid=0) checks. Never changes a valid
 * UID or capabilities. No heap allocation, payload access, mmap or source-FD
 * operation. At most 16 KiB accepted status bytes, plus a one-byte oversize/EOF
 * probe, and 128 read attempts including EINTR; exceeding either bound refuses.
 * No wall-clock bound on syscalls. Approximately 17 KiB local stack storage,
 * excluding libc frames and sanitizer instrumentation, must be budgeted.
 *
 * REQUIRED: trustworthy procfs/libc/syscall bindings and policy, ordinary-thread
 * use, and caller-owned valid output storage. Caller disables cancellation
 * across this call: open/read/close may be cancellation points. No signal-handler
 * use or nonlocal exit. The sole opened metadata FD is closed exactly once on
 * every ordinary path, including read/parse failure; never retry its number.
 *
 * Publishes an initialized record on every ordinary return when out != NULL.
 * Returns 1 iff valid==1; otherwise returns 0. Failed records are diagnostic
 * partial snapshots, never authority. query_raw starts at -1 until attempted;
 * query_errno is captured after clearing errno immediately before the query.
 * A negative raw int with errno==0 can represent a valid high unsigned UID;
 * UINT32_MAX is excluded. This matches the supported libc's 32-bit return ABI.
 *
 * io_errno: ENOTSUP for unsupported platform/ABI; EINVAL for malformed,
 * missing, duplicate or out-of-range status fields; EOVERFLOW for excessive
 * metadata or unrepresentable identity; EAGAIN for exhausted read attempts;
 * EPROTO for inconsistent crosschecks/unexpected syscall results; otherwise
 * the failing metadata/capget syscall's errno. query_errno and close_errno
 * are independent; close failure never replaces an earlier io_errno.
 * Successful snapshots have all three error fields zero. errno is preserved.
 *
 * UID values are userspace representations. Namespace dev/ino is identity
 * ONLY: not initial-user-namespace authority, a namespace pin, or proof of raw
 * inode ownership. Caller separately binds a trusted namespace FD and supported
 * mount/UID translation. Snapshots are not atomic and cannot exclude credential
 * or namespace ABA, mutation, FD races or dishonest syscall emulation. Caller
 * enforces those invariants for the entire residency observation/use interval.
 * CapBnd/CapAmb, NoNewPrivs and Seccomp are proc observations; capget independently
 * crosschecks only effective/permitted/inheritable. No policy is inferred from
 * these values; in particular Seccomp mode does not identify its filter.
 */
int roc_capture(struct roc_context *out);

/* Equal, valid captured observations only; no syscalls, mutation or allocation.
 * NULL/invalid/unsupported returns 0. Compare fields, never structure padding.
 * Does not establish uninterrupted equality between snapshots. Preserves errno.
 */
int roc_same(const struct roc_context *a, const struct roc_context *b);
#endif
