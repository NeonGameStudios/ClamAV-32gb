#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "ram_residency_bridge.h"
#include "ram_residency_proof.h"
#include <errno.h>
#include <stddef.h>
#include <string.h>

#if defined(__linux__) && defined(__x86_64__) && !defined(__ILP32__) && \
    defined(__GNUC__) && defined(__GLIBC__) && __GCC_ATOMIC_INT_LOCK_FREE == 2
#define RRB_NATIVE 1
#include <dlfcn.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <sys/stat.h>
#include <unistd.h>
#else
#define RRB_NATIVE 0
#endif

static uint64_t rrb_signed(int value)
{
    return (uint64_t)(int64_t)value;
}

static void rrb_initialize(uint64_t *w, uint64_t bytes, uint64_t dev, uint64_t ino)
{
    memset(w, 0, (size_t)RRB_V1_WORDS * sizeof(*w));
    w[RRB_W_VERSION] = RRB_ABI_V1;
    w[RRB_W_WORDS] = RRB_V1_WORDS;
    w[RRB_W_EXPECTED_BYTES] = bytes;
    w[RRB_W_EXPECTED_NS_DEV] = dev;
    w[RRB_W_EXPECTED_NS_INO] = ino;
    w[RRB_W_PREFLIGHT_STATUS] = RPC_INVALID;
    w[RRB_W_MAP_STATUS] = RPC_INVALID;
    w[RRB_W_BORROW_STATUS] = RPC_INVALID;
    w[RRB_W_RETURN_STATUS] = RPC_INVALID;
    w[RRB_W_FINISH_STATUS] = RPC_INVALID;
    w[RRB_W_HANDOFF_STATUS] = RPC_INVALID;
    w[RRB_W_BEFORE_CONTEXT + RRB_C_QUERY_RAW] = rrb_signed(-1);
    w[RRB_W_AFTER_CONTEXT + RRB_C_QUERY_RAW] = rrb_signed(-1);
}

#if RRB_NATIVE
/* Only the gate owner writes this record, before ready release-publication.
 * There is at most ONE terminal record: quarantine has no reset operation.
 * No destructor closes held FDs or discards the full typed custody result. */
struct rrb_terminal_record {
    int backing_fd, namespace_fd;
    struct rrp_owned_result owned;
    uint64_t words[128];
};
static struct rrb_terminal_record terminal;
static unsigned gate, quarantined, terminal_ready;
static uint64_t origin_pid;
struct rrb_guard { unsigned terminal_pending; };

/* No RPC/loader/atfork initialization from this constructor. */
static void __attribute__((constructor)) rrb_construct(void)
{
    origin_pid = (uint64_t)getpid();
}

static void rrb_gate_cleanup(void *opaque)
{
    struct rrb_guard *guard = opaque;
    if (guard->terminal_pending)
        __atomic_store_n(&terminal_ready, 1U, __ATOMIC_RELEASE);
    __atomic_store_n(&gate, 0U, __ATOMIC_RELEASE);
}

static void rrb_encode_context(uint64_t *w, const struct roc_context *c)
{
    size_t i;
    for (i = 0; i < 4; ++i) w[i] = c->uid[i];
    w[RRB_C_FSUID] = c->fsuid;
    w[RRB_C_CAP_EFFECTIVE] = c->cap_effective;
    w[RRB_C_CAP_PERMITTED] = c->cap_permitted;
    w[RRB_C_CAP_INHERITABLE] = c->cap_inheritable;
    w[RRB_C_CAP_BOUNDING] = c->cap_bounding;
    w[RRB_C_CAP_AMBIENT] = c->cap_ambient;
    w[RRB_C_USERNS_DEV] = c->userns_dev;
    w[RRB_C_USERNS_INO] = c->userns_ino;
    w[RRB_C_NO_NEW_PRIVS] = c->no_new_privs;
    w[RRB_C_SECCOMP] = c->seccomp;
    w[RRB_C_QUERY_RAW] = rrb_signed(c->query_raw);
    w[RRB_C_QUERY_ERRNO] = rrb_signed(c->query_errno);
    w[RRB_C_IO_ERRNO] = rrb_signed(c->io_errno);
    w[RRB_C_CLOSE_ERRNO] = rrb_signed(c->close_errno);
    w[RRB_C_VALID] = rrb_signed(c->valid);
}

static void rrb_encode_owned(uint64_t *w, const struct rrp_owned_result *r)
{
    const struct rrp_result *p = &r->proof;
#define PUT(name, value) w[RRB_W_##name] = (uint64_t)(value)
    PUT(OWNER_STATUS, r->owner_status); PUT(OWNER_ERRNO, rrb_signed(r->os_errno));
    PUT(NAMESPACE_CHECKED, r->namespace_checked); PUT(FILE_CHECKED, r->file_checked);
    PUT(BEFORE_VALID, r->before_valid); PUT(AFTER_VALID, r->after_valid);
    PUT(PROOF_CALLED, r->observation_called);
    PUT(METADATA_STABLE, r->metadata_stable); PUT(CONTEXT_STABLE, r->context_stable);
    PUT(OWNER_NS_DEV, r->namespace_dev); PUT(OWNER_NS_INO, r->namespace_ino);
    PUT(DEVICE, r->device); PUT(INODE, r->inode); PUT(BYTES, r->bytes);
    PUT(ALLOCATED_BYTES, r->allocated_bytes); PUT(PAGE_SIZE, r->page_size);
    PUT(EXPECTED_PAGES, r->expected_pages); PUT(INODE_UID, r->inode_uid);
    PUT(PROOF_OBSERVATION, p->observation); PUT(PROOF_CLEANUP, p->cleanup);
    PUT(MAP_STATUS, p->map_status); PUT(BORROW_STATUS, p->borrow_status);
    PUT(RETURN_STATUS, p->return_status); PUT(FINISH_STATUS, p->finish_status);
    PUT(HANDOFF_STATUS, p->handoff_status);
    PUT(MAP_CALLED, p->map_called); PUT(BORROW_CALLED, p->borrow_called);
    PUT(RETURN_CALLED, p->return_called); PUT(FINISH_CALLED, p->finish_called);
    PUT(HANDOFF_CALLED, p->handoff_called); PUT(TOKEN_VALID, p->token_valid);
    PUT(RETAINED_VALID, p->retained_valid); PUT(PROOF_EXPECTED_BYTES, p->expected_bytes);
    PUT(INSPECTED_PAGES, p->inspected_pages); PUT(RESIDENT_PAGES, p->resident_pages);
    PUT(MAP_ERRNO, rrb_signed(p->map_errno)); PUT(MINCORE_ERRNO, rrb_signed(p->mincore_errno));
    if (p->retained_valid) {
        PUT(RETAINED_KIND, p->retained.kind); PUT(RETAINED_DISPOSITION, p->retained.disposition);
        PUT(RETAINED_PHASE, p->retained.original_phase); PUT(RETAINED_REASON, p->retained.reason);
        PUT(UNMAP_ATTEMPTED, p->retained.unmap_attempted);
        PUT(UNMAP_ERRNO, rrb_signed(p->retained.unmap_errno));
        PUT(RETAINED_OBLIGATION, p->retained.obligation);
        PUT(RETAINED_BACKING_BYTES, p->retained.backing_bytes);
        PUT(RETAINED_ALLOCATED_BYTES, p->retained.allocated_bytes);
        PUT(RETAINED_DEVICE, p->retained.device); PUT(RETAINED_INODE, p->retained.inode);
    }
#undef PUT
    rrb_encode_context(w + RRB_W_BEFORE_CONTEXT, &r->before);
    rrb_encode_context(w + RRB_W_AFTER_CONTEXT, &r->after);
}

/* RPC pins its own image. Refuse a bridge/observer in a different image before
 * relying on that reference. Hostile symbol interposition remains unsupported. */
static int rrb_same_image(void)
{
    const void *anchors[] = {
        (const void *)rrb_observe_v1, (const void *)rrb_construct, &terminal,
        (const void *)rpc_check_admission, (const void *)rpc_block_admissions,
        (const void *)rrp_observe_owned_file, (const void *)roc_capture
    };
    Dl_info first, info;
    size_t i;
    if (!dladdr(anchors[0], &first) || !first.dli_fbase) return 0;
    for (i = 1; i < sizeof(anchors) / sizeof(anchors[0]); ++i)
        if (!dladdr(anchors[i], &info) || info.dli_fbase != first.dli_fbase) return 0;
    return 1;
}

/* An acquired map requires the complete checked return/finish chain. Never
 * infer release from a Boolean observer return or a default zero status. */
static int rrb_safe_proof(const struct rrp_result *p)
{
    if (p->cleanup == RRP_NOT_ACQUIRED)
        return !p->token_valid && !p->retained_valid && !p->borrow_called &&
            !p->return_called && !p->finish_called && !p->handoff_called &&
            ((!p->map_called && p->map_status == RPC_INVALID) ||
             (p->map_called == 1 && p->map_status != RPC_OK));
    return p->cleanup == RRP_RELEASED && p->token_valid == 1 && !p->retained_valid &&
        p->map_called == 1 && p->map_status == RPC_OK &&
        p->borrow_called == 1 && p->borrow_status == RPC_OK &&
        p->return_called == 1 && p->return_status == RPC_OK &&
        p->finish_called == 1 && p->finish_status == RPC_OK && !p->handoff_called;
}

static int rrb_complete(const struct rrp_owned_result *r, uint64_t bytes,
                        uint64_t dev, uint64_t ino)
{
    return r->owner_status == RRP_OWNER_ELIGIBLE && !r->os_errno &&
        r->namespace_checked == 1 && r->file_checked == 1 &&
        r->before_valid == 1 && r->after_valid == 1 && r->observation_called == 1 &&
        r->metadata_stable == 1 && r->context_stable == 1 &&
        r->namespace_dev == dev && r->namespace_ino == ino &&
        r->before.userns_dev == dev && r->before.userns_ino == ino &&
        r->before.fsuid == r->inode_uid && roc_same(&r->before, &r->after) &&
        r->bytes == bytes && r->page_size &&
        r->expected_pages == bytes / r->page_size + (bytes % r->page_size != 0) &&
        r->proof.expected_bytes == bytes && r->proof.observation == RRP_ALL_RESIDENCY_BITS_SET &&
        r->proof.cleanup == RRP_RELEASED && rrb_safe_proof(&r->proof) &&
        r->proof.inspected_pages == r->expected_pages &&
        r->proof.resident_pages == r->expected_pages &&
        !r->proof.map_errno && !r->proof.mincore_errno;
}

static void rrb_stage_terminal(struct rrb_guard *guard, uint64_t *w,
                               const struct rrp_owned_result *r,
                               int backing, int nsfd, int pinned)
{
    if (!guard->terminal_pending) w[RRB_W_TERMINAL_STATUS] = w[RRB_W_STATUS];
    w[RRB_W_SUCCESS] = 0;
    w[RRB_W_QUARANTINED] = 1;
    w[RRB_W_CLEANUP_COMPLETE] = 0;
    w[RRB_W_HELD_FD_COUNT] = (uint64_t)(backing >= 0) + (uint64_t)(nsfd >= 0);
    w[RRB_W_TERMINAL_RECORD_PRESENT] = 1;
    terminal.backing_fd = backing;
    terminal.namespace_fd = nsfd;
    terminal.owned = *r; /* Includes original token and any numeric address. */
    memcpy(terminal.words, w, sizeof(terminal.words));
    guard->terminal_pending = 1;
    if (pinned) (void)rpc_block_admissions();
    __atomic_store_n(&quarantined, 1U, __ATOMIC_RELEASE);
}

static void rrb_quarantine_report(uint64_t *w)
{
    size_t i;
    w[RRB_W_STATUS] = RRB_QUARANTINED;
    w[RRB_W_QUARANTINED] = 1;
    if (__atomic_load_n(&terminal_ready, __ATOMIC_ACQUIRE)) {
        w[RRB_W_TERMINAL_RECORD_PRESENT] = 1;
        w[RRB_W_TERMINAL_STATUS] = terminal.words[RRB_W_TERMINAL_STATUS];
        w[RRB_W_HELD_FD_COUNT] = terminal.words[RRB_W_HELD_FD_COUNT];
        w[RRB_W_RETAINED_VALID] = terminal.words[RRB_W_RETAINED_VALID];
        for (i = RRB_W_RETAINED_KIND; i <= RRB_W_RETAINED_INODE; ++i)
            w[i] = terminal.words[i];
    }
}

static int rrb_native(int fd, uint64_t bytes, int namespace_fd,
                      uint64_t dev, uint64_t ino, uint64_t *w)
{
    struct rrp_owned_result r = {0};
    struct rrb_guard guard = {0};
    struct stat ns;
    unsigned expected = 0;
    int previous = PTHREAD_CANCEL_DISABLE, error, backing = -1, nsfd = -1;
    /* glibc's cleanup frame uses setjmp; preserve these mutable decisions
     * across that frame without suppressing GCC's clobber diagnostics. */
    volatile int pinned = 0, terminal_failure = 0;
    int safe = 1, observed = 0;
    uint64_t pid = (uint64_t)getpid();
    r.proof.map_status = r.proof.borrow_status = r.proof.return_status = RPC_INVALID;
    r.proof.finish_status = r.proof.handoff_status = RPC_INVALID;
    w[RRB_W_ORIGIN_PID] = origin_pid;
    w[RRB_W_CURRENT_PID] = pid;
    if (!origin_pid || origin_pid != pid) {
        /* Never touch inherited descriptors/records or repair child state. */
        __atomic_store_n(&quarantined, 1U, __ATOMIC_RELEASE);
        w[RRB_W_STATUS] = RRB_FORK_REFUSED;
        w[RRB_W_FORK_REFUSED] = w[RRB_W_QUARANTINED] = 1;
        return 0;
    }
    if (__atomic_load_n(&quarantined, __ATOMIC_ACQUIRE)) {
        rrb_quarantine_report(w);
        return 0;
    }
    if (!__atomic_compare_exchange_n(&gate, &expected, 1U, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        w[RRB_W_STATUS] = RRB_BUSY;
        return 0;
    }
    if (__atomic_load_n(&quarantined, __ATOMIC_ACQUIRE)) {
        rrb_quarantine_report(w);
        __atomic_store_n(&gate, 0U, __ATOMIC_RELEASE);
        return 0;
    }
    error = pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &previous);
    if (error) {
        w[RRB_W_STATUS] = RRB_CANCEL_DISABLE_FAILED;
        w[RRB_W_CANCEL_DISABLE_ERROR] = rrb_signed(error);
        rrb_stage_terminal(&guard, w, &r, -1, -1, 0);
        rrb_gate_cleanup(&guard);
        return 0;
    }
    /* Cleanup also releases the gate if restoring ENABLE delivers pending
     * deferred cancellation. All temporary FD ownership is resolved first. */
    pthread_cleanup_push(rrb_gate_cleanup, &guard);
    do {
        if (sizeof(void *) != 8 || sizeof(long) != 8 || sizeof(int) != 4 || CHAR_BIT != 8) {
            w[RRB_W_STATUS] = RRB_UNSUPPORTED;
            break;
        }
        if (fd < 0 || namespace_fd < 0 || !bytes || bytes > RPC_OBLIGATION_CAP ||
            bytes > SIZE_MAX || bytes > INT64_MAX || !ino) {
            w[RRB_W_STATUS] = RRB_INVALID;
            break;
        }
        if (!rrb_same_image()) {
            w[RRB_W_STATUS] = RRB_MODULE_REFUSED;
            break;
        }
        w[RRB_W_PREFLIGHT_CALLED] = 1;
        w[RRB_W_PREFLIGHT_STATUS] = rpc_check_admission(bytes);
        if (w[RRB_W_PREFLIGHT_STATUS] != RPC_OK) {
            w[RRB_W_STATUS] = RRB_PREFLIGHT_REFUSED;
            if (w[RRB_W_PREFLIGHT_STATUS] == RPC_UNCERTAIN ||
                w[RRB_W_PREFLIGHT_STATUS] == RPC_FORK_REFUSED) terminal_failure = 1;
            break;
        }
        pinned = 1;
        errno = 0;
        backing = fcntl(fd, F_DUPFD_CLOEXEC, 3);
        if (backing < 0) {
            w[RRB_W_DUP_BACKING_ERRNO] = rrb_signed(errno ? errno : EPROTO);
            w[RRB_W_STATUS] = RRB_DUP_BACKING_FAILED;
            break;
        }
        errno = 0;
        nsfd = fcntl(namespace_fd, F_DUPFD_CLOEXEC, 3);
        if (nsfd < 0) {
            w[RRB_W_DUP_NAMESPACE_ERRNO] = rrb_signed(errno ? errno : EPROTO);
            w[RRB_W_STATUS] = RRB_DUP_NAMESPACE_FAILED;
            break;
        }
        errno = 0;
        if (fstat(nsfd, &ns) != 0) {
            w[RRB_W_NAMESPACE_STAT_ERRNO] = rrb_signed(errno ? errno : EPROTO);
            w[RRB_W_STATUS] = RRB_NAMESPACE_STAT_FAILED;
            break;
        }
        w[RRB_W_DUP_NS_DEV] = (uint64_t)ns.st_dev;
        w[RRB_W_DUP_NS_INO] = (uint64_t)ns.st_ino;
        if ((uint64_t)ns.st_dev != dev || (uint64_t)ns.st_ino != ino) {
            w[RRB_W_STATUS] = RRB_NAMESPACE_BINDING_REFUSED;
            break;
        }
        w[RRB_W_NAMESPACE_BINDING_OK] = 1;
        w[RRB_W_OBSERVER_CALLED] = 1;
        observed = rrp_observe_owned_file(backing, bytes, nsfd, &r);
        w[RRB_W_OBSERVER_RETURN] = rrb_signed(observed);
        rrb_encode_owned(w, &r);
        safe = rrb_safe_proof(&r.proof);
        if (!safe) {
            w[RRB_W_STATUS] = RRB_CUSTODY_TERMINAL;
            terminal_failure = 1;
        } else if (observed == 1 && rrb_complete(&r, bytes, dev, ino)) {
            w[RRB_W_STATUS] = RRB_COMPLETE;
        } else if (observed != 0) {
            w[RRB_W_STATUS] = RRB_RESULT_INVALID;
            terminal_failure = 1;
        } else {
            w[RRB_W_STATUS] = RRB_OBSERVATION_REFUSED;
        }
    } while (0);
    if (safe) {
        if (backing >= 0) {
            int owned = backing;
            backing = -1; /* Detach before the sole close; never retry. */
            w[RRB_W_CLOSE_BACKING_CALLED] = 1;
            errno = 0;
            if (close(owned) != 0)
                w[RRB_W_CLOSE_BACKING_ERRNO] = rrb_signed(errno ? errno : EPROTO);
        }
        if (nsfd >= 0) {
            int owned = nsfd;
            nsfd = -1;
            w[RRB_W_CLOSE_NAMESPACE_CALLED] = 1;
            errno = 0;
            if (close(owned) != 0)
                w[RRB_W_CLOSE_NAMESPACE_ERRNO] = rrb_signed(errno ? errno : EPROTO);
        }
        if (w[RRB_W_CLOSE_BACKING_ERRNO] || w[RRB_W_CLOSE_NAMESPACE_ERRNO]) {
            w[RRB_W_STATUS] = RRB_FD_CLOSE_FAILED;
            terminal_failure = 1;
        } else {
            w[RRB_W_CLEANUP_COMPLETE] = 1;
        }
    }
    if (terminal_failure) rrb_stage_terminal(&guard, w, &r, backing, nsfd, pinned);
    error = pthread_setcancelstate(previous, NULL);
    w[RRB_W_CANCEL_RESTORE_ERROR] = rrb_signed(error);
    if (error) {
        w[RRB_W_STATUS] = RRB_CANCEL_RESTORE_FAILED;
        rrb_stage_terminal(&guard, w, &r, backing, nsfd, pinned);
    }
    if (!error && w[RRB_W_STATUS] == RRB_COMPLETE &&
        !__atomic_load_n(&quarantined, __ATOMIC_ACQUIRE) && w[RRB_W_CLEANUP_COMPLETE])
        w[RRB_W_SUCCESS] = 1;
    if (guard.terminal_pending) memcpy(terminal.words, w, sizeof(terminal.words));
    pthread_cleanup_pop(1);
    return w[RRB_W_SUCCESS] == 1;
}
#endif

int rrb_observe_v1(int fd, uint64_t bytes, int initial_userns_fd,
                   uint64_t expected_ns_dev, uint64_t expected_ns_ino,
                   uint64_t *out, uint64_t out_words)
{
    uint64_t words[128];
    int saved = errno, success = 0;
    if (!out || out_words != RRB_V1_WORDS) return 0;
    rrb_initialize(words, bytes, expected_ns_dev, expected_ns_ino);
    /* Also leave an initialized non-success record if cancellation prevents
     * ordinary return; the caller must still require the actual return value. */
    memcpy(out, words, sizeof(words));
#if RRB_NATIVE
    success = rrb_native(fd, bytes, initial_userns_fd, expected_ns_dev, expected_ns_ino, words);
#else
    (void)fd; (void)initial_userns_fd;
    words[RRB_W_STATUS] = RRB_UNSUPPORTED;
#endif
    memcpy(out, words, sizeof(words));
    errno = saved;
    return success;
}
