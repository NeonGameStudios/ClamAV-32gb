/* SOURCE ONLY / UNRUN. Standalone bounded private-custody regression.
 * Exact Hypatia READY checkpoint identity:
 * c1e28fe82992e74d43dd6a9c6f16b6beb39c585402fa40e2d8e4c7dd50348853
 * Native source peer clearance is under declared assumptions; this harness
 * still needs independent review. READY grants no build/execution/integration
 * authority. All cases below are authored source only, never executed here.
 * Future link: exact ram_proof_custody.c, Threads, GNU --wrap=mmap/munmap.
 * No syscall/entropy stub. No scanner, payload model, or physical32GiB claim.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "../libclamav/ram_proof_custody.h"

/* Final exact statuses read from READY rpc_phase_refusal: same epoch RETURNED
 * => BUSY; FREE/wrong epoch => INVALID; permanent HELD => UNCERTAIN. */
#define RPC_TEST_POST_RETURN_BORROW_STATUS RPC_BUSY
#define RPC_TEST_STALE_TOKEN_STATUS RPC_INVALID
#define RPC_TEST_REPEATED_HELD_FINISH_STATUS RPC_UNCERTAIN

extern void *__real_mmap(void *, size_t, int, int, int, off_t);
extern int __real_munmap(void *, size_t);

enum { CASE_FAILURE = 2, EXPECTED_RETAINED_CLEANUP = 20, EXPECTED_KNOWN_RETAIN = 21 };
static const uint64_t NS = UINT64_C(1000000000);
static int entered_pipe[2] = {-1, -1}, release_pipe[2] = {-1, -1};
static int acquisition_fd = -1;
static size_t acquisition_bytes;
static _Thread_local int block_this_acquisition;
static atomic_int wrapper_entered, wrapper_left, wrapper_failed, acquisition_done;
static atomic_int acquisition_real_maps;
static atomic_int all_map_attempts, all_real_maps, all_unmap_attempts;
/* These fields are published before creating the sole extra thread and are
 * unchanged until after its join. Only counters are updated concurrently. */
static const void *tracked_address;
static size_t tracked_bytes;
static int inject_tracked_unmap_failure;
static atomic_int tracked_attempts, tracked_real_unmaps;

static uint64_t monotonic_ns(void)
{
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t) != 0)
        _exit(CASE_FAILURE);
    return (uint64_t)t.tv_sec * NS + (uint64_t)t.tv_nsec;
}

static void need(int condition, const char *what)
{
    if (!condition) {
        dprintf(STDERR_FILENO, "custody-test failure: %s errno=%d\n", what, errno);
        _exit(CASE_FAILURE);
    }
}

/* One-byte handshake, fixed endpoint. EINTR/EAGAIN do not reset the budget. */
static int byte_io(int fd, int writing, unsigned char expected, uint64_t end)
{
    for (;;) {
        struct pollfd p;
        uint64_t now = monotonic_ns();
        unsigned char value = expected;
        ssize_t n;
        int ready, ms;
        if (now >= end)
            return -1;
        ms = (int)((end - now + UINT64_C(999999)) / UINT64_C(1000000));
        p.fd = fd;
        p.events = writing ? POLLOUT : POLLIN;
        p.revents = 0;
        ready = poll(&p, 1, ms);
        if (ready < 0 && errno == EINTR)
            continue;
        if (ready <= 0 || !(p.revents & p.events))
            return -1;
        n = writing ? write(fd, &value, 1) : read(fd, &value, 1);
        if (n < 0 && (errno == EINTR || errno == EAGAIN))
            continue;
        return n == 1 && (writing || value == expected) ? 0 : -1;
    }
}

void *__wrap_mmap(void *address, size_t bytes, int protection, int flags,
                  int fd, off_t offset)
{
    void *result;
    atomic_fetch_add(&all_map_attempts, 1);
    if (block_this_acquisition && fd == acquisition_fd) {
        uint64_t end = monotonic_ns() + 2 * NS;
        if (address != NULL || bytes != acquisition_bytes || protection != PROT_READ ||
            flags != MAP_SHARED || offset != 0 ||
            atomic_exchange(&wrapper_entered, 1) != 0 ||
            byte_io(entered_pipe[1], 1, 'E', end) != 0 ||
            byte_io(release_pipe[0], 0, 'R', end) != 0) {
            atomic_store(&wrapper_failed, 1);
            atomic_store(&wrapper_left, 1);
            errno = ETIMEDOUT;
            return MAP_FAILED;
        }
        /* Positive mapping is always the real syscall-backed libc operation. */
        result = __real_mmap(address, bytes, protection, flags, fd, offset);
        if (result != MAP_FAILED) {
            atomic_fetch_add(&acquisition_real_maps, 1);
            atomic_fetch_add(&all_real_maps, 1);
        }
        atomic_store(&wrapper_left, 1);
        return result;
    }
    result = __real_mmap(address, bytes, protection, flags, fd, offset);
    if (result != MAP_FAILED)
        atomic_fetch_add(&all_real_maps, 1);
    return result;
}

int __wrap_munmap(void *address, size_t bytes)
{
    int result;
    atomic_fetch_add(&all_unmap_attempts, 1);
    if (tracked_address != NULL && address == tracked_address && bytes == tracked_bytes) {
        atomic_fetch_add(&tracked_attempts, 1);
        if (inject_tracked_unmap_failure) {
            errno = EIO;
            return -1; /* Negative only: leave the actual mapping in this child. */
        }
        result = __real_munmap(address, bytes);
        if (result == 0)
            atomic_fetch_add(&tracked_real_unmaps, 1);
        return result;
    }
    return __real_munmap(address, bytes);
}

static int make_small_memfd(size_t *bytes)
{
    long page = sysconf(_SC_PAGESIZE);
    unsigned char buffer[4096];
    size_t offset = 0;
    struct stat st;
    int fd;
    need(page > 0 && page <= 65536, "bounded genuine page size");
    *bytes = 2 * (size_t)page;
    fd = memfd_create("proof-cleanup-small", MFD_CLOEXEC);
    need(fd >= 0 && fchmod(fd, 0600) == 0, "real private memfd");
    memset(buffer, 0x41, sizeof(buffer));
    while (offset < *bytes) {
        size_t amount = *bytes - offset;
        ssize_t n;
        if (amount > sizeof(buffer))
            amount = sizeof(buffer);
        n = pwrite(fd, buffer, amount, (off_t)offset);
        if (n < 0 && errno == EINTR)
            continue;
        need(n > 0 && (size_t)n <= amount, "real bounded memfd write");
        offset += (size_t)n;
    }
    need(fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
         st.st_size == (off_t)*bytes && st.st_nlink == 0 &&
         st.st_blocks >= 0 && (uint64_t)st.st_blocks * 512 >= *bytes,
         "real complete small memfd allocation");
    return fd;
}

static struct rpc_token map_small(int fd, size_t bytes)
{
    struct rpc_token token;
    int error = -1;
    enum rpc_status status;
    memset(&token, 0, sizeof(token));
    status = rpc_map_readonly(fd, bytes, &token, &error);
    need(status == RPC_OK && error == 0, "genuine foundation map; no RNG/unsupported skip");
    return token;
}

static struct rpc_view borrow_and_track(const struct rpc_token *token, size_t bytes)
{
    struct rpc_view view;
    need(rpc_borrow_view(token, &view) == RPC_OK, "first actual borrow");
    need(view.address != NULL && view.bytes == bytes, "actual view metadata");
    tracked_address = view.address;
    tracked_bytes = view.bytes;
    /* The test does not dereference/fault the view or assert residency. */
    return view;
}

static void finish_released(const struct rpc_token *token)
{
    struct rpc_finish_result result;
    memset(&result, 0, sizeof(result));
    need(rpc_finish(token, &result) == RPC_OK && result.disposition == RPC_RELEASED &&
         result.retained_obligation == 0 && result.unmap_errno == 0,
         "confirmed one-attempt release");
}

static int same_token(const struct rpc_token *a, const struct rpc_token *b)
{
    if (a->pid != b->pid || a->process_generation != b->process_generation ||
        a->generation != b->generation || a->slot != b->slot)
        return 0;
    for (size_t i = 0; i < 4; ++i)
        if (a->process_nonce[i] != b->process_nonce[i])
            return 0;
    return 1;
}

static int same_retained(const struct rpc_retained *a, const struct rpc_retained *b)
{
    return same_token(&a->token, &b->token) && a->device == b->device &&
           a->inode == b->inode && a->backing_bytes == b->backing_bytes &&
           a->allocated_bytes == b->allocated_bytes && a->obligation == b->obligation &&
           a->uncertain_address == b->uncertain_address && a->kind == b->kind &&
           a->disposition == b->disposition && a->original_phase == b->original_phase &&
           a->reason == b->reason && a->unmap_attempted == b->unmap_attempted &&
           a->unmap_errno == b->unmap_errno;
}

static int lifecycle_case(void)
{
    size_t bytes;
    int fd = make_small_memfd(&bytes);
    need(rpc_check_admission(bytes) == RPC_OK && atomic_load(&all_map_attempts) == 0 &&
         atomic_load(&all_real_maps) == 0 && atomic_load(&all_unmap_attempts) == 0,
         "preflight initializes genuine identity but does not map/unmap");
    struct rpc_token token = map_small(fd, bytes);
    struct rpc_view view = borrow_and_track(&token, bytes), unused_view;
    struct rpc_finish_result borrowed;
    memset(&borrowed, 0, sizeof(borrowed));
    borrowed.disposition = RPC_RELEASED;
    borrowed.retained_obligation = 123;
    borrowed.unmap_errno = EDOM;
    need(rpc_finish(&token, &borrowed) == RPC_BUSY &&
         borrowed.disposition == RPC_RELEASED && borrowed.retained_obligation == 123 &&
         borrowed.unmap_errno == EDOM && atomic_load(&tracked_attempts) == 0,
         "borrowed finish BUSY, unchanged output and no attempted unmap");
    need(rpc_return_view(&view) == RPC_OK, "return actual view once");
    need(rpc_return_view(&view) == RPC_BUSY, "duplicate return refuses exact RETURNED phase");
    need(rpc_borrow_view(&token, &unused_view) == RPC_TEST_POST_RETURN_BORROW_STATUS,
         "exact READY no-second-borrow contract");
    finish_released(&token);
    need(atomic_load(&tracked_attempts) == 1 && atomic_load(&tracked_real_unmaps) == 1,
         "one real unmap, lifecycle");
    need(rpc_borrow_view(&token, &unused_view) == RPC_TEST_STALE_TOKEN_STATUS,
         "exact READY stale-token refusal");
    need(atomic_load(&tracked_attempts) == 1, "stale token cannot unmap again");
    tracked_address = NULL;
    struct rpc_retained refused;
    unsigned char unchanged[sizeof(refused)];
    memset(&refused, 0, sizeof(refused));
    refused.reason = RPC_REASON_OWNER_API_REFUSAL;
    refused.backing_bytes = 123;
    memcpy(unchanged, &refused, sizeof(refused));
    need(rpc_terminal_retain(&token, RPC_REASON_PROOF_TERMINAL_FAILURE, &refused) == RPC_INVALID &&
         memcmp(unchanged, &refused, sizeof(refused)) == 0,
         "valid old freed token refuses terminal handoff without touching result");
    need(rpc_check_admission(bytes) == RPC_OK && atomic_load(&all_map_attempts) == 1 &&
         atomic_load(&all_real_maps) == 1, "stale terminal attempt does not poison admission");
    struct rpc_token replacement = map_small(fd, bytes);
    need(replacement.slot == token.slot && replacement.generation != token.generation,
         "genuine reuse of sole released slot at fresh epoch");
    need(rpc_borrow_view(&token, &unused_view) == RPC_INVALID &&
         rpc_return_view(&view) == RPC_INVALID, "old epoch cannot affect replacement mapping");
    need(rpc_terminal_retain(&token, RPC_REASON_OWNER_API_REFUSAL, &refused) == RPC_INVALID &&
         memcmp(unchanged, &refused, sizeof(refused)) == 0,
         "stale prior epoch cannot retain replacement or mutate output");
    finish_released(&replacement);
    need(rpc_check_admission(bytes) == RPC_OK && atomic_load(&all_real_maps) == 2,
         "genuine later acquisition/release succeeded after stale handoff refusals");
    need(close(fd) == 0, "close small source once");
    return 0;
}

struct acquisition {
    int fd, os_error;
    size_t bytes;
    enum rpc_status status;
    struct rpc_token token;
};

static void *begin_acquisition(void *argument)
{
    struct acquisition *a = argument;
    block_this_acquisition = 1;
    a->status = rpc_map_readonly(a->fd, a->bytes, &a->token, &a->os_error);
    block_this_acquisition = 0;
    atomic_store(&acquisition_done, 1);
    return NULL;
}

static int progress_case(void)
{
    size_t bytes_b;
    int fd_b = make_small_memfd(&bytes_b);
    struct rpc_token b = map_small(fd_b, bytes_b);
    struct rpc_view view_b = borrow_and_track(&b, bytes_b);
    struct rpc_finish_result finish_b;
    struct acquisition a;
    pthread_t thread;
    struct timespec join_end;
    enum rpc_status returned = RPC_INVALID, finished = RPC_INVALID;
    int handshake_ok, overlap_before, overlap_after, released, joined;
    int b_attempts_during_block, b_real_unmaps_during_block;

    memset(&a, 0, sizeof(a));
    a.os_error = -1; /* Unchanged output on refusal is not observed errno0. */
    memset(&finish_b, 0, sizeof(finish_b));
    a.fd = make_small_memfd(&a.bytes);
    acquisition_fd = a.fd;
    acquisition_bytes = a.bytes;
    need(pipe2(entered_pipe, O_CLOEXEC | O_NONBLOCK) == 0 &&
         pipe2(release_pipe, O_CLOEXEC | O_NONBLOCK) == 0, "bounded acquisition handshake pipes");
    need(pthread_create(&thread, NULL, begin_acquisition, &a) == 0, "sole extra thread");
    handshake_ok = byte_io(entered_pipe[0], 0, 'E', monotonic_ns() + 2 * NS) == 0;
    overlap_before = handshake_ok && atomic_load(&wrapper_entered) &&
                     !atomic_load(&wrapper_left) && !atomic_load(&acquisition_done);
    if (overlap_before) {
        /* REQUIRED future regression: B's owned cleanup cannot depend on the
         * admission gate held inside blocked mmap A. No view use after return. */
        returned = rpc_return_view(&view_b);
        if (returned == RPC_OK)
            finished = rpc_finish(&b, &finish_b);
    }
    overlap_after = !atomic_load(&wrapper_left) && !atomic_load(&acquisition_done);
    b_attempts_during_block = atomic_load(&tracked_attempts);
    b_real_unmaps_during_block = atomic_load(&tracked_real_unmaps);
    /* Always release and join A before interpreting B assertions. A timeout
     * or earlier refusal stays failed; this release cannot make it green. */
    released = byte_io(release_pipe[1], 1, 'R', monotonic_ns() + NS) == 0;
    need(clock_gettime(CLOCK_REALTIME, &join_end) == 0, "join clock");
    join_end.tv_sec += 2;
    joined = pthread_timedjoin_np(thread, NULL, &join_end);
    if (joined != 0) {
        dprintf(STDERR_FILENO, "acquisition thread join failed: %d\n", joined);
        _exit(CASE_FAILURE); /* Only this isolated child; no stack unwind. */
    }
    need(dprintf(STDOUT_FILENO,
                 "{\"event\":\"progress-observation\",\"A_status\":%d,\"A_os_error\":%d,"
                 "\"B_return_status\":%d,\"B_finish_status\":%d,"
                 "\"overlap_before\":%d,\"overlap_after\":%d,"
                 "\"B_unmap_attempts_while_blocked\":%d,\"B_real_unmaps_while_blocked\":%d,"
                 "\"wrapper_failed\":%d,\"A_joined\":true,\"qualification\":false}\n",
                 (int)a.status, a.os_error, (int)returned, (int)finished,
                 overlap_before, overlap_after, b_attempts_during_block,
                 b_real_unmaps_during_block, atomic_load(&wrapper_failed)) > 0,
         "actual progress observations output");
    need(handshake_ok && overlap_before && overlap_after && released &&
         !atomic_load(&wrapper_failed), "real overlap, no timeout/setup waiver");
    need(returned == RPC_OK && finished == RPC_OK && finish_b.disposition == RPC_RELEASED &&
         finish_b.retained_obligation == 0 && finish_b.unmap_errno == 0,
         "B return AND finish progress while A holds admission");
    need(b_attempts_during_block == 1 && b_real_unmaps_during_block == 1 &&
         atomic_load(&tracked_attempts) == 1 && atomic_load(&tracked_real_unmaps) == 1,
         "exactly one real B unmap while A blocked");
    need(a.status == RPC_OK && a.os_error == 0 && atomic_load(&acquisition_real_maps) == 1,
         "A subsequently delegates one genuine map");
    /* A may legitimately reuse B's now-unmapped numeric address. Stop the B
     * observer before disposing A; pointer reuse is not another B obligation. */
    tracked_address = NULL;
    finish_released(&a.token);
    need(close(a.fd) == 0 && close(fd_b) == 0, "both owned memfds close once");
    for (int i = 0; i < 2; ++i)
        need(close(entered_pipe[i]) == 0 && close(release_pipe[i]) == 0, "handshake close");
    return 0;
}

static int known_terminal_retain_case(void)
{
    size_t bytes;
    int fd = make_small_memfd(&bytes), error = -1;
    struct stat source;
    struct rpc_token token, no_new_token;
    struct rpc_view view;
    struct rpc_retained retained, repeated, inventory;
    struct rpc_finish_result untouched;
    uintptr_t original_address;
    uint64_t expected_obligation, retained_sum = 0;
    unsigned int retained_count = 0;

    need(fstat(fd, &source) == 0 && source.st_blocks >= 0, "known-retain actual source metadata");
    need(rpc_check_admission(bytes) == RPC_OK && atomic_load(&all_map_attempts) == 0 &&
         atomic_load(&all_real_maps) == 0 && atomic_load(&all_unmap_attempts) == 0,
         "known case preflight before any mapped bytes");
    token = map_small(fd, bytes);
    need(rpc_borrow_view(&token, &view) == RPC_OK && view.bytes == bytes && view.address != NULL,
         "known case actual sole borrowed view");
    original_address = (uintptr_t)view.address; /* Diagnostic scalar copied BEFORE handoff. */
    expected_obligation = (uint64_t)source.st_blocks * 512;
    if (expected_obligation < bytes)
        expected_obligation = bytes; /* Fixture is exactly two complete pages. */
    need(atomic_load(&all_map_attempts) == 1 && atomic_load(&all_real_maps) == 1,
         "only one genuine owned mapping before handoff");
    /* Stop all access to the view here, before the actual terminal handoff.
     * No return_view, pointer read/dereference or raw munmap after this edge. */
    need(rpc_terminal_retain(&token, RPC_REASON_PROOF_TERMINAL_FAILURE, &retained) == RPC_RETAINED,
         "typed known-active terminal handoff");
    need(same_token(&retained.token, &token) && retained.kind == RPC_KNOWN_ACTIVE_MAPPING &&
         retained.disposition == RPC_RETAINED_KNOWN_ACTIVE &&
         retained.original_phase == RPC_OWNERSHIP_BORROWED &&
         retained.reason == RPC_REASON_PROOF_TERMINAL_FAILURE &&
         retained.unmap_attempted == 0 && retained.unmap_errno == 0 &&
         retained.device == (uint64_t)source.st_dev && retained.inode == (uint64_t)source.st_ino &&
         retained.backing_bytes == bytes && retained.allocated_bytes == (uint64_t)source.st_blocks * 512 &&
         retained.obligation == expected_obligation && retained.uncertain_address == original_address,
         "known typed source/phase/reason/charge snapshot, no invented unmap error");
    need(rpc_terminal_retain(&token, RPC_REASON_OWNER_API_REFUSAL, &repeated) == RPC_RETAINED &&
         same_retained(&retained, &repeated), "repeat retains original reason and every snapshot field");
    need(rpc_retained_snapshot(token.slot, &repeated) == RPC_OK && same_retained(&retained, &repeated),
         "immutable known-active retained snapshot");
    for (unsigned int i = 0; i < RPC_SLOT_COUNT; ++i) {
        enum rpc_status status = rpc_retained_snapshot(i, &inventory);
        if (i == token.slot) {
            need(status == RPC_OK && same_retained(&retained, &inventory), "exact retained inventory slot");
            retained_count++;
            retained_sum += inventory.obligation;
        } else {
            need(status == RPC_INVALID, "no other retained record in isolated child");
        }
    }
    need(retained_count == 1 && retained_sum == expected_obligation,
         "one mapped object counted once in retained inventory");
    memset(&untouched, 0, sizeof(untouched));
    untouched.disposition = RPC_RELEASED;
    untouched.retained_obligation = 123;
    untouched.unmap_errno = EDOM;
    need(rpc_finish(&token, &untouched) == RPC_RETAINED &&
         untouched.disposition == RPC_RELEASED && untouched.retained_obligation == 123 &&
         untouched.unmap_errno == EDOM, "known retained finish refusal is not a release receipt");
    need(rpc_check_admission(bytes) == RPC_UNCERTAIN &&
         rpc_map_readonly(fd, bytes, &no_new_token, &error) == RPC_UNCERTAIN &&
         atomic_load(&all_map_attempts) == 1 && atomic_load(&all_real_maps) == 1,
         "generic sticky admission block must not create another mapping or relabel retained kind");
    need(atomic_load(&all_unmap_attempts) == 0 && close(fd) == 0,
         "zero munmap attempts; FD close does not discharge retained backing");
    need(rpc_retained_snapshot(token.slot, &repeated) == RPC_OK && same_retained(&retained, &repeated),
         "known custody remains immutable after sole source FD close");
    need(dprintf(STDOUT_FILENO,
                 "{\"event\":\"expected_known_retained_failure\",\"retained_records\":%u,"
                 "\"retained_obligation\":%" PRIu64 ",\"kind\":%d,\"original_phase\":%d,"
                 "\"reason\":%d,\"unmap_attempts\":%d,\"LSan_clean_recovery\":false,"
                 "\"qualification\":false}\n", retained_count, retained_sum, (int)retained.kind,
                 (int)retained.original_phase, (int)retained.reason,
                 atomic_load(&all_unmap_attempts)) > 0, "known-retain event output");
    /* Isolated child21: expected FAILED cleanup, not release or LSan recovery. */
    return EXPECTED_KNOWN_RETAIN;
}

static int retained_failure_case(void)
{
    size_t bytes;
    int fd = make_small_memfd(&bytes), error = -1;
    struct rpc_token token = map_small(fd, bytes), no_new_token;
    struct rpc_view view = borrow_and_track(&token, bytes);
    struct rpc_finish_result result, unchanged;
    struct rpc_retained retained, repeated;
    uintptr_t original_address = (uintptr_t)view.address;
    struct stat source;
    enum rpc_status status;
    need(fstat(fd, &source) == 0, "actual failed-case source identity");
    need(rpc_return_view(&view) == RPC_OK, "return view before injected failure");
    inject_tracked_unmap_failure = 1;
    memset(&result, 0, sizeof(result));
    status = rpc_finish(&token, &result);
    need(status == RPC_UNCERTAIN && result.disposition == RPC_RETAINED_UNCERTAIN &&
         result.retained_obligation >= bytes && result.unmap_errno == EIO,
         "actual one-attempt retained cleanup failure");
    need(atomic_load(&tracked_attempts) == 1 && atomic_load(&tracked_real_unmaps) == 0,
         "one failed attempt, real mapping still owned in child");
    memset(&unchanged, 0, sizeof(unchanged));
    unchanged.disposition = RPC_RELEASED;
    unchanged.retained_obligation = UINT64_C(123);
    unchanged.unmap_errno = EDOM;
    need(rpc_finish(&token, &unchanged) == RPC_TEST_REPEATED_HELD_FINISH_STATUS,
         "exact READY repeated-held-token response");
    need(unchanged.disposition == RPC_RELEASED && unchanged.retained_obligation == 123 &&
         unchanged.unmap_errno == EDOM && atomic_load(&tracked_attempts) == 1,
         "no second unmap and unchanged refusal output, never a release receipt");
    need(rpc_retained_snapshot(token.slot, &retained) == RPC_OK &&
         same_token(&retained.token, &token) &&
         retained.obligation == result.retained_obligation && retained.unmap_errno == EIO &&
         retained.backing_bytes == bytes && retained.device == (uint64_t)source.st_dev &&
         retained.inode == (uint64_t)source.st_ino &&
         retained.allocated_bytes == (uint64_t)source.st_blocks * 512 &&
         retained.uncertain_address == original_address &&
         retained.kind == RPC_UNCERTAIN_UNMAP_OUTCOME &&
         retained.disposition == RPC_RETAINED_UNCERTAIN &&
         retained.original_phase == RPC_OWNERSHIP_RETURNED &&
         retained.reason == RPC_REASON_UNMAP_FAILED && retained.unmap_attempted == 1,
         "typed uncertain unmap snapshot, exact original phase/reason/attempt1/actual errno");
    need(rpc_terminal_retain(&token, RPC_REASON_OWNER_API_REFUSAL, &repeated) == RPC_UNCERTAIN &&
         same_retained(&retained, &repeated), "uncertain repeat cannot become known or rewrite failed-unmap reason");
    need(rpc_map_readonly(fd, bytes, &no_new_token, &error) == RPC_UNCERTAIN,
         "sticky refusal of new acquisition, not retry-green");
    need(atomic_load(&tracked_attempts) == 1 && atomic_load(&all_unmap_attempts) == 1 && close(fd) == 0,
         "FD close does not retry/reclaim retained mapping");
    need(dprintf(STDOUT_FILENO, "{\"event\":\"expected_failed_cleanup\",\"attempts\":1,"
                 "\"kind\":%d,\"original_phase\":%d,\"reason\":%d,\"unmap_attempted\":%u,"
                 "\"unmap_errno\":%d,\"real_unmaps\":0,\"LSan_clean_recovery\":false,"
                 "\"qualification\":false}\n", (int)retained.kind, (int)retained.original_phase,
                 (int)retained.reason, retained.unmap_attempted, retained.unmap_errno) > 0,
         "failed-cleanup event output");
    /* Deliberately no unmap, atexit, LSan or library shutdown recovery claim.
     * Only this child exits; kernel process teardown reclaims its resources. */
    return EXPECTED_RETAINED_CLEANUP;
}

static void child_limits(void)
{
    const struct rlimit core = {0, 0}, as = {128U << 20, 128U << 20};
    const struct rlimit cpu = {5, 5}, file = {1U << 20, 1U << 20};
    need(setrlimit(RLIMIT_CORE, &core) == 0 && setrlimit(RLIMIT_AS, &as) == 0 &&
         setrlimit(RLIMIT_CPU, &cpu) == 0 && setrlimit(RLIMIT_FSIZE, &file) == 0,
         "bounded child limits");
    alarm(6); /* Default signal termination is a FAILURE, never an expected case. */
}

int main(int argc, char **argv)
{
    const struct {
        const char *name;
        int (*run)(void);
        int expected;
    } cases[] = {
        {"lifecycle-and-stale-token", lifecycle_case, 0},
        {"cleanup-during-other-admission", progress_case, 0},
        {"known-terminal-retain", known_terminal_retain_case, EXPECTED_KNOWN_RETAIN},
        {"failed-unmap-no-retry", retained_failure_case, EXPECTED_RETAINED_CLEANUP}
    };
    int failed = 0;
    (void)argv;
    if (argc != 1)
        return CASE_FAILURE; /* Fixed suite, no arbitrary target/argv escape. */
    /* Parent never initializes/calls rpc_*: every child starts with fresh
     * library state, before creating its one optional thread. No fork matrix. */
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        pid_t pid = fork(), waited;
        int status = 0, timed_out = 0;
        uint64_t end = monotonic_ns() + 8 * NS;
        if (pid < 0)
            return CASE_FAILURE;
        if (pid == 0) {
            int result;
            child_limits();
            result = cases[i].run();
            _exit(result);
        }
        for (;;) {
            struct timespec pause = {0, 10000000};
            waited = waitpid(pid, &status, WNOHANG);
            if (waited == pid)
                break;
            if (waited < 0 && errno != EINTR)
                return CASE_FAILURE;
            if (monotonic_ns() >= end) {
                timed_out = 1;
                if (kill(pid, SIGKILL) != 0 && errno != ESRCH)
                    return CASE_FAILURE;
                uint64_t reap_end = monotonic_ns() + NS;
                for (;;) {
                    struct timespec reap_pause = {0, 10000000};
                    waited = waitpid(pid, &status, WNOHANG);
                    if (waited == pid)
                        break;
                    if (waited < 0 && errno != EINTR)
                        return CASE_FAILURE;
                    if (monotonic_ns() >= reap_end) {
                        dprintf(STDERR_FILENO, "owned-child reap UNKNOWN pid=%ld\n", (long)pid);
                        return CASE_FAILURE; /* External containment required, no cleanup claim. */
                    }
                    nanosleep(&reap_pause, NULL);
                }
                break;
            }
            nanosleep(&pause, NULL);
        }
        int passed = !timed_out && WIFEXITED(status) && WEXITSTATUS(status) == cases[i].expected;
        need(dprintf(STDOUT_FILENO, "{\"case\":\"%s\",\"pid\":%ld,\"wait_status\":%d,"
                     "\"expected_exit\":%d,\"timed_out\":%s,\"contract_observed\":%s,"
                     "\"qualification\":false}\n", cases[i].name, (long)pid, status,
                     cases[i].expected, timed_out ? "true" : "false", passed ? "true" : "false") > 0,
             "parent case event output");
        if (!passed)
            failed = 1;
    }
    int status;
    errno = 0;
    if (waitpid(-1, &status, WNOHANG) != -1 || errno != ECHILD)
        failed = 1;
    return failed ? CASE_FAILURE : 0;
}
