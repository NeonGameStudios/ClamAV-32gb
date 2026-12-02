/* Bounded genuine kernel and injected-refusal tests for the private owned
 * mincore adapter. No scanner or large-file qualification. One case/process.
 * Fixture <=4097 pages, all writes precede observation, no payload readback.
 * Link separate objects with --wrap=mincore,mmap,mmap64,munmap,roc_capture; no LTO.
 * initial namespace path is a read-only host initial-userns bind supplied by
 * the trusted qualification launcher, never a container /proc/1 inference. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "../libclamav/ram_residency_proof.h"
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fsuid.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

extern void *__real_mmap(void *, size_t, int, int, int, off_t);
extern void *__real_mmap64(void *, size_t, int, int, int, off64_t);
extern int __real_munmap(void *, size_t);
extern int __real_mincore(void *, size_t, unsigned char *);
extern int __real_roc_capture(struct roc_context *);
static const char *selected;
static int observing, input_fd, namespace_fd, result, restoration_ok = 1;
static size_t logical_bytes, page_bytes;
static unsigned maps, unmaps, queries, captures, injected;
static struct rrp_owned_result observed;

static void need(int condition, const char *message)
{
    if (!condition) {
        fprintf(stderr, "owned-mincore assertion: %s errno=%d\n", message, errno);
        exit(2); /* Failure, never a cleanup/sanitizer pass. External cap/timeout. */
    }
}
static void record_map(void *addr, size_t n, int prot, int flags, int fd, int zero_offset)
{
    if (observing) {
        ++maps;
        need(maps == 1 && addr == NULL && prot == PROT_READ &&
             flags == MAP_SHARED && fd == input_fd && zero_offset &&
             n >= logical_bytes && n <= (logical_bytes + page_bytes - 1) / page_bytes * page_bytes,
             "exact bounded readonly nonpopulating map, no EOF sentinel");
    }
}
void *__wrap_mmap(void *addr, size_t n, int prot, int flags, int fd, off_t offset)
{
    record_map(addr, n, prot, flags, fd, offset == 0);
    return __real_mmap(addr, n, prot, flags, fd, offset);
}
void *__wrap_mmap64(void *addr, size_t n, int prot, int flags, int fd, off64_t offset)
{
    record_map(addr, n, prot, flags, fd, offset == 0);
    return __real_mmap64(addr, n, prot, flags, fd, offset);
}
int __wrap_munmap(void *addr, size_t n)
{
    if (observing) {
        ++unmaps;
        need(unmaps == 1 && maps == 1, "one unmap attempt after acquired map");
        if (strcmp(selected, "context-change-retained") == 0) {
            ++injected; errno = EIO; return -1; /* Real map remains; no retry. */
        }
    }
    return __real_munmap(addr, n);
}
int __wrap_mincore(void *addr, size_t n, unsigned char *vec)
{
    if (observing) {
        ++queries;
        if (strcmp(selected, "unwritten-vector") == 0) {
            ++injected; return 0; /* Leave poisoned entries untouched. */
        }
        if (strcmp(selected, "query-error") == 0) {
            ++injected; errno = EIO; return -1;
        }
    }
    return __real_mincore(addr, n, vec);
}
int __wrap_roc_capture(struct roc_context *out)
{
    int ok = __real_roc_capture(out);
    if (observing) {
        ++captures;
        if (strcmp(selected, "context-unavailable") == 0 && captures == 1) {
            ++injected; out->valid = 0; return 0;
        }
        if ((strcmp(selected, "context-change") == 0 ||
             strcmp(selected, "context-change-retained") == 0) && captures == 2 && ok) {
            ++injected; out->uid[1] ^= 1U; /* Refusal-only identity perturbation. */
        }
    }
    return ok;
}
static void fill(size_t offset, size_t count)
{
    unsigned char block[4096];
    memset(block, 0x5a, sizeof(block));
    while (count) {
        size_t n = count < sizeof(block) ? count : sizeof(block);
        ssize_t wrote = pwrite(input_fd, block, n, (off_t)offset);
        need(wrote > 0 && (size_t)wrote <= n, "fixture pwrite");
        offset += (size_t)wrote; count -= (size_t)wrote;
    }
}
static int mismatch(void)
{
    return strcmp(selected, "fsuid-mismatch") == 0 ||
           strcmp(selected, "thread-fsuid-mismatch") == 0;
}
static void *run_observation(void *unused)
{
    struct roc_context before, changed, restored;
    int old, saved_errno, cancellation_state;
    (void)unused;
    need(pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &cancellation_state) == 0,
         "disable cancellation across metadata and proof ownership");
    need(roc_capture(&before), "initial actual thread context");
    if (mismatch()) {
        errno = 0; old = setfsuid((uid_t)65534); saved_errno = errno;
        need((uint32_t)old == before.fsuid && saved_errno == 0 &&
             roc_capture(&changed) && changed.fsuid == 65534 &&
             changed.uid[1] == before.uid[1], "isolated fsuid transition with unchanged euid");
    }
    observing = 1;
    errno = EDOM;
    result = rrp_observe_owned_file(input_fd, logical_bytes, namespace_fd, &observed);
    saved_errno = errno;
    observing = 0;
    need(saved_errno == EDOM, "caller errno preserved");
    if (mismatch()) {
        errno = 0; old = setfsuid((uid_t)before.fsuid); saved_errno = errno;
        restoration_ok = (uint32_t)old == 65534 && saved_errno == 0 &&
            roc_capture(&restored) && roc_same(&before, &restored);
        need(restoration_ok, "checked credential restoration");
    }
    need(pthread_setcancelstate(cancellation_state, NULL) == 0,
         "restore cancellation state after proof and metadata cleanup");
    return NULL;
}
int main(int argc, char **argv)
{
    long p = sysconf(_SC_PAGESIZE);
    struct stat before, after;
    unsigned expected_queries = 1;
    int expected_result = 1, expected_owner = RRP_OWNER_ELIGIBLE;
    int expected_proof = RRP_ALL_RESIDENCY_BITS_SET;
    int expected_maps = 1, threaded, main_cancellation;
    size_t fill_bytes;
    struct roc_context parent_before, parent_after;
    need(argc == 3 && p == 4096, "case and trusted namespace path; qualified4KiB page");
    need(pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &main_cancellation) == 0,
         "disable main-thread cancellation through descriptor custody");
    selected = argv[1]; page_bytes = (size_t)p; logical_bytes = page_bytes;
    if (!strcmp(selected, "page-minus-one")) logical_bytes -= 1;
    else if (!strcmp(selected, "page-exact")) { }
    else if (!strcmp(selected, "page-plus-one")) logical_bytes += 1;
    else if (!strcmp(selected, "window-full") || !strcmp(selected, "window-hole")) {
        logical_bytes = 4096 * page_bytes + 1; expected_queries = 2;
    } else if (!strcmp(selected, "sparse")) logical_bytes = 3 * page_bytes;
    else if (!strcmp(selected, "thread-owner") || mismatch()) { }
    else if (!strcmp(selected, "unwritten-vector") || !strcmp(selected, "query-error") ||
             !strcmp(selected, "context-unavailable") || !strcmp(selected, "context-change") ||
             !strcmp(selected, "context-change-retained") ||
             !strcmp(selected, "wrong-namespace-handle")) { }
    else need(0, "known case required");
    need(logical_bytes < 20U * 1024U * 1024U, "bounded fixture");
    namespace_fd = open(!strcmp(selected, "wrong-namespace-handle") ? "/dev/null" : argv[2],
                        O_RDONLY | O_CLOEXEC);
    need(namespace_fd >= 0, "borrowed trusted namespace open");
    input_fd = memfd_create("owned-mincore-fixture", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    need(input_fd >= 0 && fchmod(input_fd, 0600) == 0 &&
         ftruncate(input_fd, (off_t)logical_bytes) == 0, "new private memfd");
    fill_bytes = logical_bytes;
    if (!strcmp(selected, "window-hole")) fill_bytes = 4096 * page_bytes;
    if (!strcmp(selected, "sparse")) fill_bytes = page_bytes;
    fill(0, fill_bytes);
    need(fcntl(input_fd, F_ADD_SEALS,
          F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL) == 0,
          "fully finished immutable diagnostic fixture");
    need(fstat(input_fd, &before) == 0 && lseek(input_fd, 7, SEEK_SET) == 7,
         "record fixture identity and shared offset");
    need(roc_capture(&parent_before), "parent context");
    threaded = !strcmp(selected, "thread-owner") || !strcmp(selected, "thread-fsuid-mismatch");
    if (threaded) {
        pthread_t thread;
        need(pthread_create(&thread, NULL, run_observation, NULL) == 0 &&
             pthread_join(thread, NULL) == 0, "non-leader observer completion");
    } else run_observation(NULL);
    need(roc_capture(&parent_after) && roc_same(&parent_before, &parent_after),
         "parent context unchanged");
    if (!strcmp(selected, "sparse") || !strcmp(selected, "window-hole")) {
        expected_result = 0; expected_proof = RRP_NONRESIDENT_PAGE;
    } else if (mismatch()) {
        expected_result = 0; expected_owner = RRP_OWNER_MISMATCH;
        expected_maps = 0; expected_queries = 0; expected_proof = RRP_NOT_OBSERVED;
    } else if (!strcmp(selected, "wrong-namespace-handle")) {
        expected_result = 0; expected_owner = RRP_OWNER_NAMESPACE_REFUSED;
        expected_maps = 0; expected_queries = 0; expected_proof = RRP_NOT_OBSERVED;
    } else if (!strcmp(selected, "context-unavailable")) {
        expected_result = 0; expected_owner = RRP_OWNER_CONTEXT_UNAVAILABLE;
        expected_maps = 0; expected_queries = 0; expected_proof = RRP_NOT_OBSERVED;
    } else if (!strcmp(selected, "context-change") || !strcmp(selected, "context-change-retained")) {
        expected_result = 0; expected_owner = RRP_OWNER_CHANGED;
    } else if (!strcmp(selected, "unwritten-vector")) {
        expected_result = 0; expected_proof = RRP_VECTOR_INVALID;
    } else if (!strcmp(selected, "query-error")) {
        expected_result = 0; expected_proof = RRP_MINCORE_FAILED;
    }
    need(result == expected_result && (int)observed.owner_status == expected_owner &&
         (int)observed.proof.observation == expected_proof, "correct typed outcome");
    need(maps == (unsigned)expected_maps && unmaps == maps &&
         queries == expected_queries, "complete bounded calls and checked cleanup");
    if (!strcmp(selected, "context-change-retained")) {
        need(injected == 2 && observed.proof.cleanup == RRP_RETAINED_UNCERTAIN &&
             observed.proof.retained_valid &&
             observed.proof.retained.kind == RPC_UNCERTAIN_UNMAP_OUTCOME &&
             observed.proof.retained.unmap_attempted == 1 &&
             observed.proof.retained.unmap_errno == EIO &&
             observed.proof.retained.obligation >= logical_bytes &&
             rpc_check_admission(logical_bytes) == RPC_UNCERTAIN &&
             fstat(input_fd, &after) == 0,
             "post-proof context failure preserves uncertain custody, charge and quarantine");
        printf("{\"case\":\"%s\",\"assertions_passed\":true,"
               "\"expected_process_exit\":20,\"owner_status\":%d,"
               "\"proof_cleanup\":%d,\"maps\":%u,\"unmaps\":%u,"
               "\"fixture_fd_retained\":true,\"cleanup_success\":false,"
               "\"scanner_qualification\":false}\n", selected,
               observed.owner_status, observed.proof.cleanup, maps, unmaps);
        /* Deliberately retain mapping, backing FD and charge until process exit.
         * This expected failure-state test is not successful cleanup evidence. */
        return 20;
    }
    need((maps && observed.proof.cleanup == RRP_RELEASED) ||
         (!maps && observed.proof.cleanup == RRP_NOT_ACQUIRED), "no retained map claimed released");
    if (expected_result) {
        uint64_t total = (logical_bytes + page_bytes - 1) / page_bytes;
        need(observed.proof.inspected_pages == total && observed.proof.resident_pages == total &&
             observed.expected_pages == total && observed.context_stable && observed.metadata_stable,
             "full exact logical coverage before any payload read");
    }
    if (!strcmp(selected, "unwritten-vector") || !strcmp(selected, "query-error") ||
        !strcmp(selected, "context-unavailable") || !strcmp(selected, "context-change"))
        need(injected == 1, "selected fault exercised exactly once");
    need(fstat(input_fd, &after) == 0 && after.st_dev == before.st_dev &&
         after.st_ino == before.st_ino && after.st_size == before.st_size &&
         after.st_blocks == before.st_blocks && lseek(input_fd, 0, SEEK_CUR) == 7,
         "fixture identity and caller offset preserved");
    need(close(input_fd) == 0 && close(namespace_fd) == 0, "checked fixture/namespace close");
    need(pthread_setcancelstate(main_cancellation, NULL) == 0,
         "restore main cancellation after all owned resources closed");
    printf("{\"case\":\"%s\",\"assertions_passed\":true,\"bytes\":%zu,"
           "\"owner_status\":%d,\"proof_observation\":%d,\"proof_cleanup\":%d,"
           "\"maps\":%u,\"queries\":%u,\"unmaps\":%u,\"captures\":%u,"
           "\"observed_fsuid\":%u,\"inode_uid\":%u,\"restoration_ok\":%d,"
           "\"injected_refusal\":%u,\"payload_readback\":false,"
           "\"scanner_qualification\":false}\n",
           selected, logical_bytes, observed.owner_status, observed.proof.observation,
           observed.proof.cleanup, maps, queries, unmaps, captures, observed.before.fsuid,
           observed.inode_uid, restoration_ok, injected);
    return 0;
}

