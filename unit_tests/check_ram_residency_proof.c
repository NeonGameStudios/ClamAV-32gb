/* SOURCE ONLY / UNREGISTERED / UNCOMPILED / UNRUN, 2026-10-28.
 * Adapter header SHA-256:
 * 2fbc4a3b0cb64b4e2c7190dbe83830d753bda89344db7b65b8c4c687fe3744e4
 * Custody header SHA-256:
 * 2aa17e0c1a797a52394e5072601a58d7698201f64804b18d1b470f62f2aaccd6
 * Authored against headers only; no adapter implementation inspected.
 *
 * Future GNU libc/ELF Linux x86-64 standalone linkage needs the real adapter
 * and custody objects, their normal dependencies, Threads, and GNU --wrap for
 * mmap, mincore, munmap, rpc_borrow_view, rpc_return_view, rpc_finish,
 * rpc_terminal_retain. Separate objects and no LTO/inlining across these
 * boundaries are required; assertions below reject missing interception.
 * This is a linkage description, NOT permission to build or execute.
 *
 * Positive operations delegate to the real RPC and libc interfaces. Only
 * narrowly selected negative operations are changed. No entropy, admission,
 * successful mapping, successful handoff, or successful cleanup is fabricated.
 * The fixture writes every byte before observation, then seals its own memfd.
 * Neither fixture verification nor this harness reads mapped payload bytes.
 * Wrapper counters cannot detect arbitrary payload loads inside the adapter.
 *
 * ALL_RESIDENCY_BITS_SET means kernel-vector bits, NOT full RAM admission.
 * Linux may synthesize all-one vectors for ineligible foreign file mappings.
 * Owned memfds have the intended owner-eligible shape; no foreign-FD eligibility,
 * no-swap, continuous residency, scanner detection, or RSS qualification follows.
 * No batch-boundary fixture: 4096 pages is 16 MiB with 4 KiB pages.
 * Each child owns at most one backing of at most three pages, strictly <256 KiB.
 * Retained/unconfirmed cases leave backing and mappings until child exit;
 * expected special exits are failed cleanup outcomes, never cleanup success.
 * _exit and the address-space bound provide NO sanitizer/leak-clean evidence.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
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

#include "../libclamav/ram_residency_proof.h"

extern void *__real_mmap(void *, size_t, int, int, int, off_t);
extern int __real_mincore(void *, size_t, unsigned char *);
extern int __real_munmap(void *, size_t);
extern enum rpc_status __real_rpc_borrow_view(const struct rpc_token *, struct rpc_view *);
extern enum rpc_status __real_rpc_return_view(const struct rpc_view *);
extern enum rpc_status __real_rpc_finish(const struct rpc_token *, struct rpc_finish_result *);
extern enum rpc_status __real_rpc_terminal_retain(const struct rpc_token *,
                                                enum rpc_retention_reason, struct rpc_retained *);

enum { FAILURE = 2, KNOWN_RETAINED = 20, UNCERTAIN_RETAINED = 21, UNCONFIRMED = 22 };
enum fault { NONE, MINCORE_ERROR, NONRESIDENT_BIT, BORROW_REFUSAL, RETURN_REFUSAL,
             FINISH_REFUSAL, UNMAP_ERROR, HANDOFF_AUTH_FAILURE };
static const uint64_t NS = UINT64_C(1000000000);
static size_t page_bytes, logical_bytes;
static int observing, observed_fd;
static enum fault fault;
/* One ordinary thread per child; the parent never calls RPC or initializes it.
 * Numeric mapping identity is diagnostic, never a pointer/retry capability. */
static struct {
    unsigned maps, real_maps, mincores, real_mincores, unmaps, real_unmaps;
    unsigned borrows, real_borrows, returns, real_returns, finishes, real_finishes;
    unsigned handoffs, real_handoffs, fault_hits, auth_fault_hits;
    uintptr_t address;
    size_t mapped_bytes;
    int map_error;
    enum rpc_status handoff_status;
} seen;

static void need(int condition, const char *message)
{
    if (!condition) {
        /* Only used in alarm-bounded children. The parent does no blocking IO. */
        dprintf(STDERR_FILENO, "residency-contract failure: %s errno=%d\n", message, errno);
        _exit(FAILURE);
    }
}

void *__wrap_mmap(void *address, size_t bytes, int protection, int flags, int fd, off_t offset)
{
    void *result;
    int saved;
    if (!observing)
        return __real_mmap(address, bytes, protection, flags, fd, offset);
    need(++seen.maps == 1 && address == NULL && bytes >= logical_bytes &&
         bytes <= ((logical_bytes + page_bytes - 1) / page_bytes) * page_bytes &&
         protection == PROT_READ && flags == MAP_SHARED && fd == observed_fd && offset == 0,
         "one bounded readonly shared map request");
    result = __real_mmap(address, bytes, protection, flags, fd, offset);
    saved = errno;
    if (result != MAP_FAILED) {
        ++seen.real_maps;
        seen.address = (uintptr_t)result;
        seen.mapped_bytes = bytes;
    } else {
        seen.map_error = saved;
    }
    errno = saved;
    return result;
}

int __wrap_mincore(void *address, size_t bytes, unsigned char *vector)
{
    int result, saved;
    size_t pages;
    if (!observing)
        return __real_mincore(address, bytes, vector);
    need(++seen.mincores == 1 && seen.real_maps == 1 && seen.real_borrows == 1 &&
         seen.returns == 0 && seen.finishes == 0 && seen.handoffs == 0 &&
         (uintptr_t)address == seen.address && bytes >= logical_bytes &&
         bytes <= ((logical_bytes + page_bytes - 1) / page_bytes) * page_bytes && vector != NULL,
         "single tiny complete-view mincore while borrowed only");
    if (fault == MINCORE_ERROR) {
        ++seen.fault_hits;
        errno = EIO;
        return -1; /* Narrow injected syscall-error return, no vector credit. */
    }
    ++seen.real_mincores;
    result = __real_mincore(address, bytes, vector);
    saved = errno;
    if (fault == NONRESIDENT_BIT) {
        pages = (bytes + page_bytes - 1) / page_bytes;
        need(result == 0 && pages == 3, "real three-page vector before negative edit");
        for (size_t i = 0; i < pages; ++i)
            need((vector[i] & 1U) != 0, "real initial set bit, no fabricated positive vector");
        vector[1] &= (unsigned char)~1U; /* Only clear one returned residency bit. */
        ++seen.fault_hits;
    }
    errno = saved;
    return result;
}

int __wrap_munmap(void *address, size_t bytes)
{
    int result;
    if (!observing)
        return __real_munmap(address, bytes);
    need(++seen.unmaps == 1 && seen.real_finishes == 1 && seen.real_returns == 1 &&
         seen.handoffs == 0 && (uintptr_t)address == seen.address && bytes >= logical_bytes &&
         bytes <= ((seen.mapped_bytes + page_bytes - 1) / page_bytes) * page_bytes,
         "one owned unmap inside finish after return");
    if (fault == UNMAP_ERROR) {
        ++seen.fault_hits;
        errno = EIO;
        return -1; /* Mapping remains; the registry must report uncertainty. */
    }
    result = __real_munmap(address, bytes);
    if (result == 0)
        ++seen.real_unmaps;
    return result;
}

enum rpc_status __wrap_rpc_borrow_view(const struct rpc_token *token, struct rpc_view *out)
{
    if (!observing)
        return __real_rpc_borrow_view(token, out);
    need(++seen.borrows == 1 && seen.real_maps == 1 && seen.handoffs == 0,
         "one borrow after real map");
    if (fault == BORROW_REFUSAL || fault == HANDOFF_AUTH_FAILURE) {
        ++seen.fault_hits;
        return RPC_BUSY; /* Before delegation: registry stays ACTIVE, out untouched. */
    }
    ++seen.real_borrows;
    return __real_rpc_borrow_view(token, out);
}

enum rpc_status __wrap_rpc_return_view(const struct rpc_view *view)
{
    if (!observing)
        return __real_rpc_return_view(view);
    need(++seen.returns == 1 && seen.real_borrows == 1 && seen.mincores == 1 &&
         seen.finishes == 0 && seen.handoffs == 0, "quiescent return after observation");
    if (fault == RETURN_REFUSAL) {
        ++seen.fault_hits;
        return RPC_BUSY; /* Registry stays BORROWED; no fake successful return. */
    }
    ++seen.real_returns;
    return __real_rpc_return_view(view);
}

enum rpc_status __wrap_rpc_finish(const struct rpc_token *token, struct rpc_finish_result *out)
{
    if (!observing)
        return __real_rpc_finish(token, out);
    need(++seen.finishes == 1 && seen.real_returns == 1 && seen.handoffs == 0,
         "at most one finish after successful real return");
    if (fault == FINISH_REFUSAL) {
        ++seen.fault_hits;
        return RPC_BUSY; /* Registry stays RETURNED; no unmap was attempted. */
    }
    ++seen.real_finishes;
    return __real_rpc_finish(token, out);
}

enum rpc_status __wrap_rpc_terminal_retain(const struct rpc_token *token,
                                          enum rpc_retention_reason reason,
                                          struct rpc_retained *out)
{
    enum rpc_status status;
    if (!observing)
        return __real_rpc_terminal_retain(token, reason, out);
    need(++seen.handoffs == 1 && seen.real_maps == 1 && token != NULL && out != NULL,
         "one terminal attempt for acquired map");
    ++seen.real_handoffs;
    if (fault == HANDOFF_AUTH_FAILURE) {
        struct rpc_token wrong = *token;
        unsigned char before[sizeof(*out)];
        memcpy(before, out, sizeof(before));
        wrong.generation ^= UINT64_C(0x8000000000000000);
        status = __real_rpc_terminal_retain(&wrong, reason, out);
        need(status == RPC_INVALID && memcmp(before, out, sizeof(before)) == 0,
             "real wrong-epoch authentication refusal leaves output untouched");
        ++seen.auth_fault_hits;
    } else {
        status = __real_rpc_terminal_retain(token, reason, out);
    }
    seen.handoff_status = status;
    return status; /* Never synthesize RPC_RETAINED or a retained snapshot. */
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
    return same_token(&a->token, &b->token) && a->device == b->device && a->inode == b->inode &&
           a->backing_bytes == b->backing_bytes && a->allocated_bytes == b->allocated_bytes &&
           a->obligation == b->obligation && a->uncertain_address == b->uncertain_address &&
           a->kind == b->kind && a->disposition == b->disposition &&
           a->original_phase == b->original_phase && a->reason == b->reason &&
           a->unmap_attempted == b->unmap_attempted && a->unmap_errno == b->unmap_errno;
}

static int make_fixture(size_t bytes, struct stat *source)
{
    unsigned char buffer[4096];
    size_t offset = 0, rounded = ((bytes + page_bytes - 1) / page_bytes) * page_bytes;
    int fd, seals = F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL;
    need(bytes > 7 && rounded < 256U * 1024U, "strict tiny fixture allocation bound");
    fd = memfd_create("rrp-owned-tiny", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    need(fd >= 0 && fchmod(fd, 0600) == 0, "real private owned memfd");
    memset(buffer, 0x41, sizeof(buffer));
    while (offset < bytes) {
        size_t amount = bytes - offset;
        ssize_t n;
        if (amount > sizeof(buffer))
            amount = sizeof(buffer);
        n = pwrite(fd, buffer, amount, (off_t)offset);
        if (n < 0 && errno == EINTR)
            continue; /* Child alarm and exact-PID parent deadline remain fixed. */
        need(n > 0 && (size_t)n <= amount, "real complete allocation writes");
        offset += (size_t)n;
    }
    need(fstat(fd, source) == 0 && S_ISREG(source->st_mode) && source->st_uid == geteuid() &&
         source->st_size == (off_t)bytes && source->st_nlink == 0 && source->st_blocks >= 0 &&
         (uint64_t)source->st_blocks * 512 >= rounded &&
         (uint64_t)source->st_blocks * 512 < 256U * 1024U,
         "exact extent, owner-eligible shape, fully allocated tiny backing");
    need(fcntl(fd, F_ADD_SEALS, seals) == 0 && fcntl(fd, F_GET_SEALS) == seals &&
         lseek(fd, 7, SEEK_SET) == 7, "immutable backing and distinctive FD offset");
    return fd;
}

static int observe(int fd, size_t bytes, enum fault injected, struct rrp_result *out)
{
    int result, state, flags = -1, fdflags = -1, seals = -1;
    off_t offset = -1;
    struct stat before, after;
    need(pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &state) == 0 &&
         state == PTHREAD_CANCEL_DISABLE, "caller already disabled cancellation");
    if (fd >= 0) {
        flags = fcntl(fd, F_GETFL);
        fdflags = fcntl(fd, F_GETFD);
        seals = fcntl(fd, F_GET_SEALS);
        offset = lseek(fd, 0, SEEK_CUR);
        need(flags >= 0 && fdflags >= 0 && seals >= 0 && offset >= 0 && fstat(fd, &before) == 0,
             "capture caller-owned FD metadata without payload reads");
    }
    memset(&seen, 0, sizeof(seen));
    if (out != NULL)
        memset(out, 0xa5, sizeof(*out)); /* Catch untouched meaningful result fields. */
    logical_bytes = bytes;
    observed_fd = fd;
    fault = injected;
    observing = 1;
    errno = EDOM;
    result = rrp_observe_file(fd, bytes, out);
    observing = 0;
    need(errno == EDOM && (result == 0 || result == 1), "helper preserves errno and boolean return");
    need(pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &state) == 0 &&
         state == PTHREAD_CANCEL_DISABLE, "helper leaves cancellation disabled");
    if (fd >= 0)
        need(fcntl(fd, F_GETFL) == flags && fcntl(fd, F_GETFD) == fdflags &&
             fcntl(fd, F_GET_SEALS) == seals && lseek(fd, 0, SEEK_CUR) == offset &&
             fstat(fd, &after) == 0 && before.st_dev == after.st_dev &&
             before.st_ino == after.st_ino && before.st_size == after.st_size &&
             before.st_blocks == after.st_blocks && before.st_uid == after.st_uid &&
             before.st_gid == after.st_gid && before.st_mode == after.st_mode,
             "FD still owned, same flags/offset/seals/identity/allocation");
    if (out != NULL) {
        need(out->expected_bytes == bytes && out->map_called <= 1 && out->token_valid <= 1 &&
             out->retained_valid <= 1 && out->borrow_called == seen.borrows &&
             out->return_called == seen.returns && out->finish_called == seen.finishes &&
             out->handoff_called == seen.handoffs && seen.finishes <= 1 && seen.handoffs <= 1,
             "published attempt flags match actual wrapper interception");
        need(result == (out->observation == RRP_ALL_RESIDENCY_BITS_SET &&
                        out->cleanup == RRP_RELEASED), "only set-vector plus released is success");
        if (seen.handoffs != 0)
            need(out->handoff_status == seen.handoff_status && seen.real_handoffs == 1,
                 "reported handoff is the real authenticated RPC response");
    }
    return result;
}

static void acquired(const struct rrp_result *r)
{
    need(r->map_called == 1 && r->map_status == RPC_OK && r->map_errno == 0 &&
         seen.maps == 1 && seen.real_maps == 1 && seen.borrows == 1,
         "one real RPC-backed map and intercepted borrow");
}

static void released(const struct rrp_result *r, enum rrp_observation observation,
                     uint64_t inspected, uint64_t resident)
{
    acquired(r);
    need(r->observation == observation && r->cleanup == RRP_RELEASED && r->retained_valid == 0 &&
         r->inspected_pages == inspected && r->resident_pages == resident &&
         r->borrow_status == RPC_OK && r->return_status == RPC_OK && r->finish_status == RPC_OK &&
         seen.real_borrows == 1 && seen.returns == 1 && seen.real_returns == 1 &&
         seen.finishes == 1 && seen.real_finishes == 1 && seen.unmaps == 1 &&
         seen.real_unmaps == 1 && seen.handoffs == 0,
         "exact observation and one successful real cleanup, no terminal handoff");
}

static void no_custody(const struct rrp_result *r)
{
    need(r->cleanup == RRP_NOT_ACQUIRED && r->token_valid == 0 && r->retained_valid == 0 &&
         r->inspected_pages == 0 && r->resident_pages == 0 && seen.real_maps == 0 &&
         seen.borrows == 0 && seen.mincores == 0 && seen.returns == 0 &&
         seen.finishes == 0 && seen.unmaps == 0 && seen.handoffs == 0,
         "no acquired custody, observation, cleanup or invented terminal record");
}

static void retained(const struct rrp_result *r, const struct stat *source,
                     enum rpc_ownership_phase phase, int uncertain)
{
    struct rpc_retained snapshot;
    uint64_t allocation = (uint64_t)source->st_blocks * 512;
    uint64_t rounded = ((logical_bytes + page_bytes - 1) / page_bytes) * page_bytes;
    unsigned records = 0;
    acquired(r);
    need(r->token_valid == 1 && r->token.slot < RPC_SLOT_COUNT && r->retained_valid == 1 &&
         r->cleanup == (uncertain ? RRP_RETAINED_UNCERTAIN : RRP_RETAINED_KNOWN),
         "typed retained result, never released");
    for (unsigned i = 0; i < RPC_SLOT_COUNT; ++i) {
        enum rpc_status status = rpc_retained_snapshot(i, &snapshot);
        if (i == r->token.slot) {
            need(status == RPC_OK && same_retained(&r->retained, &snapshot),
                 "reported record equals real registry snapshot field for field");
            ++records;
        } else {
            need(status == RPC_INVALID, "no other retained record in isolated child");
        }
    }
    need(records == 1 && same_token(&r->token, &r->retained.token) &&
         r->retained.device == (uint64_t)source->st_dev &&
         r->retained.inode == (uint64_t)source->st_ino &&
         r->retained.backing_bytes == logical_bytes && r->retained.allocated_bytes == allocation &&
         r->retained.obligation == (allocation > rounded ? allocation : rounded) &&
         r->retained.uncertain_address == seen.address && r->retained.original_phase == phase &&
         r->retained.kind == (uncertain ? RPC_UNCERTAIN_UNMAP_OUTCOME : RPC_KNOWN_ACTIVE_MAPPING) &&
         r->retained.disposition == (uncertain ? RPC_RETAINED_UNCERTAIN : RPC_RETAINED_KNOWN_ACTIVE) &&
         r->retained.reason == (uncertain ? RPC_REASON_UNMAP_FAILED : RPC_REASON_OWNER_API_REFUSAL) &&
         r->retained.unmap_attempted == (unsigned)uncertain &&
         r->retained.unmap_errno == (uncertain ? EIO : 0),
         "authenticated source, phase, kind, reason, conservative charge and actual unmap history");
    need(rpc_check_admission(logical_bytes) == RPC_UNCERTAIN &&
         rpc_retained_snapshot(r->token.slot, &snapshot) == RPC_OK &&
         same_retained(&r->retained, &snapshot), "sticky admission block, immutable terminal record");
    /* No finish retry, return, dereference, raw unmap, close, or recovery here. */
}

static int positive_case(void)
{
    for (unsigned partial = 0; partial < 2; ++partial) {
        struct stat source;
        struct rrp_result r;
        size_t bytes = 2 * page_bytes + (partial ? 17 : 0);
        int fd = make_fixture(bytes, &source);
        need(observe(fd, bytes, NONE, &r) == 1, "owned real set-vector plus released");
        released(&r, RRP_ALL_RESIDENCY_BITS_SET, partial ? 3 : 2, partial ? 3 : 2);
        need(r.mincore_errno == 0 && seen.mincores == 1 && seen.real_mincores == 1 &&
             seen.fault_hits == 0 && seen.auth_fault_hits == 0,
             "real mincore including partial final page; no injection on positive paths");
        need(rpc_check_admission(bytes) == RPC_OK && close(fd) == 0,
             "positive cleanup permits later acquisition, caller closes its own FD");
    }
    return 0;
}

static int invalid_case(void)
{
    struct stat source;
    struct rrp_result r;
    size_t bytes = 2 * page_bytes + 17;
    int fd = make_fixture(bytes, &source);
    need(observe(fd, 0, NONE, &r) == 0 && r.observation == RRP_INVALID_INPUT &&
         r.map_called == 0 && seen.maps == 0, "zero size rejected before map");
    no_custody(&r);
    need(observe(-1, bytes, NONE, &r) == 0 && r.observation == RRP_INVALID_INPUT &&
         r.map_called == 0 && seen.maps == 0, "negative descriptor rejected before map");
    no_custody(&r);
    need(observe(fd, bytes, NONE, NULL) == 0 && seen.maps == 0 && seen.borrows == 0 &&
         seen.mincores == 0 && seen.returns == 0 && seen.finishes == 0 &&
         seen.unmaps == 0 && seen.handoffs == 0, "null output has no map or custody operations");
    need(close(fd) == 0, "caller closes unused fixture");
    return 0;
}

static int mincore_error_case(void)
{
    struct stat source;
    struct rrp_result r;
    size_t bytes = 2 * page_bytes + 17;
    int fd = make_fixture(bytes, &source);
    need(observe(fd, bytes, MINCORE_ERROR, &r) == 0, "mincore error cannot succeed");
    released(&r, RRP_MINCORE_FAILED, 0, 0);
    need(r.mincore_errno == EIO && seen.mincores == 1 && seen.real_mincores == 0 &&
         seen.fault_hits == 1, "injected mincore error intercepted; failed batch contributes no pages");
    need(close(fd) == 0, "caller closes after failed observation, successful cleanup");
    return 0;
}

static int nonresident_case(void)
{
    struct stat source;
    struct rrp_result r;
    size_t bytes = 2 * page_bytes + 17;
    int fd = make_fixture(bytes, &source);
    need(observe(fd, bytes, NONRESIDENT_BIT, &r) == 0, "cleared vector bit cannot succeed");
    released(&r, RRP_NONRESIDENT_PAGE, 2, 1);
    need(r.mincore_errno == 0 && seen.mincores == 1 && seen.real_mincores == 1 &&
         seen.fault_hits == 1, "negative vector edit intercepted; trailing page not counted");
    need(close(fd) == 0, "caller closes after vector refusal, successful cleanup");
    return 0;
}

static int real_map_failure_case(void)
{
    struct stat source, alias;
    struct rrp_result r;
    char path[64];
    size_t bytes = 2 * page_bytes + 17;
    int fd = make_fixture(bytes, &source), write_fd, n;
    n = snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
    need(n > 0 && (size_t)n < sizeof(path), "bounded own-FD proc path");
    write_fd = open(path, O_WRONLY | O_CLOEXEC);
    need(write_fd >= 0 && fstat(write_fd, &alias) == 0 && alias.st_dev == source.st_dev &&
         alias.st_ino == source.st_ino, "genuine write-only alias of same allocated backing");
    need(observe(write_fd, bytes, NONE, &r) == 0 && r.observation == RRP_MAPPING_REFUSED &&
         r.map_called == 1 && r.map_status != RPC_OK && r.map_errno == EACCES &&
         seen.maps == 1 && seen.real_maps == 0 && seen.map_error == EACCES &&
         seen.fault_hits == 0, "real readonly mmap on write-only FD fails, no fabricated syscall result");
    no_custody(&r);
    need(rpc_check_admission(bytes) == RPC_OK && close(write_fd) == 0 && close(fd) == 0,
         "genuine map failure leaves no quarantine or acquired mapping");
    return 0;
}

static int owner_refusal_case(enum fault injected, enum rpc_ownership_phase phase)
{
    struct stat source;
    struct rrp_result r;
    size_t bytes = 2 * page_bytes + 17;
    int fd = make_fixture(bytes, &source);
    need(observe(fd, bytes, injected, &r) == 0, "owner refusal never successful observation plus cleanup");
    need(seen.fault_hits == 1 && seen.auth_fault_hits == 0 && seen.handoffs == 1 &&
         seen.real_handoffs == 1 && r.handoff_status == RPC_RETAINED &&
         seen.unmaps == 0 && seen.real_unmaps == 0, "one intercepted refusal, one real known handoff, no unmap");
    if (injected == BORROW_REFUSAL) {
        need(r.observation == RRP_VIEW_REFUSED && r.borrow_status == RPC_BUSY &&
             seen.real_borrows == 0 && seen.mincores == 0 && seen.returns == 0 &&
             seen.finishes == 0 && r.inspected_pages == 0 && r.resident_pages == 0,
             "borrow refusal leaves authenticated ACTIVE record");
    } else {
        need(r.observation == RRP_ALL_RESIDENCY_BITS_SET && r.inspected_pages == 3 &&
             r.resident_pages == 3 && r.mincore_errno == 0 && r.borrow_status == RPC_OK &&
             seen.real_borrows == 1 && seen.mincores == 1 && seen.real_mincores == 1 && seen.returns == 1,
             "real set-vector observation still fails overall when cleanup refused");
        if (injected == RETURN_REFUSAL)
            need(r.return_status == RPC_BUSY && seen.real_returns == 0 && seen.finishes == 0,
                 "return refusal leaves authenticated BORROWED record");
        else
            need(r.return_status == RPC_OK && seen.real_returns == 1 && seen.finishes == 1 &&
                 seen.real_finishes == 0 && r.finish_status == RPC_BUSY,
                 "finish refusal leaves authenticated RETURNED record");
    }
    retained(&r, &source, phase, 0);
    return KNOWN_RETAINED;
}

static int borrow_case(void) { return owner_refusal_case(BORROW_REFUSAL, RPC_OWNERSHIP_ACTIVE); }
static int return_case(void) { return owner_refusal_case(RETURN_REFUSAL, RPC_OWNERSHIP_BORROWED); }
static int finish_case(void) { return owner_refusal_case(FINISH_REFUSAL, RPC_OWNERSHIP_RETURNED); }

static int uncertain_case(void)
{
    struct stat source;
    struct rrp_result r;
    size_t bytes = 2 * page_bytes + 17;
    int fd = make_fixture(bytes, &source);
    need(observe(fd, bytes, UNMAP_ERROR, &r) == 0 &&
         r.observation == RRP_ALL_RESIDENCY_BITS_SET && r.inspected_pages == 3 &&
         r.resident_pages == 3 && r.mincore_errno == 0 && r.borrow_status == RPC_OK &&
         r.return_status == RPC_OK && r.finish_status == RPC_UNCERTAIN &&
         seen.real_borrows == 1 && seen.real_mincores == 1 && seen.real_returns == 1 &&
         seen.finishes == 1 && seen.real_finishes == 1 && seen.unmaps == 1 &&
         seen.real_unmaps == 0 && seen.fault_hits == 1,
         "intercepted failed unmap: one attempt, no retry, set bits cannot become success");
    /* Header does not prescribe snapshot retrieval: allow a direct snapshot or
     * the idempotent authenticated terminal API, never another unmap attempt. */
    need(seen.handoffs <= 1 && (seen.handoffs == 0 || r.handoff_status == RPC_UNCERTAIN),
         "uncertain outcome cannot be rewritten as known or released by handoff");
    retained(&r, &source, RPC_OWNERSHIP_RETURNED, 1);
    return UNCERTAIN_RETAINED;
}

static int unconfirmed_case(void)
{
    struct stat source;
    struct rrp_result r;
    struct rpc_retained snapshot;
    size_t bytes = 2 * page_bytes + 17;
    int fd = make_fixture(bytes, &source);
    need(observe(fd, bytes, HANDOFF_AUTH_FAILURE, &r) == 0, "failed authentication cannot succeed");
    acquired(&r);
    need(r.observation == RRP_VIEW_REFUSED && r.borrow_status == RPC_BUSY &&
         r.cleanup == RRP_CUSTODY_UNCONFIRMED && r.token_valid == 1 && r.retained_valid == 0 &&
         r.inspected_pages == 0 && r.resident_pages == 0 && r.handoff_status == RPC_INVALID &&
         seen.fault_hits == 1 && seen.auth_fault_hits == 1 && seen.real_borrows == 0 &&
         seen.mincores == 0 && seen.returns == 0 && seen.finishes == 0 && seen.unmaps == 0 &&
         seen.handoffs == 1 && seen.real_handoffs == 1,
         "real auth refusal, no fabricated terminal snapshot or cleanup outcome");
    for (unsigned i = 0; i < RPC_SLOT_COUNT; ++i)
        need(rpc_retained_snapshot(i, &snapshot) == RPC_INVALID,
             "failed handoff creates no terminal inventory record");
    need(rpc_check_admission(bytes) == RPC_UNCERTAIN,
         "adapter explicitly blocks admission after unconfirmed custody");
    /* Actual registry remains ACTIVE. Do not retry with the retained token copy,
     * borrow a pointer, close backing, or manufacture cleanup to make this green. */
    return UNCONFIRMED;
}

static void child_limits(void)
{
    const struct rlimit core = {0, 0}, address_space = {128U << 20, 128U << 20};
    const struct rlimit cpu = {4, 4}, file = {256U * 1024U - 1, 256U * 1024U - 1};
    struct sigaction action;
    sigset_t alarms;
    long page;
    int previous;
    memset(&action, 0, sizeof(action));
    action.sa_handler = SIG_DFL;
    need(sigemptyset(&action.sa_mask) == 0 && sigaction(SIGALRM, &action, NULL) == 0 &&
         sigemptyset(&alarms) == 0 && sigaddset(&alarms, SIGALRM) == 0 &&
         sigprocmask(SIG_UNBLOCK, &alarms, NULL) == 0, "active default child alarm");
    alarm(6); /* Any signal exit is failure, never an expected retained result. */
    need(pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &previous) == 0,
         "caller disables cancellation before owning resources; stays disabled until _exit");
    need(setrlimit(RLIMIT_CORE, &core) == 0 && setrlimit(RLIMIT_AS, &address_space) == 0 &&
         setrlimit(RLIMIT_CPU, &cpu) == 0 && setrlimit(RLIMIT_FSIZE, &file) == 0,
         "bounded child resources; no skip on unsupported environment");
    page = sysconf(_SC_PAGESIZE);
    need(page > 0 && page <= 65536, "real page size keeps three-page backing below 256 KiB");
    page_bytes = (size_t)page;
}

static int now_ns(uint64_t *out)
{
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t) != 0 || t.tv_sec < 0)
        return 0;
    *out = (uint64_t)t.tv_sec * NS + (uint64_t)t.tv_nsec;
    return 1;
}

/* 1 = exact child reaped in time, 2 = reaped late/clock failed, 0 = deadline,
 * -1 = error, -2 = ownership lost.
 * EINTR never resets the endpoint. No waitpid(-1), process-group kill or wait
 * without WNOHANG; parent clock failures also enter bounded containment. */
static int wait_until(pid_t pid, uint64_t end, int *status)
{
    for (;;) {
        uint64_t now;
        struct timespec pause = {0, 10000000};
        pid_t waited = waitpid(pid, status, WNOHANG);
        if (waited == pid)
            return now_ns(&now) && now < end ? 1 : 2;
        if (waited < 0 && errno == ECHILD)
            return -2;
        if (waited < 0 && errno != EINTR)
            return -1;
        if (!now_ns(&now))
            return -1;
        if (now >= end)
            return 0;
        (void)nanosleep(&pause, NULL);
    }
}

static int kill_and_reap(pid_t pid, int *status)
{
    if (kill(pid, SIGKILL) != 0 && errno != ESRCH)
        return 0;
    /* Fixed retry count also bounds clock-failure handling. SIGCHLD defaults
     * were checked before fork, so an unreaped owned PID cannot be reused. */
    for (unsigned attempt = 0; attempt < 100; ++attempt) {
        struct timespec pause = {0, 10000000};
        pid_t waited = waitpid(pid, status, WNOHANG);
        if (waited == pid)
            return 1;
        if (waited < 0 && errno != EINTR)
            return 0;
        (void)nanosleep(&pause, NULL);
    }
    return 0; /* Containment unknown: caller fails and starts no further child. */
}

int main(int argc, char **argv)
{
    const struct { const char *name; int (*run)(void); int expected; } cases[] = {
        {"owned-aligned-and-partial-page", positive_case, 0},
        {"zero-negative-fd-null-output", invalid_case, 0},
        {"mincore-error-still-released", mincore_error_case, 0},
        {"negative-vector-still-released", nonresident_case, 0},
        {"genuine-mmap-failure-no-custody", real_map_failure_case, 0},
        {"borrow-refusal-active-handoff", borrow_case, KNOWN_RETAINED},
        {"return-refusal-borrowed-handoff", return_case, KNOWN_RETAINED},
        {"finish-refusal-returned-handoff", finish_case, KNOWN_RETAINED},
        {"failed-unmap-uncertain-no-retry", uncertain_case, UNCERTAIN_RETAINED},
        {"failed-authentication-unconfirmed", unconfirmed_case, UNCONFIRMED}
    };
    struct sigaction child_action;
    int failed = 0;
    (void)argv;
    if (argc != 1 || sigaction(SIGCHLD, NULL, &child_action) != 0 ||
        child_action.sa_handler != SIG_DFL || (child_action.sa_flags & SA_NOCLDWAIT) != 0)
        return FAILURE;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        uint64_t start;
        pid_t pid;
        int status = 0, waited;
        if (!now_ns(&start))
            return FAILURE; /* No child yet. Parent never initializes RPC. */
        pid = fork();
        if (pid < 0)
            return FAILURE;
        if (pid == 0) {
            int result;
            child_limits();
            need(dprintf(STDOUT_FILENO, "case=%s pid=%ld starting qualification=false\n",
                         cases[i].name, (long)getpid()) > 0, "bounded child start output");
            result = cases[i].run();
            need(dprintf(STDOUT_FILENO,
                         "case=%s pid=%ld assertion_exit=%d retained_or_unconfirmed=%d qualification=false\n",
                         cases[i].name, (long)getpid(), result, result != 0) > 0,
                 "bounded child result output");
            _exit(result);
        }
        waited = wait_until(pid, start + 8 * NS, &status);
        if (waited == 2) {
            failed = 1; /* Already reaped; late completion cannot pass or be killed. */
        } else if (waited != 1) {
            /* Lost ownership must not lead to signalling a possibly reused PID. */
            if (waited == -2 || !kill_and_reap(pid, &status))
                return FAILURE;
            failed = 1; /* Successful containment cannot turn timeout/error green. */
        } else if (!WIFEXITED(status) || WEXITSTATUS(status) != cases[i].expected) {
            failed = 1;
        }
    }
    return failed ? FAILURE : 0;
}
