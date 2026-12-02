/* SOURCE ONLY: standalone GNU/Linux x86-64 bridge contract harness.
 * One named case per process, no fork, no credential changes, no payload reads.
 * Main runs on Sonic1 only, with its workload preflight, caps dropped, and an
 * external finite watchdog/memory budget. No local execution is qualification.
 *
 * Invocation: check_ram_residency_bridge CASE NS_FD HOST_NS_DEV HOST_NS_INO
 * NS_FD is an inherited open host-initial-userns capability. DEV/INO are decimal
 * pins independently supplied by the trusted host launcher, never discovered as
 * authority from container /proc/1. The harness checks the supplied binding.
 *
 * Compile this and all five backend C files as SEPARATE C11 objects, with
 * -D_FILE_OFFSET_BITS=64 -fno-lto; disable IPO and unity. Link -pthread -ldl and
 * --wrap=mmap --wrap=mmap64 --wrap=mincore --wrap=munmap --wrap=fcntl
 * --wrap=fcntl64 --wrap=close. No wrappers belong in the production MODULE.
 * ASan/UBSan: instrument ALL six objects and the executable link with
 * -fsanitize=address,undefined -fno-omit-frame-pointer; no RLIMIT_AS here.
 * This executable tests the same backend objects, not ctypes/DSO loading.
 *
 * Cases (exit 0 after checked ordinary cleanup):
 * success, repeat, sparse, wrong-namespace-pin, query-error,
 * dup-backing-error, dup-namespace-error, zero, output-contract.
 * Cases (EXPECTED exit 20, deliberately NOT cleanup success):
 * munmap-error, close-backing-error, close-namespace-error.
 * Read stdout AND actual exit. A sanitizer abort/changed exit is not a pass.
 * munmap-error leaves the genuine map and both bridge duplicates intact;
 * the close-error seams perform a real close then report EIO, representing an
 * ambiguous failed close. They must never invite a retry of that FD number.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "../libclamav/ram_residency_bridge.h"
#include "../libclamav/ram_residency_proof.h"
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

extern void *__real_mmap(void *, size_t, int, int, int, off_t);
extern void *__real_mmap64(void *, size_t, int, int, int, off64_t);
extern int __real_mincore(void *, size_t, unsigned char *);
extern int __real_munmap(void *, size_t);
extern int __real_fcntl(int, int, ...);
extern int __real_fcntl64(int, int, ...);
extern int __real_close(int);

enum fault { FAULT_NONE, QUERY_ERROR, UNMAP_ERROR, DUP_BACKING_ERROR,
             DUP_NAMESPACE_ERROR, CLOSE_BACKING_ERROR, CLOSE_NAMESPACE_ERROR };
struct message {
    uint64_t first;
    uint64_t word[RRB_V1_WORDS];
    uint64_t last;
};
static const uint64_t guard = UINT64_C(0x934f26b17ad05ce8);
static const char *case_name;
static enum fault fault;
static int observing, backing_fd = -1, namespace_fd = -1;
static uint64_t host_dev, host_ino;
static size_t logical_bytes, page_bytes;
static struct stat source_identity;
static struct {
    unsigned dup_calls[2], close_calls[2], real_closes[2];
    unsigned maps, real_maps, queries, real_queries, unmaps, real_unmaps, hits;
    int duplicate[2];
    uintptr_t address; /* comparison only, never a retry/access capability */
    size_t mapped_bytes;
} seen;

static void need(int ok, const char *why)
{
    if (!ok) {
        fprintf(stderr, "bridge-harness failure case=%s: %s errno=%d\n",
                case_name ? case_name : "startup", why, errno);
        exit(2); /* No success row. Abnormal/timeout/sanitizer exits are failures. */
    }
}

static uint64_t decimal(const char *s)
{
    uint64_t value = 0;
    need(s && *s, "nonempty decimal argument");
    for (; *s; ++s) {
        unsigned digit;
        need(*s >= '0' && *s <= '9', "decimal digits only");
        digit = (unsigned)(*s - '0');
        need(value <= (UINT64_MAX - digit) / 10, "decimal argument overflow");
        value = value * 10 + digit;
    }
    return value;
}

static void reset_seen(void)
{
    memset(&seen, 0, sizeof(seen));
    seen.duplicate[0] = seen.duplicate[1] = -1;
}

/* Only commands used by these five source objects and fixture setup.
 * Reject unexpected commands rather than forwarding a wrongly typed vararg. */
static int wrapped_fcntl(int fd, int command, va_list args, int wide)
{
    int has_argument = 0, argument = 0, which = -1, result;
    switch (command) {
        case F_GETFD: case F_GETFL: case F_GET_SEALS:
            break;
        case F_DUPFD: case F_DUPFD_CLOEXEC: case F_SETFD:
        case F_SETFL: case F_ADD_SEALS:
            has_argument = 1;
            argument = va_arg(args, int);
            break;
        default:
            need(0, "unexpected fcntl command; update typed test seam");
    }
    if (observing) {
        need(command == F_DUPFD_CLOEXEC,
             "bridge makes only CLOEXEC duplicates, never mutates borrowed FD flags");
        which = fd == backing_fd ? 0 : fd == namespace_fd ? 1 : -1;
        need(which >= 0 && ++seen.dup_calls[which] == 1,
             "one duplicate per borrowed input");
        if ((which == 0 && fault == DUP_BACKING_ERROR) ||
            (which == 1 && fault == DUP_NAMESPACE_ERROR)) {
            ++seen.hits;
            errno = EMFILE;
            return -1;
        }
    }
    if (wide)
        result = has_argument ? __real_fcntl64(fd, command, argument) :
                                __real_fcntl64(fd, command);
    else
        result = has_argument ? __real_fcntl(fd, command, argument) :
                                __real_fcntl(fd, command);
    if (which >= 0 && result >= 0) {
        need(result != backing_fd && result != namespace_fd,
             "duplicate never aliases a caller FD number");
        seen.duplicate[which] = result;
    }
    return result;
}

int __wrap_fcntl(int fd, int command, ...)
{
    va_list args;
    int result;
    va_start(args, command);
    result = wrapped_fcntl(fd, command, args, 0);
    va_end(args);
    return result;
}

int __wrap_fcntl64(int fd, int command, ...)
{
    va_list args;
    int result;
    va_start(args, command);
    result = wrapped_fcntl(fd, command, args, 1);
    va_end(args);
    return result;
}

int __wrap_close(int fd)
{
    int which = -1, result;
    if (observing) {
        need(fd != backing_fd && fd != namespace_fd, "bridge never closes caller FD");
        if (fd == seen.duplicate[0]) which = 0;
        else if (fd == seen.duplicate[1]) which = 1;
        if (which >= 0)
            need(++seen.close_calls[which] == 1, "at most one close of owned duplicate");
    }
    result = __real_close(fd);
    if (which >= 0 && result == 0)
        ++seen.real_closes[which];
    if (which >= 0 &&
        ((which == 0 && fault == CLOSE_BACKING_ERROR) ||
         (which == 1 && fault == CLOSE_NAMESPACE_ERROR))) {
        need(result == 0, "real close precedes ambiguous-close error injection");
        ++seen.hits;
        errno = EIO;
        return -1;
    }
    return result;
}

static void *wrapped_mmap(void *address, size_t bytes, int protection, int flags,
                          int fd, off64_t offset, int wide)
{
    void *result;
    if (observing)
        need(++seen.maps == 1 && address == NULL && bytes == logical_bytes &&
             protection == PROT_READ && flags == MAP_SHARED && offset == 0 &&
             seen.duplicate[0] >= 0 && fd == seen.duplicate[0],
             "one exact logical readonly nonpopulating bridge-owned map");
    result = wide ? __real_mmap64(address, bytes, protection, flags, fd, offset) :
                    __real_mmap(address, bytes, protection, flags, fd, (off_t)offset);
    if (observing && result != MAP_FAILED) {
        ++seen.real_maps;
        seen.address = (uintptr_t)result;
        seen.mapped_bytes = bytes;
    }
    return result;
}

void *__wrap_mmap(void *a, size_t n, int p, int f, int fd, off_t o)
{
    return wrapped_mmap(a, n, p, f, fd, (off64_t)o, 0);
}

void *__wrap_mmap64(void *a, size_t n, int p, int f, int fd, off64_t o)
{
    return wrapped_mmap(a, n, p, f, fd, o, 1);
}

int __wrap_mincore(void *address, size_t bytes, unsigned char *vector)
{
    if (observing) {
        size_t count = (bytes + page_bytes - 1) / page_bytes;
        need(++seen.queries == 1 && seen.real_maps == 1 && seen.unmaps == 0 &&
             (uintptr_t)address == seen.address && bytes == logical_bytes &&
             vector != NULL && count <= 3, "exact tiny proof range, no EOF sentinel");
        for (size_t i = 0; i < count; ++i)
            need(vector[i] == 0xa5, "every requested vector entry freshly poisoned");
        if (fault == QUERY_ERROR) {
            ++seen.hits;
            errno = EIO;
            return -1;
        }
        ++seen.real_queries;
    }
    return __real_mincore(address, bytes, vector);
}

int __wrap_munmap(void *address, size_t bytes)
{
    int result;
    if (observing) {
        need(++seen.unmaps == 1 && seen.real_maps == 1 && seen.queries == 1 &&
             (uintptr_t)address == seen.address && bytes == seen.mapped_bytes,
             "single exact-map unmap after observation");
        if (fault == UNMAP_ERROR) {
            ++seen.hits;
            errno = EIO;
            return -1; /* No underlying unmap: genuine mapping remains. */
        }
    }
    result = __real_munmap(address, bytes);
    if (observing && result == 0) ++seen.real_unmaps;
    return result;
}

static void initialize_message(struct message *m)
{
    m->first = m->last = guard;
    for (size_t i = 0; i < RRB_V1_WORDS; ++i) m->word[i] = UINT64_MAX;
}

static void schema(const struct message *m)
{
    const unsigned boolean_words[] = {
        RRB_W_SUCCESS, RRB_W_QUARANTINED, RRB_W_OBSERVER_CALLED,
        RRB_W_OBSERVER_RETURN, RRB_W_PREFLIGHT_CALLED, RRB_W_NAMESPACE_BINDING_OK,
        RRB_W_CLOSE_BACKING_CALLED, RRB_W_CLOSE_NAMESPACE_CALLED,
        RRB_W_CLEANUP_COMPLETE, RRB_W_NAMESPACE_CHECKED, RRB_W_FILE_CHECKED,
        RRB_W_BEFORE_VALID, RRB_W_AFTER_VALID, RRB_W_PROOF_CALLED,
        RRB_W_METADATA_STABLE, RRB_W_CONTEXT_STABLE, RRB_W_MAP_CALLED,
        RRB_W_BORROW_CALLED, RRB_W_RETURN_CALLED, RRB_W_FINISH_CALLED,
        RRB_W_HANDOFF_CALLED, RRB_W_TOKEN_VALID, RRB_W_RETAINED_VALID,
        RRB_W_UNMAP_ATTEMPTED, RRB_W_TERMINAL_RECORD_PRESENT, RRB_W_FORK_REFUSED
    };
    need(m->first == guard && m->last == guard, "ABI output bounds");
    need(m->word[RRB_W_VERSION] == RRB_ABI_V1 &&
         m->word[RRB_W_WORDS] == RRB_V1_WORDS, "exact versioned ABI");
    for (size_t i = 0; i < sizeof(boolean_words) / sizeof(boolean_words[0]); ++i)
        need(m->word[boolean_words[i]] <= 1, "canonical boolean/called word");
    need(m->word[RRB_W_RESERVED_79] == 0, "reserved word 79 zero");
    for (size_t i = 118; i < RRB_V1_WORDS; ++i)
        need(m->word[i] == 0, "reserved tail zero");
}

static void caller_unchanged(int flags, int fdflags, int nsflags, off_t position)
{
    struct stat now, ns;
    need(fstat(backing_fd, &now) == 0 && now.st_dev == source_identity.st_dev &&
         now.st_ino == source_identity.st_ino && now.st_size == source_identity.st_size &&
         now.st_blocks == source_identity.st_blocks && now.st_uid == source_identity.st_uid &&
         now.st_gid == source_identity.st_gid && now.st_mode == source_identity.st_mode &&
         now.st_nlink == source_identity.st_nlink,
         "caller backing remains open and unchanged");
    need(fcntl(backing_fd, F_GETFL) == flags && fcntl(backing_fd, F_GETFD) == fdflags &&
         lseek(backing_fd, 0, SEEK_CUR) == position &&
         fcntl(namespace_fd, F_GETFD) == nsflags &&
         fstat(namespace_fd, &ns) == 0 && (uint64_t)ns.st_dev == host_dev &&
         (uint64_t)ns.st_ino == host_ino, "caller flags/offset and namespace remain unchanged");
}

static int call_bridge(struct message *m, uint64_t bytes, uint64_t ns_ino)
{
    int result, previous, error;
    int flags = fcntl(backing_fd, F_GETFL), fdflags = fcntl(backing_fd, F_GETFD);
    int nsflags = fcntl(namespace_fd, F_GETFD);
    off_t position = lseek(backing_fd, 0, SEEK_CUR);
    need(flags >= 0 && fdflags >= 0 && nsflags >= 0 && position == 7, "caller descriptor snapshot");
    initialize_message(m);
    observing = 1;
    errno = EDOM;
    result = rrb_observe_v1(backing_fd, bytes, namespace_fd, host_dev, ns_ino,
                            m->word, RRB_V1_WORDS);
    error = errno;
    observing = 0;
    need(error == EDOM && (result == 0 || result == 1), "errno and boolean return");
    need(pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &previous) == 0 &&
         previous == PTHREAD_CANCEL_DISABLE, "bridge preserves disabled caller cancellation");
    schema(m);
    need((uint64_t)result == m->word[RRB_W_SUCCESS] &&
         (result == 0 || m->word[RRB_W_STATUS] == RRB_COMPLETE), "return/result agreement");
    caller_unchanged(flags, fdflags, nsflags, position);
    return result;
}

static void ordinary_cleanup(const struct message *m)
{
    need(m->word[RRB_W_CLEANUP_COMPLETE] == 1 &&
         m->word[RRB_W_QUARANTINED] == 0 && m->word[RRB_W_HELD_FD_COUNT] == 0,
         "checked bridge cleanup with no terminal debt");
    for (unsigned i = 0; i < 2; ++i) {
        unsigned acquired = seen.duplicate[i] >= 0;
        unsigned word = i ? RRB_W_CLOSE_NAMESPACE_CALLED : RRB_W_CLOSE_BACKING_CALLED;
        unsigned errword = i ? RRB_W_CLOSE_NAMESPACE_ERRNO : RRB_W_CLOSE_BACKING_ERRNO;
        need(seen.close_calls[i] == acquired && seen.real_closes[i] == acquired &&
             m->word[word] == acquired && m->word[errword] == 0,
             "each acquired duplicate independently closed once");
        if (acquired) {
            errno = 0;
            need(__real_fcntl(seen.duplicate[i], F_GETFD) == -1 && errno == EBADF,
                 "no open bridge duplicate after ordinary cleanup");
        }
    }
}

static void complete(const struct message *m)
{
    uint64_t total = (logical_bytes + page_bytes - 1) / page_bytes;
    need(m->word[RRB_W_STATUS] == RRB_COMPLETE && m->word[RRB_W_SUCCESS] == 1 &&
         m->word[RRB_W_OWNER_STATUS] == RRP_OWNER_ELIGIBLE &&
         m->word[RRB_W_PROOF_OBSERVATION] == RRP_ALL_RESIDENCY_BITS_SET &&
         m->word[RRB_W_PROOF_CLEANUP] == RRP_RELEASED &&
         m->word[RRB_W_DEVICE] == (uint64_t)source_identity.st_dev &&
         m->word[RRB_W_INODE] == (uint64_t)source_identity.st_ino &&
         m->word[RRB_W_BYTES] == logical_bytes &&
         m->word[RRB_W_ALLOCATED_BYTES] == (uint64_t)source_identity.st_blocks * 512 &&
         m->word[RRB_W_EXPECTED_PAGES] == total &&
         m->word[RRB_W_INSPECTED_PAGES] == total &&
         m->word[RRB_W_RESIDENT_PAGES] == total &&
         m->word[RRB_W_METADATA_STABLE] == 1 && m->word[RRB_W_CONTEXT_STABLE] == 1,
         "genuine complete owned proof bound to exact source");
    need(seen.dup_calls[0] == 1 && seen.dup_calls[1] == 1 &&
         seen.maps == 1 && seen.real_maps == 1 && seen.queries == 1 &&
         seen.real_queries == 1 && seen.unmaps == 1 && seen.real_unmaps == 1 &&
         seen.hits == 0, "all real positive seams intercepted");
    ordinary_cleanup(m);
}

static void sticky(const struct message *terminal)
{
    struct message next;
    /* Keep interception counters intact: any new ownership/proof is a defect. */
    unsigned maps = seen.maps, queries = seen.queries, unmaps = seen.unmaps;
    unsigned dup0 = seen.dup_calls[0], dup1 = seen.dup_calls[1];
    unsigned close0 = seen.close_calls[0], close1 = seen.close_calls[1], hits = seen.hits;
    for (unsigned zero = 0; zero < 2; ++zero) {
        need(call_bridge(&next, zero ? 0 : logical_bytes, host_ino) == 0 &&
             next.word[RRB_W_STATUS] == RRB_QUARANTINED &&
             next.word[RRB_W_QUARANTINED] == 1 &&
             next.word[RRB_W_CLEANUP_COMPLETE] == 0,
             "sticky refusal precedes normal and zero-input shortcuts");
        need(next.word[RRB_W_TERMINAL_RECORD_PRESENT] == 1 &&
             next.word[RRB_W_TERMINAL_STATUS] == terminal->word[RRB_W_STATUS],
             "original terminal reason remains available");
    }
    need(seen.maps == maps && seen.queries == queries && seen.unmaps == unmaps &&
         seen.dup_calls[0] == dup0 && seen.dup_calls[1] == dup1 &&
         seen.close_calls[0] == close0 && seen.close_calls[1] == close1 && seen.hits == hits,
         "quarantine performs no new duplicate/query/unmap/close or retry");
}

static void make_fixture(int sparse)
{
    unsigned char block[4096];
    size_t offset = 0;
    backing_fd = memfd_create("rrb-bounded-fixture", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    need(backing_fd >= 0 && fchmod(backing_fd, 0600) == 0 &&
         ftruncate(backing_fd, (off_t)logical_bytes) == 0, "new bounded private memfd");
    memset(block, 0x5a, sizeof(block));
    while (!sparse && offset < logical_bytes) {
        size_t amount = logical_bytes - offset;
        ssize_t wrote;
        if (amount > sizeof(block)) amount = sizeof(block);
        wrote = pwrite(backing_fd, block, amount, (off_t)offset);
        if (wrote < 0 && errno == EINTR) continue;
        need(wrote > 0 && (size_t)wrote <= amount, "complete producer write");
        offset += (size_t)wrote;
    }
    need(fcntl(backing_fd, F_ADD_SEALS,
               F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL) == 0 &&
         fstat(backing_fd, &source_identity) == 0 &&
         lseek(backing_fd, 7, SEEK_SET) == 7, "immutable fixture, snapshot and distinctive offset");
}

int main(int argc, char **argv)
{
    struct message m;
    struct stat ns;
    uint64_t supplied_fd;
    long page;
    int prior_cancellation, result, expected = RRB_OBSERVATION_REFUSED;
    int terminal = 0, sparse;
    need(argc == 5, "CASE inherited_NS_FD HOST_NS_DEV HOST_NS_INO required");
    case_name = argv[1];
    supplied_fd = decimal(argv[2]);
    need(supplied_fd > 2 && supplied_fd <= INT_MAX, "namespace FD range");
    namespace_fd = (int)supplied_fd;
    host_dev = decimal(argv[3]); host_ino = decimal(argv[4]);
    need(host_ino != 0 && fstat(namespace_fd, &ns) == 0 &&
         (uint64_t)ns.st_dev == host_dev && (uint64_t)ns.st_ino == host_ino,
         "independently supplied host namespace pin matches inherited FD");
    page = sysconf(_SC_PAGESIZE);
    need(page == 4096, "qualified native 4KiB page shape");
    page_bytes = (size_t)page;
    logical_bytes = 2 * page_bytes + 17;
    need(pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &prior_cancellation) == 0,
         "disable caller cancellation before fixture custody");
    sparse = strcmp(case_name, "sparse") == 0;
    if (!strcmp(case_name, "query-error")) fault = QUERY_ERROR;
    else if (!strcmp(case_name, "munmap-error")) { fault = UNMAP_ERROR; terminal = 1; }
    else if (!strcmp(case_name, "dup-backing-error")) fault = DUP_BACKING_ERROR;
    else if (!strcmp(case_name, "dup-namespace-error")) fault = DUP_NAMESPACE_ERROR;
    else if (!strcmp(case_name, "close-backing-error")) { fault = CLOSE_BACKING_ERROR; terminal = 1; }
    else if (!strcmp(case_name, "close-namespace-error")) { fault = CLOSE_NAMESPACE_ERROR; terminal = 1; }
    else need(!strcmp(case_name, "success") || !strcmp(case_name, "repeat") || sparse ||
              !strcmp(case_name, "wrong-namespace-pin") || !strcmp(case_name, "zero") ||
              !strcmp(case_name, "output-contract"), "known case only");
    make_fixture(sparse);
    reset_seen();
    if (!strcmp(case_name, "output-contract")) {
        initialize_message(&m);
        observing = 1;
        errno = EDOM;
        need(rrb_observe_v1(backing_fd, logical_bytes, namespace_fd, host_dev, host_ino,
                            NULL, RRB_V1_WORDS) == 0 && errno == EDOM, "NULL output refusal");
        need(rrb_observe_v1(backing_fd, logical_bytes, namespace_fd, host_dev, host_ino,
                            m.word, RRB_V1_WORDS - 1) == 0 && errno == EDOM, "short output refusal");
        need(rrb_observe_v1(backing_fd, logical_bytes, namespace_fd, host_dev, host_ino,
                            m.word, RRB_V1_WORDS + 1) == 0 && errno == EDOM, "oversized output refusal");
        observing = 0;
        need(m.first == guard && m.last == guard && seen.maps == 0 &&
             seen.dup_calls[0] == 0 && seen.dup_calls[1] == 0, "invalid output acquires nothing");
        for (size_t i = 0; i < RRB_V1_WORDS; ++i)
            need(m.word[i] == UINT64_MAX, "invalid output leaves words untouched");
        need(call_bridge(&m, logical_bytes, host_ino) == 1, "valid call after invalid output");
        complete(&m);
    } else {
        uint64_t pin = !strcmp(case_name, "wrong-namespace-pin") ?
                       (host_ino == UINT64_MAX ? host_ino - 1 : host_ino + 1) : host_ino;
        result = call_bridge(&m, !strcmp(case_name, "zero") ? 0 : logical_bytes, pin);
        if (!strcmp(case_name, "success") || !strcmp(case_name, "repeat")) {
            need(result == 1, "positive ordinary return");
            complete(&m);
            if (!strcmp(case_name, "repeat")) {
                reset_seen();
                need(call_bridge(&m, logical_bytes, host_ino) == 1, "repeat after clean bridge release");
                complete(&m);
            }
        } else if (terminal) {
            uint64_t *w = m.word;
            need(result == 0 && w[RRB_W_QUARANTINED] == 1 &&
                 w[RRB_W_CLEANUP_COMPLETE] == 0 && seen.hits == 1 &&
                 seen.real_maps == 1 && seen.real_queries == 1 && seen.unmaps == 1,
                 "genuine proof plus injected terminal cleanup failure");
            if (fault == UNMAP_ERROR) {
                uint64_t rounded = ((logical_bytes + page_bytes - 1) / page_bytes) * page_bytes;
                uint64_t allocated = (uint64_t)source_identity.st_blocks * 512;
                uint64_t charge = rounded > allocated ? rounded : allocated;
                need(w[RRB_W_STATUS] == RRB_CUSTODY_TERMINAL &&
                     w[RRB_W_PROOF_OBSERVATION] == RRP_ALL_RESIDENCY_BITS_SET &&
                     w[RRB_W_PROOF_CLEANUP] == RRP_RETAINED_UNCERTAIN &&
                     w[RRB_W_RETAINED_VALID] == 1 &&
                     w[RRB_W_RETAINED_KIND] == RPC_UNCERTAIN_UNMAP_OUTCOME &&
                     w[RRB_W_RETAINED_DISPOSITION] == RPC_RETAINED_UNCERTAIN &&
                     w[RRB_W_UNMAP_ATTEMPTED] == 1 && w[RRB_W_UNMAP_ERRNO] == EIO &&
                     w[RRB_W_RETAINED_OBLIGATION] == charge &&
                     w[RRB_W_RETAINED_DEVICE] == (uint64_t)source_identity.st_dev &&
                     w[RRB_W_RETAINED_INODE] == (uint64_t)source_identity.st_ino &&
                     w[RRB_W_HELD_FD_COUNT] == 2 && seen.real_unmaps == 0 &&
                     seen.close_calls[0] == 0 && seen.close_calls[1] == 0 &&
                     __real_fcntl(seen.duplicate[0], F_GETFD) >= 0 &&
                     __real_fcntl(seen.duplicate[1], F_GETFD) >= 0,
                     "typed uncertain map, exact charge and both live duplicates retained");
                need(rpc_check_admission(logical_bytes) == RPC_UNCERTAIN,
                     "RPC admission also sticky after failed unmap");
            } else {
                unsigned bad = fault == CLOSE_BACKING_ERROR ? 0 : 1;
                need(w[RRB_W_STATUS] == RRB_FD_CLOSE_FAILED &&
                     w[RRB_W_PROOF_CLEANUP] == RRP_RELEASED && seen.real_unmaps == 1 &&
                     seen.close_calls[0] == 1 && seen.close_calls[1] == 1 &&
                     seen.real_closes[0] == 1 && seen.real_closes[1] == 1 &&
                     w[RRB_W_CLOSE_BACKING_CALLED] == 1 &&
                     w[RRB_W_CLOSE_NAMESPACE_CALLED] == 1 &&
                     w[RRB_W_CLOSE_BACKING_ERRNO] == (uint64_t)(bad == 0 ? EIO : 0) &&
                     w[RRB_W_CLOSE_NAMESPACE_ERRNO] == (uint64_t)(bad == 1 ? EIO : 0),
                     "both closes attempted independently, failed close preserved without retry");
            }
            sticky(&m);
            printf("{\"case\":\"%s\",\"assertions_passed\":true,\"expected_process_exit\":20,"
                   "\"bridge_status\":%" PRIu64 ",\"proof_cleanup\":%" PRIu64 ","
                   "\"held_fd_count\":%" PRIu64 ",\"retained_obligation\":%" PRIu64 ","
                   "\"cleanup_success\":false,\"payload_readback\":false,\"qualification\":false}\n",
                   case_name, w[RRB_W_STATUS], w[RRB_W_PROOF_CLEANUP],
                   w[RRB_W_HELD_FD_COUNT], w[RRB_W_RETAINED_OBLIGATION]);
            /* No caller close, no cancellation restore, no numeric-map retry.
             * Process teardown is not checked cleanup or leak-clean evidence. */
            return 20;
        } else {
            need(result == 0, "negative cannot publish success");
            if (!strcmp(case_name, "wrong-namespace-pin")) expected = RRB_NAMESPACE_BINDING_REFUSED;
            else if (fault == DUP_BACKING_ERROR) expected = RRB_DUP_BACKING_FAILED;
            else if (fault == DUP_NAMESPACE_ERROR) expected = RRB_DUP_NAMESPACE_FAILED;
            else if (!strcmp(case_name, "zero")) expected = RRB_INVALID;
            need(m.word[RRB_W_STATUS] == (uint64_t)expected, "precise refusal stage");
            if (sparse || fault == QUERY_ERROR) {
                need(seen.maps == 1 && seen.real_maps == 1 && seen.queries == 1 &&
                     seen.unmaps == 1 && seen.real_unmaps == 1 &&
                     m.word[RRB_W_PROOF_CLEANUP] == RRP_RELEASED,
                     "observation refusal still finishes exact real mapping");
                need(m.word[RRB_W_PROOF_OBSERVATION] ==
                         (uint64_t)(sparse ? RRP_NONRESIDENT_PAGE : RRP_MINCORE_FAILED) &&
                     m.word[RRB_W_RESIDENT_PAGES] == 0 &&
                     m.word[RRB_W_INSPECTED_PAGES] == (sparse ? 1U : 0U) &&
                     m.word[RRB_W_MINCORE_ERRNO] == (sparse ? 0U : (unsigned)EIO) &&
                     seen.real_queries == (unsigned)sparse, "genuine zero or explicit syscall failure");
            } else {
                need(seen.maps == 0 && seen.queries == 0 && seen.unmaps == 0 &&
                     m.word[RRB_W_OBSERVER_CALLED] == 0, "refusal before observer");
            }
            need(seen.hits == (unsigned)(fault != FAULT_NONE), "selected fault actually intercepted");
            if (fault == DUP_BACKING_ERROR)
                need(m.word[RRB_W_DUP_BACKING_ERRNO] == EMFILE &&
                     seen.dup_calls[1] == 0, "backing dup error prevents namespace acquisition");
            if (fault == DUP_NAMESPACE_ERROR)
                need(m.word[RRB_W_DUP_NAMESPACE_ERRNO] == EMFILE &&
                     seen.duplicate[0] >= 0, "namespace dup error unwinds acquired backing duplicate");
            ordinary_cleanup(&m);
            /* Transient pre-map/query refusals must not poison a clean bridge.
             * Sparse fixtures remain sparse; all other cases can genuinely retry. */
            if (!sparse) {
                fault = FAULT_NONE;
                reset_seen();
                need(call_bridge(&m, logical_bytes, host_ino) == 1, "clean refusal permits later real proof");
                complete(&m);
            }
        }
    }
    need(close(backing_fd) == 0 && close(namespace_fd) == 0, "checked caller-owned descriptor cleanup");
    need(pthread_setcancelstate(prior_cancellation, NULL) == 0, "restore caller cancellation after cleanup");
    printf("{\"case\":\"%s\",\"assertions_passed\":true,\"expected_process_exit\":0,"
           "\"bridge_cleanup_checked\":true,\"caller_fds_closed\":true,"
           "\"payload_readback\":false,\"qualification\":false}\n", case_name);
    return 0;
}

