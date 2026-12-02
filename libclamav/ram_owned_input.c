/* Internal experimental consumed-RAM owner; caller integration proves final readers. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "ram_owned_input.h"
#include "ram_residency_observer.h"
#include "ram_residency_bridge.h"
#include <time.h>
#include "ram_swap_check.h"

#if defined(__linux__)
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/falloc.h>
#include <linux/magic.h>
#include <openssl/evp.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>
#include <zlib.h>
#include "ram_page_state_check.h"

#define ROI_CRYPTO_CHARGE ((size_t)65536)
/* Optional seal-only reservation for three EVP contexts and working storage.
 * Provider/allocator internals are opaque; this is not a measured heap bound. */
#define ROI_SEAL_CRYPTO_CHARGE ((size_t)131072)
enum roi_page_state { ROI_LIVE = 0, ROI_COPIED, ROI_RETIRING, ROI_GONE };
typedef char roi_state_encoding_check[(ROI_LIVE == 0 && ROI_COPIED == 1) ? 1 : -1];
struct roi_page {
    unsigned char hash[32];
};
struct roi_domain_binding {
    struct stat snapshot;
    unsigned char record[ROI_SERVICE_DOMAIN_RECORD_BYTES];
    unsigned char record_sha256[32];
    unsigned kind;
};
struct roi_input {
    pthread_mutex_t mutex;
    int fd;
    int poisoned;
    int retirement_started;
    unsigned kernel_seals_required;
    int domain_fd;
    struct roi_domain_binding domain;
    struct stat snapshot;
    size_t page_size, page_count, metadata_cap, metadata_bytes;
    uint64_t bytes, retired_bytes, released_backing_bytes, epoch, pin_count;
    struct roi_page *pages;
    unsigned char *page_states;
    unsigned char *scratch;
    void *readonly_mapping;
    size_t readonly_mapping_bytes;
    EVP_MD_CTX *page_hash;
    unsigned char initial_sha256[32];
    unsigned char original_md5[16], original_sha1[20], original_sha256[32];
    int original_hashes_sealed;
};
struct roi_pin {
    struct roi_input *owner;
};

static int roi_add_size(size_t a, size_t b, size_t *out)
{
    if (b > SIZE_MAX - a)
        return 0;
    *out = a + b;
    return 1;
}

/* atime is deliberately excluded: our reads may update it. Every other
 * relevant identity/allocation/timestamp field is checked. */
static int roi_same_identity(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
           a->st_size == b->st_size && a->st_mode == b->st_mode &&
           a->st_uid == b->st_uid && a->st_gid == b->st_gid &&
           a->st_nlink == b->st_nlink && a->st_rdev == b->st_rdev &&
           a->st_blksize == b->st_blksize;
}
static int roi_same_snapshot(const struct stat *a, const struct stat *b)
{
    return roi_same_identity(a, b) && a->st_blocks == b->st_blocks &&
           a->st_mtim.tv_sec == b->st_mtim.tv_sec &&
           a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
           a->st_ctim.tv_sec == b->st_ctim.tv_sec &&
           a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}
#include "ram_allocation_domain_private.h"

static enum roi_status roi_poison(struct roi_input *input, enum roi_status status)
{
    input->poisoned = 1;
    return status;
}
enum roi_status roi_fd_check_kernel_seals(int fd)
{
#if defined(F_GET_SEALS) && defined(F_SEAL_WRITE) && defined(F_SEAL_SHRINK) && defined(F_SEAL_GROW) && defined(F_SEAL_SEAL)
    int seals;
    if (fd < 0) return ROI_INVALID;
    seals = fcntl(fd, F_GET_SEALS);
    if (seals < 0) return errno == EINVAL ? ROI_INVALID : ROI_IO;
    return seals == (int)ROI_REQUIRED_KERNEL_SEALS ? ROI_OK : ROI_INVALID;
#else
    (void)fd;
    return ROI_RESOURCE;
#endif
}

static enum roi_status roi_snapshot_check(struct roi_input *input)
{
    struct stat now;
    if (cli_ram_residency_is_terminal())
        return roi_poison(input, ROI_RESOURCE);
    if (input->kernel_seals_required) {
        enum roi_status sealed = roi_fd_check_kernel_seals(input->fd);
        if (sealed != ROI_OK) return roi_poison(input, sealed == ROI_IO ? ROI_IO : ROI_INTEGRITY);
    }
    if (fstat(input->fd, &now) != 0)
        return roi_poison(input, ROI_IO);
    if (!roi_same_snapshot(&input->snapshot, &now))
        return roi_poison(input, ROI_INTEGRITY);
    return ROI_OK;
}
static int roi_swap_absent(void)
{
    struct cli_ram_swap_result observed;
    return cli_ram_swap_check(&observed);
}

static int roi_digest(EVP_MD_CTX *context, const void *bytes, size_t length,
                      unsigned char out[32])
{
    unsigned int size = 0;
    return EVP_DigestInit_ex(context, EVP_sha256(), NULL) == 1 &&
           EVP_DigestUpdate(context, bytes, length) == 1 &&
           EVP_DigestFinal_ex(context, out, &size) == 1 && size == 32;
}
static size_t roi_page_length(const struct roi_input *input, size_t page)
{
    uint64_t left = input->bytes - (uint64_t)page * input->page_size;
    return left < input->page_size ? (size_t)left : input->page_size;
}
static enum roi_status roi_load_page(struct roi_input *input, size_t page,
                                     unsigned char digest[32])
{
    size_t length = roi_page_length(input, page), done = 0;
    uint64_t start = (uint64_t)page * input->page_size;
    if (cli_ram_residency_is_terminal())
        return roi_poison(input, ROI_RESOURCE);
    while (done < length) {
        ssize_t got = pread(input->fd, input->scratch + done, length - done,
                            (off_t)(start + done));
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0 || (size_t)got > length - done)
            return roi_poison(input, ROI_IO);
        done += (size_t)got;
    }
    if (!roi_digest(input->page_hash, input->scratch, length, digest))
        return roi_poison(input, ROI_RESOURCE);
    return ROI_OK;
}
static enum roi_status roi_verify_page(struct roi_input *input, size_t page)
{
    unsigned char digest[32];
    enum roi_status status = roi_load_page(input, page, digest);
    if (status != ROI_OK)
        return status;
    if (memcmp(digest, input->pages[page].hash, 32) != 0)
        return roi_poison(input, ROI_INTEGRITY);
    return ROI_OK;
}
static int roi_range(const struct roi_input *input, uint64_t offset, size_t length)
{
    return offset <= input->bytes && (uint64_t)length <= input->bytes - offset;
}

/* Only fully initialized, quiescent mutexes reach this helper. The caller
 * must publish the actual stable custody slot BEFORE a fallible destroy.
 * No FD is closed here. On uncertain destruction, leave that slot and ALL
 * owner storage intact and never dereference the owner again in this call. */
static enum roi_status roi_dispose(struct roi_input **slot)
{
    struct roi_input *owner = *slot;
    if (owner->readonly_mapping != NULL || owner->readonly_mapping_bytes != 0)
        return ROI_BUSY;
    if (pthread_mutex_destroy(&owner->mutex) != 0)
        return ROI_IO;
    EVP_MD_CTX_free(owner->page_hash);
    free(owner->scratch);
    free(owner->page_states);
    free(owner->pages);
    free(owner);
    *slot = NULL;
    return ROI_OK;
}

static enum roi_status roi_take_fd_policy(int *fd, uint64_t expected_bytes,
                           const unsigned char expected_sha256[32],
                           size_t metadata_cap, struct roi_input **out,
                           unsigned kernel_seals_required, int *domain_fd,
                           const unsigned char record_hash[32], const unsigned char nonce[32])
{
    struct roi_input *input = NULL;
    struct stat initial, check;
    struct statfs filesystem;
    struct cli_ram_residency_result observed;
    EVP_MD_CTX *whole = NULL;
    unsigned char digest[32];
    unsigned int digest_length = 0;
    uint64_t sectors_per_page, expected_blocks;
    size_t page_size, count, page_bytes, charge, i;
    long system_page;
    int flags, descriptor_flags, verifier = -1;
    char procfd[64];
    enum roi_status status = ROI_INVALID;
    struct roi_domain_binding domain = {0};

    if (cli_ram_residency_is_terminal())
        return ROI_RESOURCE;
    if (!out || *out != NULL)
        return ROI_INVALID;
    if (!fd || *fd < 0 || !expected_sha256 || expected_bytes == 0 ||
        expected_bytes > SIZE_MAX || (off_t)expected_bytes <= 0 ||
        (uint64_t)(off_t)expected_bytes != expected_bytes)
        return ROI_INVALID;
    if (domain_fd) {
        if (fd == domain_fd || *domain_fd < 0 || *domain_fd == *fd ||
            kernel_seals_required != ROI_REQUIRED_KERNEL_SEALS) return ROI_INVALID;
        status = roi_domain_prepare(*domain_fd, expected_bytes, expected_sha256, record_hash, nonce, &domain);
        if (status != ROI_OK) return status;
    }
    if (kernel_seals_required) {
        status = roi_fd_check_kernel_seals(*fd);
        if (status != ROI_OK) return status; /* Before any proof or payload read. */
    }
    status = ROI_INVALID;
    flags = fcntl(*fd, F_GETFL);
    if (flags < 0 || fstat(*fd, &initial) != 0 || fstatfs(*fd, &filesystem) != 0)
        return ROI_IO;
    if ((flags & O_ACCMODE) != O_RDWR || !S_ISREG(initial.st_mode) ||
        initial.st_uid != geteuid() || (initial.st_mode & 07777) != 0600 ||
        initial.st_nlink != 0 || initial.st_size < 0 ||
        (uint64_t)initial.st_size != expected_bytes || initial.st_blocks < 0 ||
        (uint64_t)initial.st_blocks < expected_bytes / 512 + (expected_bytes % 512 != 0) ||
        filesystem.f_type != TMPFS_MAGIC)
        return ROI_INVALID;
    if (!roi_swap_absent())
        return ROI_RESOURCE;
    system_page = sysconf(_SC_PAGESIZE);
    if (system_page <= 0 || (uint64_t)system_page > SIZE_MAX || system_page > SSIZE_MAX)
        return ROI_RESOURCE;
    page_size = (size_t)system_page;
    if (page_size % 512 != 0)
        return ROI_RESOURCE;
    count = (size_t)(expected_bytes / page_size + (expected_bytes % page_size != 0));
    sectors_per_page = (uint64_t)(page_size / 512);
    if ((uint64_t)count > UINT64_MAX / sectors_per_page)
        return ROI_RESOURCE;
    expected_blocks = (uint64_t)count * sectors_per_page;
    /* Charge exactly the fully allocated pages through rounded logical EOF;
     * KEEP_SIZE preallocation beyond EOF is not covered by input->bytes. */
    if ((uint64_t)initial.st_blocks != expected_blocks)
        return ROI_INVALID;
    if (count > SIZE_MAX / sizeof(struct roi_page))
        return ROI_RESOURCE;
    page_bytes = count * sizeof(struct roi_page);
    if (!roi_add_size(sizeof(*input), page_bytes, &charge) ||
        !roi_add_size(charge, count, &charge) ||
        !roi_add_size(charge, page_size, &charge) ||
        !roi_add_size(charge, ROI_CRYPTO_CHARGE, &charge) || charge > metadata_cap)
        return ROI_RESOURCE;

    /* Reopen rather than dup: SEEK_HOLE must not change the caller's offset. */
    snprintf(procfd, sizeof(procfd), "/proc/self/fd/%d", *fd);
    verifier = open(procfd, O_RDONLY | O_CLOEXEC);
    if (verifier < 0)
        return ROI_IO;
    if (fstat(verifier, &check) != 0) {
        status = ROI_IO;
        goto done;
    }
    if (!roi_same_snapshot(&initial, &check)) {
        status = ROI_INTEGRITY;
        goto done;
    }
    if (lseek(verifier, 0, SEEK_HOLE) != initial.st_size)
        goto done;
    /* Fully written, stable backing. Complete residency AND proof cleanup
     * precede payload reads. The bridge owns any retained proof capability. */
    if (cli_ram_residency_observe(verifier, expected_bytes, &observed) != CLI_RAM_RESIDENCY_COMPLETE ||
        observed.page_size != page_size || observed.resident_pages != count) {
        status = ROI_RESOURCE;
        goto done;
    }
    /* No hash/data reads precede the complete cache observation. */
    if (close(verifier) != 0) {
        verifier = -1; /* Do not retry even an interrupted close. */
        status = ROI_IO;
        goto done;
    }
    verifier = -1;
    input = calloc(1, sizeof(*input));
    if (!input) {
        status = ROI_RESOURCE;
        goto done;
    }
    if (pthread_mutex_init(&input->mutex, NULL) != 0) {
        free(input);
        input = NULL;
        status = ROI_RESOURCE;
        goto done;
    }
    input->fd = *fd; /* Borrowed until the final commit below. */
    input->kernel_seals_required = kernel_seals_required;
    input->domain_fd = domain_fd ? *domain_fd : -1;
    if (domain_fd) input->domain = domain;
    input->snapshot = initial;
    input->bytes = expected_bytes;
    input->page_size = page_size;
    input->page_count = count;
    input->metadata_cap = metadata_cap;
    input->metadata_bytes = charge;
    input->pages = calloc(count, sizeof(*input->pages));
    input->page_states = calloc(count, sizeof(*input->page_states));
    input->scratch = malloc(page_size);
    input->page_hash = EVP_MD_CTX_new();
    whole = EVP_MD_CTX_new();
    if (!input->pages || !input->page_states || !input->scratch || !input->page_hash || !whole ||
        EVP_DigestInit_ex(whole, EVP_sha256(), NULL) != 1) {
        status = ROI_RESOURCE;
        goto done;
    }
    status = roi_snapshot_check(input);
    if (status != ROI_OK)
        goto done;
    for (i = 0; i < count; ++i) {
        status = roi_load_page(input, i, input->pages[i].hash);
        if (status != ROI_OK)
            goto done;
        if (EVP_DigestUpdate(whole, input->scratch, roi_page_length(input, i)) != 1) {
            status = ROI_RESOURCE;
            goto done;
        }
    }
    if (EVP_DigestFinal_ex(whole, digest, &digest_length) != 1 || digest_length != 32) {
        status = ROI_RESOURCE;
        goto done;
    }
    if (memcmp(digest, expected_sha256, 32) != 0) {
        status = ROI_INTEGRITY;
        goto done;
    }
    status = roi_snapshot_check(input);
    if (status != ROI_OK)
        goto done;
    if (!roi_swap_absent()) {
        status = ROI_RESOURCE;
        goto done;
    }
    if (domain_fd) {
        status = roi_domain_health(input->domain_fd, &input->domain);
        if (status != ROI_OK) goto done;
    }
    /* Last fallible step: do not change descriptor flags on rejected
     * admission. Preserve existing flags, adding only close-on-exec. */
    descriptor_flags = fcntl(*fd, F_GETFD);
    if (descriptor_flags < 0 ||
        fcntl(*fd, F_SETFD, descriptor_flags | FD_CLOEXEC) != 0) {
        status = ROI_IO;
        goto done;
    }
    /* Keep the verified admission digest, never a borrowed caller pointer. */
    memcpy(input->initial_sha256, digest, sizeof(input->initial_sha256));
    /* Ownership transfer is the final, non-failing operation. */
    *fd = -1;
    if (domain_fd) *domain_fd = -1;
    *out = input;
    input = NULL;
    status = ROI_OK;
done:
    EVP_MD_CTX_free(whole);
    if (verifier >= 0) {
        int to_close = verifier;
        verifier = -1; /* Do not retry a possibly reused descriptor number. */
        if (close(to_close) != 0)
            status = ROI_IO; /* Cleanup failure overrides earlier refusal. */
    }
    if (input) {
        /* Admission has NOT consumed the caller's FD. Remove the borrowed
         * numeric value BEFORE destroy; custody-only *out is NOT admission.
         * This output exception is mandatory on uncertain destroy, even when
         * the earlier allocation/read/hash failure had a different status. */
        input->fd = -1;
        input->domain_fd = -1; /* Both descriptors remain caller-owned on refusal. */
        *out = input;
        if (roi_dispose(out) != ROI_OK)
            return ROI_IO; /* No further input access after uncertain destroy. */
    }
    return status;
}

enum roi_status roi_take_fd(int *fd, uint64_t bytes, const unsigned char hash[32],
                            size_t cap, struct roi_input **out)
{
    return roi_take_fd_policy(fd, bytes, hash, cap, out, 0, NULL, NULL, NULL);
}
enum roi_status roi_take_fd_sealed(int *fd, uint64_t bytes, const unsigned char hash[32],
                                   size_t cap, struct roi_input **out)
{
    return roi_take_fd_policy(fd, bytes, hash, cap, out, ROI_REQUIRED_KERNEL_SEALS, NULL, NULL, NULL);
}

enum roi_status roi_take_fd_domain(int *fd, int *domain_fd, uint64_t bytes,
    const unsigned char source_hash[32], const unsigned char record_hash[32],
    const unsigned char nonce[32], size_t cap, struct roi_input **out)
{
    if (!domain_fd) return ROI_INVALID;
    return roi_take_fd_policy(fd, bytes, source_hash, cap, out, ROI_REQUIRED_KERNEL_SEALS,
                              domain_fd, record_hash, nonce);
}
enum roi_status roi_check_domain_health(struct roi_input *input)
{
    enum roi_status status;
    if (!input || input->domain_fd < 0) return ROI_INVALID;
    if (pthread_mutex_trylock(&input->mutex) != 0) return ROI_BUSY;
    status = input->poisoned ? ROI_INTEGRITY : roi_domain_health(input->domain_fd, &input->domain);
    if (status != ROI_OK) input->poisoned = 1;
    if (pthread_mutex_unlock(&input->mutex) != 0) return ROI_IO;
    return status;
}

/* Caller holds mutex. Health deliberately does not require all ranges live:
 * intentional GONE pages are valid at the exact committed epoch. */
static enum roi_status roi_check_health_locked(struct roi_input *input,
                                              uint64_t expected_epoch)
{
    enum roi_status status;
    if (cli_ram_residency_is_terminal())
        return roi_poison(input, ROI_RESOURCE);
    if (input->poisoned)
        return ROI_INTEGRITY;
    if (input->epoch != expected_epoch)
        return roi_poison(input, ROI_INTEGRITY);
    status = roi_snapshot_check(input);
    if (status == ROI_OK && !roi_swap_absent())
        status = roi_poison(input, ROI_RESOURCE);
    return status;
}

/* Diagnostic only: do not use poisoning health/snapshot helpers here. */
enum roi_status roi_observe_admission(struct roi_input *input,
                                      uint64_t expected_epoch,
                                      struct roi_admission_observation *out)
{
    int saved_errno = errno;
    int locked = 0, lock_result;
    enum roi_status status = ROI_INVALID;
    struct roi_admission_observation observed;
    struct stat before, after;
    if (cli_ram_residency_is_terminal()) {
        status = ROI_RESOURCE;
        goto done;
    }
    if (!input || !out)
        goto done;
    lock_result = pthread_mutex_trylock(&input->mutex);
    if (lock_result != 0) {
        status = lock_result == EBUSY ? ROI_BUSY : ROI_RESOURCE;
        goto done;
    }
    locked = 1;
    if (input->poisoned || expected_epoch != 0 || input->epoch != expected_epoch ||
        input->retirement_started || input->retired_bytes != 0 ||
        input->released_backing_bytes != 0) {
        status = ROI_INTEGRITY;
        goto done;
    }
    if (input->pin_count != 1) {
        status = ROI_BUSY;
        goto done;
    }
    if (fstat(input->fd, &before) != 0) {
        status = ROI_IO;
        goto done;
    }
    if (!roi_same_snapshot(&input->snapshot, &before) || before.st_size <= 0 ||
        (uint64_t)before.st_size != input->bytes) {
        status = ROI_INTEGRITY;
        goto done;
    }
    if (!roi_swap_absent()) {
        status = ROI_RESOURCE;
        goto done;
    }
    if (fstat(input->fd, &after) != 0) {
        status = ROI_IO;
        goto done;
    }
    if (!roi_same_snapshot(&input->snapshot, &after) ||
        !roi_same_snapshot(&before, &after)) {
        status = ROI_INTEGRITY;
        goto done;
    }
    observed.bytes = input->bytes;
    observed.device = (uint64_t)after.st_dev;
    observed.inode = (uint64_t)after.st_ino;
    observed.epoch = input->epoch;
    memcpy(observed.admitted_sha256, input->initial_sha256,
           sizeof(observed.admitted_sha256));
    status = ROI_OK;
done:
    if (locked && pthread_mutex_unlock(&input->mutex) != 0)
        status = ROI_RESOURCE;
    if (status == ROI_OK)
        *out = observed;
    errno = saved_errno;
    return status;
}

enum roi_status roi_check_health(struct roi_input *input, uint64_t expected_epoch)
{
    enum roi_status status;
    if (!input)
        return ROI_INVALID;
    if (pthread_mutex_lock(&input->mutex) != 0)
        return ROI_RESOURCE;
    status = roi_check_health_locked(input, expected_epoch);
    (void)pthread_mutex_unlock(&input->mutex);
    return status;
}

enum roi_status roi_seal_original_hashes(struct roi_input *input)
{
    EVP_MD_CTX *contexts[3] = {NULL, NULL, NULL};
    const EVP_MD *algorithms[3];
    unsigned char digests[3][32];
    const unsigned int sizes[3] = {16, 20, 32};
    enum roi_status status;
    size_t page, kind, charge;
    int charged = 0;
    if (!input)
        return ROI_INVALID;
    if (pthread_mutex_lock(&input->mutex) != 0)
        return ROI_RESOURCE;
    if (input->poisoned) {
        status = ROI_INTEGRITY;
        goto done;
    }
    /* A seal cannot be created or refreshed from a punched representation. */
    if (input->retirement_started || input->epoch != 0 ||
        input->retired_bytes != 0 || input->released_backing_bytes != 0) {
        status = ROI_RETIRED;
        goto done;
    }
    status = roi_check_health_locked(input, 0);
    if (status != ROI_OK)
        goto done;
    for (page = 0; page < input->page_count; ++page) {
        if (input->page_states[page] != ROI_LIVE &&
            input->page_states[page] != ROI_COPIED) {
            status = roi_poison(input, ROI_INTEGRITY);
            goto done;
        }
    }
    /* Idempotent only before retirement; an existing seal is immutable. */
    if (input->original_hashes_sealed) {
        status = ROI_OK;
        goto done;
    }
    if (!roi_add_size(input->metadata_bytes, ROI_SEAL_CRYPTO_CHARGE, &charge) ||
        charge > input->metadata_cap) {
        status = ROI_RESOURCE;
        goto done;
    }
    input->metadata_bytes = charge;
    charged = 1;
    /* Optional algorithms are requested only here, never during admission. */
    algorithms[0] = EVP_md5();
    algorithms[1] = EVP_sha1();
    algorithms[2] = EVP_sha256();
    for (kind = 0; kind < 3; ++kind) {
        contexts[kind] = EVP_MD_CTX_new();
        if (!contexts[kind] || !algorithms[kind] ||
            EVP_DigestInit_ex(contexts[kind], algorithms[kind], NULL) != 1) {
            status = ROI_RESOURCE;
            goto done;
        }
    }
    for (page = 0; page < input->page_count; ++page) {
        /* Verification leaves the SAME verified bytes in mutex-owned scratch.
         * Do not reread and do not mark pages COPIED on this hashing path. */
        status = roi_verify_page(input, page);
        if (status != ROI_OK)
            goto done;
        for (kind = 0; kind < 3; ++kind) {
            if (EVP_DigestUpdate(contexts[kind], input->scratch,
                                 roi_page_length(input, page)) != 1) {
                status = ROI_RESOURCE;
                goto done;
            }
        }
    }
    for (kind = 0; kind < 3; ++kind) {
        unsigned int length = 0;
        if (EVP_DigestFinal_ex(contexts[kind], digests[kind], &length) != 1 ||
            length != sizes[kind]) {
            status = ROI_RESOURCE;
            goto done;
        }
    }
    if (memcmp(digests[2], input->initial_sha256, 32) != 0) {
        status = roi_poison(input, ROI_INTEGRITY);
        goto done;
    }
    status = roi_check_health_locked(input, 0);
    if (status != ROI_OK)
        goto done;
    /* Atomic publication under mutex: no partial cache survives failure. */
    memcpy(input->original_md5, digests[0], sizeof(input->original_md5));
    memcpy(input->original_sha1, digests[1], sizeof(input->original_sha1));
    memcpy(input->original_sha256, digests[2], sizeof(input->original_sha256));
    input->original_hashes_sealed = 1;
    status = ROI_OK;
done:
    for (kind = 0; kind < 3; ++kind)
        EVP_MD_CTX_free(contexts[kind]);
    if (charged)
        input->metadata_bytes -= ROI_SEAL_CRYPTO_CHARGE;
    (void)pthread_mutex_unlock(&input->mutex);
    return status;
}

/* Synchronous read-only operation. No external callback under ROI mutex. */
enum roi_status roi_seal_verified_range(struct roi_input *input,
                                        uint64_t expected_epoch,
                                        uint64_t offset, uint64_t bytes,
                                        struct roi_verified_range_digest *out)
{
    EVP_MD_CTX *contexts[3] = {NULL, NULL, NULL};
    const EVP_MD *algorithms[3];
    unsigned char *digests[3];
    const unsigned int sizes[3] = {16, 20, 32};
    struct roi_verified_range_digest sealed;
    struct cli_ram_residency_result observed;
    uint64_t end, root_start, lo, hi;
    size_t first, last, page, kind, charge;
    size_t clipped, consumed, part;
    uLong crc;
    int lock_result, charged = 0;
    enum roi_status status = ROI_INVALID;
    if (!input || !out || expected_epoch != 0 || bytes == 0 || bytes > SIZE_MAX)
        return ROI_INVALID;
    lock_result = pthread_mutex_trylock(&input->mutex);
    if (lock_result != 0)
        return lock_result == EBUSY ? ROI_BUSY : ROI_RESOURCE;
    memset(&sealed, 0, sizeof(sealed));
    if (!roi_range(input, offset, (size_t)bytes) ||
        (off_t)offset < 0 || (uint64_t)(off_t)offset != offset) {
        status = ROI_INVALID;
        goto done;
    }
    end = offset + bytes; /* roi_range checked addition against input->bytes. */
    if ((off_t)end <= 0 || (uint64_t)(off_t)end != end) {
        status = ROI_INVALID;
        goto done;
    }
    if (input->poisoned) {
        status = ROI_INTEGRITY;
        goto done;
    }
    if (input->retirement_started || input->epoch != 0 ||
        input->retired_bytes != 0 || input->released_backing_bytes != 0) {
        status = ROI_RETIRED;
        goto done;
    }
    if (input->pin_count != 1) {
        status = ROI_BUSY;
        goto done;
    }
    status = roi_check_health_locked(input, expected_epoch);
    if (status != ROI_OK)
        goto done;
    for (page = 0; page < input->page_count; ++page) {
        if (input->page_states[page] != ROI_LIVE &&
            input->page_states[page] != ROI_COPIED) {
            status = roi_poison(input, ROI_INTEGRITY);
            goto done;
        }
    }
    first = (size_t)(offset / input->page_size);
    last = (size_t)((end - 1) / input->page_size);
    if (!roi_add_size(input->metadata_bytes, ROI_SEAL_CRYPTO_CHARGE, &charge) ||
        charge > input->metadata_cap) {
        status = ROI_RESOURCE;
        goto done;
    }
    input->metadata_bytes = charge;
    charged = 1;
    /* This API already rejects every retired/non-live page and nonzero epoch.
     * Observe the whole admitted backing before reading any range witness.
     * It is never valid to apply this full-file predicate after retirement. */
    if (cli_ram_residency_observe(input->fd, input->bytes, &observed) != CLI_RAM_RESIDENCY_COMPLETE ||
        observed.page_size != input->page_size || observed.resident_pages != input->page_count) {
        status = ROI_RESOURCE;
        goto done;
    }
    /* Complete residency observation precedes ALL witness/hash/CRC reads. */
    status = roi_check_health_locked(input, expected_epoch);
    if (status != ROI_OK)
        goto done;
    algorithms[0] = EVP_md5(); algorithms[1] = EVP_sha1(); algorithms[2] = EVP_sha256();
    digests[0] = sealed.md5; digests[1] = sealed.sha1; digests[2] = sealed.sha256;
    for (kind = 0; kind < 3; ++kind) {
        contexts[kind] = EVP_MD_CTX_new();
        if (!contexts[kind] || !algorithms[kind] ||
            EVP_DigestInit_ex(contexts[kind], algorithms[kind], NULL) != 1) {
            status = ROI_RESOURCE;
            goto done;
        }
    }
    crc = crc32(0L, Z_NULL, 0);
    for (page = first; page <= last; ++page) {
        status = roi_verify_page(input, page);
        if (status != ROI_OK)
            goto done;
        root_start = (uint64_t)page * input->page_size;
        lo = offset > root_start ? offset : root_start;
        hi = root_start + roi_page_length(input, page);
        if (hi > end) hi = end;
        clipped = (size_t)(hi - lo);
        for (kind = 0; kind < 3; ++kind) {
            if (EVP_DigestUpdate(contexts[kind], input->scratch + (size_t)(lo - root_start), clipped) != 1) {
                status = ROI_RESOURCE;
                goto done;
            }
        }
        /* zlib accepts uInt, even on platforms with a larger size_t page. */
        for (consumed = 0; consumed < clipped; consumed += part) {
            part = clipped - consumed;
            if (part > UINT_MAX) part = UINT_MAX;
            crc = crc32(crc, input->scratch + (size_t)(lo - root_start) + consumed, (uInt)part);
        }
    }
    for (kind = 0; kind < 3; ++kind) {
        unsigned int length = 0;
        if (EVP_DigestFinal_ex(contexts[kind], digests[kind], &length) != 1 || length != sizes[kind]) {
            status = ROI_RESOURCE;
            goto done;
        }
    }
    if (offset == 0 && bytes == input->bytes &&
        memcmp(sealed.sha256, input->initial_sha256, 32) != 0) {
        status = roi_poison(input, ROI_INTEGRITY);
        goto done;
    }
    status = roi_check_health_locked(input, expected_epoch);
    if (status != ROI_OK)
        goto done;
    sealed.root_bytes = input->bytes; sealed.offset = offset; sealed.bytes = bytes;
    sealed.root_device = (uint64_t)input->snapshot.st_dev;
    sealed.root_inode = (uint64_t)input->snapshot.st_ino;
    sealed.root_epoch = input->epoch;
    memcpy(sealed.root_admission_sha256, input->initial_sha256, 32);
    sealed.crc32 = (uint32_t)crc;
    sealed.format = ROI_VERIFIED_RANGE_FORMAT;
    status = ROI_OK;
done:
    for (kind = 0; kind < 3; ++kind)
        EVP_MD_CTX_free(contexts[kind]);
    if (charged)
        input->metadata_bytes -= ROI_SEAL_CRYPTO_CHARGE;
    /* Unlock outcome is uncertain on error: NO owner access after this.
     * ANY range-seal ROI_IO requires caller quarantine/whole-process cleanup,
     * even if the owner's poison bit could not safely be written. */
    if (pthread_mutex_unlock(&input->mutex) != 0)
        status = ROI_IO;
    if (status == ROI_OK)
        *out = sealed;
    return status;
}

enum roi_status roi_get_original_hash(struct roi_input *input,
                                       uint64_t expected_epoch,
                                       enum roi_hash_kind kind,
                                       void *destination, size_t length)
{
    enum roi_status status;
    const unsigned char *digest;
    size_t required;
    if (!input || !destination)
        return ROI_INVALID;
    switch (kind) {
        case ROI_HASH_MD5: required = 16; break;
        case ROI_HASH_SHA1: required = 20; break;
        case ROI_HASH_SHA256: required = 32; break;
        default: return ROI_INVALID;
    }
    if (length != required)
        return ROI_INVALID;
    if (pthread_mutex_lock(&input->mutex) != 0)
        return ROI_RESOURCE;
    status = roi_check_health_locked(input, expected_epoch);
    if (status != ROI_OK)
        goto done;
    if (!input->original_hashes_sealed) {
        status = ROI_INVALID;
        goto done;
    }
    switch (kind) {
        case ROI_HASH_MD5: digest = input->original_md5; break;
        case ROI_HASH_SHA1: digest = input->original_sha1; break;
        default: digest = input->original_sha256; break;
    }
    /* No fallible operation after this copy; failure leaves destination alone. */
    memcpy(destination, digest, required);
    status = ROI_OK;
done:
    (void)pthread_mutex_unlock(&input->mutex);
    return status;
}

enum roi_status roi_check_live_range(struct roi_input *input, uint64_t offset,
                                    size_t length)
{
    enum roi_status status;
    size_t first, last, page;
    if (!input)
        return ROI_INVALID;
    if (pthread_mutex_lock(&input->mutex) != 0)
        return ROI_RESOURCE;
    if (!roi_range(input, offset, length)) {
        status = ROI_INVALID;
        goto done;
    }
    if (length) {
        first = (size_t)(offset / input->page_size);
        last = (size_t)((offset + length - 1) / input->page_size);
        page = roi_first_invalid_state(input->page_states + first, last - first + 1);
        if (page <= last - first) {
            unsigned char state = input->page_states[first + page];
            status = roi_poison(input, (state == ROI_GONE || state == ROI_RETIRING)
                                           ? ROI_RETIRED : ROI_INTEGRITY);
            goto done;
        }
    }
    if (input->poisoned) {
        status = ROI_INTEGRITY;
        goto done;
    }
    status = roi_snapshot_check(input);
    if (status == ROI_OK && !roi_swap_absent())
        status = roi_poison(input, ROI_RESOURCE);
done:
    (void)pthread_mutex_unlock(&input->mutex);
    return status;
}

enum roi_status roi_read_copy(struct roi_input *input, uint64_t offset,
                             void *destination, size_t length)
{
    enum roi_status status;
    size_t first, last, page;
    uint64_t end;
    if (!input || (!destination && length))
        return ROI_INVALID;
    if (pthread_mutex_lock(&input->mutex) != 0)
        return ROI_RESOURCE;
    if (!roi_range(input, offset, length)) {
        status = ROI_INVALID;
        goto done;
    }
    end = offset + length;
    first = (size_t)(offset / input->page_size);
    last = length ? (size_t)((end - 1) / input->page_size) : first;
    if (length) {
        for (page = first; page <= last; ++page) {
            if (input->page_states[page] == ROI_GONE || input->page_states[page] == ROI_RETIRING) {
                status = roi_poison(input, ROI_RETIRED);
                goto done;
            }
        }
    }
    if (input->poisoned) {
        status = ROI_INTEGRITY;
        goto done;
    }
    status = roi_snapshot_check(input);
    if (status != ROI_OK || !length)
        goto done;
    for (page = first; page <= last; ++page) {
        uint64_t start = (uint64_t)page * input->page_size;
        size_t logical = roi_page_length(input, page);
        uint64_t low = offset > start ? offset : start;
        uint64_t high = end < start + logical ? end : start + logical;
        status = roi_verify_page(input, page);
        if (status != ROI_OK)
            goto done;
        memcpy((unsigned char *)destination + (size_t)(low - offset),
               input->scratch + (size_t)(low - start), (size_t)(high - low));
        if (low == start && high == start + logical)
            input->page_states[page] = ROI_COPIED;
    }
    status = roi_snapshot_check(input);
done:
    (void)pthread_mutex_unlock(&input->mutex);
    return status;
}

enum roi_status roi_pin_acquire(struct roi_input *input, struct roi_pin **out)
{
    struct roi_pin *pin;
    enum roi_status status;
    size_t charge;
    if (!out || *out != NULL)
        return ROI_INVALID;
    if (!input)
        return ROI_INVALID;
    if (pthread_mutex_lock(&input->mutex) != 0)
        return ROI_RESOURCE;
    /* Even uncertain retirement permanently excludes a late whole pin. */
    if (input->retirement_started) {
        status = roi_poison(input, ROI_RETIRED);
        goto done;
    }
    if (input->poisoned) {
        status = ROI_INTEGRITY;
        goto done;
    }
    status = roi_snapshot_check(input);
    if (status != ROI_OK)
        goto done;
    if (input->pin_count == UINT64_MAX ||
        !roi_add_size(input->metadata_bytes, sizeof(*pin), &charge) || charge > input->metadata_cap) {
        status = roi_poison(input, ROI_RESOURCE);
        goto done;
    }
    pin = malloc(sizeof(*pin));
    if (!pin) {
        status = roi_poison(input, ROI_RESOURCE);
        goto done;
    }
    pin->owner = input;
    input->metadata_bytes = charge;
    ++input->pin_count;
    *out = pin;
    status = ROI_OK;
done:
    (void)pthread_mutex_unlock(&input->mutex);
    return status;
}

enum roi_status roi_pin_release(struct roi_pin **pin)
{
    struct roi_input *input;
    struct roi_pin *token;
    if (!pin || !*pin || !(*pin)->owner)
        return ROI_INVALID;
    token = *pin;
    input = token->owner;
    if (pthread_mutex_lock(&input->mutex) != 0)
        return ROI_RESOURCE;
    if (!input->pin_count || input->metadata_bytes < sizeof(*token)) {
        (void)roi_poison(input, ROI_INTEGRITY);
        (void)pthread_mutex_unlock(&input->mutex);
        return ROI_INTEGRITY;
    }
    --input->pin_count;
    input->metadata_bytes -= sizeof(*token);
    token->owner = NULL;
    *pin = NULL;
    free(token);
    (void)pthread_mutex_unlock(&input->mutex);
    return ROI_OK;
}

enum roi_status roi_retire_after_final_use(struct roi_input *input,
                                          uint64_t offset, size_t length,
                                          uint64_t expected_epoch)
{
    enum roi_status status;
    struct stat after;
    size_t first, count, i;
    uint64_t delta;
    if (cli_ram_residency_is_terminal()) return ROI_RESOURCE;
    if (!input)
        return ROI_INVALID;
    if (pthread_mutex_lock(&input->mutex) != 0)
        return ROI_RESOURCE;
    if (input->kernel_seals_required) {
        status = ROI_INVALID; goto done; /* No destructive transition or poisoning. */
    }
    if (!length || !roi_range(input, offset, length) ||
        offset % input->page_size || length % input->page_size || expected_epoch != input->epoch) {
        status = ROI_INVALID;
        goto done;
    }
    if (input->poisoned) {
        status = ROI_INTEGRITY;
        goto done;
    }
    if (input->pin_count) {
        status = ROI_BUSY;
        goto done;
    }
    if (input->epoch == UINT64_MAX) {
        status = roi_poison(input, ROI_RESOURCE);
        goto done;
    }
    first = (size_t)(offset / input->page_size);
    count = length / input->page_size;
    for (i = first; i < first + count; ++i) {
        if (input->page_states[i] == ROI_GONE || input->page_states[i] == ROI_RETIRING) {
            status = ROI_RETIRED;
            goto done;
        }
        if (input->page_states[i] != ROI_COPIED) {
            status = ROI_INVALID;
            goto done;
        }
    }
    status = roi_snapshot_check(input);
    if (status != ROI_OK)
        goto done;
    if (!roi_swap_absent()) {
        status = roi_poison(input, ROI_RESOURCE);
        goto done;
    }
    for (i = first; i < first + count; ++i) {
        status = roi_verify_page(input, i);
        if (status != ROI_OK)
            goto done;
    }
    status = roi_snapshot_check(input);
    if (status != ROI_OK)
        goto done;
    input->retirement_started = 1;
    for (i = first; i < first + count; ++i)
        input->page_states[i] = ROI_RETIRING;
    if (fallocate(input->fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
                  (off_t)offset, (off_t)length) != 0) {
        status = roi_poison(input, ROI_IO);
        goto done;
    }
    if (fstat(input->fd, &after) != 0) {
        status = roi_poison(input, ROI_IO);
        goto done;
    }
    if (!roi_same_identity(&input->snapshot, &after) || after.st_blocks < 0 ||
        after.st_blocks > input->snapshot.st_blocks) {
        status = roi_poison(input, ROI_INTEGRITY);
        goto done;
    }
    delta = (uint64_t)(input->snapshot.st_blocks - after.st_blocks);
    if (delta > UINT64_MAX / 512 || delta * 512 != (uint64_t)length) {
        status = roi_poison(input, ROI_INTEGRITY);
        goto done;
    }
    for (i = first; i < first + count; ++i)
        input->page_states[i] = ROI_GONE;
    input->snapshot = after;
    input->retired_bytes += length;
    input->released_backing_bytes += delta * 512;
    ++input->epoch;
    status = ROI_OK;
done:
    (void)pthread_mutex_unlock(&input->mutex);
    return status;
}

enum roi_status roi_verify_remaining(struct roi_input *input)
{
    enum roi_status status;
    size_t page;
    if (!input)
        return ROI_INVALID;
    if (pthread_mutex_lock(&input->mutex) != 0)
        return ROI_RESOURCE;
    if (input->poisoned) {
        status = ROI_INTEGRITY;
        goto done;
    }
    status = roi_snapshot_check(input);
    if (status != ROI_OK)
        goto done;
    if (!roi_swap_absent()) {
        status = roi_poison(input, ROI_RESOURCE);
        goto done;
    }
    for (page = 0; page < input->page_count; ++page) {
        if (input->page_states[page] == ROI_GONE)
            continue;
        if (input->page_states[page] != ROI_LIVE &&
            input->page_states[page] != ROI_COPIED) {
            status = roi_poison(input, ROI_INTEGRITY);
            goto done;
        }
        status = roi_verify_page(input, page);
        if (status != ROI_OK)
            goto done;
    }
    if (!roi_swap_absent()) {
        status = roi_poison(input, ROI_RESOURCE);
        goto done;
    }
    status = roi_snapshot_check(input);
done:
    (void)pthread_mutex_unlock(&input->mutex);
    return status;
}

enum roi_status roi_get_readonly_mapping(struct roi_input *input,
                                        uint64_t expected_epoch,
                                        const void **mapping)
{
    enum roi_status status;
    size_t page, mapping_bytes;
    size_t remainder;
    void *created;

    if (!input || !mapping || *mapping != NULL || expected_epoch != 0)
        return ROI_INVALID;
    if (!input->kernel_seals_required)
        return ROI_INVALID;

    /* Hash witnesses are checked before the immutable private alias can escape.
     * The kernel seals then keep the shared file backing stable for its lifetime. */
    status = roi_verify_remaining(input);
    if (status != ROI_OK)
        return status;
    if (pthread_mutex_lock(&input->mutex) != 0)
        return ROI_RESOURCE;
    if (input->poisoned) {
        status = ROI_INTEGRITY;
        goto done;
    }
    if (input->epoch != expected_epoch || input->retirement_started) {
        status = roi_poison(input, ROI_RETIRED);
        goto done;
    }
    if (!input->bytes || input->bytes > SIZE_MAX || !input->page_size) {
        status = ROI_INVALID;
        goto done;
    }
    for (page = 0; page < input->page_count; ++page) {
        if (input->page_states[page] != ROI_LIVE &&
            input->page_states[page] != ROI_COPIED) {
            status = roi_poison(input, input->page_states[page] == ROI_GONE ||
                                         input->page_states[page] == ROI_RETIRING
                                     ? ROI_RETIRED : ROI_INTEGRITY);
            goto done;
        }
    }
    status = roi_snapshot_check(input);
    if (status != ROI_OK)
        goto done;
    if (!roi_swap_absent()) {
        status = roi_poison(input, ROI_RESOURCE);
        goto done;
    }

    mapping_bytes = (size_t)input->bytes;
    remainder = mapping_bytes % input->page_size;
    if (remainder != 0) {
        size_t tail = input->page_size - remainder;
        if (mapping_bytes > SIZE_MAX - tail) {
            status = ROI_RESOURCE;
            goto done;
        }
        mapping_bytes += tail;
    }
    if (input->readonly_mapping != NULL) {
        if (input->readonly_mapping_bytes != mapping_bytes) {
            status = roi_poison(input, ROI_INTEGRITY);
            goto done;
        }
    } else {
        created = mmap(NULL, mapping_bytes, PROT_READ, MAP_PRIVATE, input->fd, 0);
        if (created == MAP_FAILED) {
            status = ROI_RESOURCE;
            goto done;
        }
        input->readonly_mapping = created;
        input->readonly_mapping_bytes = mapping_bytes;
    }

    status = roi_snapshot_check(input);
    if (status == ROI_OK && !roi_swap_absent())
        status = roi_poison(input, ROI_RESOURCE);
    if (status == ROI_OK)
        *mapping = input->readonly_mapping;
done:
    (void)pthread_mutex_unlock(&input->mutex);
    return status;
}

enum roi_status roi_observe_residency(struct roi_input *input,
    uint64_t expected_epoch, struct roi_residency_receipt *out)
{
    struct cli_ram_residency_result observed = {0};
    struct timespec before, after;
    enum roi_status status = ROI_INVALID;
    size_t page;
    int locked;
    if (!out) return ROI_INVALID;
    memset(out, 0, sizeof(*out));
    out->status = ROI_INVALID;
    if (!input || expected_epoch != 0) return ROI_INVALID;
    locked = pthread_mutex_trylock(&input->mutex);
    if (locked != 0) {
        out->status = locked == EBUSY ? ROI_BUSY : ROI_RESOURCE;
        return (enum roi_status)out->status;
    }
    out->device = (uint64_t)input->snapshot.st_dev;
    out->inode = (uint64_t)input->snapshot.st_ino;
    out->bytes = input->bytes; out->epoch = input->epoch;
    out->kernel_seals_required = input->kernel_seals_required;
    out->domain_required = input->domain_fd >= 0;
    if (input->domain_fd >= 0) roi_domain_receipt(&input->domain, out);
    out->page_size = input->page_size; out->expected_pages = input->page_count;
    if (input->snapshot.st_blocks < 0 ||
        (uint64_t)input->snapshot.st_blocks > UINT64_MAX / 512) goto done;
    out->allocated_bytes = (uint64_t)input->snapshot.st_blocks * 512;
    if (input->retirement_started || input->epoch != expected_epoch ||
        input->retired_bytes || input->released_backing_bytes) {
        status = ROI_RETIRED; goto done;
    }
    if (input->pin_count != 1) { status = ROI_BUSY; goto done; }
    status = roi_check_health_locked(input, expected_epoch);
    if (status != ROI_OK) goto done;
    if (input->kernel_seals_required) out->kernel_seals = ROI_REQUIRED_KERNEL_SEALS;
    if (input->domain_fd >= 0) {
        status = roi_domain_health(input->domain_fd, &input->domain);
        if (status != ROI_OK) { input->poisoned = 1; goto done; }
    }
    for (page = 0; page < input->page_count; ++page) {
        if (input->page_states[page] != ROI_LIVE && input->page_states[page] != ROI_COPIED) {
            status = roi_poison(input, ROI_INTEGRITY); goto done;
        }
    }
    status = ROI_RESOURCE;
    if (clock_gettime(CLOCK_MONOTONIC, &before) != 0 || before.tv_sec < 0 ||
        (uint64_t)before.tv_sec > (UINT64_MAX - (uint64_t)before.tv_nsec) / 1000000000) goto done;
    out->started_ns = (uint64_t)before.tv_sec * 1000000000 + (uint64_t)before.tv_nsec;
    out->attempted = 1;
    out->observer_status = cli_ram_residency_observe(input->fd, input->bytes, &observed);
    memcpy(out->native_words, observed.bridge, sizeof(out->native_words));
    out->resident_pages = observed.resident_pages;
    out->cleanup_complete = observed.bridge[RRB_W_CLEANUP_COMPLETE];
    if (clock_gettime(CLOCK_MONOTONIC, &after) != 0 || after.tv_sec < 0 ||
        (uint64_t)after.tv_sec > (UINT64_MAX - (uint64_t)after.tv_nsec) / 1000000000) goto done;
    out->finished_ns = (uint64_t)after.tv_sec * 1000000000 + (uint64_t)after.tv_nsec;
    if (out->finished_ns < out->started_ns ||
        observed.status != CLI_RAM_RESIDENCY_COMPLETE ||
        observed.backend != CLI_RAM_RESIDENCY_OWNED_MINCORE ||
        observed.page_size != input->page_size || observed.expected_pages != input->page_count ||
        observed.resident_pages != input->page_count || out->cleanup_complete != 1 ||
        observed.bridge[RRB_W_DEVICE] != out->device || observed.bridge[RRB_W_INODE] != out->inode ||
        observed.bridge[RRB_W_BYTES] != out->bytes ||
        observed.bridge[RRB_W_ALLOCATED_BYTES] != out->allocated_bytes) goto done;
    status = roi_check_health_locked(input, expected_epoch);
    if (status == ROI_OK && input->domain_fd >= 0) {
        status = roi_domain_health(input->domain_fd, &input->domain);
        if (status != ROI_OK) input->poisoned = 1;
        else out->domain_checked = 1;
    }
done:
    if (pthread_mutex_unlock(&input->mutex) != 0) status = ROI_IO;
    out->status = status;
    out->successful = status == ROI_OK;
    return status;
}

enum roi_status roi_get_stats(struct roi_input *input, struct roi_stats *out)
{
    if (!input || !out)
        return ROI_INVALID;
    if (pthread_mutex_lock(&input->mutex) != 0)
        return ROI_RESOURCE;
    out->bytes = input->bytes;
    out->retired_bytes = input->retired_bytes;
    out->released_backing_bytes = input->released_backing_bytes;
    out->epoch = input->epoch;
    out->metadata_bytes = input->metadata_bytes;
    out->pin_count = input->pin_count;
    out->page_size = input->page_size;
    out->poisoned = input->poisoned;
    out->kernel_seals_required = input->kernel_seals_required;
    out->domain_required = input->domain_fd >= 0;
    (void)pthread_mutex_unlock(&input->mutex);
    return ROI_OK;
}

/* UNACTIVATED exclusive-owner primitive, not a final-reader certificate. */
#if defined(__x86_64__) && !defined(__ILP32__)
#define ROI_TRANSFORM_WINDOW ((size_t)131072)
/* Linux x86_64 UAPI O_LARGEFILE; glibc LP64 may spell O_LARGEFILE as zero. */
#define ROI_TRANSFORM_LARGEFILE 0100000
struct roi_transform {
    struct roi_transform **parent_slot;
    struct roi_input **input_slot, **new_input_slot;
    struct roi_pin **pin_slot;
    struct roi_input *expected_input;
    struct roi_pin *expected_pin;
    int fd;
    struct roi_input *old_owner, *pending_input;
    struct roi_pin *old_pin;
    struct stat original_stat;
    size_t page_size;
    unsigned char *buffer;
    EVP_MD_CTX *contexts[3];
    struct roi_transform_stats facts;
};
static int roi_transform_slot(struct roi_transform **slot)
{
    return slot && *slot && (*slot)->parent_slot == slot;
}
static enum roi_status roi_transform_flags(int fd)
{
    int flags, descriptor;
    if (cli_ram_residency_is_terminal()) return ROI_RESOURCE;
    flags = fcntl(fd, F_GETFL);
    if (flags < 0) return ROI_IO;
    if ((flags & O_ACCMODE) != O_RDWR ||
        (flags & ~(O_ACCMODE | ROI_TRANSFORM_LARGEFILE)) != 0) return ROI_INVALID;
    descriptor = fcntl(fd, F_GETFD);
    if (descriptor < 0) return ROI_IO;
    return descriptor == FD_CLOEXEC ? ROI_OK : ROI_INVALID;
}
static int roi_transform_equal(const struct roi_verified_range_digest *a,
                                const struct roi_verified_range_digest *b)
{
    return a->format == b->format && a->root_bytes == b->root_bytes &&
           a->offset == b->offset && a->bytes == b->bytes &&
           a->root_device == b->root_device && a->root_inode == b->root_inode &&
           a->root_epoch == b->root_epoch && a->crc32 == b->crc32 &&
           memcmp(a->root_admission_sha256, b->root_admission_sha256, 32) == 0 &&
           memcmp(a->md5, b->md5, 16) == 0 && memcmp(a->sha1, b->sha1, 20) == 0 &&
           memcmp(a->sha256, b->sha256, 32) == 0;
}
static enum roi_status roi_transform_fail(struct roi_transform *t,
                                          enum roi_status result, int fatal)
{
    t->facts.phase = fatal ? ROI_TRANSFORM_FATAL : ROI_TRANSFORM_FAILED;
    return result;
}
static void roi_transform_dispose(struct roi_transform *t)
{
    size_t i;
    for (i = 0; i < 3; ++i) EVP_MD_CTX_free(t->contexts[i]);
    free(t->buffer); free(t);
}
enum roi_status roi_transform_prepare(struct roi_transform **slot,
    struct roi_input **input_slot, struct roi_pin **pin_slot,
    struct roi_input **new_input_slot, size_t cap)
{
    struct roi_transform *t;
    const EVP_MD *algorithms[3];
    size_t charge, i;
    if (cli_ram_residency_is_terminal()) return ROI_RESOURCE;
    if (!slot || *slot || !input_slot || !*input_slot || !pin_slot || !*pin_slot ||
        !new_input_slot || *new_input_slot ||
        (void *)slot == (void *)input_slot || (void *)slot == (void *)pin_slot ||
        (void *)slot == (void *)new_input_slot || (void *)input_slot == (void *)pin_slot ||
        (void *)new_input_slot == (void *)pin_slot || new_input_slot == input_slot)
        return ROI_INVALID;
    if (!roi_add_size(sizeof(*t), ROI_TRANSFORM_WINDOW, &charge) ||
        !roi_add_size(charge, ROI_CRYPTO_CHARGE + ROI_SEAL_CRYPTO_CHARGE, &charge) ||
        charge > cap || cap > (size_t)1048576) return ROI_RESOURCE;
    t = calloc(1, sizeof(*t));
    if (!t) return ROI_RESOURCE;
    t->fd = -1; t->parent_slot = slot;
    t->input_slot = input_slot; t->pin_slot = pin_slot; t->new_input_slot = new_input_slot;
    t->expected_input = *input_slot; t->expected_pin = *pin_slot;
    t->facts.phase = ROI_TRANSFORM_PREPARED;
    t->facts.metadata_bytes = charge;
    t->buffer = malloc(ROI_TRANSFORM_WINDOW);
    algorithms[0] = EVP_md5(); algorithms[1] = EVP_sha1(); algorithms[2] = EVP_sha256();
    for (i = 0; i < 3; ++i) {
        t->contexts[i] = EVP_MD_CTX_new();
        if (!t->contexts[i] || !algorithms[i] ||
            EVP_DigestInit_ex(t->contexts[i], algorithms[i], NULL) != 1) {
            roi_transform_dispose(t); return ROI_RESOURCE;
        }
    }
    if (!t->buffer) { roi_transform_dispose(t); return ROI_RESOURCE; }
    *slot = t; /* Parent custody exists BEFORE any original capability moves. */
    return ROI_OK;
}
enum roi_status roi_transform_begin(struct roi_transform **slot,
    const struct roi_verified_range_digest *expected)
{
    struct roi_transform *t;
    struct roi_input *input;
    struct roi_pin *pin;
    struct roi_input **input_slot;
    struct roi_pin **pin_slot;
    struct roi_verified_range_digest fresh;
    enum roi_status result;
    size_t page;
    int locked;
    if (cli_ram_residency_is_terminal()) return ROI_RESOURCE;
    if (!roi_transform_slot(slot) || !expected) return ROI_INVALID;
    t = *slot;
    if (t->facts.phase != ROI_TRANSFORM_PREPARED) return ROI_INVALID;
    input_slot = t->input_slot; pin_slot = t->pin_slot;
    if (!input_slot || !pin_slot || !*input_slot || !*pin_slot ||
        !t->new_input_slot || *t->new_input_slot ||
        *input_slot != t->expected_input || *pin_slot != t->expected_pin)
        return ROI_INVALID;
    if (expected->format != ROI_VERIFIED_RANGE_FORMAT || expected->root_epoch != 0 ||
        !expected->bytes || expected->offset > expected->root_bytes ||
        expected->bytes > expected->root_bytes - expected->offset)
        return ROI_INVALID;
    input = *input_slot; pin = *pin_slot;
    /* Copied range digest is expected DATA, never authority. Recompute using
     * the genuine whole-backing cache and root-page witness implementation first. */
    result = roi_seal_verified_range(input, 0, expected->offset, expected->bytes, &fresh);
    if (result == ROI_IO) return roi_transform_fail(t, result, 1); /* quarantine original slots */
    if (result != ROI_OK) return result;
    if (!roi_transform_equal(expected, &fresh)) return ROI_INTEGRITY;
    locked = pthread_mutex_trylock(&input->mutex);
    if (locked != 0) return locked == EBUSY ? ROI_BUSY : ROI_RESOURCE;
    result = ROI_INVALID;
    if (input->kernel_seals_required) goto unlock;
    if (input->fd < 0 || pin->owner != input || input->pin_count != 1) {
        result = ROI_BUSY; goto unlock;
    }
    if (input->poisoned) {
        result = ROI_INTEGRITY; goto unlock;
    }
    if (input->epoch != 0 || input->retirement_started || input->retired_bytes ||
        input->released_backing_bytes) { result = ROI_RETIRED; goto unlock; }
    if (input->metadata_bytes < sizeof(*pin) ||
        (input->original_hashes_sealed && memcmp(input->original_sha256, input->initial_sha256, 32) != 0)) {
        result = roi_poison(input, ROI_INTEGRITY); goto unlock;
    }
    if (!input->original_hashes_sealed || !input->page_size ||
        input->page_size > ROI_TRANSFORM_WINDOW || ROI_TRANSFORM_WINDOW % input->page_size)
        goto unlock;
    result = roi_transform_flags(input->fd);
    if (result != ROI_OK) goto unlock;
    result = roi_check_health_locked(input, 0);
    if (result != ROI_OK) goto unlock;
    t->facts.original_verified_pages = 0;
    for (page = 0; page < input->page_count; ++page) {
        if (input->page_states[page] != ROI_LIVE && input->page_states[page] != ROI_COPIED) {
            result = ROI_RETIRED; goto unlock;
        }
        result = roi_verify_page(input, page);
        if (result != ROI_OK) goto unlock;
        ++t->facts.original_verified_pages;
    }
    result = roi_check_health_locked(input, 0);
    if (result != ROI_OK) goto unlock;
    /* All failure-prone validation is finished. Move exact known sole pin,
     * original input and descriptor into ALREADY-PUBLISHED parent token. */
    t->original_stat = input->snapshot; t->page_size = input->page_size;
    t->facts.original_bytes = input->bytes; t->facts.member_bytes = fresh.bytes;
    t->facts.source_offset = fresh.offset; t->facts.member = fresh;
    t->facts.root_device = fresh.root_device; t->facts.root_inode = fresh.root_inode;
    memcpy(t->facts.original_md5, input->original_md5, 16);
    memcpy(t->facts.original_sha1, input->original_sha1, 20);
    memcpy(t->facts.original_sha256, input->original_sha256, 32);
    t->old_owner = input; t->old_pin = pin; t->fd = input->fd;
    input->fd = -1; input->pin_count = 0; input->metadata_bytes -= sizeof(*pin);
    pin->owner = NULL; *input_slot = NULL; *pin_slot = NULL;
    t->facts.input_consumed = t->facts.pin_consumed = 1;
    t->facts.descriptor_state = ROI_TRANSFORM_FD_TOKEN;
    t->facts.phase = ROI_TRANSFORM_DETACHED; result = ROI_OK;
unlock:
    if (pthread_mutex_unlock(&input->mutex) != 0)
        return roi_transform_fail(t, ROI_IO, 1); /* NO input/pin access after uncertain unlock */
    if (result != ROI_OK) {
        if (result == ROI_IO) return roi_transform_fail(t, result, 1);
        return result;
    }
    if (pthread_mutex_destroy(&input->mutex) != 0)
        return roi_transform_fail(t, ROI_IO, 1); /* old metadata remains in token */
    EVP_MD_CTX_free(input->page_hash); free(input->scratch); free(input->page_states); free(input->pages);
    free(pin); free(input); t->old_pin = NULL; t->old_owner = NULL;
    t->expected_pin = NULL; t->expected_input = NULL;
    t->pin_slot = NULL; t->input_slot = NULL;
    return ROI_OK;
}
/* Current owned member identity after intentional writes: same inode, no
 * extra pages/holes. Actual full SHA verification follows residency proof. */
static enum roi_status roi_transform_member_stat(struct roi_transform *t, struct stat *out)
{
    struct stat s;
    struct statfs fs;
    uint64_t count, sectors;
    enum roi_status status;
    if (fstat(t->fd, &s) != 0 || fstatfs(t->fd, &fs) != 0) return ROI_IO;
    status = roi_transform_flags(t->fd);
    if (status != ROI_OK) return status;
    if (fs.f_type != TMPFS_MAGIC ||
        s.st_dev != t->original_stat.st_dev || s.st_ino != t->original_stat.st_ino ||
        s.st_mode != t->original_stat.st_mode || s.st_uid != t->original_stat.st_uid ||
        s.st_gid != t->original_stat.st_gid || s.st_nlink != 0 ||
        s.st_rdev != t->original_stat.st_rdev || s.st_blksize != t->original_stat.st_blksize ||
        s.st_size <= 0 || (uint64_t)s.st_size != t->facts.member_bytes || s.st_blocks < 0)
        return ROI_INTEGRITY;
    count = t->facts.member_bytes / t->page_size + (t->facts.member_bytes % t->page_size != 0);
    sectors = (uint64_t)(t->page_size / 512);
    if (!sectors || count > UINT64_MAX / sectors || (uint64_t)s.st_blocks != count * sectors)
        return ROI_INTEGRITY;
    *out = s; return ROI_OK;
}
static enum roi_status roi_transform_resident(struct roi_transform *t)
{
    struct cli_ram_residency_result observed;
    t->facts.resident_pages = 0;
    /* All compacted-member writes/truncation must finish before this query.
     * Failure leaves the token/FD owner intact; bridge custody is separate. */
    if (cli_ram_residency_observe(t->fd, t->facts.member_bytes, &observed) != CLI_RAM_RESIDENCY_COMPLETE ||
        observed.page_size != t->page_size)
        return roi_transform_fail(t, ROI_RESOURCE, 0);
    t->facts.resident_pages = observed.resident_pages;
    return ROI_OK;
}

static enum roi_status roi_transform_read(struct roi_transform *t, uint64_t at, size_t bytes)
{
    size_t done = 0;
    ssize_t got;
    if (cli_ram_residency_is_terminal()) return roi_transform_fail(t, ROI_RESOURCE, 0);
    while (done < bytes) {
        got = pread(t->fd, t->buffer + done, bytes - done, (off_t)(at + done));
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0 || (size_t)got > bytes - done) return roi_transform_fail(t, ROI_IO, 0);
        done += (size_t)got;
    }
    return ROI_OK;
}
enum roi_status roi_transform_compact(struct roi_transform **slot)
{
    struct roi_transform *t;
    struct stat before, after;
    uint64_t at;
    size_t bytes, done, i;
    ssize_t written;
    int truncated;
    uLong crc;
    const EVP_MD *algorithms[3];
    unsigned char hashes[3][32];
    const unsigned char *expected[3];
    const unsigned int sizes[3] = {16, 20, 32};
    unsigned int length;
    enum roi_status result;
    if (!roi_transform_slot(slot)) return ROI_INVALID;
    t = *slot;
    if (t->facts.phase != ROI_TRANSFORM_DETACHED) return ROI_INVALID;
    if (fstat(t->fd, &before) != 0) return roi_transform_fail(t, ROI_IO, 0);
    result = roi_transform_flags(t->fd);
    if (result != ROI_OK) return roi_transform_fail(t, result, 0);
    if (!roi_same_snapshot(&before, &t->original_stat))
        return roi_transform_fail(t, ROI_INTEGRITY, 0);
    if (!roi_swap_absent()) return roi_transform_fail(t, ROI_RESOURCE, 0);
    for (at = 0; at < t->facts.member_bytes; at += bytes) {
        bytes = t->facts.member_bytes - at < ROI_TRANSFORM_WINDOW ?
            (size_t)(t->facts.member_bytes - at) : ROI_TRANSFORM_WINDOW;
        result = roi_transform_read(t, t->facts.source_offset + at, bytes);
        if (result != ROI_OK) return result;
        /* Entire source window in scratch BEFORE any overlapping write.
         * Finish ALL short writes before reading the next source window. */
        for (done = 0; done < bytes;) {
            written = pwrite(t->fd, t->buffer + done, bytes - done, (off_t)(at + done));
            if (written < 0 && errno == EINTR) continue;
            if (written <= 0 || (size_t)written > bytes - done)
                return roi_transform_fail(t, ROI_IO, 0);
            done += (size_t)written; t->facts.copied_bytes += (size_t)written;
        }
    }
    do { truncated = ftruncate(t->fd, (off_t)t->facts.member_bytes); } while (truncated != 0 && errno == EINTR);
    if (truncated != 0) return roi_transform_fail(t, ROI_IO, 0);
    result = roi_transform_member_stat(t, &before);
    if (result != ROI_OK) return roi_transform_fail(t, result, 0);
    if (!roi_swap_absent()) return roi_transform_fail(t, ROI_RESOURCE, 0);
    result = roi_transform_resident(t); if (result != ROI_OK) return result;
    algorithms[0] = EVP_md5(); algorithms[1] = EVP_sha1(); algorithms[2] = EVP_sha256();
    expected[0] = t->facts.member.md5; expected[1] = t->facts.member.sha1; expected[2] = t->facts.member.sha256;
    for (i = 0; i < 3; ++i)
        if (!algorithms[i] || EVP_DigestInit_ex(t->contexts[i], algorithms[i], NULL) != 1)
            return roi_transform_fail(t, ROI_RESOURCE, 0);
    crc = crc32(0L, Z_NULL, 0);
    for (at = 0; at < t->facts.member_bytes; at += bytes) {
        bytes = t->facts.member_bytes - at < ROI_TRANSFORM_WINDOW ?
            (size_t)(t->facts.member_bytes - at) : ROI_TRANSFORM_WINDOW;
        result = roi_transform_read(t, at, bytes); if (result != ROI_OK) return result;
        for (i = 0; i < 3; ++i)
            if (EVP_DigestUpdate(t->contexts[i], t->buffer, bytes) != 1)
                return roi_transform_fail(t, ROI_RESOURCE, 0);
        crc = crc32(crc, t->buffer, (uInt)bytes);
    }
    for (i = 0; i < 3; ++i)
        if (EVP_DigestFinal_ex(t->contexts[i], hashes[i], &length) != 1 || length != sizes[i] ||
            memcmp(hashes[i], expected[i], sizes[i]) != 0)
            return roi_transform_fail(t, ROI_INTEGRITY, 0);
    if ((uint32_t)crc != t->facts.member.crc32) return roi_transform_fail(t, ROI_INTEGRITY, 0);
    result = roi_transform_member_stat(t, &after);
    if (result != ROI_OK) return roi_transform_fail(t, result, 0);
    if (!roi_same_snapshot(&before, &after)) return roi_transform_fail(t, ROI_INTEGRITY, 0);
    if (!roi_swap_absent()) return roi_transform_fail(t, ROI_RESOURCE, 0);
    t->facts.post_hash_verified = 1; t->facts.phase = ROI_TRANSFORM_COMPACTED;
    return ROI_OK;
}
/* This path has private token provenance: no hole-creating call exists between
 * complete original allocation and bounded overwrite+shrink. It opens NO
 * verification descriptor. Residency precedes a FRESH full SHA/page-witness
 * admission; no old page witness is reused after compaction. */
enum roi_status roi_transform_admit(struct roi_transform **slot, size_t cap)
{
    struct roi_transform *t;
    struct roi_input *input;
    struct stat before, after;
    size_t count, page_bytes, charge, i;
    unsigned char digest[32];
    unsigned int length;
    enum roi_status result;
    struct roi_input **out;
    if (!roi_transform_slot(slot)) return ROI_INVALID;
    t = *slot; out = t->new_input_slot;
    if (!out || *out) return ROI_INVALID;
    if (t->facts.phase != ROI_TRANSFORM_COMPACTED || !t->facts.post_hash_verified)
        return ROI_INVALID;
    result = roi_transform_member_stat(t, &before);
    if (result != ROI_OK) return roi_transform_fail(t, result, 0);
    if (!roi_swap_absent()) return roi_transform_fail(t, ROI_RESOURCE, 0);
    count = (size_t)(t->facts.member_bytes / t->page_size + (t->facts.member_bytes % t->page_size != 0));
    if (count > SIZE_MAX / sizeof(struct roi_page)) return roi_transform_fail(t, ROI_RESOURCE, 0);
    page_bytes = count * sizeof(struct roi_page);
    if (!roi_add_size(sizeof(*input), page_bytes, &charge) ||
        !roi_add_size(charge, count, &charge) ||
        !roi_add_size(charge, t->page_size, &charge) ||
        !roi_add_size(charge, ROI_CRYPTO_CHARGE, &charge) || charge > cap)
        return roi_transform_fail(t, ROI_RESOURCE, 0);
    input = calloc(1, sizeof(*input));
    if (!input) return roi_transform_fail(t, ROI_RESOURCE, 0);
    if (pthread_mutex_init(&input->mutex, NULL) != 0) {
        free(input); return roi_transform_fail(t, ROI_RESOURCE, 0);
    }
    t->pending_input = input; /* Parent reachability BEFORE further allocations. */
    input->fd = t->fd; /* Borrowed, token retains sole descriptor custody until commit. */
    input->snapshot = before; input->bytes = t->facts.member_bytes;
    input->page_size = t->page_size; input->page_count = count;
    input->metadata_cap = cap; input->metadata_bytes = charge;
    input->pages = calloc(count, sizeof(*input->pages));
    input->page_states = calloc(count, sizeof(*input->page_states));
    input->scratch = malloc(input->page_size); input->page_hash = EVP_MD_CTX_new();
    if (!input->pages || !input->page_states || !input->scratch || !input->page_hash ||
        EVP_DigestInit_ex(t->contexts[2], EVP_sha256(), NULL) != 1)
        return roi_transform_fail(t, ROI_RESOURCE, 0);
    result = roi_transform_resident(t); if (result != ROI_OK) return result;
    for (i = 0; i < count; ++i) {
        result = roi_load_page(input, i, input->pages[i].hash);
        if (result != ROI_OK) return roi_transform_fail(t, result, 0);
        if (EVP_DigestUpdate(t->contexts[2], input->scratch, roi_page_length(input, i)) != 1)
            return roi_transform_fail(t, ROI_RESOURCE, 0);
    }
    if (EVP_DigestFinal_ex(t->contexts[2], digest, &length) != 1 || length != 32 ||
        memcmp(digest, t->facts.member.sha256, 32) != 0)
        return roi_transform_fail(t, ROI_INTEGRITY, 0);
    result = roi_transform_member_stat(t, &after);
    if (result != ROI_OK) return roi_transform_fail(t, result, 0);
    if (!roi_same_snapshot(&before, &after)) return roi_transform_fail(t, ROI_INTEGRITY, 0);
    if (!roi_swap_absent()) return roi_transform_fail(t, ROI_RESOURCE, 0);
    memcpy(input->initial_sha256, digest, 32);
    /* Atomic serialized transfer into exact caller slot; NO fallible action after. */
    t->fd = -1; *out = input; t->pending_input = NULL;
    t->facts.descriptor_state = ROI_TRANSFORM_FD_NEW_OWNER;
    t->facts.phase = ROI_TRANSFORM_ADMITTED;
    return ROI_OK;
}
enum roi_status roi_transform_inspect(struct roi_transform **slot, struct roi_transform_stats *out)
{
    if (!roi_transform_slot(slot) || !out) return ROI_INVALID;
    *out = (*slot)->facts; return ROI_OK; /* Even FATAL: token metadata only, never old mutex. */
}
enum roi_status roi_transform_close(struct roi_transform **slot)
{
    struct roi_transform *t;
    struct roi_input *pending;
    int fd;
    /* Keep stable owner custody and its charge on global proof quarantine. */
    if (cli_ram_residency_is_terminal()) return ROI_RESOURCE;
    if (!slot) return ROI_INVALID;
    if (!*slot) return ROI_OK;
    if (!roi_transform_slot(slot)) return ROI_INVALID;
    t = *slot;
    if (t->facts.phase == ROI_TRANSFORM_FATAL || t->old_owner || t->old_pin)
        return ROI_IO;
    pending = t->pending_input;
    if (pending) {
        if (pthread_mutex_destroy(&pending->mutex) != 0)
            return roi_transform_fail(t, ROI_IO, 1);
        pending->fd = -1; EVP_MD_CTX_free(pending->page_hash);
        free(pending->scratch); free(pending->page_states); free(pending->pages); free(pending); t->pending_input = NULL;
    }
    if (t->fd >= 0) {
        fd = t->fd; t->fd = -1; t->facts.close_attempted = 1;
        if (close(fd) != 0) {
            t->facts.close_uncertain = 1;
            t->facts.descriptor_state = ROI_TRANSFORM_FD_CLOSE_UNCERTAIN;
            return roi_transform_fail(t, ROI_IO, 1); /* NEVER retry fd numeric value. */
        }
        t->facts.close_completed = 1; t->facts.descriptor_state = ROI_TRANSFORM_FD_NONE;
    }
    *slot = NULL; t->parent_slot = NULL; roi_transform_dispose(t);
    return ROI_OK;
}
#else
#define ROI_TRANSFORM_STUBS 1
#endif

enum roi_status roi_close(struct roi_input **input)
{
    struct roi_input *owner;
    int fd, result;
    if (cli_ram_residency_is_terminal()) return ROI_RESOURCE;
    if (!input || !*input)
        return ROI_INVALID;
    owner = *input;
    if (pthread_mutex_lock(&owner->mutex) != 0)
        return ROI_RESOURCE;
    if (owner->pin_count) {
        if (pthread_mutex_unlock(&owner->mutex) != 0)
            return ROI_IO; /* Not a recoverable BUSY after uncertain unlock. */
        return ROI_BUSY;
    }
    if (owner->readonly_mapping != NULL) {
        if (munmap(owner->readonly_mapping, owner->readonly_mapping_bytes) != 0) {
            (void)pthread_mutex_unlock(&owner->mutex);
            return ROI_IO; /* Retain mapping, descriptor and owner for checked cleanup. */
        }
        owner->readonly_mapping = NULL;
        owner->readonly_mapping_bytes = 0;
    }
    fd = owner->fd;
    owner->fd = -1; /* Move numeric capability OUT before its sole close. */
    result = close(fd); /* Exactly once, including EINTR. NEVER retry numeric fd. */
    if (result == 0 && owner->domain_fd >= 0) {
        fd = owner->domain_fd;
        owner->domain_fd = -1;
        result = close(fd); /* Metadata capability released only after input close. */
    }
    if (pthread_mutex_unlock(&owner->mutex) != 0)
        return ROI_IO; /* NO read/write/free/destroy of owner after this point. */
    if (result != 0)
        return ROI_IO; /* FD uncertainty: retain stable parent slot, no retry. */
    /* The slot stays published through fallible destroy, and clears only
     * after known successful unlock, destroy and metadata disposal. */
    return roi_dispose(input);
}

#else
/* Unsupported-platform stubs deliberately leave every caller argument alone. */
enum roi_status roi_check_domain_fd(int fd, uint64_t bytes, const unsigned char source_hash[32],
    const unsigned char record_hash[32], const unsigned char nonce[32])
{ (void)fd; (void)bytes; (void)source_hash; (void)record_hash; (void)nonce; return ROI_RESOURCE; }
enum roi_status roi_check_domain_health(struct roi_input *input)
{ (void)input; return ROI_RESOURCE; }
enum roi_status roi_take_fd_domain(int *fd, int *domain_fd, uint64_t bytes,
    const unsigned char source_hash[32], const unsigned char record_hash[32],
    const unsigned char nonce[32], size_t cap, struct roi_input **out)
{ (void)fd; (void)domain_fd; (void)bytes; (void)source_hash; (void)record_hash;
  (void)nonce; (void)cap; (void)out; return ROI_RESOURCE; }
enum roi_status roi_fd_check_kernel_seals(int fd)
{ (void)fd; return ROI_RESOURCE; }
enum roi_status roi_take_fd_sealed(int *fd, uint64_t bytes, const unsigned char hash[32],
                                   size_t cap, struct roi_input **out)
{ (void)fd; (void)bytes; (void)hash; (void)cap; (void)out; return ROI_RESOURCE; }
enum roi_status roi_take_fd(int *fd, uint64_t bytes, const unsigned char hash[32],
                           size_t cap, struct roi_input **out)
{ (void)fd; (void)bytes; (void)hash; (void)cap; (void)out; return ROI_RESOURCE; }
enum roi_status roi_observe_admission(struct roi_input *input, uint64_t epoch,
                                      struct roi_admission_observation *out)
{ (void)input; (void)epoch; (void)out; return ROI_RESOURCE; }
enum roi_status roi_check_health(struct roi_input *input, uint64_t epoch)
{ (void)input; (void)epoch; return ROI_RESOURCE; }
enum roi_status roi_seal_original_hashes(struct roi_input *input)
{ (void)input; return ROI_RESOURCE; }
enum roi_status roi_seal_verified_range(struct roi_input *input, uint64_t epoch,
                                        uint64_t offset, uint64_t bytes,
                                        struct roi_verified_range_digest *out)
{ (void)input; (void)epoch; (void)offset; (void)bytes; (void)out; return ROI_RESOURCE; }
enum roi_status roi_get_original_hash(struct roi_input *input, uint64_t epoch,
                                       enum roi_hash_kind kind, void *dst, size_t len)
{ (void)input; (void)epoch; (void)kind; (void)dst; (void)len; return ROI_RESOURCE; }
enum roi_status roi_read_copy(struct roi_input *input, uint64_t off, void *dst, size_t len)
{ (void)input; (void)off; (void)dst; (void)len; return ROI_RESOURCE; }
enum roi_status roi_check_live_range(struct roi_input *input, uint64_t off, size_t len)
{ (void)input; (void)off; (void)len; return ROI_RESOURCE; }
enum roi_status roi_pin_acquire(struct roi_input *input, struct roi_pin **out)
{ (void)input; (void)out; return ROI_RESOURCE; }
enum roi_status roi_pin_release(struct roi_pin **pin)
{ (void)pin; return ROI_RESOURCE; }
enum roi_status roi_retire_after_final_use(struct roi_input *input, uint64_t off,
                                          size_t len, uint64_t epoch)
{ (void)input; (void)off; (void)len; (void)epoch; return ROI_RESOURCE; }
enum roi_status roi_verify_remaining(struct roi_input *input)
{ (void)input; return ROI_RESOURCE; }
enum roi_status roi_get_readonly_mapping(struct roi_input *input, uint64_t epoch,
                                         const void **mapping)
{ (void)input; (void)epoch; (void)mapping; return ROI_RESOURCE; }
enum roi_status roi_observe_residency(struct roi_input *input,
    uint64_t epoch, struct roi_residency_receipt *out)
{ (void)input; (void)epoch; if (out) { memset(out, 0, sizeof(*out)); out->status = ROI_RESOURCE; } return ROI_RESOURCE; }

enum roi_status roi_get_stats(struct roi_input *input, struct roi_stats *out)
{ (void)input; (void)out; return ROI_RESOURCE; }
enum roi_status roi_close(struct roi_input **input)
{ (void)input; return ROI_RESOURCE; }
#endif

#if !defined(__linux__) || defined(ROI_TRANSFORM_STUBS)
enum roi_status roi_transform_prepare(struct roi_transform **slot, struct roi_input **input,
    struct roi_pin **pin, struct roi_input **out, size_t cap)
{ (void)slot; (void)input; (void)pin; (void)out; (void)cap; return ROI_RESOURCE; }
enum roi_status roi_transform_begin(struct roi_transform **slot,
    const struct roi_verified_range_digest *expected)
{ (void)slot; (void)expected; return ROI_RESOURCE; }
enum roi_status roi_transform_compact(struct roi_transform **slot)
{ (void)slot; return ROI_RESOURCE; }
enum roi_status roi_transform_admit(struct roi_transform **slot, size_t cap)
{ (void)slot; (void)cap; return ROI_RESOURCE; }
enum roi_status roi_transform_inspect(struct roi_transform **slot, struct roi_transform_stats *out)
{ (void)slot; (void)out; return ROI_RESOURCE; }
enum roi_status roi_transform_close(struct roi_transform **slot)
{ (void)slot; return ROI_RESOURCE; }
#endif
