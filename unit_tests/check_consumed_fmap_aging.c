/*
 * Linux-only runtime control for the sealed-memfd direct-alias fmap aging
 * path. The executable must run as a nonroot, single-threaded direct child of
 * PID 1, under an external bounded runner. It does not load ClamAV signatures
 * or scan a file, and it is not full-size qualification evidence.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#if HAVE_CONFIG_H
#include "clamav-config.h"
#endif

#include "fmap.h"
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <openssl/evp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define TEST_PAGE_COUNT 9217U
#define TEST_METADATA_CAP (16U * 1024U * 1024U)
#define TEST_AGING_HIGH_BYTES (8U * 1024U * 1024U)
#define TEST_AGING_MAX_PAGED_BYTES (16U * 1024U * 1024U)
#define TEST_AGING_SCAN_BUDGET 8192U
#define TEST_AGING_FREE_BUDGET 4096U
#define TEST_AGING_WINDOW_BYTES (10U * 1024U * 1024U)

extern int __real_madvise(void *, size_t, int);
extern void *__real_mmap(void *, size_t, int, int, int, off_t);

static uintptr_t watched_start;
static uintptr_t watched_end;
static int watch_mapping;
static uint64_t direct_alias_dontneed_calls;
static uint64_t direct_alias_dontneed_bytes;
static uint64_t direct_alias_dontneed_failures;
static uint64_t fixed_mapping_replacements;

static void fail(const char *message)
{
    fprintf(stderr, "consumed-fmap-aging: %s (errno=%d)\n", message, errno);
    exit(2);
}

#define REQUIRE(condition, message) \
    do {                              \
        if (!(condition))             \
            fail(message);            \
    } while (0)

int __wrap_madvise(void *address, size_t length, int advice)
{
    uintptr_t start = (uintptr_t)address;
    int result;

    if (watch_mapping && advice == MADV_DONTNEED && start >= watched_start &&
        start < watched_end && length <= watched_end - start) {
        ++direct_alias_dontneed_calls;
        direct_alias_dontneed_bytes += length;
    }
    result = __real_madvise(address, length, advice);
    if (watch_mapping && advice == MADV_DONTNEED && start >= watched_start &&
        start < watched_end && length <= watched_end - start && result != 0)
        ++direct_alias_dontneed_failures;
    return result;
}

void *__wrap_mmap(void *address, size_t length, int protection, int flags,
                  int descriptor, off_t offset)
{
    uintptr_t start = (uintptr_t)address;
    uintptr_t end = start <= UINTPTR_MAX - length ? start + length : UINTPTR_MAX;

    if (watch_mapping && (flags & MAP_FIXED) && start < watched_end &&
        end > watched_start)
        ++fixed_mapping_replacements;
    return __real_mmap(address, length, protection, flags, descriptor, offset);
}

static unsigned char page_value(size_t page)
{
    return (unsigned char)((page * 37U + 11U) % 251U);
}

static void pwrite_all(int descriptor, const void *buffer, size_t length,
                       off_t offset)
{
    const unsigned char *cursor = buffer;

    while (length != 0) {
        ssize_t wrote = pwrite(descriptor, cursor, length, offset);
        if (wrote < 0 && errno == EINTR)
            continue;
        REQUIRE(wrote > 0, "fixture pwrite failed");
        cursor += (size_t)wrote;
        length -= (size_t)wrote;
        offset += wrote;
    }
}

static int make_fixture(size_t page_size, size_t bytes,
                        unsigned char digest[32])
{
    EVP_MD_CTX *hash = NULL;
    unsigned char *page = NULL;
    unsigned int digest_length = 0;
    size_t index;
    int descriptor;

    descriptor = memfd_create("clamav-direct-alias-aging",
                              MFD_CLOEXEC | MFD_ALLOW_SEALING);
    REQUIRE(descriptor >= 0, "memfd_create failed");
    REQUIRE(fchmod(descriptor, 0600) == 0, "memfd chmod failed");
    REQUIRE(ftruncate(descriptor, (off_t)bytes) == 0,
            "memfd truncate failed");
    page = malloc(page_size);
    hash = EVP_MD_CTX_new();
    REQUIRE(page != NULL && hash != NULL, "fixture scratch allocation failed");
    REQUIRE(EVP_DigestInit_ex(hash, EVP_sha256(), NULL) == 1,
            "SHA-256 initialization failed");

    for (index = 0; index < TEST_PAGE_COUNT; ++index) {
        memset(page, page_value(index), page_size);
        pwrite_all(descriptor, page, page_size, (off_t)(index * page_size));
        REQUIRE(EVP_DigestUpdate(hash, page, page_size) == 1,
                "SHA-256 fixture update failed");
    }
    REQUIRE(EVP_DigestFinal_ex(hash, digest, &digest_length) == 1 &&
                digest_length == 32,
            "SHA-256 fixture finalization failed");
    EVP_MD_CTX_free(hash);
    free(page);
    REQUIRE(fcntl(descriptor, F_ADD_SEALS,
                  F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL) == 0,
            "memfd sealing failed");
    return descriptor;
}

static const unsigned char *check_window(fmap_t *map,
                                         const unsigned char *alias,
                                         size_t page_size, size_t offset,
                                         size_t length)
{
    const unsigned char *view;
    size_t page, end_page;

    view = fmap_need_off_once(map, offset, length);
    REQUIRE(view == alias + offset, "fmap returned a different backing address");
    page = offset / page_size;
    end_page = (offset + length) / page_size;
    for (; page < end_page; ++page)
        REQUIRE(alias[page * page_size] == page_value(page),
                "direct-alias data changed after aging/refault");
    REQUIRE(map->aging_scanned_last <= TEST_AGING_SCAN_BUDGET,
            "aging scan exceeded its configured page budget");
    REQUIRE(map->aging_released_last <= TEST_AGING_FREE_BUDGET,
            "aging release exceeded its configured page budget");
    return view;
}

int main(void)
{
    struct fmap_consumed_worker *worker = NULL;
    struct roi_input *input = NULL;
    struct roi_input *raw_cleanup = NULL;
    fmap_t *pending = NULL;
    fmap_t *map = NULL;
    cl_scan_report_t *report = NULL;
    const void *readonly_alias = NULL;
    unsigned char digest[32];
    long system_page;
    size_t page_size, bytes, window_bytes, offset, max_paged = 0;
    int descriptor, profile_cookie = 1, context_cookie = 2;
    enum roi_status roi_status;
    cl_error_t fmap_status;

    REQUIRE(geteuid() != 0 && getpid() > 1 && getppid() == 1,
            "runner must launch this nonroot process directly from PID 1");
    system_page = sysconf(_SC_PAGESIZE);
    REQUIRE(system_page > 0 && (uint64_t)system_page <= SIZE_MAX,
            "system page size unavailable");
    page_size = (size_t)system_page;
    REQUIRE(TEST_PAGE_COUNT <= SIZE_MAX / page_size,
            "fixture geometry overflow");
    bytes = TEST_PAGE_COUNT * page_size;
    window_bytes = (TEST_AGING_WINDOW_BYTES / page_size) * page_size;
    REQUIRE(window_bytes != 0 && bytes > TEST_AGING_HIGH_BYTES,
            "fixture is too small for the aging threshold");

    descriptor = make_fixture(page_size, bytes, digest);
    REQUIRE(fmap_consumed_worker_begin(&worker, &profile_cookie,
                &context_cookie, &input, &raw_cleanup, &pending, &report,
                &descriptor) == CL_SUCCESS,
            "dedicated worker admission failed");
    roi_status = roi_take_fd_sealed(&descriptor, bytes, digest,
                                    TEST_METADATA_CAP, &input);
    REQUIRE(roi_status == ROI_OK && descriptor == -1 && input != NULL,
            "sealed resident input admission failed");
    REQUIRE(roi_get_readonly_mapping(input, 0, &readonly_alias) == ROI_OK &&
                readonly_alias != NULL,
            "read-only alias acquisition failed");
    map = fmap_open_consumed_ram(&input, &fmap_status);
    REQUIRE(map != NULL && fmap_status == CL_SUCCESS && input == NULL,
            "consumed-RAM fmap open failed");
    REQUIRE(fmap_has_consumed_ram(map) && map->aging && map->data == readonly_alias,
            "root fmap is not the same sealed-memfd alias");
    REQUIRE(map->pages == TEST_PAGE_COUNT && map->pgsz == page_size,
            "root fmap geometry changed");

    watched_start = (uintptr_t)readonly_alias;
    REQUIRE(watched_start <= UINTPTR_MAX - bytes,
            "mapping address range overflow");
    watched_end = watched_start + bytes;
    watch_mapping = 1;

    /* Start with a high page, then sweep forward to exercise cursor wrap and
     * bounded drops on the consumed direct-alias branch. */
    (void)check_window(map, readonly_alias, page_size,
                       bytes - page_size, page_size);
    for (offset = 0; offset < bytes; offset += window_bytes) {
        size_t length = bytes - offset < window_bytes
                            ? bytes - offset
                            : window_bytes;
        (void)check_window(map, readonly_alias, page_size, offset, length);
        if (map->paged > max_paged)
            max_paged = (size_t)map->paged;
        REQUIRE(map->paged <= TEST_AGING_MAX_PAGED_BYTES / page_size,
                "accounted mapped pages exceeded the 16-MiB aging bound");
    }

    /* Force a wrap-started aging pass, then revisit every page in reverse
     * order. The pointer must remain the sealed backing while dropped PTEs
     * fault the original bytes back. */
    (void)check_window(map, readonly_alias, page_size, 0, window_bytes);
    if (map->paged > max_paged)
        max_paged = (size_t)map->paged;
    REQUIRE(map->paged <= TEST_AGING_MAX_PAGED_BYTES / page_size,
            "wrap setup exceeded the 16-MiB aging bound");
    REQUIRE(map->paged * page_size > TEST_AGING_HIGH_BYTES,
            "test did not grow the fmap above its aging high-water mark");
    map->aging_cursor = map->pages - 1;
    (void)check_window(map, readonly_alias, page_size,
                       bytes - page_size, page_size);
    REQUIRE(map->aging_released_last > 0 && map->aging_cursor < map->pages - 1,
            "bounded aging did not release pages across cursor wrap");

    for (offset = bytes; offset != 0;) {
        size_t page;
        offset -= page_size;
        page = offset / page_size;
        (void)check_window(map, readonly_alias, page_size, offset, page_size);
        if (map->paged > max_paged)
            max_paged = (size_t)map->paged;
        REQUIRE(map->paged <= TEST_AGING_MAX_PAGED_BYTES / page_size,
                "reverse refault pass exceeded the 16-MiB aging bound");
        REQUIRE(((const unsigned char *)map->data)[page * page_size] ==
                    page_value(page),
                "reverse refault returned incorrect sealed-memfd data");
    }
    REQUIRE(map->data == readonly_alias && direct_alias_dontneed_calls > 0 &&
                direct_alias_dontneed_bytes > 0 &&
                direct_alias_dontneed_failures == 0 &&
                fixed_mapping_replacements == 0,
            "direct alias aging did not retain and refault the same mapping");

    watch_mapping = 0;
    fmap_status = fmap_close_consumed_ram(&map);
    REQUIRE(fmap_status == CL_SUCCESS && map == NULL,
            "consumed fmap verification/cleanup failed");
    REQUIRE(fmap_consumed_worker_end(&worker) == CL_SUCCESS && worker == NULL,
            "dedicated worker cleanup failed");

    printf("{\"control\":\"CONSUMED-FMAP-DIRECT-ALIAS-AGING-v1\","
           "\"assertions_passed\":true,\"bytes\":%zu,"
           "\"pages\":%u,\"maximum_accounted_mapped_bytes\":%zu,"
           "\"direct_alias_madvise_calls\":\"%" PRIu64 "\","
           "\"direct_alias_madvise_bytes\":\"%" PRIu64 "\","
           "\"fixed_mapping_replacements\":\"%" PRIu64 "\","
           "\"cleanup_success\":true,\"scan_qualification\":false}\n",
           bytes, TEST_PAGE_COUNT, max_paged * page_size,
           direct_alias_dontneed_calls, direct_alias_dontneed_bytes,
           fixed_mapping_replacements);
    return 0;
}
