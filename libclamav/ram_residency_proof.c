#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "ram_residency_proof.h"
#include <errno.h>
#include <string.h>

#if defined(__linux__) && defined(__x86_64__) && !defined(__ILP32__) && \
    defined(__GNUC__) && defined(__GLIBC__)
#include <sys/mman.h>
#include <unistd.h>

/* No pointer access, unmap retry, or guessed outcome on an owner API refusal.
 * The original token is retained even if the borrowed view is unusable. */
static void rrp_terminal(struct rrp_result *result)
{
    result->handoff_called = 1;
    result->handoff_status = rpc_terminal_retain(&result->token,
        RPC_REASON_OWNER_API_REFUSAL, &result->retained);
    if (result->handoff_status == RPC_RETAINED &&
        result->retained.kind == RPC_KNOWN_ACTIVE_MAPPING &&
        result->retained.disposition == RPC_RETAINED_KNOWN_ACTIVE &&
        result->retained.unmap_attempted == 0 && result->retained.unmap_errno == 0) {
        result->retained_valid = 1;
        result->cleanup = RRP_RETAINED_KNOWN;
    } else if (result->handoff_status == RPC_UNCERTAIN &&
               result->retained.kind == RPC_UNCERTAIN_UNMAP_OUTCOME &&
               result->retained.disposition == RPC_RETAINED_UNCERTAIN &&
               result->retained.unmap_attempted == 1) {
        result->retained_valid = 1;
        result->cleanup = RRP_RETAINED_UNCERTAIN;
    } else {
        /* No authenticated snapshot. Do not reinterpret a generic quarantine,
         * stale token, in-flight record, unsupported child or failed handoff.
         * This explicit halt grants no ownership or successful-cleanup claim. */
        result->cleanup = RRP_CUSTODY_UNCONFIRMED;
        (void)rpc_block_admissions();
    }
}
static void rrp_observe_impl(int fd, uint64_t bytes, struct rrp_result *result)
{
    unsigned char pages[4096];
    struct rpc_view view;
    struct rpc_finish_result finish;
    long page_value;
    size_t page, batch_bytes, length, offset;
    uintptr_t base;

    if (fd < 0 || !bytes || bytes > RPC_OBLIGATION_CAP || bytes > (uint64_t)SIZE_MAX) {
        result->observation = RRP_INVALID_INPUT;
        return;
    }
    page_value = sysconf(_SC_PAGESIZE);
    if (page_value <= 0 || (uint64_t)page_value > (uint64_t)SIZE_MAX / sizeof(pages)) {
        result->observation = RRP_PLATFORM_UNSUPPORTED;
        return;
    }
    page = (size_t)page_value;
    batch_bytes = page * sizeof(pages);
    result->map_called = 1;
    result->map_status = rpc_map_readonly(fd, bytes, &result->token, &result->map_errno);
    if (result->map_status != RPC_OK) {
        result->observation = RRP_MAPPING_REFUSED;
        return;
    }
    result->token_valid = 1;
    result->cleanup = RRP_CUSTODY_UNCONFIRMED;
    result->borrow_called = 1;
    result->borrow_status = rpc_borrow_view(&result->token, &view);
    if (result->borrow_status != RPC_OK) {
        result->observation = RRP_VIEW_REFUSED;
        rrp_terminal(result);
        return;
    }
    length = (size_t)bytes;
    base = (uintptr_t)view.address;
    if (view.bytes != length || bytes - 1 > (uint64_t)(UINTPTR_MAX - base) ||
        base % page != 0) {
        result->observation = RRP_VIEW_INVALID;
    } else {
        result->observation = RRP_ALL_RESIDENCY_BITS_SET;
        for (offset = 0; offset < length;) {
            size_t span = length - offset < batch_bytes ? length - offset : batch_bytes;
            size_t count = span / page + (span % page != 0);
            size_t i;
            /* Intermediate offsets are whole page multiples, the final span
             * may be partial. No mapped byte is loaded to warm the backing. */
            memset(pages, 0xa5, count);
            if (mincore((void *)(base + offset), span, pages) != 0) {
                result->mincore_errno = errno;
                result->observation = RRP_MINCORE_FAILED;
                break;
            }
            for (i = 0; i < count; ++i) {
                /* Pinned Linux backend: only complete raw0/1 entries count.
                 * A successful return with untouched/invalid bytes refuses. */
                if (pages[i] > 1) {
                    result->observation = RRP_VECTOR_INVALID;
                    break;
                }
                ++result->inspected_pages;
                if (!(pages[i] & 1)) {
                    result->observation = RRP_NONRESIDENT_PAGE;
                    break;
                }
                ++result->resident_pages;
            }
            if (result->observation != RRP_ALL_RESIDENCY_BITS_SET) break;
            offset += span;
        }
    }
    /* No mapped pointer is used from here onward, including failure paths. */
    result->return_called = 1;
    result->return_status = rpc_return_view(&view);
    if (result->return_status != RPC_OK) {
        rrp_terminal(result);
        return;
    }
    result->finish_called = 1;
    result->finish_status = rpc_finish(&result->token, &finish);
    if (result->finish_status == RPC_OK && finish.disposition == RPC_RELEASED &&
        finish.retained_obligation == 0 && finish.unmap_errno == 0) {
        result->cleanup = RRP_RELEASED;
        return;
    }
    /* First failed unmap and owner API refusal both need an authenticated,
     * typed terminal snapshot; neither causes a second unmap attempt. */
    rrp_terminal(result);
}
#endif

int rrp_observe_file(int fd, uint64_t expected_bytes, struct rrp_result *out)
{
    struct rrp_result result = {0};
    int saved = errno;
    int success;
    if (!out) return 0;
    result.expected_bytes = expected_bytes;
    /* Status fields are meaningful only when the corresponding called flag
     * is set. Still use INVALID defaults so zero initialization cannot imply
     * successful RPC calls that were never attempted. */
    result.map_status = RPC_INVALID;
    result.borrow_status = RPC_INVALID;
    result.return_status = RPC_INVALID;
    result.finish_status = RPC_INVALID;
    result.handoff_status = RPC_INVALID;
#if defined(__linux__) && defined(__x86_64__) && !defined(__ILP32__) && \
    defined(__GNUC__) && defined(__GLIBC__)
    rrp_observe_impl(fd, expected_bytes, &result);
#else
    (void)fd;
    result.observation = RRP_PLATFORM_UNSUPPORTED;
#endif
    success = result.observation == RRP_ALL_RESIDENCY_BITS_SET && result.cleanup == RRP_RELEASED;
    *out = result;
    errno = saved;
    return success;
}
