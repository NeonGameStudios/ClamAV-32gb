/* Private tmpfs page-cache observation. No payload read or mapping ownership. */
#ifndef CLAMAV_RAM_CACHE_OBSERVER_H
#define CLAMAV_RAM_CACHE_OBSERVER_H
#include <stdint.h>

enum cli_ram_cache_status {
    CLI_RAM_CACHE_NOT_OBSERVED = 0,
    CLI_RAM_CACHE_COMPLETE,
    CLI_RAM_CACHE_EMPTY,
    CLI_RAM_CACHE_INVALID,
    CLI_RAM_CACHE_UNSUPPORTED,
    CLI_RAM_CACHE_STAT_FAILED,
    CLI_RAM_CACHE_NOT_TMPFS,
    CLI_RAM_CACHE_QUERY_FAILED,
    CLI_RAM_CACHE_INCOMPLETE,
    CLI_RAM_CACHE_CHANGED
};
struct cli_ram_cache_result {
    enum cli_ram_cache_status status;
    uint64_t expected_bytes, page_size, expected_pages;
    uint64_t nr_cache, nr_dirty, nr_writeback, nr_evicted, nr_recently_evicted;
    unsigned int query_called;
    int os_errno;
};

/* Requires a stable FD for a completely written regular tmpfs file, no
 * concurrent writers/truncation/hole punching, and swap disabled throughout.
 * Caller establishes those lifetime/prerequisite facts; matching metadata is
 * an additional change check, not an immutability lock or no-swap proof.
 *
 * COMPLETE means an exact whole-file cachestat count, zero evicted/writeback
 * pages, plausible dirty count, and unchanged before/after metadata. Unlike
 * mincore, this does not accept synthetic all-one permission fallback bits.
 * EMPTY means a verified zero-length tmpfs file, without a cachestat call.
 * Neither status proves continuous residency, readable contents/detection,
 * final-use retirement, scanner cleanup, or memory-budget compliance.
 *
 * No payload read, mmap, allocation, lseek, close, or ownership transfer.
 * Fixed-size syscall output only. Preserves errno. All result fields are
 * initialized on ordinary return; out must be valid nonoverlapping storage.
 * NULL out returns INVALID before any operation. Every unsupported/denied
 * query fails closed, with no mincore/readback fallback.
 *
 * Source-only R28 implementation. Requires Linux x86-64 LP64 and a build
 * header defining SYS_cachestat; kernel/config/seccomp availability must be
 * qualified on Sonic1 after the testing hold lifts. Uncompiled/untested. */
enum cli_ram_cache_status cli_ram_cache_observe(int fd, uint64_t expected_bytes,
                                                struct cli_ram_cache_result *out);
#endif
