/* Private scanner residency facade. Not an installed/public ClamAV ABI. */
#ifndef CLAMAV_RAM_RESIDENCY_OBSERVER_H
#define CLAMAV_RAM_RESIDENCY_OBSERVER_H
#include <stdint.h>
#include "ram_cache_observer.h"

enum cli_ram_residency_status {
    CLI_RAM_RESIDENCY_COMPLETE = 1, CLI_RAM_RESIDENCY_EMPTY = 2,
    CLI_RAM_RESIDENCY_REFUSED = 3, CLI_RAM_RESIDENCY_TERMINAL = 4
};
enum cli_ram_residency_backend {
    CLI_RAM_RESIDENCY_CACHESTAT = 1, CLI_RAM_RESIDENCY_OWNED_MINCORE = 2,
    CLI_RAM_RESIDENCY_EMPTY_TMPFS = 3
};
struct cli_ram_residency_result {
    enum cli_ram_residency_status status;
    enum cli_ram_residency_backend backend;
    uint64_t expected_bytes, page_size, expected_pages, resident_pages;
    struct cli_ram_cache_result cache; /* Original cachestat result only. */
    uint64_t bridge[128]; /* RRB v1 scalar record; never pointers/tokens. */
};

/* One explicit configuration, before ANY observation. Caller owns a stable
 * borrowed host-initial-user-namespace FD until all scan/report work finishes.
 * Dev/ino are independently bound by the trusted launcher. Validation proves
 * namespace type/current identity, not initial-namespace provenance. Caller
 * establishes non-idmapped tmpfs, single ordinary main thread, no fork, stable
 * credentials/backing and no swap/future-map population. No environment switch,
 * fallback, reset, FD close, or public API activation. Preserves errno.
 */
int cli_ram_residency_configure_owned(int borrowed_namespace_fd,
                                     uint64_t dev, uint64_t ino);
enum cli_ram_residency_status cli_ram_residency_observe(
    int fd, uint64_t bytes, struct cli_ram_residency_result *out);
/* Terminal is process-wide and sticky, including empty/invalid observations.
 * Bridge retains its own backing/namespace FDs and complete native custody.
 * Callers may close their FDs once but cannot claim backing release/free debt.
 * Snapshot returns 1 and copies all 128 words only when terminal is latched;
 * otherwise returns 0 and zero-initializes valid output. No resets. */
int cli_ram_residency_is_terminal(void);
int cli_ram_residency_terminal_snapshot(uint64_t out[128]);
/* Process-cumulative facade attempts, not kernel cachestat counters. Only
 * complete means successful nonempty native observation AND proof cleanup.
 * Report merge takes maxima; this configuration supports one consumed scan. */
struct cli_ram_residency_summary {
    unsigned owned;
    uint64_t total, complete, empty, refused, terminal;
};
void cli_ram_residency_summary(struct cli_ram_residency_summary *out);
#endif
