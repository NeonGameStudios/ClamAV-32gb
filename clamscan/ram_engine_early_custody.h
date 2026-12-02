/* Experimental, disconnected engine-first descriptor custody.
 * No production caller or build target is registered. */
#ifndef CLAMSCAN_RAM_ENGINE_EARLY_CUSTODY_H
#define CLAMSCAN_RAM_ENGINE_EARLY_CUSTODY_H

#include <stdint.h>

/* Successful early custody proves only the properties observed at two
 * instants. It does not prove exclusivity, residency, engine readiness,
 * process identity, host memory limits, or later sealed-input admission. */
typedef struct ram_engine_early_custody {
    int fd;
    uint64_t device;
    uint64_t inode;
    int quarantined;
} ram_engine_early_custody;

#define RAM_ENGINE_EARLY_CUSTODY_INIT { -1, 0, 0, 0 }

/* Duplicate a caller-owned, already-open descriptor. On any failure the
 * original remains owned by the caller. Pins must come from a trusted
 * coordinator. Requires a fresh INIT state; never overwrite active custody. */
int ram_engine_early_claim(ram_engine_early_custody *state, int source_fd,
                           uint64_t expected_device, uint64_t expected_inode);

/* Recheck the owned descriptor is still the pinned, empty, sealable tmpfs
 * object. This check is not atomic with future staging and does not exclude
 * other aliases/writers. A later admission must enforce all actual seals,
 * provenance, content, lifetime and ownership requirements independently. */
int ram_engine_early_check_empty(const ram_engine_early_custody *state);

/* The caller must ensure exclusive ownership of the descriptor table slot:
 * no other thread may close, replace, or transfer it. Before close, reject
 * a missing or obviously replaced device/inode without closing that number;
 * quarantine the state because custody is unknown. This check is NOT atomic
 * with close, does not prove an open-file-description identity, and cannot
 * defend against concurrent close/reuse or a new FD for the same inode.
 * Close errors are not retried because the number may already be reused. */
int ram_engine_early_close(ram_engine_early_custody *state);

#endif
