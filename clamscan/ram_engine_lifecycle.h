/* Disconnected diagnostic only; not authentication or admission. */
#ifndef CLAMSCAN_RAM_ENGINE_LIFECYCLE_H
#define CLAMSCAN_RAM_ENGINE_LIFECYCLE_H

#include <stddef.h>
#include <stdint.h>

enum ram_engine_phase {
    RAM_ENGINE_NEW = 0, RAM_ENGINE_PREALLOCATED, RAM_ENGINE_CLAIMED,
    RAM_ENGINE_READY, RAM_ENGINE_STAGED, RAM_ENGINE_VERIFIED,
    RAM_ENGINE_SCANNING, RAM_ENGINE_CLOSED, RAM_ENGINE_FAILED
};

/* These are declared values, not proof of actual process or file identity. */
typedef struct ram_engine_binding {
    uint8_t nonce[32];
    uint32_t scanner_pid;
    uint64_t scanner_start_ticks;
    uint64_t backing_device;
    uint64_t backing_inode;
    uint64_t expected_size;
    uint8_t expected_digest[32];
} ram_engine_binding;

typedef struct ram_engine_lifecycle {
    enum ram_engine_phase phase;
    ram_engine_binding binding;
} ram_engine_lifecycle;

#define RAM_ENGINE_LIFECYCLE_INIT { RAM_ENGINE_NEW, {{0}, 0, 0, 0, 0, 0, {0}} }

/* Preallocation must precede creation of even an empty backing. */
int ram_engine_preallocation(ram_engine_lifecycle *state, const uint8_t nonce[32]);
/* Claim follows creation of the empty descriptor; it does not prove custody. */
int ram_engine_claim(ram_engine_lifecycle *state, const ram_engine_binding *binding);
/* All later transitions must supply the same complete binding. Sequential
 * caller-owned use only; this state machine is not a lock or IPC protocol.
 * Invalid transitions and mismatches set a sticky failed state. */
int ram_engine_advance(ram_engine_lifecycle *state, enum ram_engine_phase next,
                       const ram_engine_binding *binding);

#endif
