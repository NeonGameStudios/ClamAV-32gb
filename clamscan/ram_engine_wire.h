/* Disconnected experimental framing only.  This does not authenticate a
 * process, database, engine, source, memory profile, or backing. */
#ifndef CLAMSCAN_RAM_ENGINE_WIRE_H
#define CLAMSCAN_RAM_ENGINE_WIRE_H

#include <stddef.h>
#include <stdint.h>

#define RAM_ENGINE_WIRE_BYTES 160u
#define RAM_ENGINE_WIRE_DIGEST_BYTES 32u
#define RAM_ENGINE_WIRE_READY 1u
#define RAM_ENGINE_WIRE_COMMIT 2u

typedef struct ram_engine_wire_record {
    uint16_t kind;
    uint32_t scanner_pid;
    uint64_t scanner_start_ticks;
    uint8_t run_nonce[RAM_ENGINE_WIRE_DIGEST_BYTES];
    uint8_t engine_digest[RAM_ENGINE_WIRE_DIGEST_BYTES];
    uint8_t source_digest[RAM_ENGINE_WIRE_DIGEST_BYTES];
    uint8_t database_digest[RAM_ENGINE_WIRE_DIGEST_BYTES];
} ram_engine_wire_record;

/* All integers are big-endian. Inputs/outputs must not overlap. A successful
 * parse only establishes syntax: the caller must independently authenticate
 * the channel, compare every identity, enforce state/deadline, reject replay,
 * and bind configuration, memory profile and staged backing. */
int ram_engine_wire_encode(uint8_t *out, size_t out_len,
                           const ram_engine_wire_record *record);
int ram_engine_wire_decode(ram_engine_wire_record *out,
                           const uint8_t *frame, size_t frame_len);

#endif
