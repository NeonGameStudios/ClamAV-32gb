/* Experimental engine-first framing; not linked into any target. */
#include "ram_engine_wire.h"
#include <errno.h>
#include <string.h>

#if defined(CLAMAV_EXPERIMENTAL_ENGINE_WIRE) && CLAMAV_EXPERIMENTAL_ENGINE_WIRE
static const uint8_t magic[8] = {'C','L','R','A','M','E','N','G'};

static void put16(uint8_t *p, uint16_t x)
{
    p[0] = (uint8_t)(x >> 8); p[1] = (uint8_t)x;
}
static void put32(uint8_t *p, uint32_t x)
{
    p[0] = (uint8_t)(x >> 24); p[1] = (uint8_t)(x >> 16);
    p[2] = (uint8_t)(x >> 8); p[3] = (uint8_t)x;
}
static void put64(uint8_t *p, uint64_t x)
{
    put32(p, (uint32_t)(x >> 32)); put32(p + 4, (uint32_t)x);
}
static uint16_t get16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}
static uint32_t get32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}
static uint64_t get64(const uint8_t *p)
{
    return ((uint64_t)get32(p) << 32) | get32(p + 4);
}
static int nonzero(const uint8_t *p, size_t n)
{
    uint8_t value = 0;
    size_t i;
    for (i = 0; i < n; ++i) value |= p[i];
    return value != 0;
}
static int valid(const ram_engine_wire_record *r)
{
    return r && (r->kind == RAM_ENGINE_WIRE_READY || r->kind == RAM_ENGINE_WIRE_COMMIT) &&
           r->scanner_pid != 0 && r->scanner_start_ticks != 0 &&
           nonzero(r->run_nonce, 32) && nonzero(r->engine_digest, 32) &&
           nonzero(r->source_digest, 32) && nonzero(r->database_digest, 32);
}

int ram_engine_wire_encode(uint8_t *out, size_t out_len,
                           const ram_engine_wire_record *record)
{
    if (!out || out_len != RAM_ENGINE_WIRE_BYTES || !valid(record)) {
        errno = EINVAL; return -1;
    }
    memset(out, 0, RAM_ENGINE_WIRE_BYTES);
    memcpy(out, magic, 8);
    put16(out + 8, 1); put16(out + 10, record->kind);
    put32(out + 12, RAM_ENGINE_WIRE_BYTES);
    put32(out + 16, record->scanner_pid);
    /* bytes 20..23 reserved, must remain zero */
    put64(out + 24, record->scanner_start_ticks);
    memcpy(out + 32, record->run_nonce, 32);
    memcpy(out + 64, record->engine_digest, 32);
    memcpy(out + 96, record->source_digest, 32);
    memcpy(out + 128, record->database_digest, 32);
    return 0;
}

int ram_engine_wire_decode(ram_engine_wire_record *out,
                           const uint8_t *frame, size_t frame_len)
{
    ram_engine_wire_record value;
    if (!out || !frame || frame_len != RAM_ENGINE_WIRE_BYTES ||
        memcmp(frame, magic, 8) != 0 || get16(frame + 8) != 1 ||
        get32(frame + 12) != RAM_ENGINE_WIRE_BYTES || get32(frame + 20) != 0) {
        errno = EINVAL; return -1;
    }
    memset(&value, 0, sizeof(value));
    value.kind = get16(frame + 10);
    value.scanner_pid = get32(frame + 16);
    value.scanner_start_ticks = get64(frame + 24);
    memcpy(value.run_nonce, frame + 32, 32);
    memcpy(value.engine_digest, frame + 64, 32);
    memcpy(value.source_digest, frame + 96, 32);
    memcpy(value.database_digest, frame + 128, 32);
    if (!valid(&value)) { errno = EINVAL; return -1; }
    *out = value;
    return 0;
}
#else
int ram_engine_wire_encode(uint8_t *out, size_t out_len,
                           const ram_engine_wire_record *record)
{
    (void)out; (void)out_len; (void)record; errno = ENOTSUP; return -1;
}
int ram_engine_wire_decode(ram_engine_wire_record *out,
                           const uint8_t *frame, size_t frame_len)
{
    (void)out; (void)frame; (void)frame_len; errno = ENOTSUP; return -1;
}
#endif
