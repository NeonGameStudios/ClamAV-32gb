/* Disabled unless explicitly built for a diagnostic; no production caller. */
#include "ram_engine_lifecycle.h"
#include <errno.h>
#include <string.h>

#if defined(CLAMAV_EXPERIMENTAL_ENGINE_LIFECYCLE) && CLAMAV_EXPERIMENTAL_ENGINE_LIFECYCLE
static int fail(ram_engine_lifecycle *s)
{
    if (s) s->phase = RAM_ENGINE_FAILED;
    errno = EINVAL;
    return -1;
}

static int nonzero(const uint8_t *p, size_t n)
{
    uint8_t value = 0;
    size_t i;
    for (i = 0; i < n; ++i) value |= p[i];
    return value != 0;
}

static int same_binding(const ram_engine_binding *a, const ram_engine_binding *b)
{
    return a && b && memcmp(a->nonce, b->nonce, 32) == 0 &&
           a->scanner_pid == b->scanner_pid &&
           a->scanner_start_ticks == b->scanner_start_ticks &&
           a->backing_device == b->backing_device &&
           a->backing_inode == b->backing_inode &&
           a->expected_size == b->expected_size &&
           memcmp(a->expected_digest, b->expected_digest, 32) == 0;
}

int ram_engine_preallocation(ram_engine_lifecycle *s, const uint8_t nonce[32])
{
    if (!s || s->phase != RAM_ENGINE_NEW || !nonce || !nonzero(nonce, 32))
        return fail(s);
    memcpy(s->binding.nonce, nonce, 32);
    s->phase = RAM_ENGINE_PREALLOCATED;
    return 0;
}

int ram_engine_claim(ram_engine_lifecycle *s, const ram_engine_binding *b)
{
    if (!s || s->phase != RAM_ENGINE_PREALLOCATED || !b ||
        memcmp(s->binding.nonce, b->nonce, 32) != 0 || !b->scanner_pid ||
        !b->scanner_start_ticks || !b->backing_inode || !b->expected_size ||
        b->expected_size > UINT64_C(34359738368) || !nonzero(b->expected_digest, 32))
        return fail(s);
    s->binding = *b;
    s->phase = RAM_ENGINE_CLAIMED;
    return 0;
}

int ram_engine_advance(ram_engine_lifecycle *s, enum ram_engine_phase next,
                       const ram_engine_binding *b)
{
    if (!s || !same_binding(&s->binding, b) ||
        s->phase < RAM_ENGINE_CLAIMED || s->phase >= RAM_ENGINE_CLOSED ||
        next != (enum ram_engine_phase)(s->phase + 1))
        return fail(s);
    s->phase = next;
    return 0;
}
#else
int ram_engine_preallocation(ram_engine_lifecycle *s, const uint8_t nonce[32])
{ (void)s; (void)nonce; errno = ENOTSUP; return -1; }
int ram_engine_claim(ram_engine_lifecycle *s, const ram_engine_binding *b)
{ (void)s; (void)b; errno = ENOTSUP; return -1; }
int ram_engine_advance(ram_engine_lifecycle *s, enum ram_engine_phase next,
                       const ram_engine_binding *b)
{ (void)s; (void)next; (void)b; errno = ENOTSUP; return -1; }
#endif
