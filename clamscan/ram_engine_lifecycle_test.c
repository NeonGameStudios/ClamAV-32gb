/* Standalone diagnostic; not registered or run. */
#ifdef NDEBUG
#error "Lifecycle controls require active assertions"
#endif
#include "ram_engine_lifecycle.h"
#include <assert.h>
#include <errno.h>
#include <string.h>

int main(void)
{
    ram_engine_lifecycle s = RAM_ENGINE_LIFECYCLE_INIT;
    ram_engine_binding b = {{0}, 41, 7, 2, 3, 4096, {0}};
    enum ram_engine_phase p;
    b.nonce[0] = 1;
    b.expected_digest[0] = 2;
#if defined(CLAMAV_EXPERIMENTAL_ENGINE_LIFECYCLE) && CLAMAV_EXPERIMENTAL_ENGINE_LIFECYCLE
    assert(ram_engine_preallocation(&s, b.nonce) == 0);
    assert(ram_engine_claim(&s, &b) == 0);
    for (p = RAM_ENGINE_READY; p <= RAM_ENGINE_CLOSED; ++p)
        assert(ram_engine_advance(&s, p, &b) == 0);
    assert(ram_engine_advance(&s, RAM_ENGINE_CLOSED, &b) == -1);
    assert(s.phase == RAM_ENGINE_FAILED);
    s = (ram_engine_lifecycle)RAM_ENGINE_LIFECYCLE_INIT;
    assert(ram_engine_preallocation(&s, b.nonce) == 0);
    assert(ram_engine_claim(&s, &b) == 0);
    assert(ram_engine_advance(&s, RAM_ENGINE_STAGED, &b) == -1);
    assert(s.phase == RAM_ENGINE_FAILED);
    assert(ram_engine_advance(&s, RAM_ENGINE_READY, &b) == -1);
    s = (ram_engine_lifecycle)RAM_ENGINE_LIFECYCLE_INIT;
    assert(ram_engine_preallocation(&s, b.nonce) == 0);
    assert(ram_engine_claim(&s, &b) == 0);
    b.scanner_start_ticks++;
    assert(ram_engine_advance(&s, RAM_ENGINE_READY, &b) == -1);
    assert(s.phase == RAM_ENGINE_FAILED);
    b.scanner_start_ticks--;
    s = (ram_engine_lifecycle)RAM_ENGINE_LIFECYCLE_INIT;
    assert(ram_engine_preallocation(&s, b.nonce) == 0);
    b.expected_size = UINT64_C(34359738369);
    assert(ram_engine_claim(&s, &b) == -1);
    assert(s.phase == RAM_ENGINE_FAILED);
    b.expected_size = 4096;
    s = (ram_engine_lifecycle)RAM_ENGINE_LIFECYCLE_INIT;
    assert(ram_engine_preallocation(&s, b.nonce) == 0);
    assert(ram_engine_claim(&s, &b) == 0);
    b.expected_digest[0] ^= 1;
    assert(ram_engine_advance(&s, RAM_ENGINE_READY, &b) == -1);
    assert(s.phase == RAM_ENGINE_FAILED);
#else
    (void)p;
    errno = 0;
    assert(ram_engine_preallocation(&s, b.nonce) == -1);
    assert(errno == ENOTSUP && s.phase == RAM_ENGINE_NEW);
#endif
    return 0;
}
