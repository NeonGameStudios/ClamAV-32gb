/* Standalone experimental controls; not registered in any build.
 * Build/run only on the scoped Sonic1 qualification host after preflight. */
#define _GNU_SOURCE
#include "ram_engine_early_custody.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef NDEBUG
#error "early custody controls require active assertions; do not define NDEBUG"
#endif

int main(void)
{
    ram_engine_early_custody state = RAM_ENGINE_EARLY_CUSTODY_INIT;
    struct stat st;
    int fd = memfd_create("clamav-early-custody-test", MFD_ALLOW_SEALING | MFD_CLOEXEC);
    assert(fd > 2);
    assert(fstat(fd, &st) == 0);

#if !defined(CLAMAV_EXPERIMENTAL_ENGINE_EARLY_CUSTODY) || !CLAMAV_EXPERIMENTAL_ENGINE_EARLY_CUSTODY
    assert(ram_engine_early_claim(&state, fd, (uint64_t)st.st_dev,
                                  (uint64_t)st.st_ino) == -1);
    assert(errno == ENOTSUP);
#else
    assert(ram_engine_early_claim(&state, fd, (uint64_t)st.st_dev,
                                  (uint64_t)st.st_ino + 1) == -1);
    assert(state.fd == -1);
    assert(ram_engine_early_claim(&state, fd, (uint64_t)st.st_dev,
                                  (uint64_t)st.st_ino) == 0);
    assert(state.fd > 2 && state.fd != fd);
    {
        int descriptor_flags = fcntl(state.fd, F_GETFD);
        assert(descriptor_flags >= 0);
        assert((descriptor_flags & FD_CLOEXEC) != 0);
    }
    assert(ram_engine_early_check_empty(&state) == 0);
    assert(ram_engine_early_claim(&state, fd, (uint64_t)st.st_dev,
                                  (uint64_t)st.st_ino) == -1);
    assert(ftruncate(fd, 1) == 0);
    assert(ram_engine_early_check_empty(&state) == -1);
    assert(ram_engine_early_close(&state) == 0);
    assert(state.fd == -1 && fcntl(fd, F_GETFD) >= 0);
    assert(ram_engine_early_close(&state) == -1);
    assert(ftruncate(fd, 0) == 0);
    assert(fcntl(fd, F_ADD_SEALS, F_SEAL_GROW) == 0);
    assert(ram_engine_early_claim(&state, fd, (uint64_t)st.st_dev,
                                  (uint64_t)st.st_ino) == -1);
    {
        ram_engine_early_custody lost = RAM_ENGINE_EARLY_CUSTODY_INIT;
        int other, old_slot;
        int fresh = memfd_create("clamav-custody-reuse", MFD_ALLOW_SEALING | MFD_CLOEXEC);
        assert(fresh > 2 && fstat(fresh, &st) == 0);
        assert(ram_engine_early_claim(&lost, fresh, (uint64_t)st.st_dev,
                                      (uint64_t)st.st_ino) == 0);
        old_slot = lost.fd;
        assert(close(old_slot) == 0); /* Deliberate violation for refusal control. */
        other = open("/dev/null", O_RDONLY | O_CLOEXEC);
        assert(other > 2);
        if (other != old_slot) {
            assert(dup2(other, old_slot) == old_slot);
            assert(close(other) == 0);
        }
        errno = 0;
        assert(ram_engine_early_close(&lost) == -1 && errno == ESTALE);
        assert(lost.quarantined && lost.fd == -1);
        assert(fcntl(old_slot, F_GETFD) >= 0); /* Never close an unrelated FD. */
        assert(ram_engine_early_claim(&lost, fresh, (uint64_t)st.st_dev,
                                      (uint64_t)st.st_ino) == -1);
        assert(close(old_slot) == 0);
        assert(close(fresh) == 0);
    }
#endif
    assert(close(fd) == 0);
    return 0;
}
