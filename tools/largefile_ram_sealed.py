"""Private Linux sealed-memfd helpers; not a continuous residency proof."""
import fcntl
import hashlib
import os
import stat

REQUIRED_SEALS = 15

def require_seals(fd):
    if not hasattr(fcntl, "F_GET_SEALS"):
        raise RuntimeError("kernel seal queries unavailable")
    seals = fcntl.fcntl(fd, fcntl.F_GET_SEALS)
    if seals != REQUIRED_SEALS:
        raise RuntimeError("complete immutable kernel seal set required")
    return seals

class ExperimentalSourceCacheAdvice:
    """Advise away consumed source pages; this never targets the RAM backing."""
    def __init__(self, source_fd, backing_fd, expected_bytes):
        if not hasattr(os, 'posix_fadvise') or not hasattr(os, 'POSIX_FADV_DONTNEED'):
            raise RuntimeError('source cache advice unavailable')
        source, backing = os.fstat(source_fd), os.fstat(backing_fd)
        if (not stat.S_ISREG(source.st_mode) or source.st_size != expected_bytes or
                (source.st_dev, source.st_ino) == (backing.st_dev, backing.st_ino) or
                os.lseek(source_fd, 0, os.SEEK_CUR) != 0):
            raise RuntimeError('distinct admitted source at offset zero required for cache advice')
        self.fd, self.backing_fd, self.expected = source_fd, backing_fd, expected_bytes
        self.page = os.sysconf('SC_PAGESIZE')
        if self.page <= 0 or self.page & (self.page - 1):
            raise RuntimeError('invalid page size for cache advice')
        self.seen = self.advised = self.calls = 0

    def advance(self, end):
        if type(end) is not int or end <= self.seen or end > self.expected:
            raise RuntimeError('invalid source cache advice progress')
        aligned = end - end % self.page
        self.seen = end  # Bytes were already written and hashed, even if advice fails.
        if aligned > self.advised:
            os.posix_fadvise(self.fd, self.advised, aligned - self.advised, os.POSIX_FADV_DONTNEED)
            self.calls += 1
            self.advised = aligned

    def observation(self):
        return {'requested':True, 'calls':self.calls, 'advised_bytes':self.advised,
                'source_bytes_consumed':self.seen,
                'scope':'advisory source-file cache hint; eviction and page attribution unverified; may affect other readers'}


def fill_and_seal(fd, reader, expected_bytes, expected_hash, ceiling, check, meminfo, snapshot, *, source_cache_advice=None):
    before = snapshot(reader, expected_bytes)  # Before any write.
    initial = os.fstat(fd)
    if (not stat.S_ISREG(initial.st_mode) or initial.st_size != 0 or initial.st_nlink != 0 or
            initial.st_uid != os.geteuid() or stat.S_IMODE(initial.st_mode) != 0o600 or
            fcntl.fcntl(fd, fcntl.F_GET_SEALS) != 0):
        raise RuntimeError("fresh private sealable backing required")
    digest = hashlib.sha256()
    count = 0
    while True:
        if check is not None: check()
        chunk = reader.read(4 * 1024 * 1024)
        if not chunk: break
        if count + len(chunk) > expected_bytes:
            raise RuntimeError("source exceeds declared size")
        done = 0
        while done < len(chunk):
            if check is not None: check()
            written = os.pwrite(fd, memoryview(chunk)[done:], count + done)
            if written <= 0: raise RuntimeError("short sealed-input stage write")
            done += written
        digest.update(chunk)
        count += len(chunk)
        if source_cache_advice is not None:
            source_cache_advice.advance(count)
        if meminfo()["MemAvailable"] < ceiling:
            raise RuntimeError("host available-memory floor crossed while staging")
    if snapshot(reader, expected_bytes) != before:
        raise RuntimeError("source metadata changed during staging")
    if count != expected_bytes or digest.hexdigest() != expected_hash:
        raise RuntimeError("staged input size or SHA-256 mismatch")
    if check is not None: check()
    fcntl.fcntl(fd, fcntl.F_ADD_SEALS, REQUIRED_SEALS)
    require_seals(fd)
    after = os.fstat(fd)
    pages = (expected_bytes + os.sysconf("SC_PAGESIZE") - 1) // os.sysconf("SC_PAGESIZE")
    if ((initial.st_dev, initial.st_ino) != (after.st_dev, after.st_ino) or
            after.st_size != expected_bytes or after.st_blocks * 512 != pages * os.sysconf("SC_PAGESIZE")):
        raise RuntimeError("sealed backing identity or complete allocation mismatch")

def temporary_bytes(used, baseline, root_bytes, root_on_temp_mount):
    if any(type(v) is not int or v < 0 for v in (used, baseline, root_bytes)):
        raise RuntimeError("invalid physical allocation observation")
    return max(0, used - baseline - (root_bytes if root_on_temp_mount else 0))
