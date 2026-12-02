"""Optional observer exclusion, never a memory/residency or freeze guarantee.

The source holds a shared lease while reading procfs. An independently opened
host descriptor must hold an exclusive lease BEFORE requesting freeze and keep
it until its only freezer writer is reaped and thaw is confirmed. This module
does not freeze, thaw, retry failed observations, or stop any clock.

A fresh root-owned token and its device/inode/SHA must come from the trusted
launcher. Identity equality alone is not launcher provenance. Locks are Linux
flock locks on open file descriptions: the two roles MUST open independently.
"""
import errno
import fcntl
import hashlib
import os
import stat
import threading
import time

PREFIX = b'RAM-observer-gate-v1 '
TOKEN_BYTES = len(PREFIX) + 65


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


class ObservationGate:
    def __init__(self, fd, *, device, inode, sha256):
        self.fd = None
        self._held = None
        self._owner = (os.getpid(), threading.get_ident())
        require(type(fd) is int and fd > 2, 'gate needs a descriptor >2')
        require(type(device) is int and device >= 0 and type(inode) is int and inode > 0,
                'invalid expected gate identity')
        require(isinstance(sha256, str) and len(sha256) == 64 and
                all(c in '0123456789abcdef' for c in sha256), 'invalid expected gate SHA256')
        self.identity = {'device': device, 'inode': inode, 'sha256': sha256}
        owned = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 3)
        self.fd = owned
        try:
            self._validate()
        except BaseException:
            self.fd = None
            os.close(owned)
            raise

    def _owner_check(self):
        require(self._owner == (os.getpid(), threading.get_ident()),
                'gate cannot be used after fork or from another thread')
        require(self.fd is not None, 'gate is closed')

    def _validate(self):
        self._owner_check()
        before = os.fstat(self.fd)
        require(stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) == 0o444
                and before.st_uid == 0 and before.st_nlink == 1
                and before.st_size == TOKEN_BYTES, 'gate custody/type/mode/link/size mismatch')
        require((before.st_dev, before.st_ino) ==
                (self.identity['device'], self.identity['inode']), 'gate identity mismatch')
        require(fcntl.fcntl(self.fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY,
                'gate descriptor must be read-only')
        raw = os.pread(self.fd, TOKEN_BYTES + 1, 0)
        after = os.fstat(self.fd)
        fields = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_nlink,
                            s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        require(fields(before) == fields(after), 'gate changed during verification')
        token = raw[len(PREFIX):-1]
        require(len(raw) == TOKEN_BYTES and raw.startswith(PREFIX) and raw.endswith(b'\n')
                and len(token) == 64 and all(c in b'0123456789abcdef' for c in token),
                'invalid gate token')
        require(hashlib.sha256(raw).hexdigest() == self.identity['sha256'],
                'gate content SHA256 mismatch')

    def acquire(self, mode, record, check):
        self._owner_check()
        require(self._held is None, 'nested gate acquisition refused')
        require(mode in ('shared', 'exclusive') and callable(check) and isinstance(record, dict),
                'invalid gate acquisition contract')
        record.update(schema='RAM-observer-gate-lease-v1', mode=mode,
                      identity=dict(self.identity), wait_begin_monotonic_ns=time.monotonic_ns(),
                      attempts=0, acquired=False, released=False)
        flag = fcntl.LOCK_SH if mode == 'shared' else fcntl.LOCK_EX
        # Mark responsibility before the syscall: cancellation can arrive after
        # the kernel grants the lock but before Python publishes that success.
        self._held = mode
        try:
            check()
            self._validate()
            while True:
                check()
                record['attempts'] += 1
                try:
                    fcntl.flock(self.fd, flag | fcntl.LOCK_NB)
                    break
                except OSError as error:
                    if error.errno not in (errno.EAGAIN, errno.EWOULDBLOCK):
                        raise
                check()
                time.sleep(.0005)
            record.update(acquired=True, acquired_monotonic_ns=time.monotonic_ns())
            check()
            self._validate()
            check()
        except BaseException as error:
            record['acquisition_error'] = repr(error)
            try:
                self._unlock(record)
            except BaseException as cleanup:
                record['unlock_error'] = repr(cleanup)
                raise
            raise
        finally:
            record['wait_end_monotonic_ns'] = time.monotonic_ns()

    def _unlock(self, record):
        self._owner_check()
        if self._held is not None:
            fcntl.flock(self.fd, fcntl.LOCK_UN)
            self._held = None
            record.update(released=True, released_monotonic_ns=time.monotonic_ns())

    def release(self, record):
        self._owner_check()
        require(self._held is not None, 'release without owned lease')
        try:
            self._validate()
        finally:
            # Changed evidence is a failure, but must not strand the peer.
            self._unlock(record)

    def close(self):
        if self.fd is None:
            return
        self._owner_check()
        try:
            self._unlock({})
        finally:
            owned, self.fd = self.fd, None
            os.close(owned)

