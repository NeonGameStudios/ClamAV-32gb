"""Prototype stage/spawn interlock; not integrated, not qualification evidence.

Callers must separately validate exact PID generation, cgroup membership,
run/source identity, resource budgets, and process liveness while holding the
lease. A live parent may create no child during S except inside transitioning().
This lock does not freeze RSS and cannot prove a continuous memory peak.
"""
import contextlib
import fcntl
import os
import stat
import time

class PhaseError(RuntimeError):
    pass

class StagePresence:
    """Independent open-file-description lease; caller verifies PID and custody.

    The producer holds EX while staging. An independently opened supervisor
    probes that EX is unavailable before and after a phase-locked sample. A
    blocked probe is not itself proof of the holder's identity; the caller
    must bind the inode and access control to the exact producer generation.
    """
    def __init__(self, path, *, device, inode, nonce):
        if len(nonce) != 64 or any(c not in '0123456789abcdef' for c in nonce):
            raise PhaseError('invalid presence nonce')
        self.expected = b'RAM-STAGE-PRESENCE-v1:' + nonce.encode('ascii')
        self.fd = os.open(path, os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
        self.owner = os.getpid()
        self.identity = (device, inode)
        try:
            self._validate()
        except BaseException:
            os.close(self.fd)
            raise

    def _validate(self):
        if os.getpid() != self.owner:
            raise PhaseError('forked presence handle must not be used')
        st = os.fstat(self.fd)
        if (not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != self.identity
                or st.st_nlink != 1 or
                os.pread(self.fd, len(self.expected) + 1, 0) != self.expected):
            raise PhaseError('presence file identity or record mismatch')

    def close(self):
        if os.getpid() != self.owner:
            raise PhaseError('forked presence handle must not be used')
        os.close(self.fd)

    @contextlib.contextmanager
    def hold(self, check):
        check()
        self._validate()
        try:
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise PhaseError('presence already held') from error
        try:
            check()
            self._validate()
            yield
        finally:
            fcntl.flock(self.fd, fcntl.LOCK_UN)

    def held_by_other(self, check):
        check()
        self._validate()
        try:
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            check()
            self._validate()
            return True
        else:
            fcntl.flock(self.fd, fcntl.LOCK_UN)
            check()
            self._validate()
            return False

class PhaseInterlock:
    def __init__(self, path, *, device, inode, nonce):
        if len(nonce) != 64 or any(c not in '0123456789abcdef' for c in nonce):
            raise PhaseError('invalid nonce')
        self.expected = b'RAM-STAGE-v1:' + nonce.encode('ascii') + b':'
        self.fd = os.open(path, os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
        self.owner = os.getpid()
        self.identity = (device, inode)
        try:
            st = os.fstat(self.fd)
            if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != self.identity or st.st_nlink != 1:
                raise PhaseError('phase file identity mismatch')
        except BaseException:
            os.close(self.fd)
            raise

    def close(self):
        if os.getpid() != self.owner:
            raise PhaseError('forked phase handle must not be used')
        os.close(self.fd)

    @contextlib.contextmanager
    def _lease(self, check, *, seconds=.1):
        if os.getpid() != self.owner:
            raise PhaseError('forked phase handle must not be used')
        end = time.monotonic() + seconds
        while True:
            check()
            if time.monotonic() >= end:
                raise PhaseError('phase lock deadline')
            try:
                fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                time.sleep(.0005)
        try:
            check()
            st = os.fstat(self.fd)
            if (st.st_dev, st.st_ino) != self.identity or st.st_nlink != 1:
                raise PhaseError('phase identity changed')
            yield
        finally:
            fcntl.flock(self.fd, fcntl.LOCK_UN)

    def _state(self):
        data = os.pread(self.fd, len(self.expected)+2, 0)
        if len(data) != len(self.expected)+1 or not data.startswith(self.expected) or data[-1:] not in (b'N', b'S', b'T'):
            raise PhaseError('bad phase record')
        return data[-1:]

    def _set(self, phase):
        if os.pwrite(self.fd, phase, len(self.expected)) != 1:
            raise PhaseError('short phase write')

    def publish_staging(self, check):
        with self._lease(check):
            if self._state() != b'N':
                raise PhaseError('invalid staging transition')
            self._set(b'S')
            check()

    def finish_staging(self, check):
        """Revoke staging even if publication raised after writing S."""
        with self._lease(check):
            state = self._state()
            if state == b'N':
                return False
            if state != b'S':
                raise PhaseError('invalid stage completion')
            self._set(b'T')
            check()
            return True

    @contextlib.contextmanager
    def sample_staging(self, check):
        with self._lease(check):
            if self._state() != b'S':
                raise PhaseError('not staging')
            yield
            check()
            if self._state() != b'S':
                raise PhaseError('phase changed while leased')

    @contextlib.contextmanager
    def transitioning(self, check):
        # A failed spawn remains T, so it cannot be mistaken for staging.
        with self._lease(check):
            if self._state() != b'S':
                raise PhaseError('invalid spawn transition')
            self._set(b'T')
            check()
            yield
            check()
