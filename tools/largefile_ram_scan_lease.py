"""Pinned flock primitive shared by the RAM scanner and database updater.

This excludes only processes that use the same protected lock inode. The
trusted coordinator supplies fresh path identity pins and must hold the lock
through staging, scanner lifetime, and cleanup. A duplicated descriptor shares
the lock's open-file description, so an exec'd scanner keeps the lock if the
coordinator exits first. This module does not verify cgroup/backing cleanup,
enforce a RAM ceiling, or exclude unmanaged ClamAV entrypoints.
"""

from __future__ import annotations

import errno
import fcntl
import os
import stat
import sys
from dataclasses import dataclass


class LeaseError(RuntimeError):
    """Lease identity, acquisition, or lifecycle could not be established."""


class LeaseBusy(LeaseError):
    """Another cooperating holder owns the exact lock inode."""


@dataclass(frozen=True)
class LeasePins:
    """Values supplied by the trusted host coordinator, not by a scan client."""

    directory_device: int
    directory_inode: int
    lock_device: int
    lock_inode: int
    mount_namespace_device: int
    mount_namespace_inode: int
    owner_uid: int = 0


def _identity(st: os.stat_result) -> tuple[int, int]:
    return st.st_dev, st.st_ino


def _safe_owned(st: os.stat_result, uid: int, kind: int) -> bool:
    return (stat.S_IFMT(st.st_mode) == kind and st.st_uid == uid
            and st.st_mode & 0o077 == 0)


class ScanLease:
    """Hold an exclusive flock on a pinned coordinator lock inode.

    The coordinator owns normal release and must call :meth:`close` only
    after its scanner and cleanup work are complete. A worker descriptor is a
    duplicate of the same open-file description, not a second independent
    lock. Identity checks and flock ownership are checked separately.
    """

    def __init__(self, directory_fd: int, lock_fd: int, name: str, pins: LeasePins):
        self._directory_fd = directory_fd
        self._lock_fd = lock_fd
        self._name = name
        self._pins = pins
        self._owner_pid = os.getpid()
        self._marker_identity: tuple[int, int] | None = None
        self._marker_bytes: bytes | None = None

    @classmethod
    def acquire(cls, directory_fd: int, name: str, pins: LeasePins) -> ScanLease:
        if sys.platform != "linux":
            raise LeaseError("lease primitive requires Linux")
        if (not isinstance(name, str) or not name or name in (".", "..")
                or "/" in name or "\x00" in name):
            raise LeaseError("lock name must be one path component")
        if not all(hasattr(os, flag) for flag in ("O_NOFOLLOW", "O_CLOEXEC", "O_NONBLOCK")):
            raise LeaseError("required safe open flags unavailable")
        dir_copy = -1
        lock_fd = -1
        try:
            dir_copy = os.dup(directory_fd)
            os.set_inheritable(dir_copy, False)
            cls._check_directory(dir_copy, pins)
            lock_fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                              dir_fd=dir_copy)
            cls._check_lock(dir_copy, lock_fd, name, pins)
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as error:
                if error.errno in (errno.EACCES, errno.EAGAIN):
                    raise LeaseBusy("scan/update lease is already held") from error
                raise
            # Recheck path, inode, ownership and namespace after acquiring the
            # lock.  This detects replacement but cannot stop privileged races.
            cls._check_directory(dir_copy, pins)
            cls._check_lock(dir_copy, lock_fd, name, pins)
            return cls(dir_copy, lock_fd, name, pins)
        except BaseException as error:
            if lock_fd >= 0:
                os.close(lock_fd)
            if dir_copy >= 0:
                os.close(dir_copy)
            # Cancellation and unexpected exceptions must release both
            # descriptors without being converted into ordinary lease errors.
            if not isinstance(error, OSError):
                raise
            raise LeaseError("could not acquire pinned scan lease") from error

    @staticmethod
    def _check_directory(fd: int, pins: LeasePins) -> None:
        st = os.fstat(fd)
        if not _safe_owned(st, pins.owner_uid, stat.S_IFDIR):
            raise LeaseError("lease directory is not protected and trusted-owned")
        if _identity(st) != (pins.directory_device, pins.directory_inode):
            raise LeaseError("lease directory identity mismatch")
        ns = os.stat("/proc/self/ns/mnt")
        if _identity(ns) != (pins.mount_namespace_device, pins.mount_namespace_inode):
            raise LeaseError("mount namespace identity mismatch")

    @staticmethod
    def _check_lock(dir_fd: int, fd: int, name: str, pins: LeasePins) -> None:
        st = os.fstat(fd)
        if (not _safe_owned(st, pins.owner_uid, stat.S_IFREG) or st.st_nlink != 1
                or st.st_size != 0):
            raise LeaseError("lease file is not a protected single-link regular file")
        expected = pins.lock_device, pins.lock_inode
        if _identity(st) != expected:
            raise LeaseError("lease descriptor identity mismatch")
        current = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        if not _safe_owned(current, pins.owner_uid, stat.S_IFREG) or current.st_nlink != 1:
            raise LeaseError("lease path is not a protected single-link regular file")
        if _identity(current) != expected:
            raise LeaseError("lease path was replaced")

    def validate_identity(self) -> None:
        """Recheck identity only; this does not prove flock is still held."""
        if os.getpid() != self._owner_pid:
            raise LeaseError("lease object belongs to a different process")
        if self._lock_fd < 0:
            raise LeaseError("lease already released")
        try:
            self._check_directory(self._directory_fd, self._pins)
            self._check_lock(self._directory_fd, self._lock_fd, self._name, self._pins)
        except OSError as error:
            raise LeaseError("lease identity could not be rechecked") from error

    @property
    def lock_fd(self) -> int:
        """Return the coordinator's private descriptor without duplicating it."""
        if os.getpid() != self._owner_pid or self._lock_fd < 0:
            raise LeaseError("lease descriptor is unavailable to this process")
        return self._lock_fd

    @property
    def lock_identity(self) -> tuple[int, int]:
        return self._pins.lock_device, self._pins.lock_inode

    def duplicate_for_worker(self) -> int:
        """Return a CLOEXEC duplicate for explicit subprocess pass_fds handoff."""
        self.validate_identity()
        self.assert_lock_held()
        try:
            fd = os.dup(self._lock_fd)
            os.set_inheritable(fd, False)
            return fd
        except OSError as error:
            raise LeaseError("could not duplicate the pinned lease for its worker") from error

    def assert_lock_held(self) -> None:
        """Reassert an exclusive nonblocking flock on this open-file description."""
        if os.getpid() != self._owner_pid or self._lock_fd < 0:
            raise LeaseError("lease is unavailable to this process")
        try:
            fcntl.flock(self._lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            if error.errno in (errno.EACCES, errno.EAGAIN):
                raise LeaseBusy("scan/update lease is no longer held") from error
            raise LeaseError("scan/update flock could not be reasserted") from error

    @property
    def marker_identity(self) -> tuple[int, int] | None:
        return self._marker_identity

    def create_active_marker(self, payload: bytes) -> tuple[int, int]:
        """Create a crash-visible active.json latch while holding the lease.

        A failed run intentionally leaves this marker in place. Cooperating
        scanners refuse it and the updater's O_EXCL creation also fails, so
        recovery must inspect and explicitly clear stale state.
        """
        self.validate_identity()
        self.assert_lock_held()
        if (not isinstance(payload, bytes) or not payload or len(payload) > 16384
                or self._marker_identity is not None):
            raise LeaseError("invalid or duplicate active marker request")
        fd = -1
        try:
            fd = os.open("active.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                         os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=self._directory_fd)
            marker = os.fstat(fd)
            if (not _safe_owned(marker, self._pins.owner_uid, stat.S_IFREG) or
                    marker.st_nlink != 1 or marker.st_size != 0):
                raise LeaseError("new active marker is not a private regular file")
            self._marker_identity = _identity(marker)
            self._marker_bytes = payload
            view = memoryview(payload)
            while view:
                count = os.write(fd, view)
                if count <= 0:
                    raise LeaseError("active marker write was incomplete")
                view = view[count:]
            os.fsync(fd)
            os.fsync(self._directory_fd)
            self.validate_active_marker()
            self.assert_lock_held()
            return self._marker_identity
        except BaseException as error:
            if isinstance(error, OSError):
                if error.errno == errno.EEXIST:
                    raise LeaseError("active.json already exists; recovery review is required") from error
                raise LeaseError("could not create a durable active scan marker") from error
            raise
        finally:
            if fd >= 0:
                os.close(fd)

    def validate_active_marker(self) -> tuple[int, int]:
        """Verify the exact marker created by this process; never adopt one."""
        self.validate_identity()
        self.assert_lock_held()
        if self._marker_identity is None or self._marker_bytes is None:
            raise LeaseError("this scan lease has no active marker")
        try:
            current = os.stat("active.json", dir_fd=self._directory_fd,
                              follow_symlinks=False)
            if (not _safe_owned(current, self._pins.owner_uid, stat.S_IFREG) or
                    current.st_nlink != 1 or _identity(current) != self._marker_identity):
                raise LeaseError("active scan marker identity changed")
            fd = os.open("active.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                         dir_fd=self._directory_fd)
            try:
                opened = os.fstat(fd)
                if (not _safe_owned(opened, self._pins.owner_uid, stat.S_IFREG) or
                        opened.st_nlink != 1 or _identity(opened) != self._marker_identity):
                    raise LeaseError("active scan marker was replaced")
                data = bytearray()
                while len(data) <= len(self._marker_bytes):
                    chunk = os.read(fd, len(self._marker_bytes) + 1 - len(data))
                    if not chunk:
                        break
                    data.extend(chunk)
                if bytes(data) != self._marker_bytes:
                    raise LeaseError("active scan marker content changed")
            finally:
                os.close(fd)
        except OSError as error:
            raise LeaseError("active scan marker could not be rechecked") from error
        return self._marker_identity

    def clear_active_marker(self) -> None:
        """Remove the owned marker after the caller verified scanner cleanup."""
        identity = self.validate_active_marker()
        try:
            current = os.stat("active.json", dir_fd=self._directory_fd,
                              follow_symlinks=False)
            if _identity(current) != identity:
                raise LeaseError("active scan marker changed before removal")
            os.unlink("active.json", dir_fd=self._directory_fd)
            os.fsync(self._directory_fd)
        except OSError as error:
            raise LeaseError("active scan marker could not be cleared durably") from error
        self._marker_identity = None
        self._marker_bytes = None

    def close(self) -> None:
        """Release the coordinator's descriptors exactly once.

        Call only after independently checking the owned worker/backing cleanup.
        The worker's inherited duplicate, if still open, continues to hold the
        same flock until that descriptor is closed.
        """
        if os.getpid() != self._owner_pid:
            raise LeaseError("lease object belongs to a different process")
        failures = []
        for field in ("_directory_fd", "_lock_fd"):
            fd = getattr(self, field)
            if fd < 0:
                continue
            setattr(self, field, -1)
            try:
                os.close(fd)
            except OSError as error:
                failures.append(f"{field}: {error}")
        if failures:
            raise LeaseError("lease descriptor close failed: " + "; ".join(failures))

    def release_after_cleanup(self, *, owned_scope_empty: bool, backing_released: bool) -> None:
        """Reject booleans as cleanup proof; use close after coordinator checks."""
        if os.getpid() != self._owner_pid:
            raise LeaseError("lease object belongs to a different process")
        raise LeaseError("cleanup cannot be independently verified; lease retained")
