"""Disconnected database snapshot experiment; never use for admission.

No production caller is registered. A snapshot is not proof of the files
ClamAV loaded, machine-wide update exclusion, host-memory safety, or immunity
to privileged writers. In particular it does not reproduce pathname-sensitive
official-database selection, readdir load order, CVD/CLD precedence, separate
certificate selection or all directory-loader rules. This diagnostic handles
flat regular-file directories only and deliberately refuses all other content
instead of omitting it. The caller must not use it to load or qualify an engine.
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
import re
import stat
import sys
import uuid


class SnapshotError(RuntimeError):
    pass


_ENABLED = False  # Diagnostic tests must opt in; never enable in a release.
_MANIFEST = ".clamav-snapshot-manifest.json"
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_CHUNK = 1024 * 1024


def _name(value: str) -> str:
    if not isinstance(value, str) or value in ("", ".", "..", _MANIFEST):
        raise SnapshotError("invalid or reserved file name")
    if "/" in value or "\x00" in value:
        raise SnapshotError("file name must be a single component")
    try:
        value.encode("utf-8", "strict")
    except UnicodeError as error:
        raise SnapshotError("file name must be UTF-8") from error
    return value


def _stamp(st: os.stat_result) -> tuple[int, ...]:
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_nlink,
            st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _identity(st: os.stat_result) -> tuple[int, int]:
    return st.st_dev, st.st_ino


def _trusted_directory(fd: int, identity: tuple[int, int], owner: int) -> os.stat_result:
    st = os.fstat(fd)
    if (not stat.S_ISDIR(st.st_mode) or st.st_uid != owner or st.st_mode & 0o022
            or (st.st_dev, st.st_ino) != identity):
        raise SnapshotError("untrusted directory identity or permissions")
    return st


def _assert_guard(guard: object) -> None:
    """Caller assertion only; this does not authenticate the coordinator."""
    check = getattr(guard, "assert_held", None)
    if not callable(check) or check() is not True:
        raise SnapshotError("coordinator guard not held")


def _regular_source(st: os.stat_result, owner_uid: int) -> bool:
    return (stat.S_ISREG(st.st_mode) and st.st_uid == owner_uid
            and not st.st_mode & 0o022 and st.st_nlink == 1 and st.st_size >= 0)


def _verify_copied_file(directory_fd: int, name: str, expected_identity: tuple[int, int],
                        expected_size: int, expected_digest: str, owner_uid: int,
                        guard: object) -> None:
    """Reopen and hash the actual copy before publishing it.

    Directory/file identities and pre-open metadata checks are meaningful only
    under the trusted-directory/coordinator assumption. A privileged writer
    can still race these observations or mutate a file after this function.
    """
    before_path = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
    if (not _regular_source(before_path, owner_uid)
            or _identity(before_path) != expected_identity
            or before_path.st_size != expected_size):
        raise SnapshotError("copied database path identity or type changed")
    descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                         dir_fd=directory_fd)
    try:
        before = os.fstat(descriptor)
        if _stamp(before) != _stamp(before_path):
            raise SnapshotError("copied database changed while reopening")
        digest = hashlib.sha256()
        remaining = expected_size
        while remaining:
            _assert_guard(guard)
            chunk = os.read(descriptor, min(_CHUNK, remaining))
            if not chunk:
                raise SnapshotError("short copied database read")
            digest.update(chunk)
            remaining -= len(chunk)
        if (os.read(descriptor, 1) or _stamp(os.fstat(descriptor)) != _stamp(before)
                or _stamp(os.stat(name, dir_fd=directory_fd, follow_symlinks=False)) != _stamp(before)):
            raise SnapshotError("copied database changed during verification")
        if digest.hexdigest() != expected_digest:
            raise SnapshotError("copied database digest mismatch")
    finally:
        os.close(descriptor)


def _rename_noreplace(directory_fd: int, old: str, new: str) -> None:
    """Linux renameat2: never replace a previous snapshot."""
    libc = ctypes.CDLL(None, use_errno=True)
    rename = getattr(libc, "renameat2", None)
    if rename is None:
        raise SnapshotError("atomic no-replace publication unavailable")
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int,
                       ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(directory_fd, os.fsencode(old), directory_fd, os.fsencode(new), 1) != 0:
        value = ctypes.get_errno()
        raise SnapshotError(f"atomic publication failed: {os.strerror(value)}")


def create_snapshot(*, source_fd: int, destination_fd: int,
                    source_identity: tuple[int, int], destination_identity: tuple[int, int],
                    owner_uid: int, expected_sha256: dict[str, str],
                    byte_limit: int, guard: object, final_name: str) -> dict:
    """Copy an explicitly enumerated flat database into a new private directory.

    Caller owns both directory FDs and supplies trusted identity pins and a
    guard. A guard result is a caller assertion, not lock or lifecycle proof.
    A failure may leave an unpublished private temporary directory for review;
    a failure after rename may leave a published snapshot of uncertain durability.
    This function never deletes source data or replaces a previous snapshot.
    """
    if not _ENABLED or sys.platform != "linux":
        raise SnapshotError("database snapshot draft is disabled")
    if not all(hasattr(os, flag) for flag in ("O_NOFOLLOW", "O_CLOEXEC", "O_NONBLOCK", "O_DIRECTORY")):
        raise SnapshotError("required Linux safety flags unavailable")
    if type(owner_uid) is not int or owner_uid < 0 or type(byte_limit) is not int or byte_limit <= 0:
        raise SnapshotError("invalid owner or byte limit")
    if not isinstance(expected_sha256, dict) or not 1 <= len(expected_sha256) <= 4096:
        raise SnapshotError("invalid database file manifest")
    final_name = _name(final_name)
    for name, digest in expected_sha256.items():
        _name(name)
        if not isinstance(digest, str) or _DIGEST.fullmatch(digest) is None:
            raise SnapshotError("invalid expected database digest")
    _assert_guard(guard)
    source_stat = _trusted_directory(source_fd, source_identity, owner_uid)
    destination_stat = _trusted_directory(destination_fd, destination_identity, owner_uid)
    if (source_stat.st_dev, source_stat.st_ino) == (destination_stat.st_dev, destination_stat.st_ino):
        raise SnapshotError("source and destination directories are identical")
    names = sorted(expected_sha256)
    if sorted(os.listdir(source_fd)) != names:
        raise SnapshotError("source database membership differs from manifest")
    temporary = ".clamav-db-snapshot-" + uuid.uuid4().hex
    os.mkdir(temporary, 0o700, dir_fd=destination_fd)
    temp_fd = os.open(temporary, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                      dir_fd=destination_fd)
    total = 0
    entries = []
    try:
        _trusted_directory(temp_fd, _identity(os.fstat(temp_fd)), owner_uid)
        for name in names:
            _assert_guard(guard)
            before_path = os.stat(name, dir_fd=source_fd, follow_symlinks=False)
            if not _regular_source(before_path, owner_uid):
                raise SnapshotError("source entry is not a protected single-link regular file")
            # This pre-stat avoids intentionally opening an observed device or
            # FIFO. It is not atomic with open; the directory and updater must
            # remain trusted/coordinated throughout the operation.
            source = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                             dir_fd=source_fd)
            try:
                before = os.fstat(source)
                if not _regular_source(before, owner_uid) or _stamp(before) != _stamp(before_path):
                    raise SnapshotError("source entry changed while opening")
                total += before.st_size
                if total > byte_limit:
                    raise SnapshotError("database snapshot exceeds byte limit")
                out = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                              0o600, dir_fd=temp_fd)
                try:
                    digest = hashlib.sha256()
                    remaining = before.st_size
                    while remaining:
                        _assert_guard(guard)
                        chunk = os.read(source, min(_CHUNK, remaining))
                        if not chunk:
                            raise SnapshotError("short database read")
                        digest.update(chunk)
                        view = memoryview(chunk)
                        while view:
                            written = os.write(out, view)
                            if written <= 0:
                                raise SnapshotError("short database write")
                            view = view[written:]
                        remaining -= len(chunk)
                    if os.read(source, 1) or _stamp(os.fstat(source)) != _stamp(before):
                        raise SnapshotError("source database changed while copying")
                    if digest.hexdigest() != expected_sha256[name]:
                        raise SnapshotError("source database digest mismatch")
                    os.fchmod(out, 0o400)
                    os.fsync(out)
                    output_stat = os.fstat(out)
                    if not _regular_source(output_stat, owner_uid) or output_stat.st_size != before.st_size:
                        raise SnapshotError("copied database type or size invalid")
                    entries.append({"name": name, "bytes": before.st_size,
                                    "sha256": digest.hexdigest()})
                finally:
                    os.close(out)
                _verify_copied_file(temp_fd, name, _identity(output_stat), before.st_size,
                                    expected_sha256[name], owner_uid, guard)
            finally:
                os.close(source)
        _assert_guard(guard)
        if sorted(os.listdir(source_fd)) != names or _stamp(os.fstat(source_fd)) != _stamp(source_stat):
            raise SnapshotError("source directory changed while copying")
        _trusted_directory(destination_fd, destination_identity, owner_uid)
        manifest = json.dumps({"version": 1, "files": entries}, sort_keys=True,
                              separators=(",", ":")).encode("utf-8") + b"\n"
        descriptor = os.open(_MANIFEST, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                             0o600, dir_fd=temp_fd)
        try:
            view = memoryview(manifest)
            while view:
                written = os.write(descriptor, view)
                if written <= 0:
                    raise SnapshotError("short snapshot manifest write")
                view = view[written:]
            os.fchmod(descriptor, 0o400)
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        os.fsync(temp_fd)
        _assert_guard(guard)
        _rename_noreplace(destination_fd, temporary, final_name)
        os.fsync(destination_fd)
        return {"name": final_name, "files": len(entries), "bytes": total,
                "manifest_sha256": hashlib.sha256(manifest).hexdigest(),
                "scope": "diagnostic snapshot; not loaded-engine or immutability proof"}
    except OSError as error:
        raise SnapshotError(f"snapshot filesystem error: {error}") from error
    finally:
        os.close(temp_fd)
