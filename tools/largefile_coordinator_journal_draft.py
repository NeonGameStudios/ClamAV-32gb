"""Disabled draft: durable quarantine evidence, never an admission decision.

This module is deliberately disconnected from the scanner and coordinator. A
missing, malformed, stale or inaccessible journal is UNKNOWN, not clean. DIRTY
and UNKNOWN both require quarantine. Publishing a record cannot authorize work;
an independently designed and verified recovery/provisioning protocol is needed.

The future caller must already hold a separately verified exclusive lease and
must establish a root-owned, protected directory and trusted pins. This module
does not acquire a lock, establish protection, verify process death, recover a
run, or provide a clean/clear operation. Filesystem and storage durability must
be qualified separately. Never accept the pins from an untrusted client.
"""

import ctypes
import errno
import json
import os
import re
import secrets
import stat
import sys
from dataclasses import dataclass


_ENABLED = False
_RECORD = "coordinator-dirty.json"
_MAX_RECORD = 4096
_RENAME_NOREPLACE = 1


@dataclass(frozen=True)
class Pins:
    directory_dev: int
    directory_ino: int
    owner_uid: int
    mount_ns_dev: int
    mount_ns_ino: int
    boot_id: str


def _check_enabled():
    if not _ENABLED or sys.platform != "linux":
        raise RuntimeError("coordinator journal draft is disabled")


def _check_directory(directory_fd, pins):
    directory = os.fstat(directory_fd)
    namespace = os.stat("/proc/self/ns/mnt")
    if (not stat.S_ISDIR(directory.st_mode)
            or (directory.st_dev, directory.st_ino) != (pins.directory_dev, pins.directory_ino)
            or directory.st_uid != pins.owner_uid
            or directory.st_mode & 0o022
            or (namespace.st_dev, namespace.st_ino) != (pins.mount_ns_dev, pins.mount_ns_ino)):
        raise ValueError("untrusted directory or mount namespace")
    if not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", pins.boot_id):
        raise ValueError("invalid boot pin")


def _validated_record(record, pins):
    keys = {"version", "state", "boot_id", "run_id", "unit", "cgroup_dev", "cgroup_ino"}
    if not isinstance(record, dict) or set(record) != keys:
        raise ValueError("invalid journal fields")
    if type(record["version"]) is not int or record["version"] != 1 or record["state"] != "DIRTY":
        raise ValueError("invalid journal state")
    if record["boot_id"] != pins.boot_id:
        raise ValueError("stale boot")
    if not isinstance(record["run_id"], str) or not re.fullmatch(r"[0-9a-f]{64}", record["run_id"]):
        raise ValueError("invalid run ID")
    if not isinstance(record["unit"], str) or not re.fullmatch(r"[A-Za-z0-9_.@-]{1,200}", record["unit"]):
        raise ValueError("invalid unit")
    if any(type(record[k]) is not int or record[k] <= 0 for k in ("cgroup_dev", "cgroup_ino")):
        raise ValueError("invalid cgroup pins")
    return record


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate journal key")
        result[key] = value
    return result


def _identity(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid, st.st_nlink,
            st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def inspect_quarantine(directory_fd, pins):
    """Return DIRTY or UNKNOWN; neither permits a run or proves recovery."""
    _check_enabled()
    try:
        _check_directory(directory_fd, pins)
        # Pin and check the inode without opening an arbitrary device for I/O.
        # This assumes a trusted procfs; it does not establish that trust.
        path_fd = os.open(_RECORD, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC,
                          dir_fd=directory_fd)
        try:
            before = os.fstat(path_fd)
            if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                    or before.st_uid != pins.owner_uid or before.st_mode & 0o077):
                raise ValueError("untrusted journal")
            fd = os.open(f"/proc/self/fd/{path_fd}", os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK)
            try:
                if _identity(before) != _identity(os.fstat(fd)):
                    raise ValueError("journal changed before read")
                data = b""
                while len(data) <= _MAX_RECORD:
                    chunk = os.read(fd, _MAX_RECORD + 1 - len(data))
                    if not chunk:
                        break
                    data += chunk
                if len(data) > _MAX_RECORD:
                    raise ValueError("oversized journal")
                after = os.fstat(fd)
                entry = os.stat(_RECORD, dir_fd=directory_fd, follow_symlinks=False)
                if (_identity(before) != _identity(after)
                        or _identity(after) != _identity(os.fstat(path_fd))
                        or _identity(after) != _identity(entry)):
                    raise ValueError("journal changed while reading")
            finally:
                os.close(fd)
            _validated_record(json.loads(data.decode("utf-8"), object_pairs_hook=_unique_pairs), pins)
            _check_directory(directory_fd, pins)
            return "DIRTY"
        finally:
            os.close(path_fd)
    except (OSError, ValueError, TypeError, UnicodeError, RecursionError):
        return "UNKNOWN"


def publish_quarantine(directory_fd, pins, record):
    """Add a DIRTY record without replacing an existing entry; never grant access.

    A successful return means only that the file and directory fsync calls
    completed. Any exception, including one after rename, leaves uncertainty;
    callers must quarantine. The temp file is intentionally retained on failure.
    """
    _check_enabled()
    _check_directory(directory_fd, pins)
    _validated_record(record, pins)
    encoded = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    if len(encoded) > _MAX_RECORD:
        raise ValueError("oversized journal")
    temporary = ".coordinator-dirty-" + secrets.token_hex(16)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(temporary, flags, 0o600, dir_fd=directory_fd)
    try:
        created = os.fstat(fd)
        if not stat.S_ISREG(created.st_mode) or created.st_nlink != 1 or created.st_uid != pins.owner_uid:
            raise ValueError("untrusted temporary journal")
        offset = 0
        while offset < len(encoded):
            written = os.write(fd, encoded[offset:])
            if written <= 0:
                raise OSError(errno.EIO, "short journal write")
            offset += written
        os.fsync(fd)
    finally:
        os.close(fd)
    _check_directory(directory_fd, pins)
    libc = ctypes.CDLL(None, use_errno=True)
    rename = libc.renameat2
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(directory_fd, os.fsencode(temporary), directory_fd, os.fsencode(_RECORD), _RENAME_NOREPLACE):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    os.fsync(directory_fd)
