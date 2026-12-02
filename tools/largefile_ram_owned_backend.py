"""Explicit private owned-mincore bridge for the controlled RAM verifier.

This is not automatic kernel detection or a general embedding API. The trusted
host launcher supplies initial-user-namespace provenance, non-idmapped ordinary
tmpfs, immutable native code, no swap/MCL_FUTURE, completed producer writes and
exclusive backing/credential custody. Snapshots cannot establish those promises.
Only the fixed RRB-v1 scalar interface crosses ctypes; native custody never does.
"""
import ctypes
import hashlib
import os
from pathlib import Path
import stat
import sys


METHOD = 'linux-owned-mincore-bridge-v1'
WORDS = 128
CAP = 55 << 30
_MODULES = []  # Deliberate process-life code/path pins, never dlclose/FD retry.


class ResidencyObservationError(RuntimeError):
    def __init__(self, message, observation):
        super().__init__(message)
        self.observation = observation


def _ordinary_process(pid):
    if os.getpid() != pid or sorted(p.name for p in Path('/proc/self/task').iterdir()) != [str(pid)]:
        raise RuntimeError('owned-mincore requires the original single ordinary main thread; fork refused')


def _native_abi():
    if (sys.platform != 'linux' or os.uname().machine != 'x86_64' or sys.byteorder != 'little' or
            ctypes.sizeof(ctypes.c_void_p) != 8 or ctypes.sizeof(ctypes.c_long) != 8 or
            ctypes.sizeof(ctypes.c_int) != 4 or ctypes.sizeof(ctypes.c_uint64) != 8):
        raise RuntimeError('owned-mincore requires native Linux x86-64 LP64')


def _snapshot(value):
    return (value.st_dev, value.st_ino, value.st_size, value.st_mode,
            value.st_uid, value.st_gid, value.st_mtime_ns, value.st_ctime_ns)


def _load_pinned_library(path, expected):
    if (not isinstance(path, Path) or not path.is_absolute() or
            type(expected) is not str or len(expected) != 64 or
            any(c not in '0123456789abcdef' for c in expected)):
        raise RuntimeError('absolute immutable bridge path and independent lowercase SHA256 required')
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    pinned = False
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= 64 << 20:
            raise RuntimeError('invalid or oversized native bridge')
        digest = hashlib.sha256()
        position = 0
        while position < before.st_size:
            block = os.pread(fd, min(1 << 20, before.st_size - position), position)
            if not block:
                raise RuntimeError('short native bridge read')
            digest.update(block)
            position += len(block)
        if digest.hexdigest() != expected or _snapshot(os.fstat(fd)) != _snapshot(before):
            raise RuntimeError('native bridge hash or identity mismatch')
        # Keep the actual loader pathname resolvable for RPC's independent pin.
        # The trusted deployment prevents mutation through other file handles.
        handle = ctypes.CDLL(f'/proc/self/fd/{fd}', mode=os.RTLD_NOW | os.RTLD_LOCAL, use_errno=True)
        _MODULES.append((handle, fd))
        pinned = True
        if _snapshot(os.fstat(fd)) != _snapshot(before):
            raise RuntimeError('native bridge changed during load')
        call = handle.rrb_observe_v1
        call.argtypes = [ctypes.c_int, ctypes.c_uint64, ctypes.c_int, ctypes.c_uint64,
                         ctypes.c_uint64, ctypes.POINTER(ctypes.c_uint64), ctypes.c_uint64]
        call.restype = ctypes.c_int
        return call
    finally:
        if not pinned:
            os.close(fd)


def _signed(word):
    return ctypes.c_int64(word).value


def _decode(words):
    # Numeric enums are versioned by ram_residency_bridge.h. Preserve all scalar
    # fields for failure diagnosis; no pointer, token or FD number is exported.
    indexes = {
        'bridge_status': 2, 'quarantined': 4, 'observer_called': 5,
        'observer_return': 6, 'preflight_status': 8, 'namespace_binding_ok': 14,
        'held_fd_count': 19, 'expected_bytes': 21, 'expected_namespace_dev': 22,
        'expected_namespace_ino': 23, 'duplicate_namespace_dev': 24,
        'duplicate_namespace_ino': 25, 'owner_status': 26,
        'metadata_stable': 33, 'context_stable': 34, 'namespace_dev': 35,
        'namespace_ino': 36, 'device': 37, 'inode': 38, 'bytes': 39,
        'allocated_bytes': 40, 'page_size': 41, 'expected_pages': 42,
        'inode_uid': 43, 'proof_observation': 44, 'cleanup': 45,
        'map_status': 46, 'borrow_status': 47, 'return_status': 48,
        'finish_status': 49, 'handoff_status': 50, 'retained_valid': 57,
        'inspected_pages': 59, 'resident_pages': 60, 'retained_kind': 63,
        'retained_disposition': 64, 'retained_phase': 65, 'retained_reason': 66,
        'unmap_attempted': 67, 'retained_obligation': 69,
        'retained_backing_bytes': 70, 'retained_allocated_bytes': 71,
        'retained_device': 72, 'retained_inode': 73, 'terminal_status': 74,
        'origin_pid': 75, 'current_pid': 76, 'terminal_record_present': 77,
        'fork_refused': 78,
    }
    record = {name: words[index] for name, index in indexes.items()}
    for name, index in {'cancel_disable_error': 9, 'cancel_restore_error': 10,
                        'dup_backing_errno': 11, 'dup_namespace_errno': 12,
                        'namespace_stat_errno': 13, 'close_backing_errno': 16,
                        'close_namespace_errno': 18, 'owner_errno': 27,
                        'map_errno': 61, 'mincore_errno': 62, 'unmap_errno': 68}.items():
        record[name] = _signed(words[index])
    record.update(method=METHOD, abi_version=words[0], raw_words=words,
                  passed=False, cleanup_success=words[20] == 1, range_offset=0,
                  range_bytes=words[21], payload_read=False, continuous_residency_proven=False)
    return record


class OwnedMincoreBackend:
    def __init__(self, library, library_sha256, initial_userns_fd, namespace_dev, namespace_ino):
        _native_abi()
        self._pid = os.getpid()
        _ordinary_process(self._pid)
        if (type(initial_userns_fd) is not int or not 0 <= initial_userns_fd <= 0x7fffffff or
                any(type(value) is not int or not 0 < value < 1 << 64
                    for value in (namespace_dev, namespace_ino))):
            raise RuntimeError('invalid trusted namespace descriptor or identity')
        identity = os.fstat(initial_userns_fd)
        if (identity.st_dev, identity.st_ino) != (namespace_dev, namespace_ino):
            raise RuntimeError('namespace descriptor differs from launcher binding')
        self._namespace = initial_userns_fd  # Borrowed, caller keeps stable/open.
        self._namespace_dev, self._namespace_ino = namespace_dev, namespace_ino
        self.library_sha256 = library_sha256
        self._terminal = None
        self._call = _load_pinned_library(library, library_sha256)

    def observe(self, fd, length):
        if self._terminal is not None:
            raise ResidencyObservationError('owned residency backend is terminal; no retry', dict(self._terminal))
        _ordinary_process(self._pid)
        if type(fd) is not int or not 0 <= fd <= 0x7fffffff or type(length) is not int or not 0 < length <= CAP:
            raise RuntimeError('invalid owned residency descriptor or extent')
        output = (ctypes.c_uint64 * WORDS)(*([0xA5A5A5A5A5A5A5A5] * WORDS))
        saved = ctypes.get_errno()
        try:
            result = self._call(fd, length, self._namespace, self._namespace_dev,
                                self._namespace_ino, output, WORDS)
        finally:
            ctypes.set_errno(saved)
        values = list(output)
        record = _decode(values)
        record['bridge_sha256'] = self.library_sha256
        record['native_return'] = result
        protocol_ok = (values[:2] == [1, WORDS] and result in (0, 1) and
                       values[3] in (0, 1) and values[3] == result and
                       values[4] in (0, 1) and values[20] in (0, 1) and
                       values[79] == 0 and not any(values[118:]))
        if not protocol_ok:
            record['cleanup_success'] = False
            self._terminal = record
            raise ResidencyObservationError('invalid native bridge result; custody unconfirmed', record)
        successful = (result == 1 and values[2] == 1 and values[4] == 0 and
                      all(values[i] == 1 for i in (5, 6, 7, 14, 15, 17, 20, 26, 28, 29,
                                                  30, 31, 32, 33, 34, 44, 45, 51, 52, 53, 54)) and
                      not any(values[i] for i in (8, 9, 10, 11, 12, 13, 16, 18, 19, 27,
                                                  46, 47, 48, 49, 57, 61, 62, 69, 74, 77, 78)) and
                      values[21] == values[39] == values[58] == length and
                      values[22] == values[24] == values[35] == self._namespace_dev and
                      values[23] == values[25] == values[36] == self._namespace_ino and
                      values[41] > 0 and values[42] == values[59] == values[60] ==
                      (length + values[41] - 1) // values[41] and
                      values[75] == values[76] == self._pid)
        if not successful:
            if values[4] or not record['cleanup_success'] or result == 1:
                self._terminal = record
            raise ResidencyObservationError('owned residency or checked bridge cleanup refused', record)
        record['passed'] = True
        return record
