#!/usr/bin/env python3
"""Observe a fully written, resident, no-swap tmpfs input before hashing it.

Requires native Linux x86-64 LP64. Cachestat remains the default; an explicitly
selected private owned-mincore bridge is available for qualified deployments.
The caller must finish all writes and exclude mutation and swap throughout.
Snapshots do not prove sustained residency, scanner RSS or scan completion.
"""

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import stat
import sys


# Verified Linux v6.5 native x86-64 ABI, not an architecture-wide fallback:
# https://raw.githubusercontent.com/torvalds/linux/v6.5/arch/x86/entry/syscalls/syscall_64.tbl
# The common cachestat entry is 451; x32/other ABIs are explicitly refused.
# https://raw.githubusercontent.com/torvalds/linux/v6.5/include/uapi/linux/mman.h
_X86_64_CACHESTAT = 451
_CACHE_FIELDS = ("nr_cache", "nr_dirty", "nr_writeback", "nr_evicted", "nr_recently_evicted")


class _CacheRange(ctypes.Structure):
    _fields_ = [("off", ctypes.c_uint64), ("len", ctypes.c_uint64)]


class _CacheStats(ctypes.Structure):
    _fields_ = [(name, ctypes.c_uint64) for name in _CACHE_FIELDS]


def _require_native_abi() -> None:
    if (sys.platform != "linux" or os.uname().machine != "x86_64" or
            sys.byteorder != "little" or ctypes.sizeof(ctypes.c_void_p) != 8 or
            ctypes.sizeof(ctypes.c_long) != 8 or ctypes.sizeof(ctypes.c_size_t) != 8 or
            ctypes.sizeof(ctypes.c_int) != 4 or ctypes.sizeof(ctypes.c_uint) != 4 or
            ctypes.sizeof(ctypes.c_uint64) != 8 or
            ctypes.sizeof(_CacheRange) != 16 or ctypes.sizeof(_CacheStats) != 40 or
            _CacheRange.off.offset != 0 or _CacheRange.len.offset != 8 or
            tuple(getattr(_CacheStats, name).offset for name in _CACHE_FIELDS) != (0, 8, 16, 24, 32)):
        raise RuntimeError("native Linux x86-64 LP64 cachestat ABI is required")


def meminfo() -> dict[str, int]:
    wanted = {"MemAvailable", "Shmem"}
    values = {}
    for line in Path("/proc/meminfo").read_text(encoding="ascii").splitlines():
        name, _, value = line.partition(":")
        if name in wanted:
            values[name] = int(value.strip().split()[0]) * 1024
    return values


def _no_swap() -> None:
    # Bounded binary metadata, separate EOF and mandatory context-manager close.
    # Read/open/close errors propagate; no one-line/malformed-header shortcut.
    with open("/proc/swaps", "rb", buffering=0) as swaps:
        header = swaps.readline(256)
        if (not header.endswith(b"\n") or
                header.split() != [b"Filename", b"Type", b"Size", b"Used", b"Priority"]):
            raise RuntimeError("unknown or incomplete swap-table header")
        if swaps.read(1) != b"":
            raise RuntimeError("swap table is nonempty or has extra metadata")
    # Successful return requires the stream close above to have succeeded.


def _descriptor_filesystem(snapshot) -> str:
    # Bind filesystem evidence to the opened inode, never to a raced pathname.
    device = f"{os.major(snapshot.st_dev)}:{os.minor(snapshot.st_dev)}"
    filesystems = set()
    for line in Path("/proc/self/mountinfo").read_text(encoding="utf-8").splitlines():
        before, separator, after = line.partition(" - ")
        fields, suffix = before.split(), after.split()
        if separator and len(fields) >= 3 and fields[2] == device:
            if not suffix:
                raise RuntimeError("malformed mounted-device metadata")
            filesystems.add(suffix[0])
    if filesystems != {"tmpfs"}:
        raise RuntimeError("descriptor's mounted device is not unambiguously tmpfs")
    return "tmpfs"


def _identity(snapshot) -> tuple:
    return (snapshot.st_dev, snapshot.st_ino, snapshot.st_size, snapshot.st_blocks,
            snapshot.st_mode, snapshot.st_uid, snapshot.st_gid, snapshot.st_nlink,
            snapshot.st_mtime_ns, snapshot.st_ctime_ns)


def residency(fd: int, length: int) -> dict[str, int]:
    """One fixed-size cache query; no payload read, mapping or owned descriptor.

    The fixed syscall binding is used only after the native ABI checks. Missing
    or denied support raises; there is no mincore, readback or alternate-number
    fallback. This low-level observation does not establish tmpfs/writes/no-swap;
    _inspect_descriptor and its caller supply those prerequisites.
    """
    _require_native_abi()
    if type(fd) is not int or not 0 <= fd <= 0x7fffffff or type(length) is not int or not 0 < length <= 0x7fffffffffffffff:
        raise RuntimeError("invalid cache-query descriptor or extent")
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        call = libc.syscall
    except (OSError, AttributeError) as error:
        raise RuntimeError("libc syscall entry is unavailable") from error
    call.argtypes = [ctypes.c_long]  # Remaining variadic arguments have explicit widths.
    call.restype = ctypes.c_long
    extent, counts = _CacheRange(0, length), _CacheStats()
    saved_errno = ctypes.get_errno()
    try:
        ctypes.set_errno(0)
        result = call(ctypes.c_long(_X86_64_CACHESTAT), ctypes.c_uint(fd),
                      ctypes.byref(extent), ctypes.byref(counts), ctypes.c_uint(0))
        error = ctypes.get_errno()
    finally:
        ctypes.set_errno(saved_errno)
    if result != 0:
        if result == -1 and error:
            raise OSError(error, "cachestat failed before input hashing")
        raise RuntimeError("cachestat returned an invalid result")
    return {name: getattr(counts, name) for name in _CACHE_FIELDS}


def inspect(path: Path, expected_bytes: int, expected_sha256: str, *, backend=None) -> dict:
    _require_native_abi()
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    return _inspect_and_close(fd, str(path), expected_bytes, expected_sha256, backend)


def inspect_fd(fd: int, expected_bytes: int, expected_sha256: str, *, backend=None,
               kernel_seals_required=False) -> dict:
    """Duplicate a retained capability; preserve its shared description offset.

    The caller retains ownership and must exclude concurrent access/mutation.
    No /proc descriptor symlink is opened. Close errors propagate, without retry.
    """
    _require_native_abi()
    owned = os.dup(fd)
    return _inspect_and_close(owned, f"fd:{fd}", expected_bytes, expected_sha256, backend,
                              kernel_seals_required=kernel_seals_required)


def _inspect_and_close(fd, label, expected_bytes, expected_sha256, backend, *, kernel_seals_required=False):
    try:
        result = _inspect_descriptor(fd, label, expected_bytes, expected_sha256, backend=backend,
                                     kernel_seals_required=kernel_seals_required)
    except BaseException as error:
        try:
            os.close(fd)  # Once only; the bridge retains its own terminal FD.
        except BaseException as close_error:
            # Keep typed proof-retention diagnostics if descriptor close fails too.
            if hasattr(error, "observation"):
                error.observation["python_descriptor_close_error"] = repr(close_error)
            raise error from close_error
        raise
    os.close(fd)  # Close failure prevents publication of a successful result.
    return result


def _inspect_descriptor(fd: int, label: str, expected_bytes: int,
                        expected_sha256: str, *, backend=None, kernel_seals_required=False) -> dict:
    if (type(expected_bytes) is not int or not 0 < expected_bytes <= 0x7fffffffffffffff or
            type(expected_sha256) is not str or len(expected_sha256) != 64 or
            any(c not in "0123456789abcdef" for c in expected_sha256)):
        raise RuntimeError("invalid expected extent or independent SHA-256")
    _no_swap()
    before = os.fstat(fd)
    if not stat.S_ISREG(before.st_mode) or before.st_size != expected_bytes:
        raise RuntimeError("regular-file type or exact size mismatch")
    if kernel_seals_required:
        from largefile_ram_sealed import require_seals
        if backend is None:
            raise RuntimeError("sealed internal-shmem backing requires native owned-mincore")
        require_seals(fd)
        # Internal memfd shmem has no ordinary mountinfo device entry.
        # The native bridge validates TMPFS_MAGIC/ownership before any readback.
        filesystem = "tmpfs"
    else:
        filesystem = _descriptor_filesystem(before)
    if before.st_blocks < 0 or before.st_blocks * 512 < expected_bytes:
        raise RuntimeError("input is not fully allocated")
    position = os.lseek(fd, 0, os.SEEK_CUR)
    try:
        if os.lseek(fd, 0, os.SEEK_HOLE) != expected_bytes:
            raise RuntimeError("input contains a sparse hole")
    finally:
        os.lseek(fd, position, os.SEEK_SET)
    page = os.sysconf("SC_PAGESIZE")
    if page <= 0:
        raise RuntimeError("invalid system page size")
    total = (expected_bytes + page - 1) // page
    # Observe before any digest construction or staged-file readback. A complete
    # cache count is meaningful only for fully written stable tmpfs with no swap.
    if backend is None:
        observed = residency(fd, expected_bytes)
        resident_pages = observed["nr_cache"]
        observation = {"method": "linux-x86_64-cachestat-v1", "range_offset": 0,
                       "range_bytes": expected_bytes, "counts": observed,
                       "payload_read": False, "continuous_residency_proven": False}
    else:
        from largefile_ram_owned_backend import OwnedMincoreBackend
        if not isinstance(backend, OwnedMincoreBackend):
            raise RuntimeError("unknown explicit residency backend")
        observation = backend.observe(fd, expected_bytes)
        resident_pages = observation["resident_pages"]
        if (observation["device"] != before.st_dev or observation["inode"] != before.st_ino or
                observation["allocated_bytes"] != before.st_blocks * 512 or
                observation["page_size"] != page or observation["expected_pages"] != total or
                resident_pages != total or not observation["passed"]):
            raise RuntimeError("owned residency observation does not bind this input")
    after_query = os.fstat(fd)
    if _identity(before) != _identity(after_query):
        raise RuntimeError("input changed during cache observation")
    if backend is None and (observed["nr_cache"] != total or observed["nr_writeback"] != 0 or
            observed["nr_evicted"] != 0 or observed["nr_recently_evicted"] != 0 or
            not 0 <= observed["nr_dirty"] <= observed["nr_cache"]):
        raise RuntimeError("input is not fully resident before hashing")
    _no_swap()
    prehash_memory = meminfo()
    digest = hashlib.sha256()
    offset = 0
    while offset < expected_bytes:
        chunk = os.pread(fd, min(1024 * 1024, expected_bytes - offset), offset)
        if not chunk:
            raise RuntimeError("short read while hashing resident input")
        digest.update(chunk)
        offset += len(chunk)
    if kernel_seals_required:
        require_seals(fd)
    after = os.fstat(fd)
    _no_swap()
    result = {
        "path": label, "filesystem": filesystem,
        "device": before.st_dev, "inode": before.st_ino,
        "links": before.st_nlink, "owner_uid": before.st_uid,
        "bytes": expected_bytes, "allocated_bytes": before.st_blocks * 512,
        "page_size": page,
        "resident_pages_before_hash": resident_pages, "total_pages": total,
        "residency_observation": observation,
        "sha256": digest.hexdigest(), "swap_entries": 0, "swap_observations": 3,
        "meminfo_before_hash_bytes": prehash_memory,
        "identity_stable": _identity(before) == _identity(after),
    }
    result["passed"] = (result["sha256"] == expected_sha256 and result["identity_stable"])
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path)
    parser.add_argument("expected_bytes", type=int)
    parser.add_argument("expected_sha256")
    parser.add_argument("--backend", choices=("cachestat", "owned-mincore"), default="cachestat")
    parser.add_argument("--bridge", type=Path)
    parser.add_argument("--bridge-sha256")
    parser.add_argument("--initial-userns-fd", type=int)
    parser.add_argument("--initial-userns-dev", type=int)
    parser.add_argument("--initial-userns-ino", type=int)
    args = parser.parse_args()
    if len(args.expected_sha256) != 64 or any(c not in "0123456789abcdef" for c in args.expected_sha256):
        parser.error("expected_sha256 must be lowercase hexadecimal SHA-256")
    try:
        backend = None
        settings = (args.bridge, args.bridge_sha256, args.initial_userns_fd,
                    args.initial_userns_dev, args.initial_userns_ino)
        if args.backend == "owned-mincore":
            if any(value is None for value in settings):
                parser.error("owned-mincore requires the bridge hash and trusted host namespace FD/dev/ino")
            from largefile_ram_owned_backend import OwnedMincoreBackend
            backend = OwnedMincoreBackend(*settings)
        elif any(value is not None for value in settings):
            parser.error("bridge/namespace settings require explicit --backend=owned-mincore")
        result = inspect(args.path, args.expected_bytes, args.expected_sha256, backend=backend)
    except (OSError, RuntimeError) as error:
        failed = {"passed": False, "error": str(error)}
        if hasattr(error, "observation"):
            failed["residency_observation"] = error.observation
        print(json.dumps(failed, sort_keys=True))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
