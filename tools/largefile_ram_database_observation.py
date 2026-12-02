"""Experimental database observation around engine loading, not a lease.

This deliberately supports a protected flat directory on an exact read-only
mount only. It cannot prove which bytes the loader consumed, exclude writers
outside this mount, identify certificate inputs, or qualify detector coverage.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat

_HEX = re.compile(r'[0-9a-f]{64}\Z')


def validate_options(directory, expected, byte_limit, scanner_args, engine_first):
    values = (directory, expected, byte_limit)
    if all(value is None for value in values):
        return False
    if (any(value is None for value in values) or not engine_first or
            not isinstance(directory, Path) or not directory.is_absolute() or
            str(directory) == '/' or os.path.realpath(directory) != str(directory) or
            not isinstance(expected, str) or _HEX.fullmatch(expected) is None or
            type(byte_limit) is not int or byte_limit <= 0):
        raise ValueError('database observation requires an absolute canonical directory, SHA-256, byte limit and engine-first mode')
    database_args = []
    for arg in scanner_args:
        if arg.startswith('--'):
            name, separator, value = arg[2:].partition('=')
            if name and ('database'.startswith(name) or name == 'database'):
                if name != 'database' or not separator:
                    raise ValueError('database observation forbids abbreviated database options')
                database_args.append(value)
    if database_args != [str(directory)]:
        raise ValueError('database observation requires exactly one matching --database= directory')
    return True


def _mount_path(value):
    return re.sub(r'\\(040|011|012|134)', lambda m: chr(int(m.group(1), 8)), value)


def _readonly_mount(directory):
    """Require an exact read-only mount and no child mounts in this namespace."""
    target = str(directory)
    matches = []
    with open('/proc/self/mountinfo', encoding='utf-8') as source:
        for line in source:
            fields = line.split()
            if len(fields) < 10 or '-' not in fields:
                raise RuntimeError('invalid mountinfo')
            mount = _mount_path(fields[4])
            if mount == target or mount.startswith(target + '/'):
                matches.append((mount, fields[5].split(',')))
    if len(matches) != 1 or matches[0][0] != target or 'ro' not in matches[0][1]:
        raise RuntimeError('database is not an exact read-only mount or has child mounts')


def _stamp(value):
    return (value.st_dev, value.st_ino, value.st_mode, value.st_uid, value.st_gid,
            value.st_nlink, value.st_size, value.st_mtime_ns, value.st_ctime_ns)


def observe(directory, *, byte_limit, check):
    """Fingerprint exact directory order and bytes without asserting loader identity."""
    if type(byte_limit) is not int or byte_limit <= 0 or not callable(check):
        raise ValueError('invalid database observation limit or check')
    _readonly_mount(directory)
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        start = os.fstat(fd)
        named = os.stat(directory, follow_symlinks=False)
        if (not stat.S_ISDIR(start.st_mode) or start.st_uid != 0 or start.st_mode & 0o022 or
                _stamp(start) != _stamp(named)):
            raise RuntimeError('database directory identity or permissions invalid')
        names = os.listdir(fd)
        if not names or len(names) > 4096:
            raise RuntimeError('database entry count invalid')
        entries = []
        total = 0
        for name in names:
            check()
            before = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0 or
                    before.st_mode & 0o022 or before.st_nlink != 1):
                raise RuntimeError('database entry is not a protected regular file')
            total += before.st_size
            if total > byte_limit:
                raise RuntimeError('database observation exceeds byte limit')
            item_fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=fd)
            try:
                if _stamp(os.fstat(item_fd)) != _stamp(before):
                    raise RuntimeError('database entry changed while opening')
                digest = hashlib.sha256()
                remaining = before.st_size
                while remaining:
                    check()
                    chunk = os.read(item_fd, min(remaining, 1 << 20))
                    if not chunk:
                        raise RuntimeError('short database read')
                    digest.update(chunk)
                    remaining -= len(chunk)
                if (os.read(item_fd, 1) or _stamp(os.fstat(item_fd)) != _stamp(before) or
                        _stamp(os.stat(name, dir_fd=fd, follow_symlinks=False)) != _stamp(before)):
                    raise RuntimeError('database entry changed during observation')
            finally:
                os.close(item_fd)
            entries.append({'name_bytes_hex': os.fsencode(name).hex(), 'bytes': before.st_size,
                            'sha256': digest.hexdigest()})
        if (os.listdir(fd) != names or _stamp(os.fstat(fd)) != _stamp(start) or
                _stamp(os.stat(directory, follow_symlinks=False)) != _stamp(start)):
            raise RuntimeError('database directory changed during observation')
        _readonly_mount(directory)
        payload = json.dumps({'schema': 'clamav-ram-db-observation-v1', 'entries': entries},
                             sort_keys=True, separators=(',', ':')).encode()
        return {'sha256': hashlib.sha256(payload).hexdigest(), 'files': len(entries), 'bytes': total,
                'scope': 'observed directory bytes and order only; loaded bytes and certificates unverified'}
    finally:
        os.close(fd)
