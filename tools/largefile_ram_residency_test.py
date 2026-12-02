#!/usr/bin/env python3
"""SOURCE ONLY / UNRUN: mocked cache-observation contract and rejection order.

No real FD, fixture, /proc read, libc load or syscall is used by these cases.
Synthetic counts and hashes test control flow, never hardware/RAM qualification.
Authored against the four-argument _inspect_descriptor and _X86_64_CACHESTAT.
"""

from contextlib import ExitStack
from types import SimpleNamespace
import ctypes
import errno
import stat
import unittest
from unittest.mock import MagicMock, Mock, call, patch

import largefile_ram_residency as subject


FD, SIZE, PAGE, POSITION = 17, 4097, 4096, 23
SHA = "0" * 64
HEADER = b"Filename Type Size Used Priority\n"
COUNTS = {"nr_cache": 2, "nr_dirty": 1, "nr_writeback": 0,
          "nr_evicted": 0, "nr_recently_evicted": 0}
CHUNKS = (b"x" * PAGE, b"y")


def snapshot(**changes):
    fields = dict(st_mode=stat.S_IFREG | 0o600, st_size=SIZE, st_blocks=16,
                  st_dev=7, st_ino=11, st_uid=1000, st_gid=1000, st_nlink=0,
                  st_mtime_ns=101, st_ctime_ns=102)
    fields.update(changes)
    return SimpleNamespace(**fields)


class MockedOnly(unittest.TestCase):
    def setUp(self):
        # Wire tests explicitly replace this guard with their Python fake.
        loader = patch.object(subject.ctypes, "CDLL",
                              side_effect=AssertionError("real libc load forbidden"))
        loader.start()
        self.addCleanup(loader.stop)
        metadata = patch.object(subject.Path, "read_text",
                                side_effect=AssertionError("real /proc read forbidden"))
        metadata.start()
        self.addCleanup(metadata.stop)
        opening = patch.object(subject, "open", create=True,
                               side_effect=AssertionError("real file open forbidden"))
        opening.start()
        self.addCleanup(opening.stop)


class RejectBeforeHash(MockedOnly):
    def environment(self, stack, counts=None):
        """One tiny mocked descriptor, with a trace of production call ordering."""
        trace = Mock()

        def bind(owner, name, alias=None, **kwargs):
            mocked = stack.enter_context(patch.object(owner, name, **kwargs))
            trace.attach_mock(mocked, alias or name)
            return mocked

        before = snapshot()
        swap = bind(subject, "_no_swap", "swap", return_value=None)
        status = bind(subject.os, "fstat", side_effect=[before, before, before])
        filesystem = bind(subject, "_descriptor_filesystem", "filesystem", return_value="tmpfs")
        seek = bind(subject.os, "lseek", side_effect=[POSITION, SIZE, POSITION])
        bind(subject.os, "sysconf", return_value=PAGE)
        query = bind(subject, "residency", "query", return_value=dict(COUNTS if counts is None else counts))
        read = bind(subject.os, "pread", side_effect=list(CHUNKS))
        digest = bind(subject.hashlib, "sha256", "digest")
        digest.return_value.hexdigest.return_value = SHA
        memory = bind(subject, "meminfo", return_value={"MemAvailable": 8192, "Shmem": 8192})
        return SimpleNamespace(trace=trace, before=before, swap=swap, status=status,
                               filesystem=filesystem, seek=seek, query=query, read=read,
                               digest=digest, memory=memory)

    def no_payload(self, env):
        env.read.assert_not_called()
        env.digest.assert_not_called()
        env.memory.assert_not_called()

    def test_missing_pages_never_reach_payload_or_hash(self):
        # Preserve both original 0-of-2 and 1-of-2 rejection vectors.
        for present in (0, 1):
            with self.subTest(present=present), ExitStack() as stack:
                env = self.environment(stack, dict(COUNTS, nr_cache=present,
                                                   nr_dirty=min(present, COUNTS["nr_dirty"])))
                with self.assertRaisesRegex(RuntimeError, "not fully resident before hashing"):
                    subject._inspect_descriptor(FD, "synthetic", SIZE, SHA)
                env.query.assert_called_once_with(FD, SIZE)
                self.assertEqual(env.status.call_count, 2)
                self.no_payload(env)

    def test_count_anomalies_reject_before_hash(self):
        anomalies = ({"nr_cache": 3}, {"nr_evicted": 1}, {"nr_recently_evicted": 1},
                     {"nr_writeback": 1}, {"nr_dirty": 3}, {"nr_dirty": -1})
        for anomaly in anomalies:
            with self.subTest(anomaly=anomaly), ExitStack() as stack:
                env = self.environment(stack, dict(COUNTS, **anomaly))
                with self.assertRaisesRegex(RuntimeError, "not fully resident before hashing"):
                    subject._inspect_descriptor(FD, "synthetic", SIZE, SHA)
                env.query.assert_called_once_with(FD, SIZE)
                self.no_payload(env)

    def test_query_errors_and_changed_identity_reject_before_hash(self):
        for failure in (errno.EPERM, errno.ENOSYS, errno.EIO, "changed"):
            with self.subTest(failure=failure), ExitStack() as stack:
                env = self.environment(stack)
                if failure == "changed":
                    env.status.side_effect = [env.before, snapshot(st_ino=12)]
                    expected = RuntimeError
                else:
                    env.query.side_effect = OSError(failure, "synthetic cache refusal")
                    expected = OSError
                with self.assertRaises(expected) as raised:
                    subject._inspect_descriptor(FD, "synthetic", SIZE, SHA)
                if failure == "changed":
                    self.assertIn("changed during cache observation", str(raised.exception))
                else:
                    self.assertEqual(raised.exception.errno, failure)
                env.query.assert_called_once_with(FD, SIZE)
                self.no_payload(env)

    def test_common_fd_validation_and_hole_seek_restore(self):
        for failure in ("not-tmpfs", "hole", "seek-error", "restore-error"):
            with self.subTest(failure=failure), ExitStack() as stack:
                env = self.environment(stack)
                expected = RuntimeError
                if failure == "not-tmpfs":
                    env.filesystem.side_effect = RuntimeError("not tmpfs")
                elif failure == "hole":
                    env.seek.side_effect = [POSITION, PAGE, POSITION]
                elif failure == "seek-error":
                    env.seek.side_effect = [POSITION, OSError(errno.EIO, "hole query"), POSITION]
                    expected = OSError
                else:
                    env.seek.side_effect = [POSITION, SIZE, OSError(errno.EIO, "offset restore")]
                    expected = OSError
                with self.assertRaises(expected):
                    subject._inspect_descriptor(FD, "synthetic", SIZE, SHA)
                if failure == "not-tmpfs":
                    env.seek.assert_not_called()
                else:
                    self.assertEqual(env.seek.call_args_list,
                                     [call(FD, 0, subject.os.SEEK_CUR),
                                      call(FD, 0, subject.os.SEEK_HOLE),
                                      call(FD, POSITION, subject.os.SEEK_SET)])
                env.query.assert_not_called()
                self.no_payload(env)

    def test_swap_failure_before_query_or_before_hash_is_closed(self):
        for stage in (0, 1):
            with self.subTest(stage=stage), ExitStack() as stack:
                env = self.environment(stack)
                env.swap.side_effect = [None] * stage + [OSError(errno.EIO, "swap metadata")]
                with self.assertRaises(OSError):
                    subject._inspect_descriptor(FD, "synthetic", SIZE, SHA)
                self.assertEqual(env.query.call_count, stage)
                self.no_payload(env)

    def test_tiny_positive_order_and_hash_mismatch(self):
        for actual_hash in (SHA, "f" * 64):
            with self.subTest(actual_hash=actual_hash), ExitStack() as stack:
                env = self.environment(stack)
                env.digest.return_value.hexdigest.return_value = actual_hash
                result = subject._inspect_descriptor(FD, "synthetic", SIZE, SHA)
                events = [item[0] for item in env.trace.mock_calls
                          if item[0] in {"swap", "fstat", "query", "meminfo", "digest", "pread"}]
                self.assertEqual(events, ["swap", "fstat", "query", "fstat", "swap",
                                          "meminfo", "digest", "pread", "pread", "fstat", "swap"])
                env.filesystem.assert_called_once_with(env.before)
                env.query.assert_called_once_with(FD, SIZE)
                self.assertEqual(env.seek.call_args_list,
                                 [call(FD, 0, subject.os.SEEK_CUR), call(FD, 0, subject.os.SEEK_HOLE),
                                  call(FD, POSITION, subject.os.SEEK_SET)])
                self.assertEqual(env.read.call_args_list, [call(FD, SIZE, 0), call(FD, 1, PAGE)])
                self.assertEqual(env.digest.return_value.update.call_args_list,
                                 [call(CHUNKS[0]), call(CHUNKS[1])])
                self.assertEqual(result["passed"], actual_hash == SHA)
                self.assertEqual(result["sha256"], actual_hash)
                self.assertEqual((result["resident_pages_before_hash"], result["total_pages"]), (2, 2))
                self.assertTrue(result["identity_stable"])
                self.assertEqual(result["swap_observations"], 3)
                observation = result["residency_observation"]
                self.assertEqual(observation["method"], "linux-x86_64-cachestat-v1")
                self.assertEqual(observation["counts"], COUNTS)
                self.assertFalse(observation["payload_read"])
                self.assertFalse(observation["continuous_residency_proven"])

    def test_inspect_fd_preserves_offset_and_closes_only_duplicate_once(self):
        for failure in (None, "query", "close"):
            with self.subTest(failure=failure), ExitStack() as stack:
                env = self.environment(stack)
                stack.enter_context(patch.object(subject, "_require_native_abi"))
                duplicate = stack.enter_context(patch.object(subject.os, "dup", return_value=FD))
                close = stack.enter_context(patch.object(subject.os, "close"))
                if failure == "query":
                    env.query.side_effect = OSError(errno.ENOSYS, "query unavailable")
                if failure == "close":
                    close.side_effect = OSError(errno.EIO, "duplicate close")
                if failure:
                    with self.assertRaises(OSError) as raised:
                        subject.inspect_fd(9, SIZE, SHA)
                    self.assertEqual(raised.exception.errno, errno.ENOSYS if failure == "query" else errno.EIO)
                else:
                    self.assertTrue(subject.inspect_fd(9, SIZE, SHA)["passed"])
                duplicate.assert_called_once_with(9)
                close.assert_called_once_with(FD)  # Caller FD9 is never closed/retried.
                self.assertEqual(env.seek.call_args_list[-1], call(FD, POSITION, subject.os.SEEK_SET))
                if failure == "query":
                    self.no_payload(env)


class StrictSwapTable(MockedOnly):
    def stream(self, stack, header=HEADER, extra=b""):
        stream = MagicMock()
        stream.__enter__.return_value = stream
        stream.__exit__.return_value = False
        stream.readline.return_value = header
        stream.read.return_value = extra
        opening = stack.enter_context(patch.object(subject, "open", return_value=stream))
        return opening, stream

    def test_strict_header_and_separate_eof(self):
        headers = (HEADER, b"Filename\tType\tSize\tUsed\tPriority\n", b"", HEADER[:-1],
                   b"Filename Type WRONG Used Priority\n", b"Filename Type Size Used\n",
                   b"Filename Type Size Used Priority EXTRA\n")
        for index, header in enumerate(headers):
            with self.subTest(header=header), ExitStack() as stack:
                opening, stream = self.stream(stack, header)
                if index < 2:
                    subject._no_swap()
                    stream.read.assert_called_once_with(1)
                else:
                    with self.assertRaisesRegex(RuntimeError, "header"):
                        subject._no_swap()
                    stream.read.assert_not_called()
                opening.assert_called_once_with("/proc/swaps", "rb", buffering=0)
                stream.readline.assert_called_once_with(256)
                stream.__exit__.assert_called_once()

    def test_extra_records_and_each_io_failure_propagate(self):
        for failure in ("record", "extra-newline", "open", "header-read", "eof-read", "close"):
            with self.subTest(failure=failure), ExitStack() as stack:
                opening, stream = self.stream(stack)
                expected = OSError
                if failure in ("record", "extra-newline"):
                    stream.read.return_value = b"/" if failure == "record" else b"\n"
                    expected = RuntimeError
                elif failure == "open":
                    opening.side_effect = OSError(errno.EACCES, "open")
                elif failure == "header-read":
                    stream.readline.side_effect = OSError(errno.EIO, "header read")
                elif failure == "eof-read":
                    stream.read.side_effect = OSError(errno.EIO, "EOF read")
                else:
                    stream.__exit__.side_effect = OSError(errno.EIO, "close")
                with self.assertRaises(expected):
                    subject._no_swap()
                opening.assert_called_once_with("/proc/swaps", "rb", buffering=0)
                if failure == "open":
                    stream.__enter__.assert_not_called()
                    stream.__exit__.assert_not_called()
                else:
                    stream.__exit__.assert_called_once()  # No context-manager close retry.


class CacheWireShape(MockedOnly):
    def native_environment(self, stack):
        # Simulate the declared platform, using ctypes local layout only.
        stack.enter_context(patch.object(subject.sys, "platform", "linux"))
        stack.enter_context(patch.object(subject.sys, "byteorder", "little"))
        stack.enter_context(patch.object(subject.os, "uname", return_value=SimpleNamespace(machine="x86_64")))

    def test_mock_syscall_wire_shape_and_zero_initialized_stats(self):
        with ExitStack() as stack:
            self.native_environment(stack)

            def query(number, fd, extent_pointer, stats_pointer, flags):
                self.assertIs(type(number), ctypes.c_long)
                self.assertEqual(number.value, 451)
                self.assertEqual(number.value, subject._X86_64_CACHESTAT)
                self.assertIs(type(fd), ctypes.c_uint)
                self.assertEqual(fd.value, FD)
                self.assertIs(type(flags), ctypes.c_uint)
                self.assertEqual(flags.value, 0)
                extent = ctypes.cast(extent_pointer, ctypes.POINTER(subject._CacheRange)).contents
                counts = ctypes.cast(stats_pointer, ctypes.POINTER(subject._CacheStats)).contents
                self.assertEqual((extent.off, extent.len), (0, SIZE))
                self.assertEqual([getattr(counts, name) for name in subject._CACHE_FIELDS], [0] * 5)
                for name, value in COUNTS.items():
                    setattr(counts, name, value)
                return 0  # Mock wire/control flow only, never positive kernel evidence.

            syscall = Mock(side_effect=query)
            loader = stack.enter_context(patch.object(subject.ctypes, "CDLL",
                                                       return_value=SimpleNamespace(syscall=syscall)))
            stack.enter_context(patch.object(subject.ctypes, "get_errno", side_effect=[errno.EDOM, 0]))
            set_errno = stack.enter_context(patch.object(subject.ctypes, "set_errno"))
            self.assertEqual(subject.residency(FD, SIZE), COUNTS)
            loader.assert_called_once_with(None, use_errno=True)
            syscall.assert_called_once()
            self.assertEqual(syscall.argtypes, [ctypes.c_long])
            self.assertIs(syscall.restype, ctypes.c_long)
            self.assertEqual(set_errno.call_args_list, [call(0), call(errno.EDOM)])

    def test_mock_query_errors_restore_errno_without_retry(self):
        for error in (errno.EPERM, errno.ENOSYS, errno.EIO):
            with self.subTest(error=error), ExitStack() as stack:
                self.native_environment(stack)
                syscall = Mock(return_value=-1)
                loader = stack.enter_context(patch.object(subject.ctypes, "CDLL",
                                                           return_value=SimpleNamespace(syscall=syscall)))
                stack.enter_context(patch.object(subject.ctypes, "get_errno", side_effect=[errno.EDOM, error]))
                set_errno = stack.enter_context(patch.object(subject.ctypes, "set_errno"))
                with self.assertRaises(OSError) as raised:
                    subject.residency(FD, SIZE)
                self.assertEqual(raised.exception.errno, error)
                loader.assert_called_once_with(None, use_errno=True)
                syscall.assert_called_once()
                self.assertEqual(set_errno.call_args_list, [call(0), call(errno.EDOM)])

    def test_unsupported_abi_refuses_before_libc_load(self):
        real_sizeof = ctypes.sizeof
        for mismatch in ("platform", "machine", "byteorder", "long-width"):
            with self.subTest(mismatch=mismatch), ExitStack() as stack:
                self.native_environment(stack)
                if mismatch == "platform":
                    stack.enter_context(patch.object(subject.sys, "platform", "not-linux"))
                elif mismatch == "machine":
                    stack.enter_context(patch.object(subject.os, "uname", return_value=SimpleNamespace(machine="aarch64")))
                elif mismatch == "byteorder":
                    stack.enter_context(patch.object(subject.sys, "byteorder", "big"))
                else:
                    stack.enter_context(patch.object(subject.ctypes, "sizeof",
                        side_effect=lambda kind: 4 if kind is ctypes.c_long else real_sizeof(kind)))
                loader = stack.enter_context(patch.object(subject.ctypes, "CDLL"))
                with self.assertRaisesRegex(RuntimeError, "native Linux x86-64 LP64"):
                    subject.residency(FD, SIZE)
                loader.assert_not_called()


if __name__ == "__main__":
    unittest.main()
