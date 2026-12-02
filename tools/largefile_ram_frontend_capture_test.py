#!/usr/bin/env python3
"""Small source regressions for the actual private frontend capture helper.

/proc, process identity and time in readiness cases are explicitly synthetic.
A separate reader case uses only this test process's small /proc/self/stat.
Capture cases use real small pipes/files, without spawning a scanner or child.
These tests are not a native-manifest, RAM-residency, RSS or containment proof.
UNRUN during R28 offline authoring; no extracted/duplicated helper implementation.
"""
import copy
import hashlib
import io
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import time
from types import SimpleNamespace
import unittest
from unittest import mock

import largefile_ram_frontend_capture as capture


class FragmentedProcFile:
    """A real stream with deliberately short reads; no helper replacement."""
    def __init__(self, stream, fragment=733, after_read=None):
        self.stream, self.fragment, self.after_read = stream, fragment, after_read
        self.requests, self.blocks, self.close_calls = [], [], 0

    def __enter__(self):
        return self

    def __exit__(self, *exception):
        self.close_calls += 1
        self.stream.close()

    def read(self, size):
        self.requests.append(size)
        block = self.stream.read(min(size, self.fragment))
        self.blocks.append(block)
        if self.after_read is not None:
            self.after_read(block)
        return block


class BoundedProcTests(unittest.TestCase):
    def read(self, stream, cap, **kwargs):
        path = mock.Mock()
        path.open.return_value = stream
        try:
            return capture.bounded_proc(path, cap, **kwargs)
        finally:
            path.open.assert_called_once_with('rb', buffering=0)
            self.assertEqual(stream.close_calls, 1)

    def test_short_reads_over_one_page_continue_to_actual_eof(self):
        raw = b"fragmented proc row\n" * 500
        self.assertGreater(len(raw), 4096)
        stream = FragmentedProcFile(io.BytesIO(raw))
        self.assertEqual(self.read(stream, len(raw) + 10), raw)
        self.assertGreater(len(stream.blocks), 2)
        self.assertEqual(stream.blocks[-1], b'')
        self.assertTrue(stream.stream.closed)

    def test_exact_cap_needs_eof_and_cap_plus_one_is_refused(self):
        for extra in (0, 1):
            with self.subTest(extra=extra):
                raw = b'x' * (4096 + extra)
                stream = FragmentedProcFile(io.BytesIO(raw), fragment=128)
                if extra:
                    with self.assertRaisesRegex(RuntimeError, 'proc metadata cap'):
                        self.read(stream, 4096)
                else:
                    self.assertEqual(self.read(stream, 4096), raw)
                self.assertEqual(stream.requests[-1], 1)
                self.assertEqual(stream.blocks[-1], b'x' if extra else b'')
                self.assertTrue(stream.stream.closed)

    def test_error_or_none_after_prefix_never_returns_partial_success(self):
        for result, expected in ((OSError('injected read failure'), OSError),
                                 (None, RuntimeError)):
            with self.subTest(result=result):
                stream = FragmentedProcFile(io.BytesIO(b''))
                stream.read = mock.Mock(side_effect=[b'prefix', result])
                with self.assertRaises(expected):
                    self.read(stream, 4096)
                self.assertEqual(stream.read.call_count, 2)
                self.assertTrue(stream.stream.closed)

    def test_close_failure_prevents_success_and_is_not_retried(self):
        stream = FragmentedProcFile(io.BytesIO(b'complete'))
        real_close = stream.stream.close
        try:
            with mock.patch.object(stream.stream, 'close', side_effect=OSError('injected close')) as close:
                with self.assertRaisesRegex(OSError, 'injected close'):
                    self.read(stream, 4096)
                close.assert_called_once_with()
        finally:
            real_close()

    def test_checkpoint_failure_between_reads_closes_without_retry(self):
        stream = FragmentedProcFile(io.BytesIO(b'x' * 8000))
        check = mock.Mock(side_effect=[None, None, RuntimeError('original endpoint')])
        with self.assertRaisesRegex(RuntimeError, 'original endpoint'):
            self.read(stream, 9000, check=check)
        self.assertEqual(len(stream.requests), 1)
        self.assertTrue(stream.stream.closed)

    @unittest.skipUnless(Path('/proc/self/stat').exists(), 'requires Linux procfs')
    def test_real_proc_stat_with_seven_byte_reads_uses_actual_identity_parser(self):
        stream = FragmentedProcFile(Path('/proc/self/stat').open('rb', buffering=0), fragment=7)
        check = mock.Mock()
        with mock.patch.object(Path, 'open', return_value=stream) as opened:
            identity = capture._identity(os.getpid(), check=check)
        opened.assert_called_once_with('rb', buffering=0)
        self.assertEqual(identity['pid'], os.getpid())
        self.assertGreater(identity['start_ticks'], 0)
        self.assertEqual(identity['raw_stat'].encode('ascii'), b''.join(stream.blocks))
        self.assertGreater(len(stream.requests), 2)
        self.assertEqual(stream.blocks[-1], b'')
        self.assertEqual(stream.close_calls, 1)
        self.assertTrue(stream.stream.closed)
        self.assertGreater(check.call_count, 2)


class NativeManifestTests(unittest.TestCase):
    def setUp(self):
        self.temporary = TemporaryDirectory(prefix="frontend-manifest-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.scanner = self.root / "synthetic-scanner"
        self.provider = self.root / "synthetic-provider.so"
        self.scanner.write_bytes(b"synthetic non-ELF executable metadata\n")
        self.provider.write_bytes(b"synthetic non-ELF provider metadata\n")
        self.path = self.root / "manifest.json"
        self.check = mock.Mock(name="synthetic_budget_checkpoint")
        self.document = {
            "schema": "RAM-native-closure-v1",
            "executable": str(self.scanner),
            "files": {str(p): {"bytes": p.stat().st_size,
                               "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
                      for p in (self.scanner, self.provider)},
        }

    def manifest(self, document=None, raw=None, expected=None):
        if raw is None:
            raw = json.dumps(self.document if document is None else document).encode()
        self.path.write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest() if expected is None else expected
        return capture.NativeManifest(self.path, digest, self.scanner, self.check)

    def maps(self, manifest, *, missing=None, wrong_inode=None):
        rows = []
        for index, (name, record) in enumerate(manifest.files.items(), 1):
            device, inode = record["stamp"][:2]
            if name == wrong_inode:
                inode += 1
            permissions = "r--p" if name == missing else "r-xp"
            rows.append(f"{index * 4096:x}-{(index + 1) * 4096:x} "
                        f"{permissions} 00000000 {os.major(device):x}:{os.minor(device):x} "
                        f"{inode} {name}\n")
        return "".join(rows).encode()

    def ready(self, manifest, raw, *, executable=None, generations=(41, 41), clock=None):
        # Actual manifest prehash/check_paths and actual readiness parser run.
        # Only procfs/process/time acquisition is replaced. No native ACK here.
        process = SimpleNamespace(pid=4242, poll=mock.Mock(return_value=None))
        stream = mock.Mock(name="synthetic_capture_service")
        identities = [dict(start_ticks=n, raw_stat=f"synthetic-stat-start-{n}")
                      for n in generations]
        with mock.patch.object(capture, "_identity", side_effect=identities), \
             mock.patch.object(capture, "bounded_proc", return_value=raw), \
             mock.patch.object(capture.os, "readlink",
                               return_value=manifest.exe if executable is None else executable), \
             mock.patch.object(capture.time, "monotonic_ns", **(
                 {"return_value": 100} if clock is None else {"side_effect": clock})):
            return manifest.ready(process, 0, 2_000_000_000, self.check, stream)

    def test_genuine_small_manifest_prehash_ready_and_terminal(self):
        manifest = self.manifest()
        self.assertEqual(set(manifest.files), set(self.document["files"]))
        ready = self.ready(manifest, self.maps(manifest))
        self.assertEqual(ready["missing"], [])
        self.assertEqual(ready["present"], sorted(self.document["files"]))
        self.assertEqual(ready["start_ticks"], 41)
        self.assertEqual(manifest.terminal(self.check), self.document["files"])
        self.assertGreater(self.check.call_count, 0)

    def ready_with_proc_stream(self, manifest, stream, clock=None, work_deadline=2_000_000_000):
        # Keep the actual bounded_proc acquisition and readiness parser. Stat
        # generations, executable link and clock remain explicitly synthetic.
        process = SimpleNamespace(pid=4242, poll=mock.Mock(return_value=None))
        identities = [dict(start_ticks=41, raw_stat='synthetic-stat')] * 2
        with mock.patch.object(capture, '_identity', side_effect=identities), \
             mock.patch.object(Path, 'open', return_value=stream) as opened, \
             mock.patch.object(capture.os, 'readlink', return_value=manifest.exe), \
             mock.patch.object(capture.time, 'monotonic_ns', side_effect=lambda: 100 if clock is None else clock[0]):
            try:
                return manifest.ready(process, 0, work_deadline, self.check, mock.Mock())
            finally:
                opened.assert_called_once_with('rb', buffering=0)
                self.assertEqual(stream.close_calls, 1)
                self.assertTrue(stream.stream.closed)

    def test_required_provider_after_first_page_is_read_before_ready(self):
        manifest = self.manifest()
        raw = b'1000-2000 r--p 00000000 00:00 0\n' * 160 + self.maps(manifest)
        self.assertGreater(raw.index(str(self.provider).encode()), 4096)
        stream = FragmentedProcFile(io.BytesIO(raw))
        ready = self.ready_with_proc_stream(manifest, stream)
        self.assertEqual(ready['missing'], [])
        self.assertEqual(ready['raw_maps'], raw.decode())
        self.assertEqual(stream.blocks[-1], b'')

    def test_unknown_executable_in_later_chunk_cannot_hide_behind_complete_prefix(self):
        manifest = self.manifest()
        raw = (self.maps(manifest) + b'1000-2000 r--p 00000000 00:00 0\n' * 160 +
               b'4000-5000 r-xp 00000000 00:00 99 /unapproved/tail.so\n')
        stream = FragmentedProcFile(io.BytesIO(raw))
        with self.assertRaisesRegex(RuntimeError, 'unknown executable provider'):
            self.ready_with_proc_stream(manifest, stream)
        self.assertEqual(manifest.last_observation['raw_maps'], raw.decode())
        self.assertEqual(stream.blocks[-1], b'')

    def test_original_deadline_applies_after_each_read_including_eof(self):
        for endpoint in (2_000_000_000, 500):
            for expire_at_eof in (False, True):
                with self.subTest(endpoint=endpoint, expire_at_eof=expire_at_eof):
                    manifest = self.manifest()
                    clock = [100]
                    def advance(block):
                        if not expire_at_eof or block == b'':
                            clock[0] = endpoint
                    raw = self.maps(manifest)
                    stream = FragmentedProcFile(io.BytesIO(raw), fragment=len(raw), after_read=advance)
                    with self.assertRaisesRegex(RuntimeError, 'original2s endpoint'):
                        self.ready_with_proc_stream(manifest, stream, clock=clock, work_deadline=endpoint)
                    self.assertEqual(len(stream.requests), 2 if expire_at_eof else 1)
                    self.assertIsNone(manifest.last_observation)

    def test_duplicate_top_level_and_provider_keys_are_rejected(self):
        normal = json.dumps(self.document)
        duplicate_top = normal[:-1] + ', "schema": "RAM-native-closure-v1"}'
        name = json.dumps(str(self.scanner))
        pin = json.dumps(self.document["files"][str(self.scanner)])
        duplicate_provider = ('{"schema":"RAM-native-closure-v1","executable":' + name
                              + ',"files":{' + name + ':' + pin + ',' + name + ':' + pin + '}}')
        for raw in (duplicate_top.encode(), duplicate_provider.encode()):
            with self.subTest(raw=raw), self.assertRaisesRegex(RuntimeError, "duplicate manifest key"):
                self.manifest(raw=raw)

    def test_invalid_manifest_schema_or_executable_never_becomes_ready(self):
        documents = [[], {**self.document, "schema": "wrong"},
                     {**self.document, "extra": True},
                     {**self.document, "executable": str(self.provider)},
                     {**self.document, "files": {}},
                     {**self.document, "files": {str(self.provider): self.document["files"][str(self.provider)]}}]
        for document in documents:
            with self.subTest(document=document), self.assertRaises(RuntimeError):
                self.manifest(document)

    def test_invalid_pin_types_sizes_hashes_and_extra_fields_are_rejected(self):
        for field, value in (("bytes", True), ("bytes", 0), ("bytes", -1),
                             ("bytes", 1.5), ("bytes", "8"),
                             ("bytes", 256 * capture.MIB + 1),
                             ("sha256", "g" * 64), ("sha256", "A" * 64),
                             ("extra", 1)):
            document = copy.deepcopy(self.document)
            document["files"][str(self.scanner)][field] = value
            with self.subTest(field=field, value=value), self.assertRaisesRegex(RuntimeError, "exact native byte/hash pin"):
                self.manifest(document)

    def test_expected_manifest_hash_is_required_and_not_learned(self):
        for expected in ("invalid", "a" * 63, "G" * 64):
            with self.subTest(expected=expected), self.assertRaisesRegex(RuntimeError, "explicit manifest SHA256"):
                self.manifest(expected=expected)
        with self.assertRaisesRegex(RuntimeError, "supplied native manifest SHA mismatch"):
            self.manifest(expected="0" * 64)

    def test_native_body_hash_and_size_must_match(self):
        for field, value, reason in (("sha256", "0" * 64, "native prehash"),
                                     ("bytes", self.scanner.stat().st_size + 1, "native file size")):
            document = copy.deepcopy(self.document)
            document["files"][str(self.scanner)][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(RuntimeError, reason):
                self.manifest(document)

    def test_missing_manifest_or_noncanonical_provider_is_not_approved(self):
        with self.assertRaises(FileNotFoundError):
            capture.NativeManifest(self.root / "absent.json", "a" * 64, self.scanner, self.check)
        document = copy.deepcopy(self.document)
        document["files"]["relative.so"] = document["files"].pop(str(self.provider))
        with self.assertRaisesRegex(RuntimeError, "canonical absolute path"):
            self.manifest(document)
        link = self.root / "provider-alias.so"
        link.symlink_to(self.provider)
        document = copy.deepcopy(self.document)
        document["files"][str(link)] = document["files"].pop(str(self.provider))
        with self.assertRaisesRegex(RuntimeError, "canonical absolute path"):
            self.manifest(document)

    def test_unknown_executable_map_is_refused_and_raw_maps_retained(self):
        manifest = self.manifest()
        raw = self.maps(manifest) + b"4000-5000 r-xp 00000000 00:00 99 /unapproved/provider.so\n"
        with self.assertRaisesRegex(RuntimeError, "unknown executable provider"):
            self.ready(manifest, raw)
        self.assertEqual(manifest.last_observation["raw_maps"], raw.decode())

    def test_deleted_map_or_changed_executable_link_is_refused(self):
        manifest = self.manifest()
        raw = self.maps(manifest).replace(str(self.provider).encode(),
                                          (str(self.provider) + " (deleted)").encode())
        with self.assertRaisesRegex(RuntimeError, "deleted native mapped file"):
            self.ready(manifest, raw)
        for executable in (manifest.exe + " (deleted)", str(self.provider)):
            with self.subTest(executable=executable), self.assertRaisesRegex(RuntimeError, "executable mismatch/deleted"):
                self.ready(manifest, self.maps(manifest), executable=executable)

    def test_wrong_mapped_inode_and_generation_change_are_refused(self):
        manifest = self.manifest()
        with self.assertRaisesRegex(RuntimeError, "inode/device differs"):
            self.ready(manifest, self.maps(manifest, wrong_inode=str(self.provider)))
        with self.assertRaisesRegex(RuntimeError, "generation changed"):
            self.ready(manifest, self.maps(manifest), generations=(41, 42))

    def test_missing_executable_provider_times_out_without_observed_pin_promotion(self):
        manifest = self.manifest()
        with self.assertRaisesRegex(RuntimeError, "original2s startup window") as caught:
            self.ready(manifest, self.maps(manifest, missing=str(self.provider)),
                       clock=[100, 101, 102, 2_000_000_001])
        self.assertEqual(caught.exception.observation["missing"], [str(self.provider)])
        self.assertEqual(set(manifest.files), set(self.document["files"]))

    def test_deleted_or_replaced_prehashed_provider_fails_real_path_check(self):
        manifest = self.manifest()
        self.provider.unlink()
        with self.assertRaises(FileNotFoundError):
            manifest.check_paths()
        # Keep the old inode allocated through a held descriptor: replacement
        # identity is genuinely distinct, not a guessed inode-number increment.
        self.provider.write_bytes(b"new provider")
        manifest = self.manifest({**self.document, "files": {
            str(p): {"bytes": p.stat().st_size, "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
            for p in (self.scanner, self.provider)}})
        old_fd = os.open(self.provider, os.O_RDONLY)
        self.addCleanup(os.close, old_fd)
        replacement = self.root / "replacement"
        replacement.write_bytes(self.provider.read_bytes())
        os.replace(replacement, self.provider)
        with self.assertRaisesRegex(RuntimeError, "native prehashed identity changed"):
            manifest.check_paths()


class CaptureTests(unittest.TestCase):
    """Actual selector/pipe/file transport; no subprocess or scanner."""
    def setUp(self):
        self.temporary = TemporaryDirectory(prefix="frontend-capture-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.writers = {}
        streams = {}
        for name in ("stdout", "stderr"):
            read_fd, write_fd = os.pipe()
            streams[name] = os.fdopen(read_fd, "rb", buffering=0)
            self.writers[name] = write_fd
            self.addCleanup(self.close_writer, name)
            self.addCleanup(streams[name].close)
        self.process = SimpleNamespace(**streams)
        with mock.patch.object(capture, "STDOUT_CAP", 8), \
             mock.patch.object(capture, "STDERR_CAP", 8):
            self.capture = capture.BoundedCapture(self.process, self.root)
        self.addCleanup(self.finish_capture)

    def close_writer(self, name):
        fd = self.writers.pop(name, None)
        if fd is not None:
            os.close(fd)

    def finish_capture(self):
        # Idempotent test-fixture cleanup is not a product recovery claim.
        if not all(item["pipe"].closed for item in self.capture.streams.values()):
            self.capture.finish(time.monotonic() - 1)

    def test_exact_cap_and_actual_eof_are_complete(self):
        os.write(self.writers["stdout"], b"12345678")
        os.write(self.writers["stderr"], b"error")
        self.close_writer("stdout")
        self.close_writer("stderr")
        result = self.capture.finish(time.monotonic() + 1)
        self.assertTrue(result["complete"])
        self.assertEqual(result["errors"], [])
        self.assertTrue(all(row["eof"] for row in result["streams"].values()))
        self.assertEqual((self.root / "scanner.stdout").read_bytes(), b"12345678")
        self.assertEqual((self.root / "scanner.stderr").read_bytes(), b"error")

    def test_overflow_is_prewrite_sticky_and_preserves_captured_prefix(self):
        os.write(self.writers["stdout"], b"1234")
        self.capture.pump(0)
        os.write(self.writers["stdout"], b"56789")
        with self.assertRaisesRegex(RuntimeError, "prewrite capture cap"):
            self.capture.pump(0)
        with mock.patch.object(capture.os, "read") as reader:
            with self.assertRaisesRegex(RuntimeError, "previous failure"):
                self.capture.pump(0)
            reader.assert_not_called()
        result = self.capture.finish(time.monotonic() + 1)
        self.assertFalse(result["complete"])
        self.assertTrue(result["errors"])
        self.assertEqual(result["streams"]["stdout"]["bytes"], 4)
        self.assertIsNotNone(result["streams"]["stdout"]["error"])
        self.assertEqual((self.root / "scanner.stdout").read_bytes(), b"1234")

    def test_missing_eof_remains_incomplete_at_original_endpoint(self):
        result = self.capture.finish(time.monotonic() - 1)
        self.assertFalse(result["complete"])
        self.assertFalse(result["streams"]["stdout"]["eof"])
        self.assertTrue(any("original cleanup endpoint" in error for error in result["errors"]))

    def test_each_file_finalizer_error_is_incomplete_and_other_closes_are_attempted(self):
        for fault in ("flush", "fsync", "close"):
            with self.subTest(fault=fault):
                # Separate capture/FD ownership per fault, not reuse after failure.
                with TemporaryDirectory() as temporary:
                    pipes = [os.pipe(), os.pipe()]
                    process = SimpleNamespace(stdout=os.fdopen(pipes[0][0], "rb", buffering=0),
                                              stderr=os.fdopen(pipes[1][0], "rb", buffering=0))
                    self.addCleanup(process.stdout.close)
                    self.addCleanup(process.stderr.close)
                    c = capture.BoundedCapture(process, temporary)
                    self.addCleanup(c.streams["stdout"]["file"].close)
                    self.addCleanup(c.streams["stderr"]["file"].close)
                    for _, fd in pipes:
                        os.close(fd)
                    actual_file = c.streams["stdout"]["file"]
                    operations = []
                    class FaultFile:
                        def write(self, data):
                            return actual_file.write(data)
                        def flush(self):
                            operations.append("flush")
                            if fault == "flush":
                                raise OSError("injected flush")
                            return actual_file.flush()
                        def fileno(self):
                            return actual_file.fileno()
                        def close(self):
                            operations.append("close")
                            actual_file.close()
                            if fault == "close":
                                raise OSError("injected post-close uncertainty")
                    c.streams["stdout"]["file"] = FaultFile()
                    real_fsync, target_fd = os.fsync, actual_file.fileno()
                    def fsync(fd):
                        if fd == target_fd and fault == "fsync":
                            operations.append("fsync")
                            raise OSError("injected fsync")
                        return real_fsync(fd)
                    with mock.patch.object(capture.os, "fsync", side_effect=fsync):
                        result = c.finish(time.monotonic() + 1)
                    self.assertFalse(result["complete"])
                    self.assertTrue(any("injected" in error for error in result["errors"]))
                    self.assertEqual(operations.count("close"), 1)
                    self.assertTrue(actual_file.closed)
                    self.assertTrue(c.streams["stderr"]["file"].closed)


class DatabaseLoadAttestationCaptureTests(unittest.TestCase):
    """The host-gated coordinator consumes the scanner's V2 stderr record."""
    def setUp(self):
        self.temporary=TemporaryDirectory(prefix="db-load-attestation-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root=Path(self.temporary.name)
        self.writers={}
        streams={}
        for name in ("stdout","stderr"):
            read_fd,write_fd=os.pipe()
            streams[name]=os.fdopen(read_fd,"rb",buffering=0)
            self.writers[name]=write_fd
            self.addCleanup(self.close_writer,name)
            self.addCleanup(streams[name].close)
        self.process=SimpleNamespace(**streams,poll=lambda:None)
        with mock.patch.object(capture,"STDERR_CAP",8192):
            self.capture=capture.BoundedCapture(self.process,self.root)
        self.addCleanup(self.finish_capture)

    def close_writer(self,name):
        fd=self.writers.pop(name,None)
        if fd is not None:os.close(fd)

    def finish_capture(self):
        for name in tuple(self.writers):self.close_writer(name)
        if not all(item["pipe"].closed for item in self.capture.streams.values()):
            self.capture.finish(time.monotonic()+1)

    @staticmethod
    def record(**overrides):
        fields={
            "digest_status":"complete", "callback_events":"2",
            "cl_load_signatures":"3", "official_events":"2",
            "custom_events":"0", "digest":"a"*64,
            "type_events":"PE:2:0",
            "scope":"parsed_sigload_callback_events_only",
        }
        fields.update(overrides)
        return ("CLAMAV_RAM_DB_LOAD_ATTESTATION_V2 "+
                " ".join(f"{key}={value}" for key,value in fields.items())+
                "\n").encode("ascii")

    def test_fragmented_complete_marker_is_reconciled_and_hash_pinned(self):
        line=self.record()
        os.write(self.writers["stderr"],line[:31])
        self.capture.pump(0)
        os.write(self.writers["stderr"],line[31:])
        self.capture.pump(0)
        result=self.capture.wait_for_database_load_attestation(
            self.process,lambda:None,timeout_seconds=0.2)
        self.assertEqual(result["schema"],"clamav-ram-db-load-attestation-v2")
        self.assertEqual(result["callback_events"],2)
        self.assertEqual(result["official_events"]+result["custom_events"],2)
        self.assertEqual(result["digest_sha256"],"a"*64)
        self.assertEqual(result["line_sha256"],hashlib.sha256(line).hexdigest())
        self.close_writer("stdout");self.close_writer("stderr")
        self.assertTrue(self.capture.finish(time.monotonic()+1)["complete"])

    def test_missing_marker_is_not_silently_treated_as_database_evidence(self):
        self.close_writer("stdout");self.close_writer("stderr")
        with self.assertRaisesRegex(RuntimeError,"EOF before database-load attestation"):
            self.capture.wait_for_database_load_attestation(
                self.process,lambda:None,timeout_seconds=0.2)

    def test_duplicate_marker_is_rejected(self):
        os.write(self.writers["stderr"],self.record()+self.record())
        self.capture.pump(0)
        with self.assertRaisesRegex(RuntimeError,"duplicate database-load attestation"):
            self.capture.wait_for_database_load_attestation(
                self.process,lambda:None,timeout_seconds=0.2)

    def test_inconsistent_or_failed_counts_are_rejected(self):
        for overrides,reason in (
                ({"custom_events":"1"},"counts are incomplete or inconsistent"),
                ({"digest_status":"failed","digest":"unavailable"},"digest is incomplete")):
            with self.subTest(overrides=overrides):
                with TemporaryDirectory(prefix="db-attestation-case-") as temporary:
                    pipes=[os.pipe(),os.pipe()]
                    process=SimpleNamespace(stdout=os.fdopen(pipes[0][0],"rb",buffering=0),
                                            stderr=os.fdopen(pipes[1][0],"rb",buffering=0),
                                            poll=lambda:None)
                    self.addCleanup(process.stdout.close);self.addCleanup(process.stderr.close)
                    other=capture.BoundedCapture(process,temporary)
                    self.addCleanup(other.streams["stdout"]["file"].close)
                    self.addCleanup(other.streams["stderr"]["file"].close)
                    os.write(pipes[1][1],self.record(**overrides))
                    other.pump(0)
                    with self.assertRaisesRegex(RuntimeError,reason):
                        other.wait_for_database_load_attestation(
                            process,lambda:None,timeout_seconds=0.2)
                    os.close(pipes[0][1]);os.close(pipes[1][1])
                    self.assertTrue(other.finish(time.monotonic()+1)["complete"])
                    self.assertTrue(process.stdout.closed)
                    self.assertTrue(process.stderr.closed)

    def test_type_totals_duplicates_and_producer_integer_widths_are_checked(self):
        cases=(
            ({"type_events":"PE:1:0"},"type totals disagree"),
            ({"type_events":"PE:1:0,PE:1:0"},"repeats a signature type"),
            ({"type_events":"PE:1:0,ELF:x:0"},"type event is malformed"),
            ({"cl_load_signatures":str(1<<32)},"producer integer widths"),
            ({"callback_events":str(1<<64),"official_events":str(1<<64),
              "type_events":"PE:"+str(1<<64)+":0"},"producer integer widths"),
        )
        for overrides,reason in cases:
            with self.subTest(overrides=overrides):
                with TemporaryDirectory(prefix="db-attestation-bounds-") as temporary:
                    pipes=[os.pipe(),os.pipe()]
                    process=SimpleNamespace(stdout=os.fdopen(pipes[0][0],"rb",buffering=0),
                                            stderr=os.fdopen(pipes[1][0],"rb",buffering=0),
                                            poll=lambda:None)
                    self.addCleanup(process.stdout.close);self.addCleanup(process.stderr.close)
                    other=capture.BoundedCapture(process,temporary)
                    self.addCleanup(other.streams["stdout"]["file"].close)
                    self.addCleanup(other.streams["stderr"]["file"].close)
                    os.write(pipes[1][1],self.record(**overrides))
                    other.pump(0)
                    with self.assertRaisesRegex(RuntimeError,reason):
                        other.wait_for_database_load_attestation(
                            process,lambda:None,timeout_seconds=0.2)
                    os.close(pipes[0][1]);os.close(pipes[1][1])
                    self.assertTrue(other.finish(time.monotonic()+1)["complete"])
                    self.assertTrue(process.stdout.closed)
                    self.assertTrue(process.stderr.closed)


class TerminalPersistenceTests(unittest.TestCase):
    def test_report_is_exclusive_and_does_not_clobber_existing_terminal(self):
        with TemporaryDirectory() as temporary:
            path = Path(temporary) / "terminal.json"
            capture.persist_report(path, {"status": "incomplete", "qualification": False})
            original = path.read_bytes()
            with self.assertRaises(FileExistsError):
                capture.persist_report(path, {"status": "exited"})
            self.assertEqual(path.read_bytes(), original)
            self.assertEqual(json.loads(original)["status"], "incomplete")

    def test_symlink_terminal_never_overwrites_target(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "existing.json"
            target.write_bytes(b"original evidence")
            link = root / "terminal.json"
            link.symlink_to(target)
            with self.assertRaises(OSError):
                capture.persist_report(link, {"status": "exited"})
            self.assertEqual(target.read_bytes(), b"original evidence")

    def test_terminal_cap_and_nonfinite_values_fail_before_publication(self):
        with TemporaryDirectory() as temporary:
            path = Path(temporary) / "terminal.json"
            with mock.patch.object(capture, "REPORT_CAP", 32):
                with self.assertRaisesRegex(RuntimeError, "terminal report32MiB cap"):
                    capture.persist_report(path, {"oversized": "x" * 64})
            self.assertFalse(path.exists())
            with self.assertRaises(ValueError):
                capture.persist_report(path, {"not_finite": float("nan")})
            self.assertFalse(path.exists())


if __name__ == "__main__":
    unittest.main()
