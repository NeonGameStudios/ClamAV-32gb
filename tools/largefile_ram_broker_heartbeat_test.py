"""Sonic1 controls for the experimental producer-side heartbeat check."""
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest import mock
from types import SimpleNamespace
import largefile_ram_allocation_domain as domain

from largefile_ram_allocation_domain import ExperimentalBrokerHeartbeat


class BrokerHeartbeatTest(unittest.TestCase):
    def setUp(self):
        if os.geteuid() != 0:
            self.skipTest("heartbeat ownership controls require root")
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "broker-heartbeat.json"
        self.nonce = "a" * 64
        self.value = {"schema": "clamav-ram-broker-heartbeat-v1", "nonce": self.nonce,
                      "pid": 42, "start_ticks": 100, "sequence": 1,
                      "monotonic_ns": time.monotonic_ns()}
        self.checker = ExperimentalBrokerHeartbeat(self.directory.name, self.nonce)

    def publish(self, value=None, mode=0o444):
        temp = self.path.with_suffix(".new")
        temp.write_text(json.dumps(self.value if value is None else value))
        temp.chmod(mode)
        temp.replace(self.path)

    def test_atomic_replacement_reopens_unlinked_old_inode(self):
        self.publish()
        original=domain.read_bounded
        calls=[]
        def replace_during_first_read(path, maximum):
            calls.append(1)
            if len(calls)>1:
                return original(path,maximum)
            fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW)
            try:
                raw=os.read(fd,maximum+1)
                self.value.update(sequence=2,monotonic_ns=time.monotonic_ns())
                self.publish()
                info=os.fstat(fd)
                self.assertEqual(info.st_nlink,0)
                return raw,info
            finally:os.close(fd)
        with mock.patch.object(domain,'read_bounded',side_effect=replace_during_first_read):
            self.checker.check()
        self.assertEqual(len(calls),2)
        self.assertEqual(self.checker.last_sequence,2)

    def test_repeated_unlinked_heartbeat_fails_closed(self):
        self.publish();raw=self.path.read_bytes();info=self.path.stat()
        unlinked=SimpleNamespace(st_mode=info.st_mode,st_uid=info.st_uid,st_nlink=0)
        with mock.patch.object(domain,'read_bounded',return_value=(raw,unlinked)) as read:
            with self.assertRaisesRegex(RuntimeError,'invalid link count'):self.checker.check()
        self.assertEqual(read.call_count,3)
        self.assertIsNone(self.checker.last_sequence)

    def test_retry_never_accepts_unprotected_replacement(self):
        self.publish();raw=self.path.read_bytes();info=self.path.stat()
        unlinked=SimpleNamespace(st_mode=info.st_mode,st_uid=info.st_uid,st_nlink=0)
        unsafe=SimpleNamespace(st_mode=info.st_mode,st_uid=1000,st_nlink=1)
        with mock.patch.object(domain,'read_bounded',side_effect=[(raw,unlinked),(raw,unsafe)]) as read:
            with self.assertRaisesRegex(RuntimeError,'uid=1000'):self.checker.check()
        self.assertEqual(read.call_count,2)
        self.assertIsNone(self.checker.last_sequence)

    def test_fresh_same_and_advancing_heartbeat(self):
        self.publish()
        self.checker.check()
        self.checker.check()
        self.value.update(sequence=2, monotonic_ns=time.monotonic_ns())
        self.publish()
        self.checker.check()

    def test_stale_and_future_refused(self):
        for stamp in (time.monotonic_ns() - 3_000_000_000, time.monotonic_ns() + 5_000_000_000):
            with self.subTest(stamp=stamp):
                self.value["monotonic_ns"] = stamp
                self.publish()
                with self.assertRaisesRegex(RuntimeError, 'age_ns=.*sequence=.*max_age_ns='):
                    self.checker.check()

    def test_generation_rollback_and_rewritten_sequence_refused(self):
        self.value['sequence'] = 2
        self.publish()
        self.checker.check()
        for change in ({"pid": 43}, {"start_ticks": 101}, {"sequence": 1},
                       {"monotonic_ns": self.value["monotonic_ns"] + 1}):
            value = dict(self.value, **change)
            self.publish(value)
            with self.assertRaises(RuntimeError): self.checker.check()

    def test_invalid_nonce_boolean_permissions_and_symlink_refused(self):
        for value, mode in ((dict(self.value, nonce="b" * 64), 0o444),
                            (dict(self.value, sequence=True), 0o444),
                            (self.value, 0o644)):
            self.publish(value, mode)
            with self.assertRaises(RuntimeError): self.checker.check()
        self.path.unlink()
        self.path.symlink_to("missing")
        with self.assertRaises(OSError): self.checker.check()

    def test_duplicate_fields_and_missing_file_refused(self):
        self.path.write_text('{"schema":"one","schema":"two"}')
        self.path.chmod(0o444)
        with self.assertRaises(RuntimeError): self.checker.check()
        self.path.unlink()
        with self.assertRaises(FileNotFoundError): self.checker.check()


class HeartbeatHistoryTest(unittest.TestCase):
    def test_history_records_publication_times_and_respects_bound(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'history.jsonl'
            history=domain.ExperimentalHeartbeatHistory(path,max_records=1)
            try:
                history.record(1,11,10,12)
                with self.assertRaises(RuntimeError):history.record(2,14,13,15)
            finally:history.close()
            self.assertEqual(os.stat(path).st_mode & 0o777,0o600)
            self.assertEqual(json.loads(path.read_text()),{'sequence':1,'stamp_ns':11,'start_ns':10,'end_ns':12})

    def test_history_rejects_bad_order_without_writing(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'history.jsonl';history=domain.ExperimentalHeartbeatHistory(path)
            try:
                with self.assertRaises(RuntimeError):history.record(1,9,10,12)
                self.assertEqual(path.stat().st_size,0)
                history.record(1,11,10,12)
                with self.assertRaises(RuntimeError):history.record(1,14,13,15)
            finally:history.close()
            self.assertEqual(len(path.read_text().splitlines()),1)

    def test_history_never_replaces_existing_file_and_refuses_short_write(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'history.jsonl';path.write_text('keep')
            with self.assertRaises(FileExistsError):domain.ExperimentalHeartbeatHistory(path)
            self.assertEqual(path.read_text(),'keep');path.unlink()
            history=domain.ExperimentalHeartbeatHistory(path)
            try:
                with mock.patch.object(domain.os,'write',return_value=1):
                    with self.assertRaisesRegex(RuntimeError,'history write failed'):history.record(1,11,10,12)
                self.assertEqual(history.sequence,0)
            finally:history.close()


if __name__ == "__main__":
    unittest.main()
