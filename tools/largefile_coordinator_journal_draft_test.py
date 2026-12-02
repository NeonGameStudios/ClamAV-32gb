"""Tests for the disconnected journal draft; run only in an approved environment."""
import dataclasses
import errno
import os
import sys
import tempfile
import unittest
from unittest import mock

import largefile_coordinator_journal_draft as journal


@unittest.skipUnless(sys.platform == "linux", "Linux-only draft")
class JournalDraftTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory_fd = os.open(self.temp.name, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.directory_fd)
        directory = os.fstat(self.directory_fd)
        namespace = os.stat("/proc/self/ns/mnt")
        self.pins = journal.Pins(directory.st_dev, directory.st_ino, os.getuid(),
                                namespace.st_dev, namespace.st_ino,
                                "01234567-89ab-cdef-0123-456789abcdef")
        self.record = {"version": 1, "state": "DIRTY", "boot_id": self.pins.boot_id,
                       "run_id": "a" * 64, "unit": "clamav-scan.service",
                       "cgroup_dev": 1, "cgroup_ino": 2}
        enabled = mock.patch.object(journal, "_ENABLED", True)
        enabled.start()
        self.addCleanup(enabled.stop)

    def test_missing_is_unknown_and_publish_only_quarantines(self):
        self.assertEqual(journal.inspect_quarantine(self.directory_fd, self.pins), "UNKNOWN")
        journal.publish_quarantine(self.directory_fd, self.pins, self.record)
        self.assertEqual(journal.inspect_quarantine(self.directory_fd, self.pins), "DIRTY")
        self.assertFalse(hasattr(journal, "clear"))

    def test_never_replace_existing_record(self):
        journal.publish_quarantine(self.directory_fd, self.pins, self.record)
        with self.assertRaises(OSError) as error:
            journal.publish_quarantine(self.directory_fd, self.pins, dict(self.record, run_id="b" * 64))
        self.assertEqual(error.exception.errno, errno.EEXIST)
        self.assertEqual(journal.inspect_quarantine(self.directory_fd, self.pins), "DIRTY")
        with open(os.path.join(self.temp.name, journal._RECORD), "rb") as f:
            self.assertIn(b"a" * 64, f.read())

    def test_invalid_state_and_wrong_pins_are_unknown(self):
        journal.publish_quarantine(self.directory_fd, self.pins, self.record)
        wrong = dataclasses.replace(self.pins, boot_id="11111111-1111-1111-1111-111111111111")
        self.assertEqual(journal.inspect_quarantine(self.directory_fd, wrong), "UNKNOWN")
        wrong = dataclasses.replace(self.pins, directory_ino=self.pins.directory_ino + 1)
        self.assertEqual(journal.inspect_quarantine(self.directory_fd, wrong), "UNKNOWN")
        with open(os.path.join(self.temp.name, journal._RECORD), "wb") as f:
            f.write(b'{"state":"DIRTY","state":"CLEAN"}')
        self.assertEqual(journal.inspect_quarantine(self.directory_fd, self.pins), "UNKNOWN")

    def test_symlink_and_fifo_are_unknown(self):
        path = os.path.join(self.temp.name, journal._RECORD)
        os.symlink("missing", path)
        self.assertEqual(journal.inspect_quarantine(self.directory_fd, self.pins), "UNKNOWN")
        os.unlink(path)
        os.mkfifo(path, 0o600)
        real_open = os.open
        def guarded_open(path, flags, *args, **kwargs):
            if isinstance(path, str) and path.startswith("/proc/self/fd/"):
                self.fail("a non-regular entry must not be reopened for I/O")
            return real_open(path, flags, *args, **kwargs)
        with mock.patch.object(journal.os, "open", side_effect=guarded_open):
            self.assertEqual(journal.inspect_quarantine(self.directory_fd, self.pins), "UNKNOWN")

    def test_metadata_change_during_read_is_unknown(self):
        journal.publish_quarantine(self.directory_fd, self.pins, self.record)
        real_read = os.read
        changed = False
        def mutate_after_read(fd, size):
            nonlocal changed
            data = real_read(fd, size)
            if not changed:
                changed = True
                os.chmod(os.path.join(self.temp.name, journal._RECORD), 0o400)
            return data
        with mock.patch.object(journal.os, "read", side_effect=mutate_after_read):
            self.assertEqual(journal.inspect_quarantine(self.directory_fd, self.pins), "UNKNOWN")

    def test_directory_fsync_failure_does_not_remove_dirty_record(self):
        real_fsync = os.fsync
        def fail_directory(fd):
            if fd == self.directory_fd:
                raise OSError(errno.EIO, "simulated directory fsync failure")
            return real_fsync(fd)
        with mock.patch.object(journal.os, "fsync", side_effect=fail_directory):
            with self.assertRaises(OSError):
                journal.publish_quarantine(self.directory_fd, self.pins, self.record)
        self.assertEqual(journal.inspect_quarantine(self.directory_fd, self.pins), "DIRTY")

    def test_rejects_false_clean_and_boolean_cgroup_pin(self):
        for changed in ({"state": "CLEAN"}, {"cgroup_ino": True}):
            with self.assertRaises(ValueError):
                journal.publish_quarantine(self.directory_fd, self.pins, dict(self.record, **changed))
        self.assertEqual(journal.inspect_quarantine(self.directory_fd, self.pins), "UNKNOWN")


if __name__ == "__main__":
    unittest.main()
