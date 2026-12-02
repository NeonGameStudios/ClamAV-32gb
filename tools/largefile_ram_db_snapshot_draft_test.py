"""Unrun Linux-only controls for the disconnected snapshot experiment."""
import hashlib
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import largefile_ram_db_snapshot_draft as snapshot


class Guard:
    def __init__(self, held=True):
        self.held = held

    def assert_held(self):
        return self.held


class SnapshotDraftTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        root = Path(self.temporary.name)
        self.source = root / "source"
        self.destination = root / "destination"
        self.source.mkdir(mode=0o700)
        self.destination.mkdir(mode=0o700)
        self.source_fd = os.open(self.source, os.O_RDONLY | os.O_DIRECTORY)
        self.destination_fd = os.open(self.destination, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.source_fd)
        self.addCleanup(os.close, self.destination_fd)
        source = os.fstat(self.source_fd)
        destination = os.fstat(self.destination_fd)
        self.args = dict(source_fd=self.source_fd, destination_fd=self.destination_fd,
                         source_identity=(source.st_dev, source.st_ino),
                         destination_identity=(destination.st_dev, destination.st_ino),
                         owner_uid=os.getuid(), expected_sha256={}, byte_limit=1024,
                         guard=Guard(), final_name="snapshot")

    def make_file(self, name="daily.cvd", content=b"bounded fixture"):
        (self.source / name).write_bytes(content)
        self.args["expected_sha256"][name] = hashlib.sha256(content).hexdigest()

    def create(self):
        with mock.patch.object(snapshot, "_ENABLED", True), mock.patch.object(sys, "platform", "linux"):
            return snapshot.create_snapshot(**self.args)

    def test_disabled_by_default(self):
        self.make_file()
        with self.assertRaisesRegex(snapshot.SnapshotError, "disabled"):
            snapshot.create_snapshot(**self.args)
        self.assertEqual(list(self.destination.iterdir()), [])

    def test_verified_copy_preserves_names_and_never_replaces(self):
        self.make_file("daily.cvd", b"db1")
        self.make_file("custom.ndb", b"db2")
        result = self.create()
        self.assertEqual(result["files"], 2)
        self.assertEqual((self.destination / "snapshot" / "daily.cvd").read_bytes(), b"db1")
        self.assertEqual((self.destination / "snapshot" / "custom.ndb").read_bytes(), b"db2")
        with self.assertRaises(snapshot.SnapshotError):
            self.create()
        self.assertEqual((self.destination / "snapshot" / "daily.cvd").read_bytes(), b"db1")

    def test_refuses_unlisted_file_and_guard_failure(self):
        self.make_file()
        (self.source / "unlisted.ndb").write_bytes(b"extra")
        with self.assertRaisesRegex(snapshot.SnapshotError, "membership"):
            self.create()
        (self.source / "unlisted.ndb").unlink()
        self.args["guard"] = Guard(False)
        with self.assertRaisesRegex(snapshot.SnapshotError, "guard"):
            self.create()
        self.assertEqual(list(self.destination.iterdir()), [])

    def test_refuses_symlink_and_hardlink(self):
        self.make_file()
        original = self.source / "daily.cvd"
        outside = self.source.parent / "outside"
        original.rename(outside)
        original.symlink_to(outside)
        with self.assertRaises(snapshot.SnapshotError):
            self.create()
        original.unlink()
        os.link(outside, original)
        with self.assertRaisesRegex(snapshot.SnapshotError, "single-link"):
            self.create()
        self.assertEqual(outside.read_bytes(), b"bounded fixture")

    def test_refuses_bad_digest_and_capacity(self):
        self.make_file()
        self.args["expected_sha256"]["daily.cvd"] = "0" * 64
        with self.assertRaisesRegex(snapshot.SnapshotError, "digest mismatch"):
            self.create()
        self.assertFalse((self.destination / "snapshot").exists())
        self.args["byte_limit"] = 1
        with self.assertRaisesRegex(snapshot.SnapshotError, "byte limit"):
            self.create()
        self.assertFalse((self.destination / "snapshot").exists())

    def test_corrupted_destination_is_rejected_before_publication(self):
        self.make_file("daily.cvd", b"abcd")
        original_verify = snapshot._verify_copied_file

        def corrupt_then_verify(directory_fd, name, *args):
            os.chmod(name, 0o600, dir_fd=directory_fd)
            descriptor = os.open(name, os.O_WRONLY | os.O_NOFOLLOW, dir_fd=directory_fd)
            try:
                os.write(descriptor, b"wxyz")
                os.fchmod(descriptor, 0o400)
            finally:
                os.close(descriptor)
            return original_verify(directory_fd, name, *args)

        with mock.patch.object(snapshot, "_verify_copied_file", side_effect=corrupt_then_verify):
            with self.assertRaisesRegex(snapshot.SnapshotError, "copied database digest mismatch"):
                self.create()
        self.assertFalse((self.destination / "snapshot").exists())
        self.assertEqual((self.source / "daily.cvd").read_bytes(), b"abcd")

    def test_fifo_is_refused_before_open(self):
        os.mkfifo(self.source / "daily.cvd", 0o600)
        self.args["expected_sha256"]["daily.cvd"] = hashlib.sha256(b"").hexdigest()
        real_open = os.open
        with mock.patch.object(snapshot.os, "open", wraps=real_open) as opened:
            with self.assertRaisesRegex(snapshot.SnapshotError, "single-link regular file"):
                self.create()
        self.assertFalse(any(call.args and call.args[0] == "daily.cvd"
                             for call in opened.call_args_list))
        self.assertFalse((self.destination / "snapshot").exists())


if __name__ == "__main__":
    unittest.main()
