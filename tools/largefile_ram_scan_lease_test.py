"""Focused controls for the experimental cooperating-process lease.

Run only on the designated Linux qualification host under fresh preflight.
These tests do not prove machine-wide coverage or crashed-worker custody.
"""

import os
import fcntl
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import largefile_ram_scan_lease as lease


@unittest.skipUnless(sys.platform == "linux", "Linux flock and proc namespace required")
class ScanLeaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory = Path(self.tmp.name)
        self.directory.chmod(0o700)
        self.lock = self.directory / "scan.lock"
        self.lock.write_bytes(b"")
        self.lock.chmod(0o600)
        self.directory_fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        self.addCleanup(os.close, self.directory_fd)
        d = os.fstat(self.directory_fd)
        f = self.lock.stat()
        ns = os.stat("/proc/self/ns/mnt")
        # Tests explicitly pin their temporary owner; production must pin a
        # protected host-coordinator-owned directory and lock, normally root.
        self.pins = lease.LeasePins(d.st_dev, d.st_ino, f.st_dev, f.st_ino,
                                    ns.st_dev, ns.st_ino, os.geteuid())

    def acquire(self):
        held = lease.ScanLease.acquire(self.directory_fd, "scan.lock", self.pins)
        # Test-only teardown; a real coordinator may close only after it has
        # independently established scanner and backing cleanup.
        self.addCleanup(self.dispose_for_test, held)
        return held

    @staticmethod
    def dispose_for_test(held):
        held.close()

    def test_competing_holder_refused_and_unconfirmed_cleanup_retains_lock(self):
        first = self.acquire()
        with self.assertRaises(lease.LeaseBusy):
            self.acquire()
        with self.assertRaisesRegex(lease.LeaseError, "lease retained"):
            first.release_after_cleanup(owned_scope_empty=False, backing_released=True)
        # Even two caller-supplied True values are not verified cleanup.
        with self.assertRaisesRegex(lease.LeaseError, "lease retained"):
            first.release_after_cleanup(owned_scope_empty=True, backing_released=True)
        with self.assertRaises(lease.LeaseBusy):
            self.acquire()
        self.dispose_for_test(first)
        second = self.acquire()
        second.validate_identity()

    def test_interrupt_after_flock_does_not_strand_lock(self):
        check_lock = lease.ScanLease._check_lock
        calls = 0

        def interrupt_after_flock(*args):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise KeyboardInterrupt()
            return check_lock(*args)

        with mock.patch.object(lease.ScanLease, "_check_lock", side_effect=interrupt_after_flock):
            with self.assertRaises(KeyboardInterrupt):
                lease.ScanLease.acquire(self.directory_fd, "scan.lock", self.pins)
        self.assertEqual(calls, 2)
        # A new acquisition proves the interrupted attempt did not retain flock.
        self.acquire().validate_identity()

    def test_replaced_lock_is_detected_before_handoff(self):
        first = self.acquire()
        self.lock.rename(self.directory / "old.lock")
        self.lock.write_bytes(b"")
        self.lock.chmod(0o600)
        with self.assertRaises(lease.LeaseError):
            first.validate_identity()
        self.assertFalse(hasattr(first, "worker_fd"))

    def test_symlink_and_hardlink_lock_are_rejected(self):
        self.lock.rename(self.directory / "original.lock")
        self.lock.symlink_to("original.lock")
        with self.assertRaises(lease.LeaseError):
            self.acquire()
        self.lock.unlink()
        os.link(self.directory / "original.lock", self.lock)
        with self.assertRaisesRegex(lease.LeaseError, "single-link"):
            self.acquire()

    def test_world_writable_directory_and_wrong_namespace_are_rejected(self):
        self.directory.chmod(0o777)
        with self.assertRaisesRegex(lease.LeaseError, "protected"):
            self.acquire()
        self.directory.chmod(0o700)
        pins = lease.LeasePins(self.pins.directory_device, self.pins.directory_inode,
                               self.pins.lock_device, self.pins.lock_inode,
                               self.pins.mount_namespace_device,
                               self.pins.mount_namespace_inode + 1,
                               self.pins.owner_uid)
        with self.assertRaisesRegex(lease.LeaseError, "namespace"):
            lease.ScanLease.acquire(self.directory_fd, "scan.lock", pins)

    def test_exec_does_not_inherit_private_lock_descriptors(self):
        first = self.acquire()
        self.assertFalse(os.get_inheritable(first._lock_fd))
        self.assertFalse(os.get_inheritable(first._directory_fd))
        script = (
            "import os,sys; dev=int(sys.argv[1]); ino=int(sys.argv[2]); "
            "fds=os.listdir('/proc/self/fd'); found=False; "
            "\nfor fd in fds:\n"
            " try:\n  s=os.stat('/proc/self/fd/'+fd); found |= (s.st_dev,s.st_ino)==(dev,ino)\n"
            " except FileNotFoundError: pass\n"
            "\nsys.exit(1 if found else 0)\n"
        )
        # Explicitly leave unrelated FDs open; CLOEXEC must still protect the
        # private lease descriptor. This does not test parent crash custody.
        child = subprocess.run([sys.executable, "-c", script,
                                str(self.pins.lock_device), str(self.pins.lock_inode)],
                               close_fds=False, check=False, timeout=5)
        self.assertEqual(child.returncode, 0)
        with self.assertRaises(lease.LeaseBusy):
            self.acquire()

    def test_identity_check_is_not_lock_ownership_proof(self):
        first = self.acquire()
        # Simulate trusted-process code incorrectly unlocking the private
        # descriptor. The identity API intentionally cannot certify flock.
        fcntl.flock(first._lock_fd, fcntl.LOCK_UN)
        first.validate_identity()
        second = self.acquire()
        second.validate_identity()

    def test_forked_copy_cannot_use_coordinator_identity_api(self):
        first = self.acquire()
        read_fd, write_fd = os.pipe()
        child = os.fork()
        if child == 0:
            os.close(read_fd)
            try:
                first.validate_identity()
            except lease.LeaseError:
                os.write(write_fd, b"rejected")
            else:
                os.write(write_fd, b"accepted")
            finally:
                os.close(write_fd)
                os._exit(0)
        os.close(write_fd)
        try:
            self.assertEqual(os.read(read_fd, 32), b"rejected")
        finally:
            os.close(read_fd)
            _, status = os.waitpid(child, 0)
        self.assertEqual(os.waitstatus_to_exitcode(status), 0)

    def test_worker_duplicate_keeps_flock_until_worker_closes_it(self):
        held = self.acquire()
        worker_fd = held.duplicate_for_worker()
        self.assertFalse(os.get_inheritable(worker_fd))
        ready_read, ready_write = os.pipe2(os.O_CLOEXEC)
        release_read, release_write = os.pipe2(os.O_CLOEXEC)
        script = (
            "import os,sys; lock_fd,ready_fd,release_fd=map(int,sys.argv[1:]); "
            "os.write(ready_fd,b'R'); os.close(ready_fd); "
            "os.read(release_fd,1); os.close(release_fd); os.close(lock_fd)"
        )
        child = subprocess.Popen(
            [sys.executable, "-c", script, str(worker_fd), str(ready_write), str(release_read)],
            close_fds=True, pass_fds=(worker_fd, ready_write, release_read),
        )
        self.addCleanup(child.kill)
        self.addCleanup(child.wait)
        os.close(worker_fd)
        os.close(ready_write)
        os.close(release_read)
        self.assertEqual(os.read(ready_read, 1), b"R")
        os.close(ready_read)

        # The coordinator can exit after the handoff; the scanner's duplicate
        # retains the same lock until the worker exits or closes its fd.
        held.close()
        with self.assertRaises(lease.LeaseBusy):
            self.acquire()

        os.write(release_write, b"X")
        os.close(release_write)
        self.assertEqual(child.wait(timeout=5), 0)
        self.acquire().validate_identity()

    def test_active_marker_is_exactly_bound_and_removed_after_cleanup(self):
        held = self.acquire()
        payload = b'{"schema":"clamav-ram-scan-marker-v1","operation":"database-scan"}\n'
        identity = held.create_active_marker(payload)
        self.assertEqual(held.marker_identity, identity)
        self.assertEqual(held.validate_active_marker(), identity)
        self.assertEqual((self.directory / 'active.json').read_bytes(), payload)
        held.clear_active_marker()
        self.assertIsNone(held.marker_identity)
        self.assertFalse((self.directory / 'active.json').exists())

    def test_existing_active_marker_is_never_adopted_or_overwritten(self):
        held = self.acquire()
        stale = b'{"schema":"old-marker"}\n'
        marker = self.directory / 'active.json'
        marker.write_bytes(stale)
        marker.chmod(0o600)
        with self.assertRaises(lease.LeaseError):
            held.create_active_marker(b'{"schema":"new-marker"}\n')
        self.assertEqual(marker.read_bytes(), stale)

    def test_active_marker_tampering_refuses_validation_and_removal(self):
        held = self.acquire()
        payload = b'{"schema":"clamav-ram-scan-marker-v1"}\n'
        held.create_active_marker(payload)
        marker = self.directory / 'active.json'
        marker.write_bytes(payload + b'changed')
        with self.assertRaisesRegex(lease.LeaseError, 'content changed'):
            held.clear_active_marker()
        self.assertTrue(marker.exists())


if __name__ == "__main__":
    unittest.main()
