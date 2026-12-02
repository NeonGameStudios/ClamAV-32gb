"""Controls for the experimental shared scanner/updater lease."""
import fcntl
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from largefile_ram_update_lease import UpdateLease, UpdateLeaseError
from largefile_ram_scan_lease import LeaseBusy


@unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0, 'Linux root control required')
class UpdateLeaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        (self.directory/'scan.lock').write_bytes(b'')
        os.chmod(self.directory/'scan.lock', 0o600)

    def test_update_blocks_independent_scan_lock_and_marks_dirty(self):
        lease = UpdateLease(self.directory, Path('/sys/fs/cgroup'))
        self.addCleanup(os.close, lease.directory_fd)
        self.addCleanup(os.close, lease.held._directory_fd)
        self.addCleanup(os.close, lease.held._lock_fd)
        self.assertTrue((self.directory/'active.json').is_file())
        lease.assert_identity()
        probe = ("import fcntl,os,sys; f=os.open(sys.argv[1],os.O_RDONLY); "
                 "\ntry: fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)\n"
                 "except BlockingIOError: sys.exit(0)\nelse: sys.exit(1)\n")
        result = subprocess.run([sys.executable, '-B', '-c', probe, str(self.directory/'scan.lock')], timeout=5)
        self.assertEqual(result.returncode, 0)
        with self.assertRaises(UpdateLeaseError):
            lease.finish_success(container_id='a'*64)
        self.assertTrue((self.directory/'active.json').exists())

    def test_marker_replacement_is_refused(self):
        lease = UpdateLease(self.directory, Path('/sys/fs/cgroup'))
        self.addCleanup(os.close, lease.directory_fd)
        self.addCleanup(os.close, lease.held._directory_fd)
        self.addCleanup(os.close, lease.held._lock_fd)
        marker = self.directory/'active.json'; marker.unlink(); marker.write_text('changed')
        with self.assertRaises(UpdateLeaseError):
            lease.assert_identity()

    def test_existing_lock_holder_prevents_update_marker(self):
        fd = os.open(self.directory/'scan.lock', os.O_RDONLY | os.O_CLOEXEC)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with self.assertRaises(LeaseBusy):
            UpdateLease(self.directory, Path('/sys/fs/cgroup'))
        self.assertFalse((self.directory/'active.json').exists())


if __name__ == '__main__':
    unittest.main()
