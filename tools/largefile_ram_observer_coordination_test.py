"""Draft unit tests: Linux/root, isolated 1-GiB container; no freezer integration.

Uses tiny temporary files, real flock and independent child OFDs. No capabilities
are required: mutation fixtures chmod their own files before writing. Run this
file beside the candidate module; these tests do not qualify any frozen source.
"""
import fcntl
import hashlib
import multiprocessing
import os
import select
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from largefile_ram_observer_coordination import ObservationGate

TOKEN = b'RAM-observer-gate-v1 ' + b'0123456789abcdef' * 4 + b'\n'
PEER = """
import fcntl, os, sys
fd = os.open(sys.argv[1], os.O_RDONLY | os.O_CLOEXEC)
os.write(1, b'R')
while True:
    cmd = os.read(0, 1)
    if not cmd: break
    try:
        flag = fcntl.LOCK_UN if cmd == b'U' else (
            fcntl.LOCK_SH if cmd.lower() == b's' else fcntl.LOCK_EX)
        fcntl.flock(fd, flag | fcntl.LOCK_NB)
    except BlockingIOError:
        os.write(1, b'N')
    else:
        if cmd.islower(): fcntl.flock(fd, fcntl.LOCK_UN)
        os.write(1, b'Y')
"""


class Cancelled(Exception):
    pass


class Overrun(BaseException):
    """A watchdog failure must not satisfy an expected API rejection."""


def refused(action):
    try:
        action()
    except Exception:
        return True
    return False


@unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0,
                     'requires the isolated Linux root unit container')
class ObservationGateTests(unittest.TestCase):
    def setUp(self):
        def expired(*_):
            raise Overrun('test exceeded two seconds')
        old_handler = signal.signal(signal.SIGALRM, expired)
        self.addCleanup(signal.signal, signal.SIGALRM, old_handler)
        self.addCleanup(signal.setitimer, signal.ITIMER_REAL, 0)
        signal.setitimer(signal.ITIMER_REAL, 2)
        tmp = tempfile.TemporaryDirectory(prefix='observer-gate-')
        self.addCleanup(tmp.cleanup)
        self.path = os.path.join(tmp.name, 'gate')
        self.write_token(TOKEN)
        self.fd = os.open(self.path, os.O_RDONLY | os.O_CLOEXEC)
        self.addCleanup(lambda: os.close(self.fd) if self.fd is not None else None)
        st = os.fstat(self.fd)
        self.assertEqual((st.st_uid, st.st_nlink, st.st_mode & 0o7777), (0, 1, 0o444))
        self.identity = dict(device=st.st_dev, inode=st.st_ino,
                             sha256=hashlib.sha256(TOKEN).hexdigest())
        self.gate = ObservationGate(self.fd, **self.identity)
        self.addCleanup(self.gate.close)

    def write_token(self, data):
        if os.path.exists(self.path):
            os.chmod(self.path, 0o600)
        with open(self.path, 'wb') as stream:
            stream.write(data)
        os.chmod(self.path, 0o444)

    def check(self, seconds=0.4):
        deadline = time.monotonic() + seconds
        def check():
            if time.monotonic() >= deadline:
                raise TimeoutError('unit deadline')
        return check

    def receive(self, fd):
        self.assertTrue(select.select([fd], [], [], 2)[0], 'child response timed out')
        data = os.read(fd, 1)
        self.assertTrue(data, 'child exited without a response')
        return data

    def peer(self):
        # exec/close_fds drops all parent descriptors; worker opens a fresh OFD.
        p = subprocess.Popen([sys.executable, '-B', '-u', '-c', PEER, self.path],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             close_fds=True, bufsize=0)
        def cleanup():
            if p.poll() is None:
                p.kill()
            try:
                p.wait(timeout=2)
            finally:
                p.stdin.close()
                p.stdout.close()
        self.addCleanup(cleanup)
        self.assertEqual(self.receive(p.stdout.fileno()), b'R')
        def command(cmd):
            os.write(p.stdin.fileno(), cmd.encode('ascii'))
            return self.receive(p.stdout.fileno()) == b'Y'
        return command

    def fork_result(self, action):
        # Inherited descriptors are intentional here: these are refusal tests.
        r, w = os.pipe()
        def run():
            os.close(r)
            try:
                os.write(w, b'Y' if action() else b'N')
            except BaseException:
                os.write(w, b'E')
            finally:
                os._exit(0)
        p = multiprocessing.get_context('fork').Process(target=run)
        try:
            p.start()
        except BaseException:
            os.close(r)
            os.close(w)
            raise
        os.close(w)
        try:
            self.assertEqual(self.receive(r), b'Y')
        finally:
            if p.is_alive():
                p.kill()
            p.join(timeout=2)
            os.close(r)
            self.assertFalse(p.is_alive(), 'child was not reaped')
            p.close()

    def reject_constructor(self, fd=None, **changes):
        with self.assertRaises(Exception):
            self.addCleanup(ObservationGate(self.fd if fd is None else fd,
                                           **dict(self.identity, **changes)).close)

    def test_identity_digest_and_low_or_closed_fd(self):
        for changes in ({'device': self.identity['device'] + 1},
                        {'inode': self.identity['inode'] + 1},
                        {'sha256': '0' * 64}, {'sha256': 'A' * 64}, {'sha256': 'abc'}):
            with self.subTest(changes=changes):
                self.reject_constructor(**changes)
        self.reject_constructor(fd=-1)
        fd = os.dup(self.fd)
        os.close(fd)
        self.reject_constructor(fd=fd)
        for low in (0, 1, 2):
            self.fork_result(lambda: refused(lambda: ObservationGate(
                os.dup2(self.fd, low), **self.identity)))

    def test_access_mode_permissions_and_links(self):
        for access in (os.O_WRONLY, os.O_RDWR):
            os.chmod(self.path, 0o600)
            fd = os.open(self.path, access)
            os.chmod(self.path, 0o444)
            try:
                self.reject_constructor(fd=fd)
            finally:
                os.close(fd)
        for mode in (0o400, 0o440, 0o644, 0o445, 0o1444):
            os.chmod(self.path, mode)
            self.reject_constructor()
        os.chmod(self.path, 0o444)
        alias = self.path + '.link'
        os.link(self.path, alias)
        self.reject_constructor()
        os.unlink(alias)
        os.unlink(self.path)
        self.reject_constructor()  # nlink == 0 on the still-open inode

    def test_nonregular_and_invalid_tokens(self):
        for kind in ('directory', 'fifo'):
            path = self.path + kind
            (os.mkdir if kind == 'directory' else os.mkfifo)(path, 0o444)
            fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
            try:
                st = os.fstat(fd)
                self.reject_constructor(fd=fd, device=st.st_dev, inode=st.st_ino)
            finally:
                os.close(fd)
        for data in (TOKEN[:-1], TOKEN + b'\n', b'X' + TOKEN[1:],
                     TOKEN.replace(b'a', b'A'), TOKEN.replace(b'a', b'g'),
                     TOKEN[:-2] + b'\n', TOKEN[:-1] + b'0\n'):
            self.write_token(data)
            self.reject_constructor(sha256=hashlib.sha256(data).hexdigest())

    def test_locks_records_and_nested_refusal(self):
        peer = self.peer()
        for mode in ('shared', 'exclusive'):
            record, begin = {}, time.monotonic_ns()
            self.gate.acquire(mode, record=record, check=self.check())
            self.assertEqual(peer('s'), mode == 'shared')
            self.assertFalse(peer('x'))
            with self.assertRaises(Exception):
                self.gate.acquire('exclusive', record={}, check=self.check())
            self.assertFalse(peer('x'), 'nested rejection dropped the original lock')
            self.gate.release(record)
            stamps = [record[k + '_monotonic_ns'] for k in
                      ('wait_begin', 'acquired', 'wait_end', 'released')]
            self.assertTrue(all(type(v) is int for v in stamps))
            self.assertEqual(stamps, sorted(stamps))
            self.assertTrue(begin <= stamps[0] <= stamps[-1] <= time.monotonic_ns())
            self.assertEqual(record['attempts'], 1)
            self.assertTrue(peer('x'))
        for mode in ('read', 'SHARED', '', None):
            with self.assertRaises(Exception):
                self.gate.acquire(mode, record={}, check=self.check())

    def test_contended_retry_deadline_and_cancellation(self):
        peer = self.peer()
        for held, wanted in (('S', 'exclusive'), ('X', 'shared')):
            for outcome in ('grant', 'deadline', 'cancel'):
                self.assertTrue(peer(held))
                record, deadline = {}, self.check(0.1)
                def check():
                    deadline()
                    if record.get('attempts', 0):
                        if outcome == 'cancel':
                            raise Cancelled('waiting')
                        if outcome == 'grant':
                            self.assertTrue(peer('U'))
                if outcome == 'grant':
                    self.gate.acquire(wanted, record=record, check=check)
                    self.assertGreaterEqual(record['attempts'], 2)
                    self.gate.release(record)
                else:
                    with self.assertRaises(TimeoutError if outcome == 'deadline' else Cancelled):
                        self.gate.acquire(wanted, record=record, check=check)
                    self.assertGreaterEqual(record['attempts'], 1)
                    self.assertNotIn('acquired_monotonic_ns', record)
                self.assertTrue(peer('U'))
                self.assertTrue(peer('x'), 'failed acquire leaked a lock')
                self.gate.acquire('exclusive', record={}, check=self.check())
                self.gate.release({})

    def test_postgrant_failure_and_cancellation_unlock(self):
        peer = self.peer()
        for error in (RuntimeError, Cancelled):
            observed, deadline = [], self.check()
            def check():
                deadline()
                if not peer('x'):  # Real independent OFD observes the kernel grant.
                    observed.append(True)
                    raise error('after grant')
            with self.assertRaises(error):
                self.gate.acquire('exclusive', record={}, check=check)
            self.assertTrue(observed)
            self.assertTrue(peer('x'), 'post-grant exception leaked a lock')
            self.gate.acquire('exclusive', record={}, check=self.check())
            self.gate.release({})

    def test_release_validation_failure_still_unlocks(self):
        peer = self.peer()
        for mutation in ('content', 'mode', 'nlink'):
            record = {}
            self.gate.acquire('exclusive', record=record, check=self.check())
            if mutation == 'content':
                self.write_token(TOKEN.replace(b'a', b'b'))
            elif mutation == 'mode':
                os.chmod(self.path, 0o644)
            else:
                os.link(self.path, self.path + '.link')
            with self.assertRaises(Exception):
                self.gate.release(record)
            self.assertTrue(peer('x'), 'failed validation stranded the lock')
            self.assertGreaterEqual(record['released_monotonic_ns'], record['acquired_monotonic_ns'])
            if mutation == 'nlink':
                os.unlink(self.path + '.link')
            self.write_token(TOKEN)

    def test_close_duplication_and_caller_ownership(self):
        self.assertEqual(self.gate.identity, self.identity)
        # Public descriptor in this draft; no private lock-state introspection.
        duplicate = self.gate.fd
        self.assertNotEqual(duplicate, self.fd)
        self.assertFalse(os.get_inheritable(duplicate))
        peer = self.peer()
        self.gate.acquire('exclusive', record={}, check=self.check())
        self.assertFalse(peer('x'))
        self.gate.close()
        self.gate.close()
        self.assertEqual(os.pread(self.fd, len(TOKEN), 0), TOKEN)
        with self.assertRaises(OSError):
            os.fstat(duplicate)
        self.assertTrue(peer('x'))
        for action in (lambda: self.gate.acquire('shared', record={}, check=self.check()),
                       lambda: self.gate.release({})):
            self.assertTrue(refused(action))

    def test_caller_may_close_its_descriptor(self):
        os.close(self.fd)
        self.fd = None
        self.gate.acquire('shared', record={}, check=self.check())
        self.gate.release({})

    def test_fork_and_thread_refusal(self):
        self.fork_result(lambda: refused(lambda: self.gate.acquire(
            'shared', record={}, check=self.check())))
        peer = self.peer()
        self.gate.acquire('exclusive', record={}, check=self.check())
        for action in (lambda: self.gate.release({}), self.gate.close):
            self.fork_result(lambda: refused(action))
            self.assertFalse(peer('x'), 'forked object released the parent lease')
        self.gate.release({})
        def thread_case():
            fd = os.open(self.path, os.O_RDONLY | os.O_CLOEXEC)
            gate = ObservationGate(fd, **self.identity)  # Created in this PID.
            results = []
            def attempt():
                results.append(refused(lambda: gate.acquire('shared', record={}, check=self.check())))
            thread = threading.Thread(target=attempt)
            thread.start()
            thread.join(timeout=0.5)
            return not thread.is_alive() and results == [True]
        self.fork_result(thread_case)  # Even a defective stuck thread dies with this child.


if __name__ == '__main__':
    unittest.main()
