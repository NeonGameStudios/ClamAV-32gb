#!/usr/bin/env python3
"""Small real Sonic1 bridge/descriptor integration tests; no scanner qualification.

The launcher supplies immutable library hash and host-initial-namespace binding.
Only this test's private tmpfs fixtures are created/removed. Never infer namespace
authority from container /proc/1 or compute a missing expected library hash.
"""
from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import largefile_ram_residency as verifier
from largefile_ram_owned_backend import OwnedMincoreBackend, ResidencyObservationError


class OwnedBridgeIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.namespace = os.open('/host-initial-userns', os.O_RDONLY | os.O_CLOEXEC)
        cls.addClassCleanup(os.close, cls.namespace)
        cls.backend = OwnedMincoreBackend(
            Path(os.environ['BRIDGE_LIBRARY']), os.environ['BRIDGE_SHA256'],
            cls.namespace, int(os.environ['EXPECTED_NAMESPACE_DEV']),
            int(os.environ['EXPECTED_NAMESPACE_INO']))

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(dir='/ram', prefix='bridge-case-')
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / 'input.bin'

    def fixture(self, size):
        # Independent digest from producer data, never staged-file readback.
        data = b'A' * (size - 1) + b'Z'
        digest = hashlib.sha256(data).hexdigest()
        self.path.write_bytes(data)
        fd = os.open(self.path, os.O_RDWR | os.O_CLOEXEC)
        self.addCleanup(os.close, fd)
        return fd, digest

    def test_partial_pages_second_window_and_release_before_first_read(self):
        for size in (4095, 4096, 4097, 4096 * 4096 + 1):
            with self.subTest(size=size):
                fd, digest = self.fixture(size)
                os.lseek(fd, 13, os.SEEK_SET)
                events = []
                native = self.backend.observe
                pread = os.pread
                sha = hashlib.sha256
                def observed(descriptor, length):
                    result = native(descriptor, length)
                    self.assertTrue(result['passed'])
                    self.assertTrue(result['cleanup_success'])
                    events.append('released')
                    return result
                def read(*args):
                    self.assertIn('released', events)
                    events.append('read')
                    return pread(*args)
                def digest_start(*args, **kwargs):
                    self.assertIn('released', events)
                    events.append('hash')
                    return sha(*args, **kwargs)
                with patch.object(self.backend, 'observe', side_effect=observed), \
                     patch.object(verifier.os, 'pread', side_effect=read), \
                     patch.object(verifier.hashlib, 'sha256', side_effect=digest_start), \
                     patch.object(verifier, 'residency', side_effect=AssertionError('no cachestat fallback')):
                    result = verifier.inspect_fd(fd, size, digest, backend=self.backend)
                self.assertTrue(result['passed'])
                self.assertEqual(events[:2], ['released', 'hash'])
                self.assertEqual(os.lseek(fd, 0, os.SEEK_CUR), 13)
                self.assertEqual(result['resident_pages_before_hash'], (size + 4095) // 4096)
                self.assertEqual(result['residency_observation']['method'], 'linux-owned-mincore-bridge-v1')
                self.assertNotIn('counts', result['residency_observation'])
                self.path.unlink()

    def test_named_and_unlinked_descriptor_identity(self):
        fd, digest = self.fixture(8193)
        named = verifier.inspect(self.path, 8193, digest, backend=self.backend)
        self.path.unlink()
        anonymous = verifier.inspect_fd(fd, 8193, digest, backend=self.backend)
        self.assertTrue(named['passed'] and anonymous['passed'])
        self.assertEqual((named['device'], named['inode']),
                         (anonymous['device'], anonymous['inode']))
        self.assertEqual(anonymous['links'], 0)

    def test_independent_wrong_hash_fails_without_closing_caller(self):
        fd, _ = self.fixture(4097)
        result = verifier.inspect_fd(fd, 4097, '0' * 64, backend=self.backend)
        self.assertFalse(result['passed'])
        self.assertTrue(result['residency_observation']['cleanup_success'])
        self.assertEqual(os.fstat(fd).st_size, 4097)

    def test_sparse_native_refusal_and_no_python_readback(self):
        with self.path.open('wb') as stream:
            stream.truncate(8192)
            stream.write(b'A' * 4096)
        fd = os.open(self.path, os.O_RDWR | os.O_CLOEXEC)
        self.addCleanup(os.close, fd)
        with self.assertRaises(ResidencyObservationError) as failed:
            self.backend.observe(fd, 8192)
        self.assertFalse(failed.exception.observation['passed'])
        self.assertTrue(failed.exception.observation['cleanup_success'])
        with patch.object(verifier.os, 'pread', side_effect=AssertionError('no readback')), \
             patch.object(verifier.hashlib, 'sha256', side_effect=AssertionError('no hash')):
            with self.assertRaises(RuntimeError):
                verifier.inspect_fd(fd, 8192, '0' * 64, backend=self.backend)

    def test_backend_error_prevents_hash_and_preserves_typed_receipt(self):
        fd, digest = self.fixture(4097)
        record = {'passed': False, 'cleanup_success': False, 'cleanup': 3,
                  'retained_kind': 2, 'retained_obligation': 8192}
        error = ResidencyObservationError('injected typed refusal', record)
        with ExitStack() as stack:
            stack.enter_context(patch.object(self.backend, 'observe', side_effect=error))
            read = stack.enter_context(patch.object(verifier.os, 'pread'))
            sha = stack.enter_context(patch.object(verifier.hashlib, 'sha256'))
            with self.assertRaises(ResidencyObservationError) as failed:
                verifier.inspect_fd(fd, 4097, digest, backend=self.backend)
            self.assertIs(failed.exception, error)
            read.assert_not_called()
            sha.assert_not_called()
        self.assertEqual(os.fstat(fd).st_size, 4097)

    def test_library_hash_namespace_pin_and_unknown_backend_refuse(self):
        args = (Path(os.environ['BRIDGE_LIBRARY']), os.environ['BRIDGE_SHA256'],
                self.namespace, int(os.environ['EXPECTED_NAMESPACE_DEV']),
                int(os.environ['EXPECTED_NAMESPACE_INO']))
        with self.assertRaises(RuntimeError):
            OwnedMincoreBackend(args[0], '0' * 64, *args[2:])
        with self.assertRaises(RuntimeError):
            OwnedMincoreBackend(*args[:4], args[4] + 1)
        fd, digest = self.fixture(4097)
        with patch.object(verifier.os, 'pread', side_effect=AssertionError('no readback')):
            with self.assertRaisesRegex(RuntimeError, 'unknown explicit'):
                verifier.inspect_fd(fd, 4097, digest, backend=object())


if __name__ == '__main__':
    unittest.main()
