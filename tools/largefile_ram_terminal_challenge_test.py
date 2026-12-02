"""Focused Sonic1 controls for the experimental terminal exchange."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from largefile_ram_allocation_domain import AllocationDomain


class TerminalChallengeTest(unittest.TestCase):
    def setUp(self):
        if os.geteuid() != 0:
            self.skipTest('root is required for protected response ownership')
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.control = self.root / 'control'
        self.evidence = self.root / 'evidence'
        self.control.mkdir()
        self.evidence.mkdir()
        self.domain = AllocationDomain.__new__(AllocationDomain)
        self.domain.control = self.control
        self.domain.request = {'nonce': 'a' * 64}
        self.domain.broker_heartbeat = Mock(generation=(123, 456))
        self.domain.check = Mock()
        self.token = 'b' * 64

    def response(self, mutate=None, mode=0o444):
        request = json.loads((self.evidence / 'broker-terminal-challenge.json').read_text())
        value = dict(request, response='broker-observed')
        if mutate:
            value.update(mutate)
        path = self.control / 'broker-terminal-response.json'
        path.write_text(json.dumps(value) + '\n')
        path.chmod(mode)

    def test_fresh_bound_response_is_provisional(self):
        with patch('largefile_ram_allocation_domain.secrets.token_hex', return_value=self.token):
            receipt = self.domain.experimental_terminal_challenge(self.evidence, self.response, timeout=.5)
        self.assertEqual(receipt['challenge'], self.token)
        self.assertEqual((receipt['broker_pid'], receipt['broker_start_ticks']), (123, 456))
        self.assertIn('not lock or post-exit cleanup proof', receipt['scope'])
        self.assertGreaterEqual(self.domain.check.call_count, 3)

    def test_mismatched_response_refused(self):
        with patch('largefile_ram_allocation_domain.secrets.token_hex', return_value=self.token):
            with self.assertRaisesRegex(RuntimeError, 'does not match challenge'):
                self.domain.experimental_terminal_challenge(
                    self.evidence, lambda: self.response({'challenge': 'c' * 64}), timeout=.5)

    def test_unprotected_response_refused(self):
        with self.assertRaisesRegex(RuntimeError, 'not protected'):
            self.domain.experimental_terminal_challenge(self.evidence, lambda: self.response(mode=0o644), timeout=.5)

    def test_missing_response_times_out(self):
        with self.assertRaisesRegex(RuntimeError, 'deadline expired'):
            self.domain.experimental_terminal_challenge(self.evidence, lambda: None, timeout=.05)

    def test_stale_heartbeat_aborts_wait(self):
        self.domain.check.side_effect = [None, RuntimeError('stale broker heartbeat')]
        with self.assertRaisesRegex(RuntimeError, 'stale broker heartbeat'):
            self.domain.experimental_terminal_challenge(self.evidence, lambda: None, timeout=.5)
        self.assertFalse((self.control / 'broker-terminal-response.json').exists())


if __name__ == '__main__':
    unittest.main()
