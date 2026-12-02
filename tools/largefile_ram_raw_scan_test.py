#!/usr/bin/env python3
"""UNQUALIFIED census proposal tests; static edits only, pending Sonic1.

Main() tests explicitly inject adoption, capture and optional manifest seams;
these are control-flow/ordering tests, not real EOF/native-map/RSS proof.
Actual helper transport/manifest tests live in largefile_ram_frontend_capture_test.
"""

import errno
import json
import hashlib
import os
import socket
import subprocess
import time
from contextlib import ExitStack, redirect_stderr
from io import StringIO
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest import mock

import largefile_ram_raw_scan as runner
import largefile_ram_allocation_domain as domain_module
import largefile_ram_owned_backend as owned_backend
import largefile_ram_residency as residency


class DomainMemoryAccountingTests(unittest.TestCase):
    def test_domain_charge_reserves_backing_once_then_uses_current_charge(self):
        domain = SimpleNamespace(experimental_memory_charge=lambda:{'current_bytes':40})
        kwargs = {'domain_mode':True, 'domain':domain, 'root_charge':100, 'rss':70,
                  'producer_rss':10, 'temporary':5}
        before, _ = runner.test_owned_charge(**kwargs, before_staging=True)
        during, _ = runner.test_owned_charge(**kwargs, before_staging=False)
        self.assertEqual((before,during),(140,40))
        conservative, _ = runner.test_owned_charge(**{**kwargs,'domain_mode':False}, before_staging=False)
        self.assertEqual(conservative,185)

    def test_domain_charge_requires_pinned_domain(self):
        with self.assertRaisesRegex(RuntimeError,'requires an admitted allocation domain'):
            runner.test_owned_charge(domain_mode=True,domain=None,root_charge=100,rss=70,
                                     producer_rss=10,temporary=5,before_staging=False)

    def test_fully_staged_charge_below_backing_is_refused(self):
        domain=SimpleNamespace(experimental_memory_charge=lambda:{'current_bytes':99})
        with self.assertRaisesRegex(RuntimeError,'backing exceeds observed domain charge'):
            runner.fully_staged_domain_charge(domain,100)
        domain.experimental_memory_charge=lambda:{'current_bytes':100}
        self.assertEqual(runner.fully_staged_domain_charge(domain,100)['current_bytes'],100)

    def test_source_cache_advice_requires_engine_first_domain_accounting(self):
        with TemporaryDirectory() as directory:
            root=Path(directory)
            argv=['runner','--source',str(root/'source'),'--ram-dir',str(root),'--temp-dir',str(root),
                  '--evidence',str(root/'evidence'),'--bytes','1','--sha256','a'*64,
                  '--experimental-source-cache-advice','/unused-scanner','--report-json='+str(root/'report.json')]
            with mock.patch.object(sys,'argv',argv), mock.patch.object(runner,'open_admitted_source') as opened, \
                    redirect_stderr(StringIO()), self.assertRaises(SystemExit) as caught:
                runner.main()
            self.assertEqual(caught.exception.code,2);opened.assert_not_called()

    def test_domain_charge_option_is_refused_without_engine_first(self):
        with TemporaryDirectory() as directory:
            root=Path(directory)
            argv=['runner','--source',str(root/'source'),'--ram-dir',str(root),'--temp-dir',str(root),
                  '--evidence',str(root/'evidence'),'--bytes','1','--sha256','a'*64,
                  '--experimental-domain-memory-accounting','/unused-scanner',
                  '--report-json='+str(root/'report.json')]
            with mock.patch.object(sys,'argv',argv), mock.patch.object(runner,'open_admitted_source') as opened, \
                    redirect_stderr(StringIO()), self.assertRaises(SystemExit) as caught:
                runner.main()
            self.assertEqual(caught.exception.code,2); opened.assert_not_called()


class HostControllerGatePayloadTests(unittest.TestCase):
    def test_r38_host_gate_selects_single_charge_cgroup_accounting(self):
        self.assertTrue(runner.uses_domain_memory_accounting(SimpleNamespace(
            host_controller_gate_fd=9, experimental_domain_memory_accounting=False)))
        self.assertTrue(runner.uses_domain_memory_accounting(SimpleNamespace(
            host_controller_gate_fd=None, experimental_domain_memory_accounting=True)))
        self.assertFalse(runner.uses_domain_memory_accounting(SimpleNamespace(
            host_controller_gate_fd=None, experimental_domain_memory_accounting=False)))

    def test_host_permit_close_and_local_rechecks_precede_engine_first_stage(self):
        source = Path(runner.__file__).read_text(encoding='utf-8')
        main_start = source.index('def main() -> int:')
        ready = source.index('wait_engine_gate_ready(', main_start)
        attestation = source.index(
            'capture.wait_for_database_load_attestation(', ready)
        permit = source.index('host_controller_gate.wait_for_permit(', main_start)
        close = source.index('host_controller_gate.close()', permit)
        local_recheck = source.index('engine_staging_check()', close)
        source_recheck = source.index(
            'source_after_permit = source_admission_snapshot(', local_recheck)
        stage = source.index('stage_with_phase(args.source, staged', source_recheck)
        self.assertLess(ready, attestation)
        self.assertLess(attestation, permit)
        self.assertLess(permit, close)
        self.assertLess(close, local_recheck)
        self.assertLess(local_recheck, source_recheck)
        self.assertLess(source_recheck, stage)

    def test_ready_request_binds_live_scanner_lease_source_database_and_budget(self):
        lease = SimpleNamespace(
            marker_identity=(13, 14), lock_identity=(11, 12),
            validate_active_marker=lambda: None)
        allocation_domain = SimpleNamespace(
            before={'cgroup': {'identity': [15, 16]}},
            receipt={'host': {'container_id': 'c' * 64}},
            memory_cap=38 << 30,
            check_member=lambda pid, ticks: {
                'pid': pid, 'start_ticks': ticks,
                'cgroup_identity': [15, 16], 'observed_time_ns': 123456789})
        lease_receipt = {
            'active_marker_device': 13, 'active_marker_inode': 14,
            'active_marker_sha256': 'd' * 64}
        args = SimpleNamespace(bytes=runner.RAM_ROOT_MAX_BYTES,
                               sha256='a' * 64, ram_profile='48-gib')
        budget = {
            'available_bytes': 60 << 30, 'scanner_tree_rss_bytes': 3 << 30,
            'producer_rss_bytes': 1 << 30, 'test_owned_charge_bytes': 36 << 30,
            'test_owned_cap_bytes': 38 << 30, 'host_available_floor_bytes': 8 << 30}
        with mock.patch.object(runner.os, 'getpid', return_value=1), \
             mock.patch.object(runner.os, 'stat', return_value=SimpleNamespace(st_dev=17, st_ino=18)), \
             mock.patch.object(runner.Path, 'read_text', return_value='boot-id'), \
             mock.patch.object(runner, '_process_start_ticks', return_value=19):
            payload = runner.host_controller_gate_payload(
                args=args, process=SimpleNamespace(pid=20), ready={'start_ticks': 21},
                lease=lease, lease_receipt=lease_receipt,
                allocation_domain=allocation_domain,
                source_preflight={'device': 22, 'inode': 23},
                database_observation_sha256='b' * 64, budget=budget)
        self.assertEqual(set(payload), {
            'coordinator', 'scanner', 'scan_lease', 'input',
            'database_observation_sha256', 'ram_profile',
            'budget_at_request', 'request_monotonic_ns'})
        self.assertEqual(payload['coordinator']['pid'], 1)
        self.assertEqual(payload['scanner']['membership_observation']['start_ticks'], 21)
        self.assertEqual(payload['scan_lease']['active_marker_sha256'], 'd' * 64)
        self.assertEqual(payload['input'], {
            'bytes': runner.RAM_ROOT_MAX_BYTES, 'sha256': 'a' * 64,
            'source_device': 22, 'source_inode': 23})
        self.assertEqual(payload['database_observation_sha256'], 'b' * 64)
        self.assertEqual(payload['ram_profile'], '48-gib')
        self.assertEqual(payload['budget_at_request'], budget)
        self.assertGreater(payload['request_monotonic_ns'], 0)


class ScannerReportPathTests(unittest.TestCase):
    def test_pre_ack_no_report_mode_omits_scanner_report_option(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            evidence = root / "engine-first"
            sentinel = root / "engine-first-scanner-report.jsonl"
            self.assertEqual(
                runner.scanner_report_paths(["--database=/db"], evidence,
                                            pre_ack_no_report=sentinel),
                (None, sentinel))

    def test_pre_ack_no_report_mode_rejects_report_option(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            for option in ("--report-json", "--report-json=" + str(root / "report.jsonl")):
                with self.subTest(option=option), self.assertRaisesRegex(ValueError, "must omit --report-json"):
                    runner.scanner_report_paths(
                        [option], root / "engine-first",
                        pre_ack_no_report=root / "engine-first-scanner-report.jsonl")

    def test_normal_mode_still_requires_one_sibling_report(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            evidence = root / "engine-first"
            report = root / "scanner-report.jsonl"
            self.assertEqual(runner.scanner_report_paths(
                ["--report-json=" + str(report)], evidence), (report, report))
            for options in ([], ["--report-json=" + str(report),
                                  "--report-json=" + str(root / "other.jsonl")]):
                with self.subTest(options=options), self.assertRaisesRegex(ValueError, "exactly one"):
                    runner.scanner_report_paths(options, evidence)

    def test_report_sentinel_must_be_fresh_and_sibling(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            evidence = root / "engine-first"
            with self.assertRaisesRegex(ValueError, "sibling"):
                runner.scanner_report_paths([], evidence,
                                            pre_ack_no_report=root / "elsewhere" / "report.jsonl")
            existing = root / "existing-report.jsonl"
            existing.write_text("evidence", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "already exists"):
                runner.scanner_report_paths([], evidence, pre_ack_no_report=existing)


class EngineGateReadyTests(unittest.TestCase):
    def test_r38_profile_admits_only_pinned_raw_and_stored_zip_geometries(self):
        base = dict(host_controller_gate_fd=9,
                    host_controller_gate_nonce='a' * 64,
                    host_controller_run_id='r38-profile-test',
                    experimental_engine_first=True, ram_profile='40-gib',
                    process_rss_ceiling_gib=32, test_owned_cap_gib=38,
                    stored_zip_views=False, bytes=runner.RAM_ROOT_MAX_BYTES)
        runner.validate_engine_first_profile(SimpleNamespace(**base))
        with self.assertRaisesRegex(ValueError, 'exact32 raw'):
            runner.validate_engine_first_profile(SimpleNamespace(
                **{**base, 'bytes': runner.RAM_ROOT_MAX_BYTES + 1}))

        stored_bytes = runner.RAM_ROOT_MAX_BYTES + (1 << 20)
        stored = SimpleNamespace(**{**base, 'bytes': stored_bytes, 'stored_zip_views': True})
        runner.validate_engine_first_profile(stored)
        self.assertEqual(runner.r38_backing_limit_bytes(stored),
                         runner.RAM_ROOT_MAX_BYTES + (64 << 20))
        stored.bytes = runner.RAM_ROOT_MAX_BYTES + (64 << 20) + 1
        with self.assertRaisesRegex(ValueError, 'Stored-ZIP backing'):
            runner.validate_engine_first_profile(stored)

    def test_r38_gate_identity_and_small_control_caps_are_required(self):
        base = dict(host_controller_gate_fd=9,
                    host_controller_gate_nonce='b' * 64,
                    host_controller_run_id='r38-control-test',
                    experimental_engine_first=True, ram_profile='48-gib',
                    process_rss_ceiling_gib=2, test_owned_cap_gib=2,
                    stored_zip_views=False, bytes=2 << 30)
        runner.validate_engine_first_profile(SimpleNamespace(**base))
        with self.assertRaisesRegex(ValueError, 'process RSS and owned-memory caps'):
            runner.validate_engine_first_profile(SimpleNamespace(
                **{**base, 'process_rss_ceiling_gib': 3}))
        with self.assertRaisesRegex(ValueError, 'requires FD, nonce, and run ID'):
            runner.validate_engine_first_profile(SimpleNamespace(
                **{**base, 'host_controller_run_id': None}))
        legacy = SimpleNamespace(host_controller_gate_fd=None,
            host_controller_gate_nonce=None, host_controller_run_id=None,
            experimental_engine_first=True, ram_profile=None, bytes=4 << 30,
            process_rss_ceiling_gib=2, test_owned_cap_gib=2)
        runner.validate_engine_first_profile(legacy)
        legacy.bytes += 1
        with self.assertRaisesRegex(ValueError, 'ungated engine-first'):
            runner.validate_engine_first_profile(legacy)

    def test_diagnostic_mode_refuses_missing_controls_and_over_4_gib_before_source(self):
        complete = ['--anonymous-input-fd', '--consume-input-fd', '--sealed-input',
                    '--terminal-residency', '--residency-backend', 'owned-mincore',
                    '--process-rss-ceiling-gib', '2', '--test-owned-cap-gib', '2',
                    '--allocation-domain-control', '/unopened-domain', '--allocation-domain-nonce', 'a' * 64,
                    '--scan-lease-directory', '/unopened-lease', '--scan-lease-dir-dev', '4',
                    '--scan-lease-dir-ino', '5', '--scan-lease-lock-dev', '4',
                    '--scan-lease-lock-ino', '6']
        for count, options in (('1', []), (str((4 << 30) + 1), complete)):
            with self.subTest(count=count), TemporaryDirectory() as directory:
                root = Path(directory)
                argv = ['runner', '--source', str(root / 'source'), '--ram-dir', str(root),
                        '--temp-dir', str(root), '--evidence', str(root / 'evidence'),
                        '--bytes', count, '--sha256', 'b' * 64, '--experimental-engine-first',
                        *options, '/unused-scanner', '--report-json=' + str(root / 'report.json')]
                with mock.patch.object(sys, 'argv', argv), \
                     mock.patch.object(runner, 'open_admitted_source') as opened, \
                     mock.patch.object(runner, 'stage_with_phase') as staged, \
                     mock.patch.object(runner.subprocess, 'Popen') as spawned, \
                     redirect_stderr(StringIO()), self.assertRaises(SystemExit) as caught:
                    runner.main()
                self.assertEqual(caught.exception.code, 2)
                opened.assert_not_called()
                staged.assert_not_called()
                spawned.assert_not_called()

    def test_diagnostic_boundary_reaches_source_admission(self):
        with TemporaryDirectory() as directory:
            root=Path(directory); errors=StringIO()
            argv=['runner','--source',str(root/'source'),'--ram-dir',str(root),'--temp-dir',str(root),
                  '--evidence',str(root/'evidence'),'--bytes',str(4 << 30),'--sha256','b'*64,
                  '--experimental-engine-first','--anonymous-input-fd','--consume-input-fd','--sealed-input',
                  '--terminal-residency','--residency-backend','owned-mincore',
                  '--process-rss-ceiling-gib','2','--test-owned-cap-gib','2',
                  '--residency-bridge',str(root/'bridge'),'--residency-bridge-sha256','a'*64,
                  '--initial-userns-fd','3','--initial-userns-dev','4','--initial-userns-ino','5',
                  '--allocation-domain-control',str(root/'domain'),'--allocation-domain-nonce','c'*64,
                  '--scan-lease-directory',str(root/'lease'),'--scan-lease-dir-dev','4',
                  '--scan-lease-dir-ino','5','--scan-lease-lock-dev','4','--scan-lease-lock-ino','6',
                  '--native-manifest',str(root/'manifest'),'--native-manifest-sha256','d'*64,
                  '/unused-scanner','--report-json='+str(root/'report.json')]
            with mock.patch.object(sys,'argv',argv), mock.patch.object(sys,'platform','linux'), \
                    mock.patch.object(runner,'open_admitted_source',side_effect=RuntimeError('boundary reached')) as opened, \
                    redirect_stderr(errors), self.assertRaises(SystemExit) as caught:
                runner.main()
            self.assertEqual(caught.exception.code,2)
            opened.assert_called_once()
            self.assertIn('root admission refused: boundary reached',errors.getvalue())

    def test_pre_ack_no_report_mode_requires_engine_first_database_observation(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            argv = ['runner', '--source', str(root / 'source'), '--ram-dir', str(root),
                    '--temp-dir', str(root), '--evidence', str(root / 'engine-first'),
                    '--bytes', '1', '--sha256', 'b' * 64,
                    '--experimental-pre-ack-no-report', str(root / 'scanner-report.jsonl'),
                    '/unused-scanner']
            with mock.patch.object(sys, 'argv', argv), \
                 mock.patch.object(runner, 'open_admitted_source') as opened, \
                 redirect_stderr(StringIO()), self.assertRaises(SystemExit) as caught:
                runner.main()
            self.assertEqual(caught.exception.code, 2)
            opened.assert_not_called()

    def test_exact_ready_packet_is_accepted_while_worker_lives(self):
        parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.addCleanup(parent.close)
        self.addCleanup(child.close)
        parent.setblocking(False)
        child.sendall(('CLAMAV_ENGINE_READY_V1 ' + 'a' * 64 + '\n').encode())
        process = SimpleNamespace(poll=lambda: None)
        capture = SimpleNamespace(pump=lambda delay: None)
        checks = []
        runner.wait_engine_gate_ready(parent, 'a' * 64, process, capture, lambda: checks.append(1))
        self.assertEqual(len(checks), 2)

    def test_wrong_or_truncated_packet_is_refused(self):
        for packet in (b'bad', b'x' * 256):
            with self.subTest(packet=packet):
                parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                try:
                    parent.setblocking(False)
                    child.sendall(packet)
                    with self.assertRaisesRegex(RuntimeError, 'packet refused'):
                        runner.wait_engine_gate_ready(parent, 'a' * 64, SimpleNamespace(poll=lambda: None),
                                                      SimpleNamespace(pump=lambda delay: None), lambda: None)
                finally:
                    parent.close()
                    child.close()

    def test_gate_eof_drains_capture_and_waits_for_natural_child_exit(self):
        parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        parent.setblocking(False)
        child.close()
        polls = iter((None, None, 2))
        process = SimpleNamespace(poll=lambda: next(polls, 2))
        pumps = []
        capture = SimpleNamespace(pump=lambda delay: pumps.append(delay))
        checks = []
        try:
            with self.assertRaisesRegex(RuntimeError, 'scanner exited before engine readiness'):
                runner.wait_engine_gate_ready(parent, 'a' * 64, process, capture,
                                              lambda: checks.append('checked'))
        finally:
            parent.close()
        self.assertEqual(pumps, [0.05, 0.05])
        self.assertEqual(len(checks), 3)

    def test_deadline_or_dead_worker_prevents_readiness(self):
        parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.addCleanup(parent.close)
        self.addCleanup(child.close)
        parent.setblocking(False)
        with self.assertRaisesRegex(RuntimeError, 'deadline'):
            runner.wait_engine_gate_ready(parent, 'a' * 64, SimpleNamespace(poll=lambda: None),
                                          SimpleNamespace(pump=lambda delay: None),
                                          lambda: (_ for _ in ()).throw(RuntimeError('deadline')))
        with self.assertRaisesRegex(RuntimeError, 'exited'):
            runner.wait_engine_gate_ready(parent, 'a' * 64, SimpleNamespace(poll=lambda: 2),
                                          SimpleNamespace(pump=lambda delay: None), lambda: None)


class SourceAllocationObservationTests(unittest.TestCase):
    def observe(self, metadata=None, error=None):
        expected = {"device": 1, "inode": 2, "bytes": 8192}
        with mock.patch.object(runner.os, "stat", return_value=metadata,
                               side_effect=error) as stat_call, \
             mock.patch("builtins.open") as opened, \
             mock.patch.object(runner.os, "open") as os_open, \
             mock.patch.object(runner.os, "dup") as dup, \
             mock.patch.object(runner.os, "read") as read, \
             mock.patch.object(runner.os, "pread") as pread:
            result = runner.source_allocation_observation(123, 70, expected)
            stat_call.assert_called_once_with("/proc/123/fd/70")
            for forbidden in (opened, os_open, dup, read, pread):
                forbidden.assert_not_called()
            return result

    def test_partial_allocation_preserves_exact_logical_size_without_credit(self):
        observed = SimpleNamespace(st_dev=1, st_ino=2, st_size=8192, st_nlink=0, st_blocks=4)
        result = self.observe(observed)
        self.assertTrue(result["available"])
        self.assertEqual(result["allocated_bytes"], 2048)
        self.assertEqual(result["bytes"], 8192)
        self.assertEqual(result["method"], "proc_scanner_input_fd_stat_metadata_only")

    def test_reused_fd_or_changed_identity_is_unavailable_not_zero(self):
        for field, value in (("st_dev", 9), ("st_ino", 9), ("st_size", 4096),
                             ("st_nlink", 1), ("st_blocks", -1)):
            values = dict(st_dev=1, st_ino=2, st_size=8192, st_nlink=0, st_blocks=4)
            values[field] = value
            with self.subTest(field=field):
                result = self.observe(SimpleNamespace(**values))
                self.assertFalse(result["available"])
                self.assertIsNone(result["allocated_bytes"])
                self.assertIn("reason", result)

    def test_missing_or_inaccessible_proc_fd_is_unavailable_not_zero(self):
        for error in (FileNotFoundError("released"), PermissionError("denied")):
            with self.subTest(error=type(error).__name__):
                result = self.observe(error=error)
                self.assertFalse(result["available"])
                self.assertIsNone(result["allocated_bytes"])
                self.assertIsNone(result["device"])
                self.assertIn(type(error).__name__, result["reason"])


class FixtureAdoption:
    def __init__(self):
        self.record = {'cleanup_authority': True}
    def setup(self):
        pass
    def finish(self, closure):
        pass


class FixtureBudget:
    def __init__(self, unused):
        self.publishing = self.cleaning = False
        self.deferred_signal = None
        self.deadline = time.monotonic() + 60
        self.startup_rollback_errors = []
        self.timer_owned = False
    def start(self):
        pass
    def check(self):
        pass
    def close(self):
        return []


class FixtureCapture:
    """Explicit main-only seam: no real process pipes or claimed actual EOF."""
    def __init__(self, process, evidence):
        self.process = process
        self.evidence = evidence
        self.pump_calls = []
    def pump(self, timeout=0):
        self.pump_calls.append(timeout)
    def finish(self, deadline):
        return {"complete": True, "errors": [], "streams": {},
                "synthetic_control_flow_only": True}


class FixtureNativeManifest:
    """No authentic loader/proc claim. Dedicated helper tests verify that API."""
    def __init__(self, path, expected_sha, scanner, check):
        self.files = {}
        self.last_observation = None
        self.ready_calls = 0
        self.terminal_calls = 0
    def ready(self, process, spawn_ns, deadline, check, capture):
        check()
        self.ready_calls += 1
        return {"observed_monotonic_ns": time.monotonic_ns(),
                "synthetic_control_flow_only": True}
    def terminal(self, check):
        check()
        self.terminal_calls += 1
        return {"synthetic_control_flow_only": True}


# Intentionally outside ordinary open-file allocation: only these capabilities
# are intercepted. Real journal/report fd operations must reach the OS.
FAKE_DATA_FD = (1 << 30) + 70
FAKE_ACK_READ = FAKE_DATA_FD + 1
FAKE_ACK_WRITE = FAKE_DATA_FD + 2
FAKE_NS_BORROWED = FAKE_DATA_FD + 3
FAKE_NS_OWNED = FAKE_DATA_FD + 4


def fixture_cleanup(process, adoption, deadline):
    return {'ECHILD': True, 'intervened': False, 'errors': [], 'reaped': [], 'signals': []}


class FinishedScanner:
    pid = 123
    returncode = 0

    def poll(self):
        return self.returncode


class EngineFirstDiagnosticOrderingTests(unittest.TestCase):
    def run_case(self, failure):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / 'input'
            source.write_bytes(b'A')
            namespace = os.open('/proc/self/ns/user', os.O_RDONLY | os.O_CLOEXEC)
            self.addCleanup(os.close, namespace)
            ns = os.fstat(namespace)
            events = []
            scanner = SimpleNamespace(pid=123, returncode=None, poll=lambda: None)
            worker_lease_fd = os.open('/dev/null', os.O_RDONLY | os.O_CLOEXEC)
            lease = mock.Mock()
            lease.lock_identity = (6, 7)
            lease.duplicate_for_worker.return_value = worker_lease_fd
            native = mock.Mock(files={}, last_observation=None)
            native.ready.side_effect = lambda *args: {'pid': 123, 'start_ticks': 77,
                                                       'observed_monotonic_ns': time.monotonic_ns()}
            native.terminal.return_value = {}
            domain = mock.Mock(native_fd=namespace, receipt={'native_record': {}})
            domain.native_options.return_value = []
            domain.check_member.side_effect = lambda *args: events.append('generation') or {}
            def spawn(*args, **kwargs):
                events.append('spawn')
                return scanner
            def acquire_lease(*args):
                events.append('lease')
                return lease, {'acquired': True, 'active_marker_removed': False,
                               'released_after_cleanup': False}
            def ready(*args):
                events.append('ready')
                if failure == 'ready': raise RuntimeError('injected readiness failure')
                if failure == 'unexpected-report':
                    (root / 'report.json').write_text('{}')
                    raise RuntimeError('injected pre-ACK report appearance')
            def stage(*args, **kwargs):
                events.append('stage')
                raise RuntimeError('stage sentinel')
            argv = ['runner', '--source', str(source), '--ram-dir', str(root), '--temp-dir', str(root),
                    '--evidence', str(root / 'evidence'), '--bytes', '1', '--sha256', 'a' * 64,
                    '--anonymous-input-fd', '--consume-input-fd', '--sealed-input', '--terminal-residency',
                    '--residency-backend', 'owned-mincore', '--residency-bridge', '/unused-bridge',
                    '--process-rss-ceiling-gib', '2', '--test-owned-cap-gib', '2',
                    '--residency-bridge-sha256', 'b' * 64, '--initial-userns-fd', str(namespace),
                    '--initial-userns-dev', str(ns.st_dev), '--initial-userns-ino', str(ns.st_ino),
                    '--allocation-domain-control', '/unused-domain', '--allocation-domain-nonce', 'c' * 64,
                    '--scan-lease-directory', '/unused-lease', '--scan-lease-dir-dev', '4',
                    '--scan-lease-dir-ino', '5', '--scan-lease-lock-dev', '6', '--scan-lease-lock-ino', '7',
                    '--native-manifest', '/unused-manifest', '--native-manifest-sha256', 'd' * 64,
                    '--experimental-engine-first', '/unused-scanner', '--report-json=' + str(root / 'report.json')]
            with ExitStack() as stack:
                stack.enter_context(mock.patch.object(sys, 'argv', argv))
                stack.enter_context(mock.patch.object(sys, 'platform', 'linux'))
                stack.enter_context(mock.patch.object(runner, 'ObserverAdoptionLease', FixtureAdoption))
                stack.enter_context(mock.patch.object(runner, 'ProducerBudget', FixtureBudget))
                stack.enter_context(mock.patch.object(runner, 'BoundedCapture', FixtureCapture))
                stack.enter_context(mock.patch.object(runner, 'NativeManifest', return_value=native))
                stack.enter_context(mock.patch.object(runner, 'acquire_scan_lease', side_effect=acquire_lease))
                stack.enter_context(mock.patch.object(domain_module, 'AllocationDomain', return_value=domain))
                stack.enter_context(mock.patch.object(owned_backend, 'OwnedMincoreBackend', return_value=mock.Mock()))
                stack.enter_context(mock.patch.object(runner, 'cleanup_owned_workers', return_value={'ECHILD': True, 'intervened': False, 'errors': []}))
                stack.enter_context(mock.patch.object(runner, 'tmpfs', return_value=True))
                stack.enter_context(mock.patch.object(runner, 'require_no_swap'))
                stack.enter_context(mock.patch.object(runner, 'meminfo', return_value={'MemAvailable': 1 << 40}))
                stack.enter_context(mock.patch.object(runner.shutil, 'disk_usage', return_value=SimpleNamespace(free=1 << 40, used=0)))
                stack.enter_context(mock.patch.object(runner.subprocess, 'Popen', side_effect=spawn))
                stack.enter_context(mock.patch.object(runner, 'wait_engine_gate_ready', side_effect=ready))
                stack.enter_context(mock.patch.object(runner, 'scanner_tree_rss_observation', return_value=(
                    (32 << 30) if failure == 'budget' else 4096, {'observer_rss_bytes': 4096})))
                staged = stack.enter_context(mock.patch.object(runner, 'stage_with_phase', side_effect=stage))
                self.assertEqual(runner.main(), 2)
                if failure in ('ready', 'budget', 'unexpected-report'):
                    staged.assert_not_called()
                else:
                    staged.assert_called_once()
                report = json.loads((root / 'evidence' / 'ram-raw-scan.json').read_text())
            self.assertEqual(report['status'], 'incomplete')
            if failure == 'unexpected-report':
                self.assertFalse(report['scan_update_lease']['released_after_cleanup'])
                self.assertFalse(report['consumed_cleanup_verified_by_pre_ack_teardown'])
                self.assertEqual(report['scan_update_lease']['cleanup_release_predicate']
                                 ['consumed_input_handoff_evidence'], 'unverified')
            else:
                self.assertTrue(report['scan_update_lease']['released_after_cleanup'])
                self.assertTrue(report['consumed_cleanup_verified_by_pre_ack_teardown'])
                self.assertEqual(report['scan_update_lease']['cleanup_release_predicate']
                                 ['consumed_input_handoff_evidence'],
                                 'no-ack-complete-teardown-no-scanner-report')
            self.assertTrue(report['scan_update_lease']['coordinator_descriptors_closed'])
            self.assertLess(events.index('lease'), events.index('spawn'))
            self.assertLess(events.index('spawn'), events.index('ready'))
            if failure == 'stage': self.assertLess(events.index('ready'), events.index('stage'))
            self.assertEqual(report['engine_first']['lease_verified'],
                             failure not in ('ready', 'unexpected-report'))
            self.assertFalse(report['engine_first']['database_identity_bound'])

    def test_pre_ack_failures_release_only_after_complete_teardown_without_report(self):
        for failure in ('ready', 'budget', 'stage', 'unexpected-report'):
            with self.subTest(failure=failure): self.run_case(failure)


class CleanupStatusTests(unittest.TestCase):
    def run_case(self, fail_unlink, fail_report=False, monitor=None, fail_capture=False,
                 intervention=False, rss_observation=None):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            ram = root / "ram"
            ram.mkdir()
            temp = ram / "tmp"
            temp.mkdir()
            staged = ram / "clamav-ram-raw-fixed" / "input.bin"
            evidence = root / "evidence"
            (root / "source").write_bytes(b"A")

            def stage(_source, destination, _bytes, _hash, _ceiling, *, check=None,
                      source_reader=None, destination_fd=None,
                      source_cache_advice=None, max_source_bytes=None):
                self.assertIsNotNone(source_reader)
                self.assertFalse(source_reader.closed)
                actual, expected = os.fstat(source_reader.fileno()), Path(_source).stat()
                self.assertEqual((actual.st_dev, actual.st_ino, actual.st_size),
                                 (expected.st_dev, expected.st_ino, expected.st_size))
                destination.write_bytes(b"A")

            original_unlink = Path.unlink
            original_read_text = Path.read_text

            def unlink(path, *args, **kwargs):
                if fail_unlink and path == staged:
                    raise OSError("injected staged-file removal failure")
                return original_unlink(path, *args, **kwargs)

            def read_text(path, *args, **kwargs):
                if path == Path("/proc/swaps"):
                    return "Filename Type Size Used Priority\n"
                return original_read_text(path, *args, **kwargs)

            class CaseCapture(FixtureCapture):
                def finish(self, deadline):
                    value = super().finish(deadline)
                    if fail_capture:
                        value.update(complete=False, errors=["injected capture finalizer failure"])
                    return value

            scanner = FinishedScanner()
            if intervention:
                scanner.returncode = 1
            if monitor:
                scanner = mock.Mock(pid=123, returncode=0)
                scanner.poll.return_value = 0 if monitor in ("terminal", "adopted") else None

            argv = ["ram-scan", "--source", str(root / "source"),
                    "--ram-dir", str(ram), "--temp-dir", str(temp),
                    "--evidence", str(evidence), "--bytes", "1",
                    "--sha256", "a" * 64, "/bin/true",
                    f"--report-json={root / 'scanner-report.json'}"]
            with ExitStack() as stack:
                stack.enter_context(mock.patch.object(runner, 'ObserverAdoptionLease', FixtureAdoption))
                stack.enter_context(mock.patch.object(runner, 'ProducerBudget', FixtureBudget))
                stack.enter_context(mock.patch.object(runner, 'BoundedCapture', CaseCapture))
                stack.enter_context(mock.patch.object(runner, 'cleanup_owned_workers',
                    return_value={'ECHILD': True, 'intervened': intervention, 'errors': [],
                                  'reaped': [], 'signals': []}))
                stack.enter_context(mock.patch.object(sys, "argv", argv))
                stack.enter_context(mock.patch.object(sys, "platform", "linux"))
                stack.enter_context(mock.patch.object(runner, "tmpfs", return_value=True))
                stack.enter_context(mock.patch.object(runner, "require_no_swap", return_value=None))
                stack.enter_context(mock.patch.object(runner, "meminfo", return_value={"MemAvailable": 1 << 40}))
                stack.enter_context(mock.patch.object(runner, "inspect", return_value={"passed": True}))
                stack.enter_context(mock.patch.object(runner, "stage", side_effect=stage))
                stack.enter_context(mock.patch.object(runner.shutil, "disk_usage", return_value=SimpleNamespace(free=1 << 40, used=0)))
                stack.enter_context(mock.patch.object(runner.uuid, "uuid4", return_value=SimpleNamespace(hex="fixed")))
                stack.enter_context(mock.patch.object(runner.subprocess, "Popen", return_value=scanner))
                stack.enter_context(mock.patch.object(runner, "scanner_tree_rss_observation",
                                                     return_value=rss_observation or (0, {"complete": True, "any_nonterminal": False,
                                                                       "observer_rss_bytes": 4096}),
                                                     side_effect=runner.ProcessObservationError({"complete": False,
                                                         "error": "injected live tree failure", "processes": []})
                                                     if monitor == "live" else
                                                     [(8192, {"complete": True, "any_nonterminal": True,
                                                              "observer_rss_bytes": 4096}),
                                                      (0, {"complete": True, "any_nonterminal": False,
                                                           "observer_rss_bytes": 4096})]
                                                     if monitor == "adopted" else None))
                killpg = stack.enter_context(mock.patch.object(runner.os, "killpg"))
                stack.enter_context(mock.patch.object(runner, "read_scan_report", return_value=b'{}'))
                stack.enter_context(mock.patch.object(runner, "validate_scan_report",
                                                     side_effect=RuntimeError("injected incomplete scanner report")
                                                     if fail_report else None,
                                                     return_value={"completion": "DETECTION_TERMINATED" if intervention else "COMPLETE"}))
                stack.enter_context(mock.patch.object(runner, "cgroup_peak_bytes", return_value=None))
                stack.enter_context(mock.patch.object(Path, "unlink", unlink))
                stack.enter_context(mock.patch.object(Path, "read_text", read_text))
                result = runner.main()
                report = json.loads((evidence / "ram-raw-scan.json").read_text())
                failed = fail_unlink or fail_report or fail_capture or monitor == "live" or intervention or rss_observation is not None
                self.assertEqual(result, 2 if failed else 0)
                self.assertEqual(report["staged_cleaned"], not fail_unlink)
                self.assertEqual(report["status"], "incomplete" if failed
                                 else "scanner_exited")
                if fail_report:
                    self.assertEqual(report['scanner_report_artifact']['sha256'], hashlib.sha256(b'{}').hexdigest())
                    self.assertIs(report['scanner_report_artifact']['validated'], False)
                    self.assertEqual(report['terminal_status'], 'incomplete')
                if intervention:
                    self.assertEqual(report['scan_report']['completion'], 'DETECTION_TERMINATED')
                    self.assertTrue(report['scanner_capture']['complete'])
                    self.assertEqual(report['terminal_status'], 'incomplete')
                    self.assertTrue(any('intervened' in error['error'] for error in report['errors']))
                if rss_observation is not None:
                    self.assertIn('whole RSS ceiling crossed', report['error'])
                if monitor == "terminal":
                    self.assertIn("terminal_owned_process_observation", report["timeline_ns"])
                    self.assertTrue(report["samples"][0]["observation_valid"])
                    killpg.assert_not_called()
                elif monitor == "adopted":
                    self.assertEqual([v["tree_rss_bytes"] for v in report["samples"]], [8192, 0])
                    rows = (evidence / "ram-raw-process-observations.jsonl").read_text().splitlines()
                    self.assertEqual(len(rows), 4)
                    self.assertEqual(json.loads(rows[0])['aggregate_status'], 'pending')
                    self.assertEqual(json.loads(rows[-1])['sample'], report['samples'][-1])
                    killpg.assert_not_called()
                elif monitor == "live":
                    self.assertIn("injected live tree failure", report["error"])
                    self.assertFalse(report["samples"][0]["observation_valid"])
                    journal = evidence / "ram-raw-process-observations.jsonl"
                    self.assertEqual(json.loads(journal.read_text()), report["samples"][0])
                    killpg.assert_not_called()
                if fail_unlink:
                    self.assertTrue(any(row["stage"] == "staging cleanup" and
                                        "injected staged-file removal failure" in row["error"]
                                        for row in report["errors"]))
                if fail_report:
                    self.assertIn("injected incomplete scanner report", report["error"])
                if fail_capture:
                    self.assertTrue(any(row["stage"] == "capture terminal custody" and
                                        "injected capture finalizer failure" in row["error"]
                                        for row in report["errors"]))
                    self.assertEqual(report["terminal_status"], "incomplete")
                    terminal = json.loads((evidence / "ram-raw-terminal.json").read_text())
                    self.assertFalse(terminal["capture_complete"])
                    self.assertEqual(terminal["frontend_returncode"], 2)

    def test_capture_finalizer_failure_overrides_provisional_scanner_success(self):
        self.run_case(False, fail_capture=True)

    def test_detection_with_capture_eof_and_echild_cannot_override_intervention(self):
        self.run_case(False, intervention=True)

    def test_reconciled_maxima_reach_existing_whole_rss_limit(self):
        fixture = OwnedStateObservationTests()
        data = fixture.data(10); data.update(fixture.data(20))
        # Neither final low sample nor descendant maximum alone reaches 32GiB.
        data['/proc/10/statm'] = [f'{1 << 24} {1 << 22} 0 0 0 0 0', '100 2 0 0 0 0 0']
        data['/proc/1/statm'] = [f'{1 << 24} {1 << 22} 0 0 0 0 0', '100 4 0 0 0 0 0']
        observation = fixture.observe([10], data, censuses=[[10], [10, 20], [10, 20]])
        self.run_case(False, rss_observation=observation)

    def test_successful_cleanup_retains_scanner_success(self):
        self.run_case(False)

    def test_failed_cleanup_overrides_scanner_success(self):
        self.run_case(True)

    def test_incomplete_scanner_report_fails_closed_and_cleans_staging(self):
        self.run_case(False, fail_report=True)

    def test_main_accepts_confirmed_terminal_observation_race(self):
        self.run_case(False, monitor="terminal")

    def test_main_samples_adopted_descendant_after_root_exit_until_terminal(self):
        self.run_case(False, monitor="adopted")

    def test_main_rejects_live_observation_failure_and_cleans_staging(self):
        self.run_case(False, monitor="live")


class ProcessTreeObservationTests(unittest.TestCase):
    def test_statm_valid_zero_is_distinct_from_failure(self):
        for text, expected in [("100 3 1 0 0 2 0\n", 12), ("0 0 0 0 0 0 0\n", 0)]:
            with mock.patch.object(Path, "read_text", return_value=text), \
                 mock.patch.object(runner.os, "sysconf", return_value=4096):
                self.assertEqual(runner.statm_kb(123), expected)

    def test_statm_read_failures_propagate(self):
        for error in [PermissionError("denied"), FileNotFoundError("gone"), OSError("I/O")]:
            with mock.patch.object(Path, "read_text", side_effect=error):
                with self.assertRaises(type(error)):
                    runner.statm_kb(123)

    def test_malformed_statm_never_becomes_zero(self):
        for text in ["", "1", "1 nope 0 0 0 0 0", "1 -1 0 0 0 0 0", "1 2 0 0 0 0 0"]:
            with mock.patch.object(Path, "read_text", return_value=text):
                with self.assertRaises(ValueError):
                    runner.statm_kb(123)

    def tree(self, texts):
        tasks = {"/proc/10/task": [Path("/proc/10/task/10"), Path("/proc/10/task/11")],
                 "/proc/20/task": [Path("/proc/20/task/20")]}

        def iterdir(path):
            # Any global /proc inventory or unrelated PID access fails this test.
            return iter(tasks[str(path)])

        def read_text(path, **kwargs):
            value = texts[str(path)]
            if isinstance(value, Exception):
                raise value
            return value

        with mock.patch.object(Path, "iterdir", iterdir), \
             mock.patch.object(Path, "read_text", read_text):
            return runner.descendants(10)

    def test_children_of_nonleader_threads_are_included_once(self):
        self.assertEqual(self.tree({"/proc/10/task/10/children": "20",
                                    "/proc/10/task/11/children": "20",
                                    "/proc/20/task/20/children": ""}), {10, 20})

    def test_unreadable_or_malformed_owned_children_fail_closed(self):
        for value in [PermissionError("denied"), FileNotFoundError("thread gone"), "bad", "0", "-1"]:
            with self.assertRaises((OSError, ValueError)):
                self.tree({"/proc/10/task/10/children": "",
                           "/proc/10/task/11/children": value})

    def test_task_enumeration_failures_and_empty_tasks_are_errors(self):
        for error in [PermissionError("denied"), FileNotFoundError("gone")]:
            with mock.patch.object(Path, "iterdir", side_effect=error):
                with self.assertRaises(type(error)):
                    runner.descendants(10)
        with mock.patch.object(Path, "iterdir", return_value=iter([])):
            with self.assertRaises(RuntimeError):
                runner.descendants(10)

    def test_compatibility_scalar_uses_strict_observation(self):
        process = mock.Mock(pid=10)
        with mock.patch.object(runner, "scanner_tree_rss_observation", return_value=(12288, {})):
            self.assertEqual(runner.scanner_tree_rss_bytes(process), 12288)
        with mock.patch.object(runner, "scanner_tree_rss_observation",
                               side_effect=runner.ProcessObservationError({"complete": False})):
            with self.assertRaises(runner.ProcessObservationError):
                runner.scanner_tree_rss_bytes(process)


class OwnedStateObservationTests(unittest.TestCase):
    # UNQUALIFIED draft tests. The bracket fixture supplies bound census
    # identities explicitly; separate traversal tests exercise real acquisition.
    def stat(self, pid, state="S", start=55, ppid=None):
        if ppid is None:
            ppid = 0 if pid == 1 else 1
        return str(pid) + " (name with ) bracket) " + " ".join(
            [state, str(ppid)] + ["0"] * 17 + [str(start)])

    def observe(self, owned, data, terminal=0, after=None, *, check=None, clock=None,
                read_log=None, censuses=None, gate=None):
        process = mock.Mock(pid=10)
        process.poll.return_value = terminal
        snapshots = iter(censuses if censuses is not None else
                         [owned, owned if after is None else after])
        def census(root, journal, *, bindings, check, **unused):
            check()
            snapshot = next(snapshots)
            bindings.update({1: (55, 0, None)})
            bindings.update(snapshot if isinstance(snapshot, dict) else
                            {pid: (55, 1, 55) for pid in snapshot})
            journal.append({'fixture_bound_generations': sorted(bindings)})
            return set(bindings)
        def read(path, **unused):
            if read_log is not None:
                read_log.append(str(path))
            value = data[str(path)]
            if isinstance(value, list):
                value = value.pop(0)
            if isinstance(value, Exception):
                raise value
            return value
        with mock.patch.object(runner.os, "getpid", return_value=1), \
             mock.patch.object(runner.os, "sysconf", return_value=4096), \
             mock.patch.object(runner, "observer_adoption_scope", return_value="private_PID1_caller_contract"), \
             mock.patch.object(runner, "descendants", side_effect=census), \
             mock.patch.object(runner.time, "monotonic_ns", side_effect=clock or (lambda: 100)), \
             mock.patch.object(runner.time, "sleep"), \
             mock.patch.object(runner.os, "waitpid") as waitpid, \
             mock.patch.object(runner.os, "waitid") as waitid, \
             mock.patch.object(Path, "read_text", read):
            try:
                return runner.scanner_tree_rss_observation(process, check=check, gate=gate)
            finally:
                if process.pid in owned:
                    process.poll.assert_not_called()
                waitpid.assert_not_called()
                waitid.assert_not_called()

    def data(self, pid, state="S", rss=2):
        return {f"/proc/{pid}/stat": self.stat(pid, state),
                f"/proc/{pid}/statm": f"100 {rss} 0 0 0 0 0\n",
                "/proc/1/stat": self.stat(1), "/proc/1/statm": "100 4 0 0 0 0 0\n"}

    def test_root_exit_keeps_live_adopted_child_and_observer_separate(self):
        rss, row = self.observe([20], self.data(20))
        self.assertEqual(rss, 8192)
        self.assertTrue(row["any_nonterminal"])
        self.assertEqual(row["root_terminal_returncode"], 0)
        self.assertEqual(row["observer_rss_bytes"], 16384)
        self.assertEqual([p["pid"] for p in row["processes"]], [20])
        self.assertIn("stat_after", row["processes"][0])

    def test_live_zero_rejected_but_zombie_zero_is_explicit(self):
        for state in ("S", "R", "D", "T"):
            with self.subTest(state=state), self.assertRaises(runner.ProcessObservationError) as caught:
                self.observe([20], self.data(20, state, 0))
            row = caught.exception.observation
            self.assertFalse(row["complete"])
            self.assertIsNone(row["total_rss_bytes"])
            self.assertEqual(row["processes"][0]["statm"], "100 0 0 0 0 0 0\n")
        rss, row = self.observe([20], self.data(20, "Z", 0))
        self.assertEqual(rss, 0)
        self.assertFalse(row["any_nonterminal"])
        self.assertTrue(row["processes"][0]["zero_terminal_state_observed"])

    def exit_data(self, states):
        data = self.data(10, 'R', 0)
        data['/proc/10/stat'] = [self.stat(10, state) for state in states]
        data['/proc/10/statm'] = '0 0 0 0 0 0 0\n'
        return data

    def test_zero_exit_transition_requires_later_fresh_terminal_bracket(self):
        for state in ('Z', 'X', 'x'):
            with self.subTest(state=state):
                data = self.exit_data(['R', 'R', 'R', state, state, state])
                rss, row = self.observe([10], data)
                entry = row['processes'][0]
                transition = entry['exit_transition']
                self.assertEqual(rss, 0)
                self.assertTrue(row['complete'])
                self.assertFalse(row['any_nonterminal'])
                self.assertEqual(row['observer_rss_bytes'], 16384)
                self.assertEqual(entry['state_before'], 'R')
                self.assertEqual(entry['state_after'], 'R')
                self.assertEqual(entry['statm'], '0 0 0 0 0 0 0\n')
                self.assertFalse(entry['zero_terminal_state_observed'])
                self.assertTrue(transition['original_sample_unresolved'])
                self.assertTrue(transition['confirmed'])
                self.assertEqual(entry['rss_basis'], 'later_same_generation_terminal_bracket')
                self.assertEqual(len(transition['rechecks']), 2)
                self.assertEqual(transition['rechecks'][0]['state_before'], 'R')
                self.assertEqual(transition['rechecks'][1]['state_before'], state)
                self.assertEqual(transition['rechecks'][1]['state_after'], state)
                self.assertEqual(transition['rechecks'][1]['statm'], '0 0 0 0 0 0 0\n')

    def test_persistent_all_zero_live_process_exhausts_eight_rechecks(self):
        data = self.exit_data([])
        data['/proc/10/stat'] = self.stat(10, 'R')
        with self.assertRaises(runner.ProcessObservationError) as caught:
            self.observe([10], data)
        row = caught.exception.observation
        self.assertIn('eight rechecks', row['error'])
        self.assertFalse(row['complete'])
        self.assertIsNone(row['total_rss_bytes'])
        entry = row['processes'][0]
        self.assertIsNone(entry['rss_bytes'])
        self.assertFalse(entry['exit_transition']['confirmed'])
        self.assertEqual(len(entry['exit_transition']['rechecks']), 8)

    def test_exit_reconciliation_stops_at_original_five_ms_endpoint(self):
        reads = []
        data = self.exit_data([])
        data['/proc/10/stat'] = self.stat(10, 'R')
        with self.assertRaises(runner.ProcessObservationError) as caught:
            self.observe([10], data, read_log=reads,
                         clock=lambda: 100 if len(reads) < 4 else 5_000_100)
        row = caught.exception.observation
        self.assertIn('exceeded 5ms', row['error'])
        self.assertEqual(row['exit_reconciliation_endpoint_ns'], 5_000_100)
        self.assertIsNone(row['total_rss_bytes'])
        probes = row['processes'][0]['exit_transition']['rechecks']
        self.assertEqual(len(probes), 1)
        self.assertIn('stat_before', probes[0])
        self.assertNotIn('statm', probes[0])

    def test_exit_reconciliation_generation_change_before_or_after_statm_refuses(self):
        for change_after in (False, True):
            with self.subTest(change_after=change_after):
                data = self.exit_data(['R', 'R', 'Z', 'Z'])
                data['/proc/10/stat'][3 if change_after else 2] = self.stat(10, 'Z', start=56)
                with self.assertRaises(runner.ProcessObservationError) as caught:
                    self.observe([10], data)
                row = caught.exception.observation
                self.assertIn('generation changed', row['error'])
                self.assertIsNone(row['total_rss_bytes'])
                probe = row['processes'][0]['exit_transition']['rechecks'][0]
                self.assertEqual(probe['start_ticks_after' if change_after else 'start_ticks_before'], 56)

    def test_exit_reconciliation_missing_stat_or_statm_never_grants_zero(self):
        for missing in ('stat', 'statm'):
            with self.subTest(missing=missing):
                data = self.exit_data(['R', 'R', 'Z', 'Z'])
                if missing == 'stat':
                    data['/proc/10/stat'][2] = FileNotFoundError('exit identity disappeared')
                else:
                    data['/proc/10/statm'] = ['0 0 0 0 0 0 0\n', FileNotFoundError('exit memory disappeared')]
                with self.assertRaises(runner.ProcessObservationError) as caught:
                    self.observe([10], data)
                row = caught.exception.observation
                self.assertEqual(row['error_type'], 'FileNotFoundError')
                self.assertIsNone(row['total_rss_bytes'])
                self.assertFalse(row['processes'][0]['exit_transition']['confirmed'])

    def test_exit_reconciliation_nonzero_recovery_is_not_substituted(self):
        for recovered in ('100 2 0 0 0 0 0\n', '100 0 0 0 0 0 0\n'):
            with self.subTest(recovered=recovered):
                data = self.exit_data(['R', 'R', 'Z', 'Z'])
                data['/proc/10/statm'] = ['0 0 0 0 0 0 0\n', recovered]
                with self.assertRaises(runner.ProcessObservationError) as caught:
                    self.observe([10], data)
                row = caught.exception.observation
                self.assertIn('recovered nonzero memory', row['error'])
                self.assertIsNone(row['total_rss_bytes'])
                entry = row['processes'][0]
                self.assertIsNone(entry['rss_bytes'])
                self.assertEqual(entry['exit_transition']['rechecks'][0]['statm'], recovered)

    def test_terminal_reconciliation_does_not_excuse_census_change(self):
        with self.assertRaises(runner.ProcessObservationError) as caught:
            self.observe([10], self.exit_data(['R', 'R', 'Z', 'Z']), after=[])
        row = caught.exception.observation
        self.assertIn('census changed', row['error'])
        self.assertTrue(row['processes'][0]['exit_transition']['confirmed'])
        self.assertIsNone(row['total_rss_bytes'])
        self.assertFalse(row['complete'])

    def test_existing_budget_expiry_between_recheck_reads_stops_immediately(self):
        reads = []
        def check():
            if len(reads) >= 5:
                raise RuntimeError('existing producer deadline')
        with self.assertRaises(runner.ProcessObservationError) as caught:
            self.observe([10], self.exit_data(['R', 'R', 'Z', 'Z']), check=check, read_log=reads)
        row = caught.exception.observation
        self.assertIn('existing producer deadline', row['error'])
        self.assertEqual(len(reads), 5)
        self.assertIsNone(row['total_rss_bytes'])
        probe = row['processes'][0]['exit_transition']['rechecks'][0]
        self.assertIn('statm', probe)
        self.assertNotIn('stat_after', probe)

    def test_eight_recheck_allowance_is_shared_across_owned_processes(self):
        data = self.exit_data(['R', 'R'] + ['R', 'R'] * 6 + ['Z', 'Z'])
        data.update(self.data(20, 'R', 0))
        data['/proc/20/statm'] = '0 0 0 0 0 0 0\n'
        with self.assertRaises(runner.ProcessObservationError) as caught:
            self.observe([10, 20], data)
        row = caught.exception.observation
        self.assertIn('eight rechecks', row['error'])
        self.assertEqual([len(p['exit_transition']['rechecks']) for p in row['processes']], [7, 1])
        self.assertIsNone(row['total_rss_bytes'])

    def test_observer_all_zero_memory_is_not_reconciled(self):
        data = self.data(10, 'Z', 0)
        data['/proc/1/statm'] = '0 0 0 0 0 0 0\n'
        with self.assertRaises(runner.ProcessObservationError) as caught:
            self.observe([10], data)
        row = caught.exception.observation
        self.assertNotIn('exit_transition', row['observer_process'])
        self.assertIsNone(row['total_rss_bytes'])

    def test_missing_adopted_child_never_excused_by_root_exit(self):
        data = self.data(20)
        data["/proc/20/statm"] = FileNotFoundError("adopted child vanished")
        with self.assertRaises(runner.ProcessObservationError) as caught:
            self.observe([20], data)
        row = caught.exception.observation
        self.assertEqual(row["root_terminal_returncode"], 0)
        self.assertIn("stat_before", row["processes"][0])
        self.assertIsNone(row["total_rss_bytes"])

    def test_generation_change_and_malformed_raw_brackets_rejected(self):
        data = self.data(20)
        data["/proc/20/stat"] = [self.stat(20), self.stat(20, start=56)]
        with self.assertRaises(runner.ProcessObservationError) as caught:
            self.observe([20], data)
        self.assertIn("stat_after", caught.exception.observation["processes"][0])
        data = self.data(20)
        data["/proc/20/statm"] = "malformed\n"
        with self.assertRaises(runner.ProcessObservationError) as caught:
            self.observe([20], data)
        self.assertEqual(caught.exception.observation["processes"][0]["statm"], "malformed\n")

    def test_empty_requires_root_terminal_and_stable_census(self):
        data = {"/proc/1/stat": self.stat(1), "/proc/1/statm": "100 4 0 0 0 0 0\n"}
        rss, row = self.observe([], data)
        self.assertEqual(rss, 0)
        self.assertIn("zero_reason", row)
        with self.assertRaises(runner.ProcessObservationError):
            self.observe([], data, terminal=None)
        with self.assertRaises(runner.ProcessObservationError):
            self.observe([], data, after=[20])

    def test_non_pid1_requires_existing_subreaper_without_enabling_it(self):
        calls = []
        def prctl(option, output, *unused):
            calls.append(option)
            output._obj.value = enabled
            return 0
        for enabled in (0, 1):
            with mock.patch.object(runner.os, "getpid", return_value=77), \
                 mock.patch.object(runner.ctypes, "CDLL", return_value=SimpleNamespace(prctl=prctl)):
                if enabled:
                    self.assertEqual(runner.observer_adoption_scope(), "existing_child_subreaper")
                else:
                    with self.assertRaisesRegex(RuntimeError, "existing child subreaper"):
                        runner.observer_adoption_scope()
        self.assertEqual(calls, [37, 37])

    def test_census_failure_retains_journal_without_root_terminal_fallback(self):
        def census(root, journal, **unused):
            journal.append({"pid": 20, "tasks": [{"tid": 20, "children_raw": "21"}]})
            raise PermissionError("unreadable owned task")
        with mock.patch.object(runner.os, "getpid", return_value=1), \
             mock.patch.object(runner, "observer_adoption_scope", return_value="private_PID1_caller_contract"), \
             mock.patch.object(runner, "descendants", side_effect=census):
            with self.assertRaises(runner.ProcessObservationError) as caught:
                runner.scanner_tree_rss_observation(mock.Mock(pid=10))
        self.assertEqual(caught.exception.observation["census_before"][0]["pid"], 20)

    def test_additions_resample_every_generation_and_retain_high_water(self):
        data = self.data(10)
        data.update(self.data(20))
        data['/proc/10/statm'] = ['100 80 0 0 0 0 0', '100 2 0 0 0 0 0']
        data['/proc/1/statm'] = ['100 60 0 0 0 0 0', '100 4 0 0 0 0 0']
        rss, row = self.observe([10], data, censuses=[[10], [10, 20], [10, 20]])
        self.assertEqual(rss, 82 * 4096)
        self.assertEqual(row['observer_rss_bytes'], 60 * 4096)
        self.assertGreater(rss + row['observer_rss_bytes'], 100 * 4096)
        self.assertTrue(row['original_census_unresolved'])
        self.assertEqual(row['census_pids'], [10])
        self.assertEqual(row['census_pids_after'], [10, 20])
        self.assertEqual(row['processes'][0]['rss_bytes'], 80 * 4096)
        self.assertEqual([p['pid'] for p in row['reconciliation_passes'][0]['processes']], [10, 20])
        self.assertEqual(row['passes'], 2)

    def test_added_generation_disappears_before_or_after_measurement(self):
        for before_measurement in (True, False):
            with self.subTest(before_measurement=before_measurement):
                data = self.data(10); data.update(self.data(20))
                if before_measurement:
                    data['/proc/20/stat'] = FileNotFoundError('newcomer disappeared')
                with self.assertRaises(runner.ProcessObservationError) as caught:
                    self.observe([10], data, censuses=[[10], [10, 20], [10]])
                self.assertIsNone(caught.exception.observation['total_rss_bytes'])
                self.assertTrue(caught.exception.observation['original_census_unresolved'])

    def test_equal_pid_sets_cannot_hide_reuse_or_changed_parent(self):
        for binding in ((56, 1, 55), (55, 20, 55), (55, 1, 56)):
            with self.subTest(binding=binding), self.assertRaises(runner.ProcessObservationError):
                self.observe([10], self.data(10), censuses=[[10], {10: binding}])

    def test_newcomer_unreadable_live_zero_reused_or_reparented_refuses(self):
        for key, value in [('statm', PermissionError('unreadable newcomer')),
                           ('statm', '100 0 0 0 0 0 0'),
                           ('stat', self.stat(20, start=56)),
                           ('stat', self.stat(20, ppid=10))]:
            with self.subTest(key=key, value=value):
                data = self.data(10); data.update(self.data(20))
                data[f'/proc/20/{key}'] = value
                with self.assertRaises(runner.ProcessObservationError) as caught:
                    self.observe([10], data, censuses=[[10], [10, 20]])
                self.assertFalse(caught.exception.observation['complete'])

    def test_four_total_passes_are_a_hard_limit(self):
        data = self.data(10)
        for pid in (20, 30, 40, 50):
            data.update(self.data(pid))
        with self.assertRaises(runner.ProcessObservationError) as caught:
            self.observe([10], data, censuses=[[10], [10, 20], [10, 20, 30],
                         [10, 20, 30, 40], [10, 20, 30, 40, 50]])
        row = caught.exception.observation
        self.assertIn('four total passes', row['error'])
        self.assertEqual(len(row['reconciliation_passes']), 3)
        self.assertIsNone(row['total_rss_bytes'])

    def test_fourth_pass_can_close_and_final_states_do_not_erase_maxima(self):
        data = self.data(10)
        for pid in (20, 30, 40):
            data.update(self.data(pid, 'Z', 0))
        data['/proc/10/stat'] = [self.stat(10)] * 6 + [self.stat(10, 'Z')] * 2
        data['/proc/10/statm'] = ['100 2 0 0 0 0 0'] * 3 + ['0 0 0 0 0 0 0']
        rss, row = self.observe([10], data, censuses=[[10], [10, 20], [10, 20, 30],
                                   [10, 20, 30, 40], [10, 20, 30, 40]])
        self.assertEqual(row['passes'], 4)
        self.assertEqual(rss, 8192)
        self.assertFalse(row['any_nonterminal'])

    def test_empty_initial_census_addition_does_not_claim_empty_final_tree(self):
        rss, row = self.observe([], self.data(20), censuses=[[], [20], [20]])
        self.assertEqual(rss, 8192)
        self.assertEqual(row['final_census_pids'], [20])
        self.assertNotIn('zero_reason', row)

    def test_sampler_traversal_rejects_parent_mismatch_and_in_census_reuse(self):
        for fault in ('parent', 'generation', 'unreadable'):
            journal = []
            def identity(pid, entry, suffix):
                if pid == 20 and fault == 'unreadable':
                    raise PermissionError('unreadable live census row')
                start = 56 if pid == 20 and suffix == 'after' and fault == 'generation' else 55
                parent = 99 if pid == 20 and fault == 'parent' else (10 if pid == 20 else 0)
                return start, parent
            def tasks(path):
                return iter([path / path.parts[2]])
            def read(path, **unused):
                return '20' if path.parts[2] == '10' else ''
            with self.subTest(fault=fault), \
                 mock.patch.object(Path, 'iterdir', tasks), \
                 mock.patch.object(Path, 'read_text', read), \
                 self.assertRaises((RuntimeError, PermissionError)):
                runner.descendants(10, journal=journal, sample_identity=identity, bindings={})
            self.assertEqual(journal[0]['tasks'][0]['children_raw'], '20')
            self.assertEqual(journal[-1]['pid'], 20)

    def test_cancellation_inside_task_traversal_prevents_next_read(self):
        reads = []
        def check():
            if reads:
                raise RuntimeError('producer cancelled during traversal')
        def read(path, **unused):
            reads.append(str(path))
            return '20'
        with mock.patch.object(Path, 'iterdir', return_value=iter([
                Path('/proc/10/task/10'), Path('/proc/10/task/11')])), \
             mock.patch.object(Path, 'read_text', read), \
             self.assertRaisesRegex(RuntimeError, 'cancelled during traversal'):
            runner.descendants(10, journal=[], sample_identity=lambda *args: (55, 0),
                               bindings={}, check=check)
        self.assertEqual(reads, ['/proc/10/task/10/children'])

    def test_time_and_producer_cancellation_remain_shared_after_addition(self):
        for cancellation in (False, True):
            reads = []
            data = self.data(10); data.update(self.data(20))
            def check():
                if cancellation and len(reads) >= 7:
                    raise RuntimeError('original producer cancellation')
            with self.subTest(cancellation=cancellation), \
                 self.assertRaises(runner.ProcessObservationError) as caught:
                self.observe([10], data, censuses=[[10], [10, 20], [10, 20]],
                             read_log=reads, check=check,
                             clock=lambda: 25_000_100 if not cancellation and len(reads) >= 7 else 100)
            self.assertEqual(len(reads), 7)
            self.assertIn('cancellation' if cancellation else '25ms', caught.exception.observation['error'])

    def test_zero_rss_eight_brackets_are_shared_across_passes(self):
        data = self.exit_data(['R', 'R'] + ['R', 'R'] * 6 + ['Z', 'Z'] + ['Z', 'Z'])
        data.update(self.data(20, 'R', 0))
        data['/proc/20/statm'] = '0 0 0 0 0 0 0'
        with self.assertRaises(runner.ProcessObservationError) as caught:
            self.observe([10], data, censuses=[[10], [10, 20]])
        row = caught.exception.observation
        self.assertIn('eight rechecks', row['error'])
        self.assertEqual(len(row['processes'][0]['exit_transition']['rechecks']), 7)
        new = row['reconciliation_passes'][0]['processes'][1]
        self.assertEqual(new['exit_transition']['rechecks'][0]['attempt'], 8)

    def test_zero_rss_five_ms_endpoint_is_not_reset_on_next_pass(self):
        data = self.exit_data(['R', 'R', 'Z', 'Z', 'Z', 'Z'])
        data.update(self.data(20, 'R', 0))
        data['/proc/20/statm'] = '0 0 0 0 0 0 0'
        reads = []
        with self.assertRaises(runner.ProcessObservationError) as caught:
            self.observe([10], data, censuses=[[10], [10, 20]], read_log=reads,
                         clock=lambda: 5_000_100 if len(reads) >= 15 else 100)
        row = caught.exception.observation
        self.assertIn('exceeded 5ms', row['error'])
        self.assertEqual(row['exit_reconciliation_endpoint_ns'], 5_000_100)

    def test_metadata_budget_is_cumulative_across_passes(self):
        data = self.data(10); data.update(self.data(20))
        with mock.patch.object(runner, 'RSS_OBSERVATION_MAX_BYTES', 22000):
            # One pass fits; the same allowance cannot restart on additions.
            self.observe([10], dict(data))
            with self.assertRaises(runner.ProcessObservationError) as caught:
                self.observe([10], data, censuses=[[10], [10, 20], [10, 20]])
        self.assertIn('metadata exceeds row bound', caught.exception.observation['error'])

    def test_real_census_binds_nonleader_nested_and_adopted_additions(self):
        for parent in (1, 10, 20):
            with self.subTest(parent=parent):
                phase = [-1]
                process = mock.Mock(pid=10)
                def tasks(path):
                    pid = int(path.parts[2])
                    if pid == 1:
                        phase[0] += 1
                    return iter([path / str(pid), path / str(pid + 100)])
                def read(path, **unused):
                    pid = int(path.parts[2])
                    if path.name == 'stat':
                        return self.stat(pid, ppid=parent if pid == 30 else
                                         (10 if pid == 20 else (0 if pid == 1 else 1)))
                    if path.name == 'statm':
                        return '100 2 0 0 0 0 0'
                    edges = {1: [10], 10: [20], 20: [], 30: []}
                    if phase[0] >= 1:
                        edges[parent].append(30)
                    # Children are present only on nonleader threads.
                    return ' '.join(map(str, edges[pid])) if int(path.parts[4]) == pid + 100 else ''
                with mock.patch.object(runner.os, 'getpid', return_value=1), \
                     mock.patch.object(runner.os, 'sysconf', return_value=4096), \
                     mock.patch.object(runner, 'observer_adoption_scope', return_value='fixture'), \
                     mock.patch.object(runner.time, 'monotonic_ns', return_value=100), \
                     mock.patch.object(Path, 'iterdir', tasks), \
                     mock.patch.object(Path, 'read_text', read):
                    rss, row = runner.scanner_tree_rss_observation(process)
                self.assertEqual(rss, 3 * 8192)
                self.assertEqual(row['passes'], 2)
                self.assertEqual(phase[0], 2)
                process.poll.assert_not_called()




class CoordinatedObservationTests(unittest.TestCase):
    stat = OwnedStateObservationTests.stat
    observe = OwnedStateObservationTests.observe
    data = OwnedStateObservationTests.data
    # Only test the call boundary here; real flock/process tests are separate.
    class Gate:
        def __init__(self, acquire_hook=None, release_error=None):
            self.held = False
            self.calls = []
            self.acquire_hook = acquire_hook
            self.release_error = release_error
        def acquire(self, mode, record, check):
            self.calls.append(mode)
            self.held = True
            record['acquired'] = True
            if self.acquire_hook:
                self.acquire_hook(check)
            check()
        def release(self, record):
            self.calls.append('release')
            self.held = False
            record['released'] = True
            if self.release_error:
                raise self.release_error

    def test_gate_released_after_successful_observation(self):
        reads = []
        gate = self.Gate(lambda check: self.assertEqual(reads, []))
        _, row = self.observe([20], self.data(20), read_log=reads, gate=gate)
        self.assertTrue(row['complete'])
        self.assertTrue(reads)
        self.assertEqual(gate.calls, ['shared','release'])
        self.assertFalse(gate.held)
        self.assertTrue(row['observer_coordination']['released'])

    def test_gate_wait_counts_against_original_25ms(self):
        clock = [100]
        def wait(check):
            clock[0] += 25_000_000
            check()
        gate = self.Gate(wait)
        reads = []
        with self.assertRaises(runner.ProcessObservationError) as caught:
            self.observe([20], self.data(20), gate=gate, clock=lambda:clock[0], read_log=reads)
        row = caught.exception.observation
        self.assertFalse(row['complete'])
        self.assertIsNone(row['total_rss_bytes'])
        self.assertEqual(row['census_reconciliation_endpoint_ns'],25_000_100)
        self.assertEqual(reads,[])
        self.assertFalse(gate.held)
        self.assertTrue(row['observer_coordination']['released'])

    def test_gate_released_after_process_read_failure(self):
        gate = self.Gate()
        data = self.data(20)
        data['/proc/20/statm'] = FileNotFoundError('deliberately missing')
        with self.assertRaises(runner.ProcessObservationError) as caught:
            self.observe([20], data, gate=gate)
        self.assertFalse(caught.exception.observation['complete'])
        self.assertEqual(gate.calls,['shared','release'])
        self.assertFalse(gate.held)

    def test_release_error_refuses_otherwise_complete_row(self):
        gate = self.Gate(release_error=RuntimeError('changed gate identity'))
        with self.assertRaises(runner.ProcessObservationError) as caught:
            self.observe([20], self.data(20), gate=gate)
        row=caught.exception.observation
        self.assertFalse(row['complete'])
        self.assertIsNone(row['total_rss_bytes'])
        self.assertEqual(row['reason'],'observer_coordination_release_failed')
        self.assertTrue(row['processes'])
        self.assertFalse(gate.held)

    def test_cancellation_still_releases_gate(self):
        def cancel(check):
            raise KeyboardInterrupt('bounded injected cancellation')
        gate=self.Gate(cancel)
        with self.assertRaises(KeyboardInterrupt):
            self.observe([20], self.data(20), gate=gate)
        self.assertFalse(gate.held)
        self.assertEqual(gate.calls,['shared','release'])


class AdoptionAndOwnedCleanupTests(unittest.TestCase):
    def test_nested_producer_sets_only_own_flag_and_restores_after_echild(self):
        calls = []
        def prctl(value=None):
            if value is not None:
                calls.append(value)
                return value
            return 0 if not calls or calls[-1] == 0 else 1
        with mock.patch.object(runner, '_sigchld_reapable', return_value={}), \
             mock.patch.object(runner, '_owner_empty', return_value={'ECHILD': True}), \
             mock.patch.object(runner, '_process_identity', return_value={'pid': 77, 'start_ticks': 3}), \
             mock.patch.object(runner.os, 'getpid', return_value=77), \
             mock.patch.object(runner, '_subreaper', side_effect=prctl), \
             mock.patch.object(runner, 'observer_adoption_scope', return_value='existing_child_subreaper'):
            lease = runner.ObserverAdoptionLease()
            lease.setup()
            self.assertEqual(calls, [1])
            with self.assertRaisesRegex(RuntimeError, 'unresolved'):
                lease.finish({'ECHILD': False})
            self.assertEqual(calls, [1])
            lease.finish({'ECHILD': True})
            self.assertEqual(calls, [1, 0])

    def test_old_subreaper_and_pid1_never_set_flag(self):
        for pid, prior in ((1, 0), (77, 1)):
            with mock.patch.object(runner, '_sigchld_reapable', return_value={}), \
                 mock.patch.object(runner, '_owner_empty', return_value={'ECHILD': True}), \
                 mock.patch.object(runner, '_process_identity', return_value={'pid': pid, 'start_ticks': 3}), \
                 mock.patch.object(runner.os, 'getpid', return_value=pid), \
                 mock.patch.object(runner, '_subreaper', return_value=prior) as flags, \
                 mock.patch.object(runner, 'observer_adoption_scope', return_value='verified'):
                lease = runner.ObserverAdoptionLease(); lease.setup(); lease.finish({'ECHILD': True})
                self.assertTrue(all(not call.args for call in flags.call_args_list))

    def test_preexisting_children_or_unreapable_chld_prevent_mutation(self):
        for seam in ('_sigchld_reapable', '_owner_empty'):
            with mock.patch.object(runner, '_sigchld_reapable', return_value={}) as sig, \
                 mock.patch.object(runner, '_owner_empty', return_value={}) as empty, \
                 mock.patch.object(runner, '_subreaper') as flags:
                (sig if seam == '_sigchld_reapable' else empty).side_effect = RuntimeError('unsafe preflight')
                lease = runner.ObserverAdoptionLease()
                with self.assertRaisesRegex(RuntimeError, 'unsafe preflight'):
                    lease.setup()
                self.assertFalse(lease.record['cleanup_authority'])
                flags.assert_not_called()

    def test_cleanup_reaps_zombie_root_and_adopted_child_then_echild(self):
        lease = SimpleNamespace(record={'cleanup_authority': True,
            'owner': {'pid': 1, 'start_ticks': 9}})
        process = mock.Mock(pid=10, returncode=None)
        with mock.patch.object(runner.os, 'getpid', return_value=1), \
             mock.patch.object(runner, '_process_identity', return_value={'pid': 1, 'start_ticks': 9}), \
             mock.patch.object(runner, '_sigchld_reapable', return_value={}), \
             mock.patch.object(runner, '_owner_empty', return_value={'ECHILD': True}), \
             mock.patch.object(runner.os, 'waitpid', side_effect=[(10, 0), (20, 0), ChildProcessError()]), \
             mock.patch.object(runner, '_kill_owned_child') as kill:
            result = runner.cleanup_owned_workers(process, lease, runner.time.monotonic()+1)
        self.assertTrue(result['ECHILD']); self.assertFalse(result['intervened'])
        self.assertEqual(process.returncode, 0); self.assertEqual(len(result['reaped']), 2)
        kill.assert_not_called()

    def test_cleanup_deadline_never_accepts_persistently_live_worker(self):
        lease = SimpleNamespace(record={'cleanup_authority': True,
            'owner': {'pid': 1, 'start_ticks': 9}})
        with mock.patch.object(runner.os, 'getpid', return_value=1), \
             mock.patch.object(runner, '_process_identity', return_value={'pid': 1, 'start_ticks': 9}), \
             mock.patch.object(runner, '_sigchld_reapable', return_value={}), \
             mock.patch.object(runner.time, 'monotonic', side_effect=[0, 2, 2, 2]), \
             mock.patch.object(runner.time, 'sleep'), \
             mock.patch.object(runner.os, 'waitpid', return_value=(0, 0)), \
             mock.patch.object(runner, '_direct_children', return_value=[20]), \
             mock.patch.object(runner, '_kill_owned_child') as kill:
            result = runner.cleanup_owned_workers(None, lease, 1)
        self.assertFalse(result['ECHILD']); kill.assert_not_called()

    def test_generation_change_never_signals_unrelated_pid(self):
        with mock.patch.object(runner, '_process_identity', side_effect=[
                {'pid': 20, 'ppid': 1, 'start_ticks': 8},
                {'pid': 20, 'ppid': 1, 'start_ticks': 9}]), \
             mock.patch.object(runner, '_direct_children', return_value=[20]), \
             mock.patch.object(runner.os, 'pidfd_open', return_value=70, create=True), \
             mock.patch.object(runner.signal, 'pidfd_send_signal', create=True) as pid_signal, \
             mock.patch.object(runner.os, 'close') as close, \
             mock.patch.object(runner.os, 'kill') as kill:
            with self.assertRaisesRegex(RuntimeError, 'generation'):
                runner._kill_owned_child(1, 20)
            pid_signal.assert_not_called(); kill.assert_not_called(); close.assert_called_once_with(70)



class ProducerSignalCommitTests(unittest.TestCase):
    """Actual installed budget handlers + actual main/finally, no subprocess.

    Adoption/kernel cleanup are explicit seams; these are cancellation/control
    regressions, not real orphan-adoption, hard deadline or containment proof.
    """
    def run_signal_case(self, phase, unresolved=False, restoration_error=False):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            ram = root / 'ram'; ram.mkdir()
            temp = ram / 'temp'; temp.mkdir()
            evidence = root / 'evidence'
            staged = ram / 'clamav-ram-raw-fixed' / 'input.bin'
            original_unlink = Path.unlink
            original_read = Path.read_text
            original_close = os.close
            original_alias = runner.private_fd_alias
            installed = {}; restored = []; fired = []; fds = []
            (root / 'source').write_bytes(b'A')
            state = {'cleanup': False, 'fd_closed': False, 'exception_fired': False}
            closed = []
            timer_calls = []
            scanner = mock.Mock(pid=123, returncode=0)
            scanner.poll.return_value = 0

            def emit():
                if fired:
                    return
                fired.append(phase)
                installed[runner.signal.SIGTERM](runner.signal.SIGTERM, None)
                # First signal must be sticky even if a second arrives.
                installed[runner.signal.SIGINT](runner.signal.SIGINT, None)

            def timer(which, seconds, *unused):
                timer_calls.append(seconds)
                if phase == 'startup-rollback':
                    if seconds:
                        raise OSError('injected original arming failure')
                    if timer_calls.count(0) == 1:
                        raise OSError('injected rollback disarm failure')

            def signal_install(number, handler):
                if callable(handler):
                    installed[number] = handler
                else:
                    if phase == 'restoration':
                        emit()
                    restored.append(number)
                    if restoration_error and number == runner.signal.SIGTERM:
                        raise OSError('injected restoration failure')
                return runner.signal.SIG_DFL

            class Lease:
                def __init__(self):
                    self.record = {'cleanup_authority': True, 'restored': False}
                def setup(self):
                    pass
                def finish(self, closure):
                    if phase == 'adoption-restoration':
                        emit()
                    if not closure['ECHILD']:
                        raise RuntimeError('injected unresolved owned closure')
                    self.record['restored'] = True

            def cleanup(process, lease, deadline):
                state['cleanup'] = True
                closed.append(process)
                if phase == 'worker-cleanup':
                    emit()
                return {'ECHILD': not unresolved, 'intervened': False,
                        'errors': [], 'reaped': [], 'signals': []}

            budgets = []
            real_budget = runner.ProducerBudget
            class ObservedBudget(real_budget):
                def __init__(self, seconds):
                    super().__init__(seconds)
                    budgets.append(self)

            def stage(source, destination, *unused, check=None, source_reader=None,
                      destination_fd=None, source_cache_advice=None,
                      max_source_bytes=None):
                self.assertIsNotNone(source_reader)
                self.assertFalse(source_reader.closed)
                actual, expected = os.fstat(source_reader.fileno()), Path(source).stat()
                self.assertEqual((actual.st_dev, actual.st_ino, actual.st_size),
                                 (expected.st_dev, expected.st_ino, expected.st_size))
                destination.write_bytes(b'A')
                if phase == 'staging':
                    emit()

            def spawn(*args, **kwargs):
                if phase == 'publication':
                    emit()  # Before Popen's returned handle is assigned.
                return scanner

            def unlink(path, *args, **kwargs):
                if phase == 'late-unlink' and state['cleanup'] and path == staged:
                    emit()
                return original_unlink(path, *args, **kwargs)

            def alias(path, size):
                fd = original_alias(path, size)
                fds.append(fd)
                return fd

            def close(fd):
                if fds and fd == fds[0] and not state['fd_closed']:
                    if phase == 'retained-close':
                        emit()
                    original_close(fd)
                    state['fd_closed'] = True
                    return
                return original_close(fd)

            def read(path, *args, **kwargs):
                if path == Path('/proc/swaps'):
                    return 'Filename Type Size Used Priority\n'
                return original_read(path, *args, **kwargs)

            def tracer(frame, event, arg):
                if (event == 'line' and frame.f_code is runner.main.__code__
                        and phase == 'caught-success-exception'
                        and frame.f_locals.get('report', {}).get('status') == 'scanner_exited'
                        and frame.f_locals.get('result') == 2
                        and not state['exception_fired']):
                    # At the next line after status publication, still inside
                    # the real work try. This ordinary exception must reset
                    # provisional success status even without a signal.
                    state['exception_fired'] = True
                    raise RuntimeError('injected caught exception after provisional success')
                if (event == 'line' and frame.f_code is runner.main.__code__
                        and frame.f_locals.get('result') == 0
                        and frame.f_locals.get('report', {}).get('status') == 'scanner_exited'
                        and not state['cleanup']):
                    if phase == 'success-assignment':
                        emit()  # Result0 exists; finally has not reached cleanup.
                return tracer

            argv = ['ram-scan', '--source', str(root/'source'), '--ram-dir', str(ram),
                    '--temp-dir', str(temp), '--evidence', str(evidence), '--bytes', '1',
                    '--sha256', 'a'*64]
            if phase == 'retained-close':
                argv.append('--anonymous-input-fd')
            argv += ['/unused-scanner', '--report-json='+str(root/'report.json')]
            previous_trace = sys.gettrace()
            self.assertIsNone(previous_trace, 'exclusive process-local trace seam required')
            try:
                with ExitStack() as stack:
                    def patch(obj, name, **kwargs):
                        return stack.enter_context(mock.patch.object(obj, name, **kwargs))
                    patch(sys, 'argv', new=argv)
                    patch(sys, 'platform', new='linux')
                    patch(runner.signal, 'getitimer', return_value=(0.0, 0.0))
                    patch(runner.signal, 'signal', side_effect=signal_install)
                    patch(runner.signal, 'setitimer', side_effect=timer)
                    patch(runner, 'ObserverAdoptionLease', new=Lease)
                    patch(runner, 'ProducerBudget', new=ObservedBudget)
                    patch(runner, 'cleanup_owned_workers', side_effect=cleanup)
                    patch(runner, 'BoundedCapture', new=FixtureCapture)
                    patch(runner, 'tmpfs', return_value=True)
                    patch(runner, 'require_no_swap', return_value=None)
                    patch(runner, 'meminfo', return_value={'MemAvailable': 1 << 40})
                    patch(runner.shutil, 'disk_usage', return_value=SimpleNamespace(free=1 << 40, used=0))
                    patch(runner.uuid, 'uuid4', return_value=SimpleNamespace(hex='fixed'))
                    patch(runner, 'stage', side_effect=stage)
                    patch(runner, 'inspect', return_value={'passed': True, 'device': 1, 'inode': 2})
                    patch(runner, 'inspect_fd', return_value={'passed': True, 'device': 1, 'inode': 2, 'links': 0})
                    popen = patch(runner.subprocess, 'Popen', side_effect=spawn)
                    patch(runner, 'private_fd_alias', side_effect=alias)
                    patch(runner, 'scanner_tree_rss_observation', return_value=(0, {
                        'complete': True, 'any_nonterminal': False, 'observer_rss_bytes': 4096}))
                    patch(runner, 'read_scan_report', return_value=b'{}')
                    patch(runner, 'validate_scan_report', return_value={'completion': 'COMPLETE'})
                    patch(runner, 'cgroup_peak_bytes', return_value=None)
                    patch(Path, 'read_text', new=read)
                    patch(Path, 'unlink', new=unlink)
                    patch(runner.os, 'close', side_effect=close)
                    sys.settrace(tracer)
                    result = runner.main()
                    sys.settrace(previous_trace)
                    report = json.loads((evidence/'ram-raw-scan.json').read_text())
                    self.assertEqual(result, 2)
                    self.assertEqual(report['status'], 'incomplete')
                    if phase == 'startup-rollback':
                        self.assertEqual(fired, [])
                        self.assertIn('injected original arming failure', report['error'])
                        self.assertIn('injected rollback disarm failure',
                                      report['producer_startup_rollback_errors'][0])
                        self.assertFalse(report['producer_timer_owned'])
                        self.assertEqual(report['producer_handler_restoration_errors'], [])
                        self.assertEqual(len(timer_calls), 3)
                        self.assertGreater(timer_calls[0], 0)
                        self.assertEqual(timer_calls[1:], [0, 0])
                    elif phase == 'caught-success-exception':
                        self.assertTrue(state['exception_fired'])
                        self.assertEqual(fired, [])
                        self.assertIn('injected caught exception', report['error'])
                    else:
                        self.assertEqual(fired, [phase])
                        self.assertEqual(budgets[0].deferred_signal, runner.signal.SIGTERM)
                        self.assertTrue(any('finite producer work budget/interruption' in row['error']
                                            for row in report['errors']))
                    self.assertEqual(len(closed), 1)
                    self.assertEqual(report['owned_process_cleanup']['ECHILD'], not unresolved)
                    if phase == 'startup-rollback':
                        self.assertNotIn('observer_adoption', report)
                    else:
                        self.assertEqual(report['observer_adoption']['restored'], not unresolved)
                    if unresolved:
                        self.assertTrue(any(row['stage'] == 'owned process cleanup'
                                            for row in report['errors']))
                    if restoration_error:
                        self.assertIn('producer_handler_restoration_errors', report)
                    self.assertEqual(set(restored), {runner.signal.SIGALRM, runner.signal.SIGTERM, runner.signal.SIGINT})
                    self.assertTrue(report['staged_cleaned'])
                    if phase in ('staging', 'startup-rollback'):
                        popen.assert_not_called()
                        self.assertIsNone(closed[0])
                    else:
                        self.assertIs(closed[0], scanner)
                    if phase == 'retained-close':
                        self.assertTrue(state['fd_closed'])
            finally:
                sys.settrace(previous_trace)
                if fds and not state['fd_closed']:
                    original_close(fds[0])

    def test_installed_signal_cannot_commit_success_at_any_cleanup_boundary(self):
        for phase in ('staging', 'publication', 'success-assignment', 'worker-cleanup',
                      'adoption-restoration', 'retained-close', 'late-unlink', 'restoration'):
            with self.subTest(phase=phase):
                self.run_signal_case(phase)

    def test_signal_preserves_explicit_unresolved_owned_cleanup(self):
        self.run_signal_case('worker-cleanup', unresolved=True)

    def test_caught_exception_cannot_preserve_provisional_success_status(self):
        self.run_signal_case('caught-success-exception')

    def test_restoration_failure_attempts_all_handlers_and_refuses(self):
        self.run_signal_case('restoration', restoration_error=True)

    def test_main_retains_startup_rollback_errors_after_successful_retry(self):
        self.run_signal_case('startup-rollback')

    def test_failed_arm_claims_timer_and_retries_with_empty_handler_dict(self):
        original = OSError('original arm failure')
        disarms = []
        budget = runner.ProducerBudget(60)
        def install(number, handler):
            return runner.signal.SIG_DFL
        def timer(which, seconds):
            self.assertTrue(budget.timer_owned)  # Published before either call.
            if seconds:
                raise original
            disarms.append(len(budget.handlers))
            if len(disarms) == 1:
                raise OSError('first disarm failure')
        with mock.patch.object(runner.signal, 'getitimer', return_value=(0.0, 0.0)), \
             mock.patch.object(runner.signal, 'signal', side_effect=install), \
             mock.patch.object(runner.signal, 'setitimer', side_effect=timer):
            with self.assertRaises(OSError) as caught:
                budget.start()
            self.assertIs(caught.exception, original)
            self.assertEqual(budget.handlers, {})
            self.assertTrue(budget.timer_owned)
            prior = list(budget.startup_rollback_errors)
            self.assertEqual(len(prior), 1)
            self.assertIn('first disarm failure', prior[0])
            self.assertEqual(budget.close(), [])
            self.assertFalse(budget.timer_owned)
            self.assertEqual(disarms, [3, 0])
            self.assertEqual(budget.startup_rollback_errors, prior)
            self.assertEqual(budget.close(), [])
            self.assertEqual(disarms, [3, 0])  # Already discharged, no new call.

    def test_partial_install_rollback_preserves_error_without_claiming_timer(self):
        original = OSError('original partial install failure')
        budget = runner.ProducerBudget(60)
        restores = []
        def install(number, handler):
            if callable(handler):
                if number == runner.signal.SIGTERM:
                    raise original
            else:
                restores.append(number)
                if len(restores) == 1:
                    raise OSError('first handler rollback failure')
            return runner.signal.SIG_DFL
        with mock.patch.object(runner.signal, 'getitimer', return_value=(0.0, 0.0)), \
             mock.patch.object(runner.signal, 'signal', side_effect=install), \
             mock.patch.object(runner.signal, 'setitimer') as timer:
            with self.assertRaises(OSError) as caught:
                budget.start()
            self.assertIs(caught.exception, original)
            self.assertFalse(budget.timer_owned)
            self.assertEqual(set(budget.handlers), {runner.signal.SIGALRM})
            prior = list(budget.startup_rollback_errors)
            self.assertEqual(len(prior), 1)
            self.assertIn('first handler rollback failure', prior[0])
            self.assertEqual(budget.close(), [])
            self.assertEqual(budget.handlers, {})
            self.assertEqual(restores, [runner.signal.SIGALRM, runner.signal.SIGALRM])
            self.assertEqual(budget.startup_rollback_errors, prior)
            timer.assert_not_called()

    def test_caller_active_timer_is_never_claimed_or_disarmed(self):
        budget = runner.ProducerBudget(60)
        with mock.patch.object(runner.signal, 'getitimer', return_value=(1.0, 2.0)), \
             mock.patch.object(runner.signal, 'signal') as install, \
             mock.patch.object(runner.signal, 'setitimer') as timer:
            with self.assertRaisesRegex(RuntimeError, 'caller active interval timer'):
                budget.start()
            self.assertFalse(budget.timer_owned)
            self.assertEqual(budget.close(), [])
            self.assertEqual(budget.startup_rollback_errors, [])
            install.assert_not_called()
            timer.assert_not_called()

    def test_handler_never_raises_and_preserves_first_signal(self):
        installed = {}
        def install(number, handler):
            if callable(handler): installed[number] = handler
            return runner.signal.SIG_DFL
        with mock.patch.object(runner.signal, 'getitimer', return_value=(0.0, 0.0)), \
             mock.patch.object(runner.signal, 'signal', side_effect=install), \
             mock.patch.object(runner.signal, 'setitimer'):
            budget = runner.ProducerBudget(1)
            budget.start()
            installed[runner.signal.SIGTERM](runner.signal.SIGTERM, None)
            installed[runner.signal.SIGINT](runner.signal.SIGINT, None)
            self.assertEqual(budget.deferred_signal, runner.signal.SIGTERM)
            with self.assertRaises(RuntimeError): budget.check()
            self.assertEqual(budget.close(), [])


class StageBoundaryTests(unittest.TestCase):
    def test_archive_overrides_are_detected_before_staging(self):
        for args in (["--scan-archive=no"], ["--scan-archive=false"],
                     ["--scan-archive=0"], ["--scan-archive", "no"],
                     ["--scan-archive=yes", "--scan-archive=0"], ["--scan-arch=0"],
                     ["-scan-archive=0"], ["-scan-arch=false"]):
            self.assertTrue(runner.has_archive_override(args), args)
        self.assertFalse(runner.has_archive_override(["--scan-archive-extra=no"]))

    def test_short_staging_writes_are_completed_and_zero_write_fails(self):
        class ShortWriter:
            def __init__(self):
                self.data = bytearray()
            def write(self, value):
                part = bytes(value[:2])
                self.data.extend(part)
                return len(part)
        writer = ShortWriter()
        checks = []
        runner.write_staging_chunk(writer, b"abcdefg", lambda: checks.append(1))
        self.assertEqual(bytes(writer.data), b"abcdefg")
        self.assertGreater(len(checks), 1)
        with self.assertRaisesRegex(RuntimeError, "no valid progress"):
            runner.write_staging_chunk(mock.Mock(write=mock.Mock(return_value=0)), b"x")

    def test_staging_is_owner_only_under_permissive_and_restrictive_umasks(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            payload = b"owner-only native RAM admission"
            source.write_bytes(payload)
            digest = hashlib.sha256(payload).hexdigest()
            for mask in (0o000, 0o022, 0o077, 0o777):
                destination = root / f"resident-{mask:o}"
                previous = os.umask(mask)
                try:
                    with mock.patch.object(runner, "meminfo", return_value={"MemAvailable": 1 << 40}):
                        runner.stage(source, destination, len(payload), digest, 1)
                finally:
                    os.umask(previous)
                self.assertEqual(destination.stat().st_mode & 0o777, 0o600)
                self.assertEqual(destination.read_bytes(), payload)

    def test_exact_size_and_hash_stages_all_bytes(self):
        with TemporaryDirectory() as temporary:
            source = Path(temporary) / "source"
            destination = Path(temporary) / "resident"
            payload = b"PK" + b"A" * 31 + b"EOF"
            source.write_bytes(payload)
            with mock.patch.object(runner, "meminfo", return_value={"MemAvailable": 1 << 40}):
                runner.stage(source, destination, len(payload), hashlib.sha256(payload).hexdigest(), 1)
            self.assertEqual(destination.read_bytes(), payload)

    def test_plus_one_source_fails_before_excess_byte_is_staged(self):
        with TemporaryDirectory() as temporary:
            source = Path(temporary) / "source"
            destination = Path(temporary) / "resident"
            source.write_bytes(b"A" * 33)
            with self.assertRaisesRegex(RuntimeError, "differs from declared size before staging"):
                runner.stage(source, destination, 32, "0" * 64, 1)
            self.assertFalse(destination.exists())

    def test_short_or_wrong_hash_never_passes_staging(self):
        with TemporaryDirectory() as temporary:
            source = Path(temporary) / "source"
            source.write_bytes(b"A" * 31)
            with mock.patch.object(runner, "meminfo", return_value={"MemAvailable": 1 << 40}):
                for expected_size, expected_hash in ((32, hashlib.sha256(b"A" * 31).hexdigest()),
                                                     (31, "0" * 64)):
                    destination = Path(temporary) / f"resident-{expected_size}"
                    with self.assertRaisesRegex(RuntimeError, "size differs|size or SHA-256 mismatch"):
                        runner.stage(source, destination, expected_size, expected_hash, 1)
                    if expected_size == 32:
                        self.assertFalse(destination.exists())

    def test_exact_32g_source_admitted_without_payload_read(self):
        with TemporaryDirectory() as temporary:
            source = Path(temporary) / "sparse-exact-n"
            with source.open("wb") as writer:
                writer.truncate(runner.RAM_ROOT_MAX_BYTES)
            with runner.open_admitted_source(source, runner.RAM_ROOT_MAX_BYTES) as reader:
                self.assertEqual(reader.tell(), 0)
                receipt = runner.source_admission_snapshot(reader, runner.RAM_ROOT_MAX_BYTES)
                self.assertEqual(receipt['bytes'], runner.RAM_ROOT_MAX_BYTES)
                self.assertEqual(reader.tell(), 0)

    def test_declared_plus_one_never_opens_source(self):
        with mock.patch.object(runner.os, 'open') as opened:
            with self.assertRaisesRegex(RuntimeError, 'declared root exceeds 32-GiB'):
                runner.open_admitted_source(Path('/unused'), runner.RAM_ROOT_MAX_BYTES + 1)
            opened.assert_not_called()

    def test_sparse_n_plus_one_refused_before_destination_exists(self):
        with TemporaryDirectory() as temporary:
            source = Path(temporary) / 'sparse-n-plus-one'
            destination = Path(temporary) / 'must-not-exist'
            with source.open('wb') as writer:
                writer.truncate(runner.RAM_ROOT_MAX_BYTES + 1)
            for declared in (runner.RAM_ROOT_MAX_BYTES, runner.RAM_ROOT_MAX_BYTES + 1, 32):
                with self.assertRaisesRegex(RuntimeError, 'pinned backing limit'):
                    runner.stage(source, destination, declared, '0' * 64, 1)
                self.assertFalse(destination.exists())

    def test_fifo_refused_without_waiting_or_destination(self):
        with TemporaryDirectory() as temporary:
            source = Path(temporary) / 'fifo'
            destination = Path(temporary) / 'must-not-exist'
            os.mkfifo(source)
            real_open = os.open
            def guarded_open(path, flags, *args, **kwargs):
                if isinstance(path, str) and path.startswith('/proc/self/fd/'):
                    self.fail('non-regular source reopened for I/O')
                return real_open(path, flags, *args, **kwargs)
            with mock.patch.object(runner.os, 'open', side_effect=guarded_open):
                with self.assertRaisesRegex(RuntimeError, 'regular file'):
                    runner.stage(source, destination, 32, '0' * 64, 1)
            self.assertFalse(destination.exists())

    def test_source_symlink_still_opens_its_regular_target(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            target, link = root / 'target', root / 'link'
            target.write_bytes(b'content')
            link.symlink_to(target)
            with runner.open_admitted_source(link, 7) as source:
                self.assertEqual(source.read(), b'content')

    def test_source_growth_after_admission_is_not_staged(self):
        with TemporaryDirectory() as temporary:
            source = Path(temporary) / 'source'
            destination = Path(temporary) / 'resident'
            source.write_bytes(b'A' * 32)
            def grow():
                with source.open('ab') as writer:
                    writer.write(b'B')
            with self.assertRaisesRegex(RuntimeError, 'exceeds declared size'):
                runner.stage(source, destination, 32, '0' * 64, 1, check=grow)
            self.assertEqual(destination.stat().st_size, 0)

    def test_host_pressure_aborts_staging(self):
        with TemporaryDirectory() as temporary:
            source = Path(temporary) / "source"
            destination = Path(temporary) / "resident"
            source.write_bytes(b"A" * 32)
            with mock.patch.object(runner, "meminfo", return_value={"MemAvailable": 0}):
                with self.assertRaisesRegex(RuntimeError, "available-memory floor crossed"):
                    runner.stage(source, destination, 32, hashlib.sha256(b"A" * 32).hexdigest(), 1)


class StructuredReportTests(unittest.TestCase):
    def check(self, report, scanner_exit, valid, *, require_cleanup_counter=False, expected_bytes=32, require_owned_residency=False):
        with TemporaryDirectory() as temporary:
            path = Path(temporary) / "report.json"
            path.write_text(json.dumps(report), encoding="utf-8")
            if valid:
                self.assertEqual(runner.validate_scan_report(path, scanner_exit, expected_bytes,
                                                             Path("/ram/input.bin"),
                                                             require_cleanup_counter=require_cleanup_counter,
                                                require_owned_residency=require_owned_residency), report)
            else:
                with self.assertRaises(RuntimeError):
                    runner.validate_scan_report(path, scanner_exit, expected_bytes,
                                                Path("/ram/input.bin"),
                                                require_cleanup_counter=require_cleanup_counter,
                                                require_owned_residency=require_owned_residency)

    def test_owned_report_requires_successful_observations_and_no_terminal_custody(self):
        clean = {"version": 1, "root_size": 32, "target": "/ram/input.bin",
                 "files_scanned": 1, "skipped_operations": 0, "status": 0,
                 "verdict": 0, "completion": "COMPLETE", "required_cleanup_failures": 0}
        owned = {"native_residency_backend": "owned-mincore-v1", "native_residency_terminal": False,
                 "native_residency_observations_total": 3, "native_residency_observations_complete": 2,
                 "native_residency_observations_empty": 1, "native_residency_observations_refused": 0,
                 "native_residency_observations_terminal": 0}
        for exit_code, report in ((0, clean), (1, {**clean, "status": 1, "verdict": 2,
                "completion": "DETECTION_TERMINATED", "last_alert": "Synthetic.Late.UNOFFICIAL"})):
            with self.subTest(exit_code=exit_code):
                self.check(report, exit_code, False, require_owned_residency=True)
                self.check({**report, **owned}, exit_code, True, require_owned_residency=True)
                for field in owned:
                    missing = {**report, **owned}; del missing[field]
                    self.check(missing, exit_code, False, require_owned_residency=True)
                for changed in ({"native_residency_terminal": True}, {"native_residency_terminal": 0},
                                {"native_residency_observations_total": 2},
                                {"native_residency_observations_complete": 0},
                                {"native_residency_observations_refused": 1},
                                {"native_residency_observations_empty": False},
                                {"native_residency_observations_terminal": "0"}):
                    self.check({**report, **owned, **changed}, exit_code, False, require_owned_residency=True)

    def test_boolean_and_float_numeric_fields_are_refused(self):
        clean = {"version": 1, "root_size": 32, "target": "/ram/input.bin",
                 "files_scanned": 1, "skipped_operations": 0, "status": 0,
                 "verdict": 0, "completion": "COMPLETE"}
        for field in ("version", "root_size", "files_scanned", "skipped_operations", "status", "verdict"):
            for value in (False, True, float(clean[field])):
                with self.subTest(field=field, value=value):
                    self.check({**clean, field: value}, 0, False)

    def test_duplicate_fields_and_nonfinite_values_are_refused(self):
        with TemporaryDirectory() as temporary:
            path = Path(temporary) / "report.json"
            for data in ('{"version":1,"version":1}', '{"version":1,"extra":NaN}'):
                with self.subTest(data=data):
                    path.write_text(data, encoding="utf-8")
                    with self.assertRaisesRegex(RuntimeError, "missing or invalid"):
                        runner.validate_scan_report(path, 0, 32, Path("/ram/input.bin"))

    def test_validation_uses_supplied_observed_bytes(self):
        clean = {"version": 1, "root_size": 32, "target": "/ram/input.bin",
                 "files_scanned": 1, "skipped_operations": 0, "status": 0,
                 "verdict": 0, "completion": "COMPLETE"}
        raw = json.dumps(clean).encode("utf-8")
        with mock.patch.object(runner, "read_scan_report") as read_again:
            self.assertEqual(runner.validate_scan_report(Path("/missing"), 0, 32,
                                                        Path("/ram/input.bin"), raw_report=raw), clean)
            read_again.assert_not_called()

    def test_report_replaced_during_read_is_refused(self):
        with TemporaryDirectory() as temporary:
            path = Path(temporary) / "report.json"
            replacement = Path(temporary) / "replacement.json"
            path.write_bytes(b"original report")
            replacement.write_bytes(b"replacement report")
            real_read = os.read
            replaced = False
            def replace_after_read(fd, count):
                nonlocal replaced
                data = real_read(fd, count)
                if not replaced:
                    replaced = True
                    os.replace(replacement, path)
                return data
            with mock.patch.object(runner.os, "read", side_effect=replace_after_read):
                with self.assertRaisesRegex(RuntimeError, "changed while reading"):
                    runner.read_scan_report(path, 1024)

    def test_report_symlink_and_hardlink_are_refused(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            original, alias = root / "original", root / "alias"
            original.write_bytes(b"report")
            alias.symlink_to(original)
            with self.assertRaisesRegex(RuntimeError, "identity or size"):
                runner.read_scan_report(alias, 1024)
            alias.unlink()
            os.link(original, alias)
            with self.assertRaisesRegex(RuntimeError, "identity or size"):
                runner.read_scan_report(original, 1024)

    def test_fifo_is_not_reopened_for_io(self):
        with TemporaryDirectory() as temporary:
            path = Path(temporary) / "fifo"
            os.mkfifo(path)
            real_open = os.open
            def guarded_open(name, flags, *args, **kwargs):
                if isinstance(name, str) and name.startswith("/proc/self/fd/"):
                    self.fail("non-regular report was reopened for I/O")
                return real_open(name, flags, *args, **kwargs)
            with mock.patch.object(runner.os, "open", side_effect=guarded_open):
                with self.assertRaisesRegex(RuntimeError, "identity or size"):
                    runner.read_scan_report(path, 1024)

    def test_consumed_report_requires_explicit_zero_cleanup_failure_counter(self):
        clean = {"version": 1, "root_size": 32, "target": "/ram/input.bin",
                 "files_scanned": 1, "skipped_operations": 0, "status": 0,
                 "verdict": 0, "completion": "COMPLETE"}
        detection = {**clean, "status": 1, "verdict": 2,
                     "completion": "DETECTION_TERMINATED",
                     "last_alert": "Synthetic.UNOFFICIAL"}
        for report, scanner_exit in ((clean, 0), (detection, 1)):
            with self.subTest(scanner_exit=scanner_exit):
                # Compatibility for retained input is not consumed cleanup proof.
                self.check(report, scanner_exit, True)
                self.check(report, scanner_exit, False, require_cleanup_counter=True)
                self.check({**report, "required_cleanup_failures": 0},
                           scanner_exit, True, require_cleanup_counter=True)
                # Keep clean/detection and skips unchanged to exercise the
                # independent cleanup failure, including JSON bool != integer.
                for value in (1, -1, 18446744073709551615, None, False, True, 0.0, "0", [], {}):
                    with self.subTest(value=value):
                        changed = {**report, "required_cleanup_failures": value}
                        self.check(changed, scanner_exit, False, require_cleanup_counter=True)
                        self.check(changed, scanner_exit, False)

    def test_cleanup_zero_does_not_turn_limit_rejection_into_scan_success(self):
        rejected = {"version": 1, "root_size": 33, "target": "/ram/input.bin",
                    "files_scanned": 0, "skipped_operations": 1, "status": 24,
                    "verdict": 0, "completion": "LIMIT_INCOMPLETE",
                    "required_cleanup_failures": 0}
        self.check(rejected, 2, False, require_cleanup_counter=True, expected_bytes=33)

    def test_complete_clean_and_unskipped_detection(self):
        base = {"version": 1, "root_size": 32, "target": "/ram/input.bin", "files_scanned": 1,
                "skipped_operations": 0}
        self.check({**base, "status": 0, "verdict": 0, "completion": "COMPLETE"}, 0, True)
        self.check({**base, "status": 1, "verdict": 2,
                    "completion": "DETECTION_TERMINATED", "last_alert": "Synthetic.UNOFFICIAL"}, 1, True)

    def test_incomplete_limit_and_misleading_clean_text_fail_closed(self):
        base = {"version": 1, "root_size": 32, "target": "/ram/input.bin", "files_scanned": 1,
                "skipped_operations": 0, "status": 0, "verdict": 0,
                "completion": "COMPLETE", "status_name": "No viruses detected"}
        self.check({**base, "completion": "INCOMPLETE"}, 0, False)
        self.check({**base, "skipped_operations": 1}, 0, False)
        self.check({**base, "root_size": 31}, 0, False)
        self.check({**base, "target": "/ram/other.bin"}, 0, False)
        self.check({**base, "verdict": 3, "completion": "DETECTION_TERMINATED",
                    "skipped_operations": 2, "last_alert": "Heuristics.Limits.Exceeded.MaxFileSize"}, 1, False)
        self.check({**base, "status": 1, "verdict": 2,
                    "completion": "DETECTION_TERMINATED"}, 1, False)

    def test_explicit_cluster_allmatch_is_required_for_status_zero_detection(self):
        # Synthetic structured output, actual report validator and alias resolver.
        report = {"version": 1, "root_size": 32, "target": "/ram/input.bin",
                  "files_scanned": 1, "skipped_operations": 0, "status": 0,
                  "verdict": 2, "completion": "DETECTION_TERMINATED",
                  "last_alert": "Synthetic.Allmatch.UNOFFICIAL"}
        with TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            path.write_text(json.dumps(report), encoding="utf-8")
            runner.validate_input_mode(True, True, ["-vz"])
            self.assertEqual(runner.validate_scan_report(
                path, 1, 32, Path("/ram/input.bin"),
                allmatch=runner.explicit_allmatch(["-vz"])), report)
            for options in ([], ["--allmatch=no"]):
                with self.subTest(options=options), self.assertRaisesRegex(RuntimeError, "explicit unskipped detection"):
                    runner.validate_scan_report(path, 1, 32, Path("/ram/input.bin"),
                                                allmatch=runner.explicit_allmatch(options))

    def test_preexisting_scanner_report_is_rejected_before_staging(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            report = root / "scanner-report.json"
            report.write_text('{"completion":"COMPLETE"}', encoding="utf-8")
            evidence = root / "evidence"
            argv = ["ram-scan", "--source", str(root / "source"),
                    "--ram-dir", str(root), "--temp-dir", str(root),
                    "--evidence", str(evidence), "--bytes", "1",
                    "--sha256", "a" * 64, "/bin/true", f"--report-json={report}"]
            with mock.patch.object(runner, 'ObserverAdoptionLease', FixtureAdoption), \
                 mock.patch.object(runner, 'ProducerBudget', FixtureBudget), \
             mock.patch.object(runner, 'BoundedCapture', FixtureCapture), \
                 mock.patch.object(runner, 'cleanup_owned_workers', side_effect=fixture_cleanup), \
                 mock.patch.object(sys, "argv", argv), \
                 mock.patch.object(sys, "platform", "linux"), \
                 mock.patch.object(runner, "stage") as stage, \
                 mock.patch.object(runner.subprocess, "Popen") as scanner:
                with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                    runner.main()
            stage.assert_not_called()
            scanner.assert_not_called()
            self.assertFalse(evidence.exists())

    def test_dangling_report_or_evidence_symlink_is_rejected_before_staging(self):
        for existing in ("report", "evidence"):
            with self.subTest(existing=existing), TemporaryDirectory() as temporary:
                root = Path(temporary)
                report, evidence = root / "scanner-report.json", root / "evidence"
                (report if existing == "report" else evidence).symlink_to(root / "absent")
                argv = ["ram-scan", "--source", str(root / "source"),
                        "--ram-dir", str(root), "--temp-dir", str(root),
                        "--evidence", str(evidence), "--bytes", "1",
                        "--sha256", "a" * 64, "/bin/true", f"--report-json={report}"]
                with mock.patch.object(sys, "argv", argv), \
                     mock.patch.object(sys, "platform", "linux"), \
                     mock.patch.object(runner, "stage") as stage, \
                     mock.patch.object(runner.subprocess, "Popen") as scanner, \
                     redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                    runner.main()
                stage.assert_not_called()
                scanner.assert_not_called()


class ConsumedHandoffTests(unittest.TestCase):
    def handoff(self):
        locator = mock.Mock(spec=Path)
        record, timeline = {}, {}
        return runner.ConsumedInputHandoff(70, locator, record, timeline)

    def test_close_and_unlink_precede_exact_ack_and_writer_is_not_inherited(self):
        handoff = self.handoff()
        events = []
        handoff.locator.unlink.side_effect = lambda: events.append("unlink")

        def close(fd):
            field = {70: "data_fd", 71: "ack_read", 72: "ack_write"}[fd]
            self.assertIsNone(getattr(handoff, field))  # Bookkeeping precedes syscall.
            events.append(("close", fd))

        def write(fd, data):
            self.assertTrue(handoff.record["parent_data_fd_closed"])
            self.assertTrue(handoff.record["locator_removed"])
            events.append(("write", fd, data))
            return len(data)

        with mock.patch.object(runner.os, "pipe2", return_value=(71, 72)) as pipe, \
             mock.patch.object(runner.os, "close", side_effect=close) as closer, \
             mock.patch.object(runner.os, "write", side_effect=write):
            handoff.prepare()
            pipe.assert_called_once_with(os.O_CLOEXEC)
            self.assertEqual(handoff.scanner_options(123, "a" * 64), [
                "--ram-consumed-fd=70", "--ram-consumed-bytes=123",
                "--ram-consumed-sha256=" + "a" * 64, "--ram-consumed-ack-fd=71"])
            handoff.acknowledge()
            self.assertEqual(handoff.cleanup(), [])
            self.assertEqual(closer.call_count, 3)
        self.assertEqual(events, [("close", 71), "unlink", ("close", 70),
                                  ("write", 72, b"CLAMAV_ROI_TAKE_V1\n"), ("close", 72)])
        self.assertTrue(handoff.record["handoff_complete"])
        self.assertTrue(handoff.record["ack_write_attempted"])

    def test_failed_prerequisites_never_ack_and_all_remaining_fds_are_closed(self):
        for failure in ("unlink", 71, 70):
            with self.subTest(failure=failure):
                handoff = self.handoff()
                closed = []
                if failure == "unlink":
                    handoff.locator.unlink.side_effect = OSError("unlink failed")

                def close(fd):
                    closed.append(fd)
                    if fd == failure:
                        raise InterruptedError("close may already have released fd")

                with mock.patch.object(runner.os, "pipe2", return_value=(71, 72)), \
                     mock.patch.object(runner.os, "close", side_effect=close), \
                     mock.patch.object(runner.os, "write") as writer:
                    handoff.prepare()
                    with self.assertRaises(OSError):
                        handoff.acknowledge()
                    handoff.cleanup()
                    handoff.cleanup()
                writer.assert_not_called()
                self.assertCountEqual(closed, [70, 71, 72])
                self.assertFalse(handoff.record["ack_sent"])
                self.assertFalse(handoff.record["handoff_complete"])
                self.assertEqual(handoff.record["parent_data_fd_closed"], failure != 70)

    def test_close_eintr_reused_number_is_never_closed_again(self):
        handoff = self.handoff()
        capabilities = {70: "input", 71: "reader", 72: "writer"}

        def close(fd):
            self.assertNotEqual(capabilities[fd], "unrelated replacement")
            if fd == 70:
                capabilities[fd] = "unrelated replacement"  # Kernel closed/reused before EINTR.
                raise InterruptedError("ambiguous close")
            del capabilities[fd]

        with mock.patch.object(runner.os, "pipe2", return_value=(71, 72)), \
             mock.patch.object(runner.os, "close", side_effect=close) as closer, \
             mock.patch.object(runner.os, "write") as writer:
            handoff.prepare()
            with self.assertRaises(InterruptedError):
                handoff.acknowledge()
            handoff.cleanup()
            handoff.cleanup()
        writer.assert_not_called()
        self.assertEqual(closer.call_args_list.count(mock.call(70)), 1)
        self.assertEqual(capabilities, {70: "unrelated replacement"})
        self.assertFalse(handoff.record["parent_data_fd_closed"])

    def test_pipe_creation_failure_still_closes_data_once(self):
        handoff = self.handoff()
        with mock.patch.object(runner.os, "pipe2", side_effect=OSError("pipe exhausted")), \
             mock.patch.object(runner.os, "close") as closer, \
             mock.patch.object(runner.os, "write") as writer:
            with self.assertRaises(OSError):
                handoff.prepare()
            handoff.cleanup()
            handoff.cleanup()
        closer.assert_called_once_with(70)
        writer.assert_not_called()

    def test_ack_write_failure_or_short_write_is_incomplete_and_not_retried(self):
        for failure in (BrokenPipeError("child rejected"), 2):
            handoff = self.handoff()
            with mock.patch.object(runner.os, "pipe2", return_value=(71, 72)), \
                 mock.patch.object(runner.os, "close") as closer, \
                 mock.patch.object(runner.os, "write", side_effect=failure if isinstance(failure, Exception)
                                   else None, return_value=failure) as writer:
                handoff.prepare()
                with self.assertRaises((OSError, RuntimeError)):
                    handoff.acknowledge()
                handoff.cleanup()
            writer.assert_called_once_with(72, runner.CONSUMED_ACK)
            self.assertEqual(closer.call_count, 3)
            self.assertFalse(handoff.record["handoff_complete"])
            self.assertFalse(handoff.record["ack_sent"])
            self.assertTrue(handoff.record["ack_write_attempted"])

    def test_cleanup_attempts_every_fd_even_if_closes_fail(self):
        handoff = self.handoff()
        with mock.patch.object(runner.os, "pipe2", return_value=(71, 72)), \
             mock.patch.object(runner.os, "close", side_effect=OSError("close failed")) as closer:
            handoff.prepare()
            self.assertEqual(len(handoff.cleanup()), 3)
            self.assertEqual(handoff.cleanup(), [])
            self.assertFalse(handoff.pre_ack_cleanup_verified())
        self.assertEqual(closer.call_args_list, [mock.call(72), mock.call(71), mock.call(70)])

    def test_pre_ack_cleanup_proof_requires_no_ack_and_closed_parent_capabilities(self):
        mutations = (
            ({}, None),
            ({"ack_write_attempted": True}, None),
            ({"ack_sent": True}, None),
            ({"parent_data_fd_closed": False}, None),
            ({"ack_read_close_error": "ambiguous close"}, None),
            ({}, "open_ack_writer"),
        )
        for record_updates, descriptor_state in mutations:
            with self.subTest(record_updates=record_updates, descriptor_state=descriptor_state):
                handoff = self.handoff()
                with mock.patch.object(runner.os, "pipe2", return_value=(71, 72)), \
                     mock.patch.object(runner.os, "close"):
                    handoff.prepare()
                    self.assertEqual(handoff.cleanup(), [])
                handoff.record.update(record_updates)
                if descriptor_state == "open_ack_writer":
                    handoff.ack_write = 72
                if not record_updates and descriptor_state is None:
                    self.assertFalse(handoff.record["ack_write_attempted"])
                    self.assertTrue(handoff.pre_ack_cleanup_verified())
                else:
                    self.assertFalse(handoff.pre_ack_cleanup_verified())


class ConsumedModeTests(unittest.TestCase):
    def test_mode_requires_anonymous_and_reserves_options_in_all_modes(self):
        runner.validate_input_mode(False, False, ["--debug", "--database=/db", "-viorz"])
        with self.assertRaisesRegex(ValueError, "options only"):
            runner.validate_input_mode(False, False, ["--debug", "legacy-input"])
        runner.validate_input_mode(True, False, ["--debug"])
        runner.validate_input_mode(True, True, ["--debug", "--database=/db", "-z"])
        with self.assertRaisesRegex(ValueError, "requires --anonymous"):
            runner.validate_input_mode(False, True, [])
        for consume in (False, True):
            for option in ("--ram-consumed-fd=9", "--ram-consumed-bytes", "--ram-consumed-sha256=x",
                           "--ram-consumed-ack-fd=12", "--ram-consumed", "--ram-residency=owned-mincore-v1",
                           "--ram-initial-userns-fd=99", "--ram-initial-userns-dev=4", "--ram-initial-userns-ino=5",
                           "--ram-engine-gate-fd=9", "--ram-engine-gate-nonce=" + "a" * 64,
                           "--ram-engine-gate"):
                with self.assertRaisesRegex(ValueError, "reserved"):
                    runner.validate_input_mode(True, consume, [option])
        for arguments in (["extra-input"], ["--"], ["-"]):
            with self.assertRaisesRegex(ValueError, "options only"):
                runner.validate_input_mode(True, True, arguments)

    def test_alternate_input_actions_prefixes_and_split_values_rejected_in_all_modes(self):
        arguments = [["--file-list=/inputs"], ["-f", "/inputs"], ["-fLIST"], ["-vfLIST"],
                     ["--remove"], ["--move=/elsewhere"], ["--copy=/elsewhere"],
                     ["--database"], ["--database", "/db"], ["--database="],
                     ["--max-filesize", "32G"], ["--debug", "extra-target"], ["--"], ["-"]]
        # Every proper prefix must refuse, even where native option parsing
        # would otherwise choose another ambiguous action or reserved option.
        for option in ("file-list", "remove", "move", "copy"):
            arguments.extend(["--" + option[:length] + "=synthetic"]
                             for length in range(1, len(option)))
        for anonymous, consume in ((False, False), (True, False), (True, True)):
            for values in arguments:
                with self.subTest(anonymous=anonymous, consume=consume, values=values), \
                     self.assertRaises(ValueError):
                    runner.validate_input_mode(anonymous, consume, values)
            for abbreviation in ("--ram-c=9", "--ram-cons=9", "--ram-consumed-a=9"):
                with self.subTest(abbreviation=abbreviation, consume=consume), \
                     self.assertRaisesRegex(ValueError, "reserved"):
                    runner.validate_input_mode(anonymous, consume, [abbreviation])

    def test_allmatch_boolean_and_short_cluster_semantics_use_actual_functions(self):
        for values, expected in [([], False), (["--debug"], False), (["-vz"], True),
                                 (["--allmatch"], True)]:
            for consume in (False, True):
                with self.subTest(values=values, consume=consume):
                    runner.validate_input_mode(True, consume, values)
                    self.assertIs(runner.explicit_allmatch(values), expected)
        for spelling, expected in (("yes", True), ("true", True), ("1", True),
                                   ("no", False), ("false", False), ("0", False)):
            for value in (spelling, spelling.upper(), spelling.capitalize()):
                for consume in (False, True):
                    values = ["--allmatch=" + value]
                    with self.subTest(values=values, consume=consume):
                        runner.validate_input_mode(True, consume, values)
                        self.assertIs(runner.explicit_allmatch(values), expected)

    def test_allmatch_duplicates_conflicts_invalid_values_and_abbreviations_refuse(self):
        duplicates = [["-zz"], ["-z", "--allmatch=no"],
                      ["--allmatch", "--allmatch=yes"],
                      ["--allmatch=no", "--allmatch=false"], ["-vz", "-z"]]
        for consume in (False, True):
            for values in duplicates:
                with self.subTest(values=values, consume=consume), \
                     self.assertRaisesRegex(ValueError, "allmatch only once"):
                    runner.validate_input_mode(True, consume, values)
            for value in ("", "maybe", "2", "off"):
                with self.subTest(value=value, consume=consume), self.assertRaises(ValueError):
                    runner.validate_input_mode(True, consume, ["--allmatch=" + value])
            for abbreviation in ("--allm", "--allm=yes", "--allmatc=no"):
                with self.subTest(abbreviation=abbreviation, consume=consume), \
                     self.assertRaisesRegex(ValueError, "full --allmatch spelling"):
                    runner.validate_input_mode(True, consume, [abbreviation])

    def test_invalid_target_action_and_mode_options_refuse_before_any_staging_or_spawn(self):
        # Tiny original files are sentinels. No scanner, manifest, timer,
        # adoption or staging is permitted to start for rejected options.
        cases = [["--file-list=LIST"], ["-f", "LIST"], ["-fLIST"], ["-vfLIST"],
                 ["--remove"], ["--rem=yes"], ["--move=DEST"], ["--mov=DEST"],
                 ["--copy=DEST"], ["--cop=DEST"], ["--file-l=LIST"],
                 ["--report-j=/other/report.json"],
                 ["--database"], ["--database", "/db"], ["--database="],
                 ["extra-target"], ["--"], ["-"], ["--allm"], ["--allm=yes"],
                 ["-zz"], ["-z", "--allmatch=no"]]
        for consume in (False, True):
            for values in cases:
                with self.subTest(consume=consume, values=values), TemporaryDirectory() as directory:
                    root = Path(directory)
                    source = root / "original"
                    source.write_bytes(b"original must remain unchanged")
                    evidence = root / "evidence"
                    argv = ["ram-scan", "--source", str(source), "--ram-dir", str(root),
                            "--temp-dir", str(root), "--evidence", str(evidence),
                            "--bytes", "30", "--sha256", "a" * 64]
                    if consume:
                        argv += ["--anonymous-input-fd", "--consume-input-fd",
                                 "--native-manifest", str(root / "not-opened.json"),
                                 "--native-manifest-sha256", "b" * 64]
                    argv += ["/unused-scanner", "--report-json=" + str(root / "report.json"), *values]
                    with ExitStack() as stack:
                        stack.enter_context(mock.patch.object(sys, "argv", argv))
                        stack.enter_context(mock.patch.object(sys, "platform", "linux"))
                        calls = [stack.enter_context(mock.patch.object(runner, name))
                                 for name in ("stage", "NativeManifest", "BoundedCapture", "tmpfs",
                                              "ProducerBudget", "ObserverAdoptionLease")]
                        spawned = stack.enter_context(mock.patch.object(runner.subprocess, "Popen"))
                        stderr = StringIO()
                        with redirect_stderr(stderr), self.assertRaises(SystemExit) as caught:
                            runner.main()
                        self.assertEqual(caught.exception.code, 2)
                        first = values[0]
                        if first in ("-f", "-fLIST", "-vfLIST"):
                            reason = "only -v/-i/-o/-r/-z short flags"
                        elif first in ("--database",):
                            reason = "use full --option=value"
                        elif first == "--database=":
                            reason = "value must be nonempty"
                        elif first in ("extra-target", "--", "-"):
                            reason = "scanner options only"
                        elif first.startswith("--allm"):
                            reason = "full --allmatch spelling"
                        elif first.startswith("--report-j"):
                            reason = "full --report-json spelling"
                        elif first in ("-zz", "-z"):
                            reason = "allmatch only once"
                        else:
                            reason = "forbids alternate inputs and file actions"
                        self.assertIn(reason, stderr.getvalue())
                        for call in [*calls, spawned]:
                            call.assert_not_called()
                    self.assertEqual(source.read_bytes(), b"original must remain unchanged")
                    self.assertFalse(evidence.exists())
                    self.assertFalse((root / "report.json").exists())

    def run_mode(self, consume=True, failure=None, live=False, sample=False, allmatch=False, owned=False, proof_failure=None):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            ram, temp, evidence = root / "ram", root / "tmp", root / "evidence"
            ram.mkdir()
            temp.mkdir()
            source = root / "source"
            source.write_bytes(b"original")
            staged = ram / "clamav-ram-raw-fixed" / "input.bin"
            events, closed, ack_writes, native_instances = [], [], [], []
            real_close, real_write = os.close, os.write
            for fd in (FAKE_DATA_FD, FAKE_ACK_READ, FAKE_ACK_WRITE):
                with self.assertRaises(OSError):
                    os.fstat(fd)
            real_read, real_unlink = Path.read_text, Path.unlink
            scanner = mock.Mock(pid=123, returncode=0)
            scanner.poll.return_value = None if live or failure in ("unlink", "data-close") else 0
            scanner.wait.return_value = 0

            def stage(_source, destination, *_args, check=None, source_reader=None,
                      destination_fd=None, source_cache_advice=None,
                      max_source_bytes=None):
                self.assertIsNotNone(source_reader)
                self.assertFalse(source_reader.closed)
                actual, expected = os.fstat(source_reader.fileno()), Path(_source).stat()
                self.assertEqual((actual.st_dev, actual.st_ino, actual.st_size),
                                 (expected.st_dev, expected.st_ino, expected.st_size))
                destination.write_bytes(b"original")

            def alias(path, _size):
                real_unlink(path)
                path.symlink_to(f"/proc/self/fd/{FAKE_DATA_FD}")
                return FAKE_DATA_FD

            def unlink(path, *args, **kwargs):
                if path == staged and path.is_symlink():
                    events.append("unlink")
                    if failure == "unlink":
                        raise OSError("locator unlink failed")
                return real_unlink(path, *args, **kwargs)

            def read_text(path, *args, **kwargs):
                return ("Filename Type Size Used Priority\n" if str(path) == "/proc/swaps"
                        else real_read(path, *args, **kwargs))

            def close(fd):
                if fd not in (FAKE_DATA_FD, FAKE_ACK_READ, FAKE_ACK_WRITE, FAKE_NS_OWNED):
                    return real_close(fd)
                closed.append(fd)
                events.append(("close", fd))
                if failure == "data-close" and fd == FAKE_DATA_FD:
                    raise InterruptedError("input close uncertain")

            def write(fd, payload):
                if fd not in (FAKE_DATA_FD, FAKE_ACK_READ, FAKE_ACK_WRITE):
                    return real_write(fd, payload)
                self.assertEqual(fd, FAKE_ACK_WRITE)
                ack_writes.append((fd, bytes(payload)))
                events.append(("write", fd, bytes(payload)))
                return len(payload)

            def native_manifest(*args):
                guard = FixtureNativeManifest(*args)
                native_instances.append(guard)
                return guard

            argv = ["runner", "--source", str(source), "--ram-dir", str(ram), "--temp-dir", str(temp),
                    "--evidence", str(evidence), "--bytes", "8", "--sha256", "a" * 64,
                    "--anonymous-input-fd", *(["--consume-input-fd", "--native-manifest", str(root / "SYNTHETIC-native.json"),
                                              "--native-manifest-sha256", "b" * 64] if consume else []),
                    *(["--residency-backend", "owned-mincore", "--residency-bridge", str(root / "bridge.so"),
                       "--residency-bridge-sha256", "c" * 64, "--initial-userns-fd", str(FAKE_NS_BORROWED),
                       "--initial-userns-dev", "4", "--initial-userns-ino", "12345"] if owned else []),
                    "/unused-scanner", "--debug", f"--report-json={root}/scanner.json",
                    *(["-vz"] if allmatch else [])]
            with ExitStack() as stack:
                def patch(obj, name, **kwargs):
                    return stack.enter_context(mock.patch.object(obj, name, **kwargs))
                bridge_factory = patch(owned_backend, 'OwnedMincoreBackend')
                if owned:
                    patch(runner.os, 'dup', return_value=FAKE_NS_OWNED)
                patch(runner, 'ObserverAdoptionLease', new=FixtureAdoption)
                patch(runner, 'ProducerBudget', new=FixtureBudget)
                patch(runner, 'BoundedCapture', new=FixtureCapture)
                manifest_factory = patch(runner, 'NativeManifest', side_effect=native_manifest)
                patch(runner, 'cleanup_owned_workers', side_effect=fixture_cleanup)
                patch(sys, "argv", new=argv)
                patch(sys, "platform", new="linux")
                patch(runner, "tmpfs", return_value=True)
                patch(runner, "require_no_swap", return_value=None)
                patch(runner, "stage", side_effect=stage)
                alias_call = patch(runner, "private_fd_alias", side_effect=alias)
                before = {"passed": True, "device": 1, "inode": 2, "links": 0, "bytes": 8}
                if owned:
                    before['residency_observation'] = {'cleanup_success': True, 'passed': True}
                proof_error = None
                if failure == 'cache-enosys':
                    proof_error = OSError(errno.ENOSYS, 'synthetic cachestat unavailable')
                elif proof_failure == 'unknown':
                    proof_error = RuntimeError('unexpected proof interruption')
                elif proof_failure:
                    proof_error = owned_backend.ResidencyObservationError('injected proof refusal',
                        {'passed': False, 'cleanup_success': proof_failure in ('released', 'python-close'),
                         'raw_words': [0] * 128, 'custody': proof_failure,
                         **({'python_descriptor_close_error': 'uncertain close'} if proof_failure == 'python-close' else {})})
                inspect_path = patch(runner, "inspect", return_value=before, side_effect=proof_error)
                inspect_fd = patch(runner, "inspect_fd", return_value=before)
                patch(runner, "meminfo", return_value={"MemAvailable": 1 << 40})
                patch(runner.shutil, "disk_usage", return_value=SimpleNamespace(free=1 << 40, used=0))
                patch(runner.uuid, "uuid4", return_value=SimpleNamespace(hex="fixed"))
                popen = patch(runner.subprocess, "Popen", return_value=scanner,
                              side_effect=OSError("spawn failed") if failure == "spawn" else None)
                pipe = patch(runner.os, "pipe2", return_value=(FAKE_ACK_READ, FAKE_ACK_WRITE),
                             side_effect=OSError("pipe failed") if failure == "pipe" else None)
                patch(runner.os, "close", side_effect=close)
                writer = patch(runner.os, "write", side_effect=write)
                kill = patch(runner.os, "killpg")
                patch(runner, "scanner_tree_rss_observation",
                      return_value=(1024, {"complete": True, "any_nonterminal": False,
                                           "observer_rss_bytes": 4096}),
                      side_effect=runner.ProcessObservationError({"complete": False,
                          "error": "live monitor failed", "processes": []}) if live else None)
                patch(runner.time, "sleep")
                patch(runner, "read_scan_report", return_value=b'{}')
                validator = patch(runner, "validate_scan_report", return_value={"completion": "COMPLETE"},
                                  side_effect=RuntimeError("bad checked report") if failure == "report" else None)
                patch(runner, "cgroup_peak_bytes", return_value=None)
                observer = patch(runner, "source_allocation_observation", return_value={
                    "available": False, "allocated_bytes": None, "device": None,
                    "inode": None, "bytes": None,
                    "method": "proc_scanner_input_fd_stat_metadata_only",
                    "reason": "stat_unavailable: released"})
                patch(runner.resource, "getrusage", return_value=SimpleNamespace(ru_maxrss=0))
                patch(Path, "read_text", new=read_text)
                patch(Path, "unlink", new=unlink)
                result = runner.main()
                report = json.loads((evidence / "ram-raw-scan.json").read_text())
                self.assertEqual(source.read_bytes(), b"original")
                if owned:
                    bridge_factory.assert_called_once_with(root / 'bridge.so', 'c' * 64,
                        FAKE_NS_OWNED, 4, 12345)
                    self.assertEqual(closed.count(FAKE_NS_OWNED), 1)
                    self.assertNotIn(FAKE_NS_BORROWED, closed)
                    self.assertTrue(report['producer_namespace_duplicate_closed'])
                else:
                    bridge_factory.assert_not_called()
                if failure == 'cache-enosys':
                    self.assertEqual(result, 2)
                    inspect_path.assert_called_once_with(staged, 8, "a" * 64)
                    for forbidden in (alias_call, inspect_fd, popen, pipe, validator):
                        forbidden.assert_not_called()
                    self.assertEqual(ack_writes, [])
                    self.assertEqual(closed, [])
                    self.assertEqual(native_instances[0].ready_calls, 0)
                    self.assertEqual(report['status'], 'incomplete')
                    self.assertIn('synthetic cachestat unavailable', report['error'])
                    self.assertTrue(report['staged_cleaned'])
                    return
                if proof_failure:
                    self.assertEqual(result, 2)
                    popen.assert_not_called()
                    inspect_fd.assert_not_called()
                    self.assertEqual(ack_writes, [])
                    self.assertEqual(report['producer_bridge_cleanup_complete'], proof_failure == 'released')
                    self.assertEqual(report['staged_cleaned'], proof_failure == 'released')
                    self.assertNotIn('ram_representation_removed', report['timeline_ns'])
                    self.assertEqual(report['producer_residency_failure']['cleanup_success'], proof_failure in ('released', 'python-close'))
                    self.assertEqual(report['status'], 'incomplete')
                    return
                self.assertEqual(result, 2 if failure or live else 0)
                if failure in ("pipe", "spawn"):
                    self.assertNotIn("scanner_capture", report)
                else:
                    self.assertTrue(report["scanner_capture"]["synthetic_control_flow_only"])
                if not failure and not live:
                    self.assertIs(validator.call_args.kwargs["allmatch"], allmatch)
                    self.assertIs(validator.call_args.kwargs["require_cleanup_counter"], consume)
                    self.assertIs(validator.call_args.kwargs["require_owned_residency"], owned)
                if not consume:
                    manifest_factory.assert_not_called()
                if consume:
                    manifest_factory.assert_called_once()
                    self.assertEqual(native_instances[0].ready_calls, 0 if failure in ("pipe", "spawn") else 1)
                    inspect_path.assert_called_once()
                    inspect_fd.assert_called_once_with(FAKE_DATA_FD, 8, "a" * 64,
                        **({'backend': bridge_factory.return_value} if owned else {}))
                    if failure != "pipe":
                        self.assertTrue(popen.call_args.kwargs["close_fds"])
                        self.assertEqual(popen.call_args.kwargs["pass_fds"], (FAKE_DATA_FD, FAKE_ACK_READ) + ((FAKE_NS_OWNED,) if owned else ()))
                        command = popen.call_args.args[0]
                        self.assertEqual([arg for arg in command[1:] if not arg.startswith("-")], [str(staged)])
                        self.assertIn(f"--ram-consumed-ack-fd={FAKE_ACK_READ}", command)
                        if owned:
                            self.assertIn('--ram-residency=owned-mincore-v1', command)
                            self.assertIn(f'--ram-initial-userns-fd={FAKE_NS_OWNED}', command)
                            self.assertIn('--ram-initial-userns-dev=4', command)
                            self.assertIn('--ram-initial-userns-ino=12345', command)
                        self.assertNotIn(f"--ram-consumed-ack-fd={FAKE_ACK_WRITE}", command)
                    else:
                        popen.assert_not_called()
                    self.assertNotIn("residency_after_scan", report)
                    self.assertFalse(report["ownership_transfer"]["independent_postscan_full_residency"])
                    self.assertIsNone(report["ownership_transfer"]["retirement_enabled"])
                    self.assertEqual(report["ownership_transfer"]["source_charge_bytes"], 8)
                    self.assertNotIn("ram_representation_removed", report["timeline_ns"])
                    self.assertEqual(report["consumed_cleanup_verified_by_scanner_report"],
                                     not failure and not live)
                    if failure in ("pipe", "spawn", "unlink", "data-close"):
                        self.assertEqual(ack_writes, [])
                        validator.assert_not_called()
                    if failure in ("unlink", "data-close") or live:
                        kill.assert_not_called()
                    if failure in ("pipe", "spawn"):
                        scanner.wait.assert_not_called()
                    if not failure and not live:
                        self.assertTrue(report["consumed_cleanup_verified_by_scanner_report"])
                        self.assertEqual(report["postscan_verification"]["method"],
                                         "ownership_transfer_and_checked_scanner_report")
                        self.assertLess(events.index("unlink"), events.index(("close", FAKE_DATA_FD)))
                        self.assertLess(events.index(("close", FAKE_DATA_FD)),
                                        events.index(("write", FAKE_ACK_WRITE, runner.CONSUMED_ACK)))
                else:
                    self.assertEqual(popen.call_args.kwargs["pass_fds"], (FAKE_DATA_FD,))
                    self.assertFalse(any(arg.startswith("--ram-consumed") for arg in popen.call_args.args[0]))
                    self.assertEqual(inspect_fd.call_count, 2)
                    self.assertIn("residency_after_scan", report)
                    self.assertNotIn("ownership_transfer", report)
                    self.assertEqual(ack_writes, [])
                if sample:
                    self.assertEqual(len(report["samples"]), 1)
                    self.assertEqual(report["samples"][0]["staged_bytes"], 8)
                    self.assertEqual(report["samples"][0]["tree_rss_bytes"], 1024)
                    self.assertEqual(report["process_rss_ceiling_bytes"], 32 << 30)
                    self.assertEqual(report["test_owned_cap_bytes"], 55 << 30)
                    if consume:
                        observer.assert_called_once_with(123, FAKE_DATA_FD, before)
                        observation = report["samples"][0]["source_allocation_observation"]
                        self.assertFalse(observation["available"])
                        self.assertIsNone(observation["allocated_bytes"])
                        self.assertEqual(report["ownership_transfer"]["source_charge_bytes"], 8)
                    else:
                        self.assertNotIn("source_allocation_observation", report["samples"][0])
                if not consume or failure in ("pipe", "spawn", "unlink", "data-close") or live:
                    observer.assert_not_called()
                self.assertEqual(closed.count(FAKE_DATA_FD), 1)
                if consume and failure != "pipe":
                    self.assertEqual(closed.count(FAKE_ACK_READ), 1)
                    self.assertEqual(closed.count(FAKE_ACK_WRITE), 1)
                self.assertEqual(report["staged_cleaned"], failure not in ("unlink", "data-close"))

    def test_allmatch_short_cluster_reaches_report_validator_in_both_modes(self):
        self.run_mode(allmatch=True)
        self.run_mode(consume=False, allmatch=True)

    def test_successful_consumption_uses_only_pretransfer_parent_inspection(self):
        self.run_mode()

    def test_consumed_monitor_keeps_full_source_charge_and_existing_caps(self):
        self.run_mode(sample=True)

    def test_failed_handoffs_close_capabilities_without_ack(self):
        for failure in ("pipe", "spawn", "unlink", "data-close"):
            with self.subTest(failure=failure):
                self.run_mode(failure=failure)

    def test_consumed_report_rejection_and_live_monitor_failure_fail_closed(self):
        self.run_mode(failure="report")
        self.run_mode(live=True)

    def test_default_cachestat_enosys_prevents_spawn_and_ack(self):
        # The residency suite proves ENOSYS prevents digest/pread and closes
        # only the duplicate. Here test propagation through the default frontend.
        self.run_mode(failure="cache-enosys")

    def test_legacy_anonymous_mode_still_retains_and_inspects_descriptor(self):
        self.run_mode(consume=False)

    def test_legacy_samples_do_not_observe_source_allocation(self):
        self.run_mode(consume=False, sample=True)

    def test_owned_bridge_selection_pins_namespace_and_inherits_owned_copy(self):
        self.run_mode(owned=True)

    def test_owned_bridge_refusal_blocks_spawn_and_preserves_custody(self):
        for state in ('released', 'retained', 'unknown', 'python-close'):
            with self.subTest(state=state):
                self.run_mode(owned=True, proof_failure=state)

    def test_owned_bridge_namespace_closed_after_spawn_failure(self):
        self.run_mode(owned=True, failure='spawn')


@unittest.skipUnless(sys.platform == "linux", "Linux tmpfs descriptor tests")
class PrivateDescriptorTests(unittest.TestCase):
    def setUp(self):
        self.temporary = TemporaryDirectory(prefix="clamav-private-fd-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.root.chmod(0o700)
        if not runner.tmpfs(self.root):
            self.skipTest("requires isolated tmpfs test context")

    def alias(self, data=b"private RAM descriptor\n" * 256):
        path = self.root / "input.bin"
        path.write_bytes(data)
        fd = runner.private_fd_alias(path, len(data))
        self.addCleanup(os.close, fd)
        return path, fd, data

    def mock_complete_cache_observation(self, fd, length):
        """Synthetic cache query only; no kernel-residency qualification claim.

        Ownership tests retain real tmpfs metadata, hashing, offsets and close
        behavior. Default cache refusal is covered separately, without this mock.
        """
        self.assertEqual(os.fstat(fd).st_size, length)
        page = os.sysconf("SC_PAGESIZE")
        return {"nr_cache": (length + page - 1) // page, "nr_dirty": 0,
                "nr_writeback": 0, "nr_evicted": 0, "nr_recently_evicted": 0}

    def test_unlinked_resident_identity_and_offset_survive_inspection(self):
        path, fd, data = self.alias()
        self.assertTrue(path.is_symlink())
        self.assertEqual(path.name, "input.bin")
        snapshot = os.fstat(fd)
        self.assertEqual(snapshot.st_nlink, 0)
        os.lseek(fd, 7, os.SEEK_SET)
        with mock.patch.object(residency, "residency",
                               side_effect=self.mock_complete_cache_observation) as cache:
            result = runner.inspect_fd(fd, len(data), hashlib.sha256(data).hexdigest())
        cache.assert_called_once()
        self.assertTrue(result["passed"])
        self.assertEqual((result["device"], result["inode"], result["links"]),
                         (snapshot.st_dev, snapshot.st_ino, 0))
        self.assertEqual(os.lseek(fd, 0, os.SEEK_CUR), 7)
        self.assertEqual(path.read_bytes(), data)

    def test_inherited_capability_preserves_private_filename_and_bytes(self):
        path, fd, data = self.alias()
        code = ("import os,sys,hashlib;from pathlib import Path;"
                "p=Path(sys.argv[1]);fd=int(sys.argv[2]);s=os.fstat(fd);"
                "assert s.st_nlink==0 and p.name=='input.bin';"
                "assert (p.stat().st_dev,p.stat().st_ino)==(s.st_dev,s.st_ino);"
                "print(hashlib.sha256(p.read_bytes()).hexdigest())")
        digest = subprocess.check_output([sys.executable, "-c", code, str(path), str(fd)],
                                         pass_fds=(fd,), text=True).strip()
        self.assertEqual(digest, hashlib.sha256(data).hexdigest())

    def test_named_symlink_inspection_is_not_relaxed(self):
        real = self.root / "real.bin"
        real.write_bytes(b"A" * 4096)
        link = self.root / "link.bin"
        link.symlink_to(real)
        with self.assertRaises(OSError):
            runner.inspect(link, 4096, hashlib.sha256(real.read_bytes()).hexdigest())

    def test_bad_hash_fails_without_closing_caller_descriptor(self):
        _path, fd, data = self.alias()
        with mock.patch.object(residency, "residency",
                               side_effect=self.mock_complete_cache_observation) as cache:
            result = runner.inspect_fd(fd, len(data), "0" * 64)
        cache.assert_called_once()
        self.assertFalse(result["passed"])
        self.assertEqual(result["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(os.fstat(fd).st_size, len(data))

    def test_hardlinked_copy_is_rejected_before_unlink(self):
        path = self.root / "input.bin"
        path.write_bytes(b"owned")
        other = self.root / "other.bin"
        os.link(path, other)
        with self.assertRaises(RuntimeError):
            runner.private_fd_alias(path, 5)
        self.assertFalse(path.is_symlink())
        self.assertEqual(path.read_bytes(), other.read_bytes())

    def test_sparse_descriptor_is_rejected(self):
        path = self.root / "input.bin"
        with path.open("wb") as output:
            output.truncate(16384)
        fd = runner.private_fd_alias(path, 16384)
        self.addCleanup(os.close, fd)
        with self.assertRaises(RuntimeError):
            runner.inspect_fd(fd, 16384, hashlib.sha256(b"\0" * 16384).hexdigest())

    def rejected_report_cleanup(self, fail_unlink):
        source = self.root / "source.bin"
        data = b"original source stays untouched\n" * 128
        source.write_bytes(data)
        ram = self.root / "ram"
        ram.mkdir()
        temp = ram / "tmp"
        temp.mkdir()
        evidence = self.root / "evidence"
        staged = ram / "clamav-ram-raw-fixed" / "input.bin"
        captured = []
        scanner_calls = []
        alias = runner.private_fd_alias
        unlink = Path.unlink
        real_popen = subprocess.Popen

        def capture(path, size):
            fd = alias(path, size)
            captured.append(fd)
            return fd

        def remove(path, *args, **kwargs):
            if fail_unlink and path == staged and path.is_symlink():
                raise OSError("injected descriptor-locator removal failure")
            return unlink(path, *args, **kwargs)

        def spawn(command, *args, **kwargs):
            if command[0] == "/unused-scanner":
                scanner_calls.append(kwargs)
                return FinishedScanner()
            return real_popen(command, *args, **kwargs)

        argv = ["ram-scan", "--source", str(source), "--ram-dir", str(ram),
                "--temp-dir", str(temp), "--evidence", str(evidence),
                "--bytes", str(len(data)), "--sha256", hashlib.sha256(data).hexdigest(),
                "--anonymous-input-fd", "/unused-scanner", f"--report-json={self.root}/report.json"]
        with mock.patch.object(runner, 'ObserverAdoptionLease', FixtureAdoption), \
             mock.patch.object(runner, 'ProducerBudget', FixtureBudget), \
             mock.patch.object(runner, 'BoundedCapture', FixtureCapture), \
             mock.patch.object(residency, "residency",
                               side_effect=self.mock_complete_cache_observation) as cache, \
             mock.patch.object(runner, 'cleanup_owned_workers', side_effect=fixture_cleanup), \
             mock.patch.object(sys, "argv", argv), \
             mock.patch.object(runner.uuid, "uuid4", return_value=SimpleNamespace(hex="fixed")), \
             mock.patch.object(runner, "private_fd_alias", side_effect=capture), \
             mock.patch.object(runner.subprocess, "Popen", side_effect=spawn), \
             mock.patch.object(runner, "scanner_tree_rss_observation",
                               return_value=(0, {"complete": True, "any_nonterminal": False,
                                                 "observer_rss_bytes": 4096})), \
             mock.patch.object(runner, "read_scan_report", return_value=b'{}'), \
             mock.patch.object(runner, "validate_scan_report",
                               side_effect=RuntimeError("injected report failure")) as validator, \
             mock.patch.object(Path, "unlink", remove):
            self.assertEqual(runner.main(), 2)
        self.assertEqual(cache.call_count, 2)  # Named input, then retained FD.
        validator.assert_called_once()
        report = json.loads((evidence / "ram-raw-scan.json").read_text())
        self.assertEqual(report['scanner_report_artifact']['sha256'], hashlib.sha256(b'{}').hexdigest())
        self.assertIs(report['scanner_report_artifact']['validated'], False)
        self.assertEqual(len(captured), 1)
        self.assertEqual(len(scanner_calls), 1)
        self.assertEqual(scanner_calls[0]["pass_fds"], (captured[0],))
        self.assertTrue(report["anonymous_descriptor_closed"])
        self.assertEqual(report["staged_cleaned"], not fail_unlink)
        with self.assertRaises(OSError):
            os.fstat(captured[0])
        self.assertEqual(source.read_bytes(), data)
        if fail_unlink:
            self.assertTrue(os.path.lexists(staged))
            self.assertFalse(staged.exists())

    def test_descriptor_closed_when_report_is_rejected(self):
        self.rejected_report_cleanup(False)

    def test_dangling_locator_is_not_reported_cleaned(self):
        self.rejected_report_cleanup(True)


class ExperimentalVirtualNormalizationAdmission(unittest.TestCase):
    def setUp(self):
        self.required = dict(enabled=True, consumed=True, sealed=True,
                             residency_backend="owned-mincore", terminal=True,
                             stored_views=True, zip_resident=True,
                             allocation_domain=True)

    def test_inherited_virtual_setting_is_removed_without_explicit_opt_in(self):
        base = {"CLAMAV_RAM_VIRTUAL_SCRIPT": "1", "PATH": "/bin"}
        values = dict(enabled=False, consumed=False, sealed=False,
                      residency_backend="cachestat", terminal=False,
                      stored_views=False, zip_resident=False,
                      allocation_domain=False)
        result = runner.virtual_normalization_environment(base, **values)
        self.assertNotIn("CLAMAV_RAM_VIRTUAL_SCRIPT", result)
        self.assertEqual(base["CLAMAV_RAM_VIRTUAL_SCRIPT"], "1")
        self.assertEqual(result["PATH"], "/bin")

    def test_explicit_mode_sets_only_the_reviewed_value(self):
        result = runner.virtual_normalization_environment(
            {"CLAMAV_RAM_VIRTUAL_SCRIPT": "unexpected"}, **self.required)
        self.assertEqual(result["CLAMAV_RAM_VIRTUAL_SCRIPT"], "1")

    def test_each_missing_prerequisite_is_refused(self):
        for name in ("consumed", "sealed", "terminal", "stored_views",
                     "zip_resident", "allocation_domain", "residency_backend"):
            with self.subTest(missing=name):
                values = dict(self.required)
                values[name] = "cachestat" if name == "residency_backend" else False
                with self.assertRaisesRegex(ValueError, "virtual normalization requires"):
                    runner.virtual_normalization_environment({}, **values)

    def test_configuration_report_does_not_claim_virtual_execution(self):
        for requested in (False, True):
            with self.subTest(requested=requested):
                report = runner.virtual_normalization_report(requested)
                self.assertIs(report["virtual_normalization_enabled"], requested)
                self.assertIs(report["virtual_normalization_requested"], requested)
                self.assertEqual(report["virtual_normalization_actual_route"], "unverified")

    def test_invalid_opt_in_refused_before_source_or_staging(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            argv = ["runner", "--source", str(root / "source"),
                    "--ram-dir", str(root), "--temp-dir", str(root),
                    "--evidence", str(root / "evidence"), "--bytes", "1",
                    "--sha256", "a" * 64, "--experimental-virtual-normalization",
                    "/unused-scanner", "--report-json=" + str(root / "report.json")]
            with mock.patch.object(sys, "argv", argv), \
                 mock.patch.object(runner, "open_admitted_source") as opened, \
                 mock.patch.object(runner, "stage_with_phase") as staged, \
                 mock.patch.object(runner.subprocess, "Popen") as spawned, \
                 redirect_stderr(StringIO()) as stderr, self.assertRaises(SystemExit) as caught:
                runner.main()
            self.assertEqual(caught.exception.code, 2)
            self.assertIn("virtual normalization requires", stderr.getvalue())
            opened.assert_not_called()
            staged.assert_not_called()
            spawned.assert_not_called()
            self.assertFalse((root / "evidence").exists())


class ProcessRssCeilingAdmission(unittest.TestCase):
    def test_invalid_test_cap_and_host_floor_refused_before_source(self):
        for option, values in (("--test-owned-cap-gib", ("0", "-1", "56")),
                               ("--host-available-floor-gib", ("0", "-1", "56"))):
            for value in values:
                with self.subTest(option=option, value=value), TemporaryDirectory() as directory:
                    root = Path(directory)
                    argv = ["runner", "--source", str(root / "source"),
                            "--ram-dir", str(root), "--temp-dir", str(root),
                            "--evidence", str(root / "evidence"), "--bytes", "1",
                            "--sha256", "a" * 64, option, value,
                            "/unused-scanner", "--report-json=" + str(root / "report.json")]
                    with mock.patch.object(sys, "argv", argv), \
                         mock.patch.object(runner, "open_admitted_source") as opened, \
                         mock.patch.object(runner, "stage_with_phase") as staged, \
                         mock.patch.object(runner.subprocess, "Popen") as spawned, \
                         redirect_stderr(StringIO()), self.assertRaises(SystemExit) as caught:
                        runner.main()
                    self.assertEqual(caught.exception.code, 2)
                    opened.assert_not_called()
                    staged.assert_not_called()
                    spawned.assert_not_called()
                    self.assertFalse((root / "evidence").exists())

    def test_ceiling_above_32_refused_before_source_or_staging(self):
        for ceiling in ("0", "-1", "33", "100"):
            with self.subTest(ceiling=ceiling), TemporaryDirectory() as directory:
                root = Path(directory)
                argv = ["runner", "--source", str(root / "source"),
                        "--ram-dir", str(root), "--temp-dir", str(root),
                        "--evidence", str(root / "evidence"), "--bytes", "1",
                        "--sha256", "a" * 64, "--process-rss-ceiling-gib", ceiling,
                        "/unused-scanner", "--report-json=" + str(root / "report.json")]
                with mock.patch.object(sys, "argv", argv), \
                     mock.patch.object(sys, "platform", "linux"), \
                     mock.patch.object(runner, "open_admitted_source") as opened, \
                     mock.patch.object(runner, "stage") as stage, \
                     mock.patch.object(runner.subprocess, "Popen") as spawned, \
                     redirect_stderr(StringIO()) as stderr, self.assertRaises(SystemExit) as caught:
                    runner.main()
                self.assertEqual(caught.exception.code, 2)
                self.assertIn("process RSS ceiling must be between 1 and 32", stderr.getvalue())
                opened.assert_not_called()
                stage.assert_not_called()
                spawned.assert_not_called()
                self.assertFalse((root / "evidence").exists())

    def test_ceilings_at_or_below_32_reach_source_admission(self):
        for ceiling in ("1", "31", "32"):
            with self.subTest(ceiling=ceiling), TemporaryDirectory() as directory:
                root = Path(directory)
                argv = ["runner", "--source", str(root / "source"),
                        "--ram-dir", str(root), "--temp-dir", str(root),
                        "--evidence", str(root / "evidence"), "--bytes", "1",
                        "--sha256", "a" * 64, "--process-rss-ceiling-gib", ceiling,
                        "/unused-scanner", "--report-json=" + str(root / "report.json")]
                with mock.patch.object(sys, "argv", argv), \
                     mock.patch.object(sys, "platform", "linux"), \
                     mock.patch.object(runner, "open_admitted_source", side_effect=RuntimeError("source sentinel")) as opened, \
                     redirect_stderr(StringIO()) as stderr, self.assertRaises(SystemExit) as caught:
                    runner.main()
                self.assertEqual(caught.exception.code, 2)
                self.assertIn("source sentinel", stderr.getvalue())
                opened.assert_called_once()


class SwapGateBeforeStaging(unittest.TestCase):
    def test_unknown_or_failed_swap_observation_never_stages(self):
        # Real source metadata; mocked swap/control flow, no RAM staging/scanner.
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        source = Path(temporary.name) / "source.bin"
        source.write_bytes(b"A" * 4097)
        argv = ["runner", "--source", str(source), "--ram-dir", "/synthetic/ram",
                "--temp-dir", "/synthetic/tmp", "--evidence", "/synthetic/evidence",
                "--bytes", "4097", "--sha256", "a" * 64,
                "/unused-scanner", "--report-json=/synthetic/report.json"]
        for error in (RuntimeError("unknown header"), OSError("swap read failed"),
                      OSError("swap close failed")):
            with self.subTest(error=str(error)), ExitStack() as stack:
                stack.enter_context(mock.patch.object(sys, "argv", argv))
                stack.enter_context(mock.patch.object(sys, "platform", "linux"))
                stack.enter_context(mock.patch.object(Path, "exists", return_value=False))
                stack.enter_context(mock.patch.object(runner, "tmpfs", return_value=True))
                guard = stack.enter_context(mock.patch.object(runner, "require_no_swap", side_effect=error))
                calls = [stack.enter_context(mock.patch.object(runner, name))
                         for name in ("stage", "meminfo", "ProducerBudget", "NativeManifest")]
                mkdir = stack.enter_context(mock.patch.object(Path, "mkdir"))
                spawn = stack.enter_context(mock.patch.object(runner.subprocess, "Popen"))
                with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as caught:
                    runner.main()
                self.assertEqual(caught.exception.code, 2)
                guard.assert_called_once_with()
                for call in [*calls, mkdir, spawn]:
                    call.assert_not_called()



class NativeTerminalReceiptTests(unittest.TestCase):
    """Synthetic report-binding failures; not native observer qualification."""
    def fixture(self):
        admitted = {'passed': True, 'device': 69, 'inode': 5, 'bytes': 8192,
                    'allocated_bytes': 8192, 'page_size': 4096,
                    'residency_observation': {'expected_namespace_dev': 4,
                                              'expected_namespace_ino': 4026531837}}
        scanner = {'pid': 9, 'observed_monotonic_ns': 90}
        w = [0] * 128
        for i in (3,5,6,7,14,15,17,20,26,28,29,30,31,32,33,34,44,45,51,52,53,54,56):
            w[i] = 1
        for i,v in {0:1,1:128,2:1,21:8192,22:4,24:4,35:4,23:4026531837,
                    25:4026531837,36:4026531837,37:69,38:5,39:8192,40:8192,
                    41:4096,42:2,58:8192,59:2,60:2,75:9,76:9}.items(): w[i] = v
        phase = {'attempted':1,'successful':1,'status':0,'observer_status':1,
                 'device':69,'inode':5,'bytes':8192,'allocated_bytes':8192,'epoch':0,
                 'page_size':4096,'expected_pages':2,'resident_pages':2,'cleanup_complete':1,
                 'started_ns':100,'finished_ns':110,'native_words':[str(v) for v in w]}
        after = json.loads(json.dumps(phase));after.update(started_ns=120,finished_ns=130)
        pair = {'version':1,'required':1,'scan_started':1,'scan_returned':1,
                'observations_started':1,'verification_attempted':1,'verification_status':0,
                'continuous_residency_proven':0,'before_teardown_verification':phase,
                'after_teardown_verification':after}
        return {'ram_terminal_residency':pair}, admitted, scanner

    def test_valid_endpoints_remain_distinct_from_continuity(self):
        report, admitted, scanner = self.fixture()
        pair = runner.validate_terminal_residency(report,admitted,scanner)
        self.assertEqual(pair['continuous_residency_proven'],0)
        self.assertNotIn('qualification',report)

    def test_missing_phase_lifecycle_and_false_continuity_refuse(self):
        for key,value in [('before_teardown_verification',None),('after_teardown_verification',None),
                          ('scan_returned',0),('verification_attempted',0),('verification_status',5),
                          ('continuous_residency_proven',1),('required',True)]:
            with self.subTest(key=key):
                report,admitted,scanner = self.fixture();report['ram_terminal_residency'][key]=value
                with self.assertRaises(RuntimeError):runner.validate_terminal_residency(report,admitted,scanner)

    def test_identity_residency_cleanup_and_order_mismatch_refuse(self):
        for key,value in [('device',70),('inode',6),('bytes',8191),('allocated_bytes',4096),
                          ('epoch',1),('resident_pages',1),('cleanup_complete',0),('started_ns',105),
                          ('finished_ns',119),('successful',False),('status',6)]:
            with self.subTest(key=key):
                report,admitted,scanner=self.fixture()
                report['ram_terminal_residency']['after_teardown_verification'][key]=value
                with self.assertRaises(RuntimeError):runner.validate_terminal_residency(report,admitted,scanner)

    def test_bridge_custody_and_scanner_generation_mismatch_refuse(self):
        for index,value in [(4,'1'),(19,'1'),(20,'0'),(37,'70'),(38,'6'),(60,'1'),
                            (69,'8192'),(75,'10'),(118,'1'),(3,'01'),(3,True)]:
            with self.subTest(index=index,value=value):
                report,admitted,scanner=self.fixture()
                report['ram_terminal_residency']['after_teardown_verification']['native_words'][index]=value
                with self.assertRaises(RuntimeError):runner.validate_terminal_residency(report,admitted,scanner)


if __name__ == "__main__":
    unittest.main()
