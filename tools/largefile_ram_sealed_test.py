"""Sonic1-only producer/seal/accounting regression controls."""
import fcntl
import hashlib
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest import mock

import largefile_ram_raw_scan as runner
import largefile_ram_sealed as sealed
from largefile_ram_residency import inspect_fd
import largefile_ram_raw_scan_test as baseline_tests

class SealedProducerTests(unittest.TestCase):
    def fixture(self):
        temp=TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root=Path(temp.name)
        payload=b'bounded-sealed-producer\x00'*2048
        source=root/'source';source.write_bytes(payload)
        fd=os.memfd_create('sealed-producer-control',os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
        os.fchmod(fd,0o600)
        self.addCleanup(os.close,fd)
        return source,fd,payload

    def fill(self,source,fd,payload,check=None,expected_hash=None):
        with mock.patch.object(runner,'meminfo',return_value={'MemAvailable':8<<30}):
            with runner.open_admitted_source(source,len(payload)) as reader:
                runner.stage(source,source.parent/'unused-output',len(payload),
                    expected_hash or hashlib.sha256(payload).hexdigest(),1<<30,check,
                    source_reader=reader,destination_fd=fd)

    def test_cache_advice_tracks_committed_source_pages_and_preserves_seal(self):
        source,fd,payload=self.fixture()
        with runner.open_admitted_source(source,len(payload)) as reader, \
                mock.patch.object(runner,'meminfo',return_value={'MemAvailable':8<<30}), \
                mock.patch.object(sealed.os,'posix_fadvise') as advise:
            policy=sealed.ExperimentalSourceCacheAdvice(reader.fileno(),fd,len(payload))
            runner.stage(source,source.parent/'unused-output',len(payload),hashlib.sha256(payload).hexdigest(),
                         1<<30,source_reader=reader,destination_fd=fd,source_cache_advice=policy)
            observed=policy.observation();page=os.sysconf('SC_PAGESIZE');aligned=len(payload)-len(payload)%page
            advise.assert_called_once_with(reader.fileno(),0,aligned,os.POSIX_FADV_DONTNEED)
        self.assertEqual(observed['advised_bytes'],aligned)
        self.assertEqual(observed['source_bytes_consumed'],len(payload))
        self.assertIn('eviction and page attribution unverified',observed['scope'])
        self.assertEqual(os.pread(fd,len(payload),0),payload)
        self.assertEqual(sealed.require_seals(fd),15)

    def test_cache_advice_coalesces_partial_page_progress(self):
        source,fd,payload=self.fixture()
        with runner.open_admitted_source(source,len(payload)) as reader, mock.patch.object(sealed.os,'posix_fadvise') as advise:
            policy=sealed.ExperimentalSourceCacheAdvice(reader.fileno(),fd,len(payload));page=policy.page
            policy.advance(page//2);policy.advance(page+1);policy.advance(2*page+2)
            self.assertEqual(advise.call_args_list,[mock.call(reader.fileno(),0,page,os.POSIX_FADV_DONTNEED),
                                                    mock.call(reader.fileno(),page,page,os.POSIX_FADV_DONTNEED)])
            with self.assertRaises(RuntimeError):policy.advance(2*page+2)

    def test_cache_advice_runs_after_partial_writes_complete(self):
        source,fd,payload=self.fixture();real=os.pwrite
        with runner.open_admitted_source(source,len(payload)) as reader, \
                mock.patch.object(runner,'meminfo',return_value={'MemAvailable':8<<30}), \
                mock.patch.object(sealed.os,'pwrite',side_effect=lambda f,b,at:real(f,b[:31],at)), \
                mock.patch.object(sealed.os,'posix_fadvise') as advise:
            policy=sealed.ExperimentalSourceCacheAdvice(reader.fileno(),fd,len(payload))
            advise.side_effect=lambda *args:self.assertEqual(os.fstat(fd).st_size,len(payload))
            runner.stage(source,source.parent/'unused-output',len(payload),hashlib.sha256(payload).hexdigest(),
                         1<<30,source_reader=reader,destination_fd=fd,source_cache_advice=policy)
            advise.assert_called_once()
        self.assertEqual(os.pread(fd,len(payload),0),payload)
        self.assertEqual(sealed.require_seals(fd),15)

    def test_cache_advice_rejects_different_source_descriptor(self):
        source,fd,payload=self.fixture()
        with runner.open_admitted_source(source,len(payload)) as first, runner.open_admitted_source(source,len(payload)) as second:
            policy=sealed.ExperimentalSourceCacheAdvice(first.fileno(),fd,len(payload))
            with self.assertRaisesRegex(RuntimeError,'descriptor binding differs'):
                runner.stage(source,source.parent/'unused-output',len(payload),hashlib.sha256(payload).hexdigest(),
                             1<<30,source_reader=second,destination_fd=fd,source_cache_advice=policy)
        self.assertEqual(fcntl.fcntl(fd,fcntl.F_GET_SEALS),0)

    def test_cache_advice_rejects_source_as_backing(self):
        source,fd,payload=self.fixture()
        with runner.open_admitted_source(source,len(payload)) as reader:
            with self.assertRaisesRegex(RuntimeError,'distinct admitted source'):
                sealed.ExperimentalSourceCacheAdvice(reader.fileno(),reader.fileno(),len(payload))

    def test_cache_advice_failure_does_not_seal_partial_input(self):
        source,fd,payload=self.fixture()
        with runner.open_admitted_source(source,len(payload)) as reader, \
                mock.patch.object(runner,'meminfo',return_value={'MemAvailable':8<<30}), \
                mock.patch.object(sealed.os,'posix_fadvise',side_effect=OSError('advice failed')):
            policy=sealed.ExperimentalSourceCacheAdvice(reader.fileno(),fd,len(payload))
            with self.assertRaisesRegex(OSError,'advice failed'):
                runner.stage(source,source.parent/'unused-output',len(payload),hashlib.sha256(payload).hexdigest(),
                             1<<30,source_reader=reader,destination_fd=fd,source_cache_advice=policy)
        self.assertEqual(fcntl.fcntl(fd,fcntl.F_GET_SEALS),0)
        self.assertEqual(policy.observation()['source_bytes_consumed'],len(payload))
        self.assertEqual(policy.observation()['advised_bytes'],0)

    def test_direct_stage_one_backing_and_all_kernel_mutations_refused(self):
        source,fd,payload=self.fixture()
        self.fill(source,fd,payload)
        self.assertFalse((source.parent/'unused-output').exists())
        self.assertEqual(sealed.require_seals(fd),15)
        self.assertEqual(os.pread(fd,len(payload),0),payload)
        for operation in [lambda:os.pwrite(fd,b'X',0),lambda:os.ftruncate(fd,0),
                          lambda:os.ftruncate(fd,len(payload)+1)]:
            with self.assertRaises(PermissionError):operation()

    def test_partial_writes_are_completed_without_skipped_source_bytes(self):
        source,fd,payload=self.fixture();real=os.pwrite
        with mock.patch.object(sealed.os,'pwrite',side_effect=lambda f,b,at:real(f,b[:31],at)):
            self.fill(source,fd,payload)
        self.assertEqual(os.pread(fd,len(payload),0),payload)
        self.assertEqual(sealed.require_seals(fd),15)

    def test_wrong_source_digest_never_adds_seals(self):
        source,fd,payload=self.fixture()
        with self.assertRaisesRegex(RuntimeError,'SHA-256'):
            self.fill(source,fd,payload,expected_hash='0'*64)
        self.assertEqual(fcntl.fcntl(fd,fcntl.F_GET_SEALS),0)

    def test_cancellation_leaves_caller_custody_and_no_success_seal(self):
        source,fd,payload=self.fixture()
        with self.assertRaisesRegex(RuntimeError,'cancel'):
            self.fill(source,fd,payload,check=lambda:(_ for _ in ()).throw(RuntimeError('cancel')))
        self.assertEqual(os.fstat(fd).st_size,0)
        self.assertEqual(fcntl.fcntl(fd,fcntl.F_GET_SEALS),0)

    def test_misdeclared_source_refused_before_destination_write(self):
        source,fd,payload=self.fixture()
        with source.open('rb',buffering=0) as reader:
            with self.assertRaises(RuntimeError):
                runner.stage(source,source.parent/'unused-output',len(payload)-1,'0'*64,0,
                             source_reader=reader,destination_fd=fd)
        self.assertEqual(os.fstat(fd).st_size,0)

    def test_each_missing_seal_and_future_write_only_refused(self):
        for mask in [0,1,2,4,8,15^1,15^2,15^4,15^8,16]:
            with self.subTest(mask=mask):
                fd=os.memfd_create('missing-seal',os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
                try:
                    if mask:fcntl.fcntl(fd,fcntl.F_ADD_SEALS,mask)
                    with self.assertRaises(RuntimeError):sealed.require_seals(fd)
                finally:os.close(fd)

    def test_sealed_observation_requires_native_backend_before_payload_read(self):
        source,fd,payload=self.fixture();self.fill(source,fd,payload)
        with mock.patch('largefile_ram_residency._no_swap'), \
             mock.patch('largefile_ram_residency.os.pread',side_effect=AssertionError('payload read')):
            with self.assertRaisesRegex(RuntimeError,'owned-mincore'):
                inspect_fd(fd,len(payload),hashlib.sha256(payload).hexdigest(),kernel_seals_required=True)

    def test_memfd_temporary_allocation_is_never_discounted_by_input_size(self):
        n=32<<30
        self.assertEqual(sealed.temporary_bytes(8192,4096,n,False),4096)
        self.assertEqual(sealed.temporary_bytes(n+8192,4096,n,True),4096)
        self.assertEqual(sealed.temporary_bytes(n+8192,4096,n,False),n+4096)
        with self.assertRaises(RuntimeError):sealed.temporary_bytes(-1,0,n,False)

    def test_native_terminal_seals_are_required_at_both_boundaries(self):
        factory=baseline_tests.NativeTerminalReceiptTests()
        for phase in ['before_teardown_verification','after_teardown_verification']:
            for key in ['kernel_seals_required','kernel_seals']:
                report,admitted,scanner=factory.fixture()
                for p in ['before_teardown_verification','after_teardown_verification']:
                    report['ram_terminal_residency'][p].update(kernel_seals_required=15,kernel_seals=15)
                runner.validate_terminal_residency(report,admitted,scanner,kernel_seals_required=True)
                report['ram_terminal_residency'][phase][key]=7
                with self.assertRaisesRegex(RuntimeError,'seal policy'):
                    runner.validate_terminal_residency(report,admitted,scanner,kernel_seals_required=True)

if __name__=='__main__':
    unittest.main()
