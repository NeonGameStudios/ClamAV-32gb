"""Sonic1 controls for experimental host result binding."""
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest

from largefile_ram_host_result import assess


def encode(value):
    return (json.dumps(value, sort_keys=True) + '\n').encode()


class HostResultTest(unittest.TestCase):
    def setUp(self):
        if os.geteuid() != 0:
            self.skipTest('root is required for protected host records')
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name); self.control = self.base/'control'; self.evidence = self.base/'evidence'
        self.control.mkdir(); (self.evidence/'runner').mkdir(parents=True)
        self.container = 'a' * 64
        self.request = {'schema':'clamav-ram-terminal-challenge-v1','nonce':'b'*64,'challenge':'c'*64,
                        'broker_pid':123,'broker_start_ticks':456}
        self.response = encode(dict(self.request,response='broker-observed'))
        self.response_hash = hashlib.sha256(self.response).hexdigest()
        (self.evidence/'runner/broker-terminal-challenge.json').write_bytes(encode(self.request))

    def write_result(self, *, detected=True, final=True):
        scanner = {'status':1 if detected else 0, 'verdict':2 if detected else 0, 'completion':'DETECTION_TERMINATED' if detected else 'COMPLETE',
                   'last_alert':'Test.Synthetic.UNOFFICIAL' if detected else '', 'skipped_operations':0,
                   'required_cleanup_failures':0, 'root_size':251, 'files_scanned':3,
                   'native_residency_backend':'owned-mincore-v1', 'native_residency_terminal':False,
                   'native_residency_observations_total':3, 'native_residency_observations_complete':3,
                   'native_residency_observations_empty':0, 'native_residency_observations_refused':0,
                   'native_residency_observations_terminal':0}
        scanner_raw = encode(scanner); (self.evidence/'scanner-report.json').write_bytes(scanner_raw)
        code = 1 if detected else 0
        report = {'scanner_report_artifact':{'validated':True,'sha256':hashlib.sha256(scanner_raw).hexdigest()},
                  'scan_report':scanner,'frontend_returncode':code,'scanner_exit_code':code,
                  'status':'scanner_exited','terminal_status':'exited','errors':[], 'staged_cleaned':True,
                  'qualification':False, 'expected_bytes':251, 'terminal_residency_required':True,
                  'allocation_domain':{'request':{'nonce':self.request['nonce']},'host':{'container_id':self.container}},
                  'consumed_cleanup_verified_by_scanner_report':True,'owned_process_cleanup':{'ECHILD':True},
                  'scanner_capture':{'complete':True},'engine_first':{'engine_ready':True,
                      'budget_admitted':True, 'commit_sent':True, 'terminal_challenge':{
                      'challenge':self.request['challenge'],'broker_pid':123,'broker_start_ticks':456,
                      'response_sha256':self.response_hash}},
                  'scan_update_lease':{'acquired':True,'worker_verified_before_engine_ready':True,
                      'active_marker_removed':True,'coordinator_descriptors_closed':True,
                      'released_after_cleanup':True}}
        raw = encode(report); (self.evidence/'runner/ram-raw-scan.json').write_bytes(raw)
        response = self.control/'broker-terminal-response.json'; response.write_bytes(self.response); response.chmod(0o444)
        if final:
            value = {'container':self.container,'producer_report_sha256':hashlib.sha256(raw).hexdigest(),
                     'terminal_response_sha256':self.response_hash,'marker_removed':True,'observed_time_ns':123,
                     'scope':'experimental host observation after worker exit; not production qualification'}
            path = self.control/'broker-final-observation.json'; path.write_bytes(encode(value)); path.chmod(0o444)
        return report

    def rewrite_bound_scanner(self, changes):
        scanner_path = self.evidence/'scanner-report.json'
        scanner = json.loads(scanner_path.read_bytes()); scanner.update(changes)
        scanner_raw = encode(scanner); scanner_path.write_bytes(scanner_raw)
        report_path = self.evidence/'runner/ram-raw-scan.json'
        report = json.loads(report_path.read_bytes()); report['scan_report'] = scanner
        report['scanner_report_artifact']['sha256'] = hashlib.sha256(scanner_raw).hexdigest()
        raw = encode(report); report_path.write_bytes(raw)
        final_path = self.control/'broker-final-observation.json'
        final = json.loads(final_path.read_bytes()); final['producer_report_sha256'] = hashlib.sha256(raw).hexdigest()
        final_path.chmod(0o644); final_path.write_bytes(encode(final)); final_path.chmod(0o444)

    def test_hash_bound_invalid_scanner_evidence_is_not_finalized(self):
        for changes in ({'status':2}, {'native_residency_observations_refused':1},
                        {'native_residency_observations_complete':0},
                        {'native_residency_backend':'unknown'}):
            with self.subTest(changes=changes):
                for path in self.control.iterdir(): path.unlink()
                self.write_result(); self.rewrite_bound_scanner(changes)
                result = assess(self.control, self.evidence, self.container)
                self.assertEqual(result['status'], 'unfinalized')
                self.assertEqual(result['finding'], 'Test.Synthetic.UNOFFICIAL')
                self.assertTrue(result['finding_provisional'])

    def test_missing_final_keeps_finding_provisional(self):
        self.write_result(final=False)
        out = assess(self.control,self.evidence,self.container)
        self.assertEqual((out['status'],out['finding'],out['finding_provisional']),
                         ('unfinalized','Test.Synthetic.UNOFFICIAL',True))

    def test_bound_detection_and_clean_results(self):
        self.write_result()
        out = assess(self.control,self.evidence,self.container)
        self.assertEqual((out['status'],out['scanner_exit_code'],out['finding_provisional']),('finalized',1,False))
        (self.control/'broker-final-observation.json').unlink()
        (self.control/'broker-terminal-response.json').unlink()
        self.write_result(detected=False)
        out = assess(self.control,self.evidence,self.container)
        self.assertEqual((out['status'],out['scanner_exit_code'],out['finding']),('finalized',0,None))

    def test_changed_report_keeps_finding_but_refuses_finalization(self):
        report = self.write_result(); report['status'] = 'changed'
        (self.evidence/'runner/ram-raw-scan.json').write_bytes(encode(report))
        out = assess(self.control,self.evidence,self.container)
        self.assertEqual((out['status'],out['finding']),('unfinalized','Test.Synthetic.UNOFFICIAL'))

    def test_missing_completed_scan_lease_keeps_finding_provisional(self):
        report = self.write_result()
        report.pop('scan_update_lease')
        raw = encode(report)
        (self.evidence/'runner/ram-raw-scan.json').write_bytes(raw)
        final_path = self.control/'broker-final-observation.json'
        final = json.loads(final_path.read_bytes())
        final['producer_report_sha256'] = hashlib.sha256(raw).hexdigest()
        final_path.chmod(0o644); final_path.write_bytes(encode(final)); final_path.chmod(0o444)
        out = assess(self.control, self.evidence, self.container)
        self.assertEqual((out['status'], out['finding'], out['finding_provisional']),
                         ('unfinalized', 'Test.Synthetic.UNOFFICIAL', True))

    def test_unprotected_or_symlinked_final_is_refused(self):
        self.write_result(); path = self.control/'broker-final-observation.json'; path.chmod(0o644)
        self.assertEqual(assess(self.control,self.evidence,self.container)['status'],'unfinalized')
        path.unlink(); path.symlink_to(self.control/'broker-terminal-response.json')
        self.assertEqual(assess(self.control,self.evidence,self.container)['status'],'unfinalized')

    def test_wrong_container_refuses_finalization(self):
        self.write_result()
        out = assess(self.control,self.evidence,'d'*64)
        self.assertEqual((out['status'],out['finding']),('unfinalized','Test.Synthetic.UNOFFICIAL'))


if __name__ == '__main__':
    unittest.main()
