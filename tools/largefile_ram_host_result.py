"""Experimental host-side result binding for the RAM scanner diagnostic.

The caller supplies the trusted host control directory, the exact container
identity and the producer evidence directory. The host broker and its
confinement remain trusted prerequisites. This module does not establish a
machine-wide lease, loaded-database identity, durability across reboot or
qualification; a finding in an unfinalized result is explicitly provisional.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat

_HEX = re.compile(r'[0-9a-f]{64}\Z')
_FINAL_SCOPE = 'experimental host observation after worker exit; not production qualification'


def _unique(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError('duplicate JSON field')
        value[key] = item
    return value


def _read(path: Path, limit: int, *, root_owned: bool = False) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > limit or
                (root_owned and (before.st_uid != 0 or stat.S_IMODE(before.st_mode) != 0o444))):
            raise ValueError('evidence file type, ownership, mode or size invalid')
        out = bytearray()
        while len(out) <= limit:
            part = os.read(fd, min(65536, limit + 1 - len(out)))
            if not part:
                break
            out.extend(part)
        after = os.fstat(fd)
        named = os.stat(path, follow_symlinks=False)
        def stamp(st):
            return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns
        if len(out) > limit or len(out) != before.st_size or stamp(before) != stamp(after) or stamp(before) != stamp(named):
            raise ValueError('evidence changed while reading')
        return bytes(out)
    finally:
        os.close(fd)


def _object(raw: bytes):
    result = json.loads(raw, object_pairs_hook=_unique)
    if not isinstance(result, dict):
        raise ValueError('evidence is not a JSON object')
    return result


def assess(control: Path, evidence: Path, expected_container: str) -> dict:
    """Return an experimental finalized result or an unfinalized finding.

    Never turn an absent/invalid host observation into a clean result. A
    scanner finding may be retained provisionally even when finalization
    fails; it is not independently authenticated until all bindings pass.
    """
    outcome = {'status': 'unfinalized', 'finding': None, 'finding_provisional': True,
               'qualification': False, 'scope': 'experimental host result; not product qualification'}
    try:
        if not isinstance(expected_container, str) or _HEX.fullmatch(expected_container) is None:
            raise ValueError('invalid expected container')
        control = Path(control); evidence = Path(evidence)
        directory = os.lstat(control)
        if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != 0 or directory.st_mode & 0o022):
            raise ValueError('host control directory is not protected')
        report_raw = _read(evidence / 'runner/ram-raw-scan.json', 32 << 20)
        report = _object(report_raw)
        scanner_raw = _read(evidence / 'scanner-report.json', 1 << 20)
        scanner = _object(scanner_raw)
        artifact = report.get('scanner_report_artifact')
        embedded = report.get('scan_report')
        if (not isinstance(artifact, dict) or artifact.get('validated') is not True or
                artifact.get('sha256') != hashlib.sha256(scanner_raw).hexdigest() or
                not isinstance(embedded, dict) or
                any(embedded.get(k) != scanner.get(k) for k in (
                    'status', 'verdict', 'completion', 'last_alert', 'skipped_operations',
                    'native_residency_backend', 'native_residency_terminal',
                    'native_residency_observations_total', 'native_residency_observations_complete',
                    'native_residency_observations_empty', 'native_residency_observations_refused',
                    'native_residency_observations_terminal'))):
            raise ValueError('producer and scanner report binding invalid')
        verdict = scanner.get('verdict'); alert = scanner.get('last_alert')
        if type(verdict) is not int or verdict not in (0, 2) or (verdict == 2 and (not isinstance(alert, str) or not alert)):
            raise ValueError('scanner verdict invalid')
        if verdict == 2:
            outcome['finding'] = alert
        final_raw = _read(control / 'broker-final-observation.json', 4096, root_owned=True)
        response_raw = _read(control / 'broker-terminal-response.json', 1024, root_owned=True)
        final = _object(final_raw); response = _object(response_raw)
        request = _object(_read(evidence / 'runner/broker-terminal-challenge.json', 1024))
        receipt = report.get('engine_first', {}).get('terminal_challenge', {})
        if (set(final) != {'container','producer_report_sha256','terminal_response_sha256','marker_removed','observed_time_ns','scope'} or
                final.get('scope') != _FINAL_SCOPE or final.get('container') != expected_container or
                final.get('marker_removed') is not True or type(final.get('observed_time_ns')) is not int or
                final['observed_time_ns'] <= 0 or final.get('producer_report_sha256') != hashlib.sha256(report_raw).hexdigest() or
                final.get('terminal_response_sha256') != hashlib.sha256(response_raw).hexdigest() or
                response != {**request, 'response':'broker-observed'} or
                set(request) != {'schema','nonce','challenge','broker_pid','broker_start_ticks'} or
                request.get('schema') != 'clamav-ram-terminal-challenge-v1' or
                not isinstance(request.get('nonce'),str) or _HEX.fullmatch(request['nonce']) is None or
                report.get('allocation_domain', {}).get('request', {}).get('nonce') != request['nonce'] or
                report.get('allocation_domain', {}).get('host', {}).get('container_id') != expected_container or
                not isinstance(request.get('challenge'),str) or _HEX.fullmatch(request['challenge']) is None or
                type(request.get('broker_pid')) is not int or request['broker_pid'] <= 1 or
                type(request.get('broker_start_ticks')) is not int or request['broker_start_ticks'] <= 0 or
                receipt.get('challenge') != request['challenge'] or receipt.get('broker_pid') != request['broker_pid'] or
                receipt.get('broker_start_ticks') != request['broker_start_ticks'] or
                receipt.get('response_sha256') != final['terminal_response_sha256']):
            raise ValueError('host final observation or terminal challenge binding invalid')
        code = report.get('frontend_returncode')
        residency_counts = [scanner.get('native_residency_observations_' + name)
                            for name in ('total', 'complete', 'empty', 'refused', 'terminal')]
        engine_first = report.get('engine_first', {})
        scan_lease = report.get('scan_update_lease', {})
        if (type(code) is not int or code not in (0, 1) or report.get('scanner_exit_code') != code or
                report.get('status') != 'scanner_exited' or report.get('terminal_status') != 'exited' or
                report.get('errors') != [] or report.get('staged_cleaned') is not True or
                report.get('terminal_residency_required') is not True or
                not isinstance(engine_first, dict) or
                any(engine_first.get(k) is not True for k in ('engine_ready', 'budget_admitted', 'commit_sent')) or
                not isinstance(scan_lease, dict) or
                any(scan_lease.get(k) is not True for k in (
                    'acquired', 'worker_verified_before_engine_ready', 'active_marker_removed',
                    'coordinator_descriptors_closed', 'released_after_cleanup')) or
                report.get('consumed_cleanup_verified_by_scanner_report') is not True or
                report.get('owned_process_cleanup', {}).get('ECHILD') is not True or
                report.get('scanner_capture', {}).get('complete') is not True or
                report.get('qualification') is not False or
                type(report.get('expected_bytes')) is not int or report['expected_bytes'] <= 0 or
                type(scanner.get('root_size')) is not int or scanner['root_size'] != report['expected_bytes'] or
                type(scanner.get('files_scanned')) is not int or scanner['files_scanned'] < 1 or
                type(scanner.get('skipped_operations')) is not int or scanner['skipped_operations'] != 0 or
                type(scanner.get('required_cleanup_failures')) is not int or scanner['required_cleanup_failures'] != 0 or
                scanner.get('native_residency_backend') != 'owned-mincore-v1' or
                scanner.get('native_residency_terminal') is not False or
                any(type(value) is not int or value < 0 for value in residency_counts) or
                residency_counts[1] < 1 or residency_counts[3:] != [0, 0] or
                residency_counts[0] != sum(residency_counts[1:]) or
                type(scanner.get('status')) is not int or
                (code == 0 and (scanner['status'] != 0 or verdict != 0 or scanner.get('completion') != 'COMPLETE')) or
                (code == 1 and (scanner['status'] not in (0, 1) or verdict != 2 or
                                scanner.get('completion') != 'DETECTION_TERMINATED'))):
            raise ValueError('producer or scanner completion is incomplete')
        outcome.update(status='finalized', finding_provisional=False, scanner_exit_code=code,
                       report_sha256=hashlib.sha256(report_raw).hexdigest())
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError) as error:
        outcome['reason'] = str(error)
    return outcome
