#!/usr/bin/env python3
"""Small native engine-gate refusal controls with persistent diagnostics.

Run against the pinned Sonic1 build under the approved small-test policy.
Every case must refuse before engine readiness. These controls do not qualify
the full protocol or prove machine-wide lease coverage.
"""
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

from largefile_ram_scan_lease import LeasePins, ScanLease


def persist(path: Path, data: bytes) -> None:
    with path.open('xb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def main():
    if (len(sys.argv) != 3 or not os.path.isabs(sys.argv[1]) or
            not os.path.isabs(sys.argv[2])):
        raise SystemExit('usage: largefile_ram_engine_gate_control.py /absolute/path/to/clamscan /absolute/evidence-dir')
    scanner = sys.argv[1]
    evidence = Path(sys.argv[2])
    if os.geteuid() == 0 or os.getuid() != os.geteuid():
        raise SystemExit('engine-gate lease controls require a nonroot test supervisor')
    if evidence.is_symlink():
        raise SystemExit('evidence directory must not be a symlink')
    if not evidence.exists():
        evidence.mkdir(mode=0o700)
    evidence_stat = evidence.stat()
    if (not evidence.is_dir() or evidence_stat.st_uid != os.geteuid() or evidence_stat.st_mode & 0o077 or
            any(evidence.iterdir())):
        raise SystemExit('fresh private caller-owned evidence directory required')

    namespace = os.open('/proc/self/ns/user', os.O_RDONLY | os.O_CLOEXEC)
    ns = os.fstat(namespace)
    outcomes = []
    failures = []
    try:
        with tempfile.TemporaryDirectory(prefix='clamav-engine-gate-control-') as tmp:
            lease_directory = Path(tmp) / 'lease'
            lease_directory.mkdir(mode=0o700)
            lock_path = lease_directory / 'scan.lock'
            lock_path.write_bytes(b'')
            lock_path.chmod(0o600)
            lease_directory_fd = os.open(lease_directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            directory_stat = os.fstat(lease_directory_fd)
            lock_stat = lock_path.stat()
            mount_namespace = os.stat('/proc/self/ns/mnt')
            held = ScanLease.acquire(lease_directory_fd, 'scan.lock', LeasePins(
                directory_stat.st_dev, directory_stat.st_ino, lock_stat.st_dev, lock_stat.st_ino,
                mount_namespace.st_dev, mount_namespace.st_ino, os.geteuid()))
            busy_lease_fd = os.open(lock_path, os.O_RDONLY | os.O_CLOEXEC)
            cases = ('missing-lease', 'missing-nonce', 'bad-nonce', 'bad-lease-pin', 'busy-lease',
                     'nonempty-input', 'wrong-socket', 'closed-peer')
            try:
                for case in cases:
                    data = os.memfd_create('engine-gate-control', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
                    domain = os.memfd_create('engine-gate-domain', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
                    ack_read, ack_write = os.pipe2(os.O_CLOEXEC)
                    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                    worker_lease_fd = None
                    report = evidence / (case + '.scan.json')
                    try:
                        if case == 'nonempty-input':
                            os.write(data, b'x')
                        if case == 'closed-peer':
                            parent.close()
                        gate_fd = ack_write if case == 'wrong-socket' else child.fileno()
                        nonce = 'g' * 64 if case == 'bad-nonce' else 'a' * 64
                        command = [scanner, f'--ram-consumed-fd={data}',
                                   f'--ram-consumed-ack-fd={ack_read}',
                                   '--ram-consumed-bytes=1', '--ram-consumed-sha256=' + 'b' * 64,
                                   '--ram-residency=owned-mincore-v1',
                                   f'--ram-initial-userns-fd={namespace}',
                                   f'--ram-initial-userns-dev={ns.st_dev}',
                                   f'--ram-initial-userns-ino={ns.st_ino}',
                                   '--ram-terminal-residency=required', '--ram-sealed-input=required',
                                   f'--ram-allocation-domain-fd={domain}',
                                   '--ram-allocation-domain-sha256=' + 'c' * 64,
                                   '--ram-allocation-domain-nonce=' + 'd' * 64,
                                   f'--ram-engine-gate-fd={gate_fd}']
                        pass_fds = {data, domain, ack_read, gate_fd, namespace}
                        if case != 'missing-lease':
                            worker_lease_fd = (busy_lease_fd if case == 'busy-lease'
                                               else held.duplicate_for_worker())
                            pass_fds.add(worker_lease_fd)
                            lock_inode = lock_stat.st_ino + (1 if case == 'bad-lease-pin' else 0)
                            command.extend((f'--ram-scan-lease-fd={worker_lease_fd}',
                                            f'--ram-scan-lease-dev={lock_stat.st_dev}',
                                            f'--ram-scan-lease-ino={lock_inode}'))
                        if case != 'missing-nonce':
                            command.append('--ram-engine-gate-nonce=' + nonce)
                        command.extend((f'--report-json={report}', 'gate-control'))
                        result = subprocess.run(command, pass_fds=tuple(pass_fds),
                                                capture_output=True, timeout=15, check=False)
                        persist(evidence / (case + '.stdout.bin'), result.stdout)
                        persist(evidence / (case + '.stderr.bin'), result.stderr)
                        output = result.stdout + result.stderr
                        expected = ('engine gate requires the trusted coordinator\'s scan lease' if case == 'missing-lease'
                                    else 'engine gate could not acquire or retain the exclusive scan lease' if case == 'busy-lease'
                                    else 'engine gate scan lease is not the pinned protected coordinator-owned lock inode' if case == 'bad-lease-pin'
                                    else 'engine gate requires unique socket and nonce' if case in ('missing-nonce', 'bad-nonce')
                                    else 'engine gate requires an empty unlinked sealable tmpfs input' if case == 'nonempty-input'
                                    else 'engine gate requires a connected Unix sequenced-packet socket' if case == 'wrong-socket'
                                    else 'engine gate must be live and empty before engine load')
                        passed = result.returncode == 2 and expected.encode() in output
                        if not report.is_file():
                            passed = False
                            report_state = 'missing'
                        else:
                            report_state = json.loads(report.read_text(encoding='utf-8')).get('completion')
                            passed = passed and report_state not in (None, 'COMPLETE')
                        if case != 'closed-peer':
                            parent.setblocking(False)
                            try:
                                packet = parent.recv(128)
                            except BlockingIOError:
                                packet = b''
                            passed = passed and not packet
                        outcome = {
                            'case': case,
                            'passed': passed,
                            'returncode': result.returncode,
                            'expected_diagnostic': expected,
                            'report_completion': report_state,
                            'stdout_sha256': hashlib.sha256(result.stdout).hexdigest(),
                            'stderr_sha256': hashlib.sha256(result.stderr).hexdigest(),
                            'scanner_report_sha256': hashlib.sha256(report.read_bytes()).hexdigest()
                                if report.is_file() else None,
                            'ready_packet_observed': False,
                        }
                        persist(evidence / (case + '.control.json'),
                                (json.dumps(outcome, sort_keys=True) + '\n').encode('utf-8'))
                        outcomes.append(outcome)
                        print(json.dumps(outcome, sort_keys=True), flush=True)
                        if not passed:
                            failures.append(case)
                    except BaseException as error:
                        failure = {'case': case, 'passed': False, 'error': repr(error)}
                        outcomes.append(failure)
                        failures.append(case)
                        print(json.dumps(failure, sort_keys=True), flush=True)
                    finally:
                        if worker_lease_fd is not None and worker_lease_fd != busy_lease_fd:
                            os.close(worker_lease_fd)
                        parent.close()
                        child.close()
                        os.close(ack_write)
                        os.close(ack_read)
                        os.close(domain)
                        os.close(data)
            finally:
                os.close(busy_lease_fd)
                held.close()
                os.close(lease_directory_fd)
    finally:
        os.close(namespace)

    summary = {
        'schema': 'clamav-engine-gate-negative-controls-v1',
        'status': 'passed' if not failures else 'failed',
        'scope': 'small native refusal controls only; no full protocol or machine-wide qualification',
        'cases': outcomes,
        'failures': failures,
    }
    persist(evidence / 'summary.json', (json.dumps(summary, sort_keys=True) + '\n').encode('utf-8'))
    print(json.dumps(summary, sort_keys=True), flush=True)
    if failures:
        raise RuntimeError('one or more engine-gate controls failed: ' + ', '.join(failures))


if __name__ == '__main__':
    main()
