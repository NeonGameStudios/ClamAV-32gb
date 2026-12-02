#!/usr/bin/env python3
"""Unqualified RAM-input coordinator with a shared scan/update lease.

Opt-in no-swap tmpfs raw-input handoff, optionally guarding ZIP members.

Run inside an isolated, memory-capped Linux container. The source is read-only
and the destination is a dedicated tmpfs directory. This program owns and
removes only its newly created staging file; evidence is written elsewhere.
The ZIP option requires the scanner's separate extracted-member guard and
does not by itself establish complete ZIP qualification.

The experimental engine-first path requires a trusted nonroot coordinator
directory and lock identity, holds the shared lease before engine startup, and leaves a crash
marker unless worker, input, and descriptor cleanup are established.
"""

import argparse
import ctypes
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import resource
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import sys
import time
import uuid

from largefile_ram_residency import inspect, inspect_fd, meminfo, _no_swap as require_no_swap
from largefile_ram_sealed import require_seals, fill_and_seal, temporary_bytes, ExperimentalSourceCacheAdvice
from largefile_ram_frontend_capture import (NativeManifest, BoundedCapture, append_jsonl,
    persist_report, bounded_bytes, NATIVE_READY_NS, ACK_NS)
from largefile_ram_scan_lease import LeasePins, ScanLease


def private_fd_alias(path: Path, expected_bytes: int) -> int:
    """Retain only this run's new private copy, preserving its display name.

    The data inode becomes unlinked; the private filename is replaced by a
    locator for the inherited descriptor. Caller must close the returned fd.
    This grants no permission to reclaim or mutate any input pages.
    """
    directory = path.parent.stat()
    if directory.st_uid != os.getuid() or stat.S_IMODE(directory.st_mode) != 0o700:
        raise RuntimeError("anonymous input requires this run's private directory")
    fd = os.open(path, os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        owned = os.fstat(fd)
        named = path.lstat()
        if (not stat.S_ISREG(owned.st_mode) or owned.st_uid != os.getuid() or
                owned.st_nlink != 1 or owned.st_size != expected_bytes or
                (owned.st_dev, owned.st_ino) != (named.st_dev, named.st_ino)):
            raise RuntimeError("private staging identity or exclusive-link check failed")
        path.unlink()
        path.symlink_to(f"/proc/self/fd/{fd}")
        alias = path.stat()
        if (alias.st_dev, alias.st_ino, alias.st_nlink) != (owned.st_dev, owned.st_ino, 0):
            raise RuntimeError("private descriptor alias does not name the owned inode")
        return fd
    except BaseException:
        os.close(fd)
        raise


CONSUMED_ACK = b"CLAMAV_ROI_TAKE_V1\n"


def validate_input_mode(anonymous: bool, consume: bool, scanner_args: list[str]) -> None:
    if consume and not anonymous:
        raise ValueError("--consume-input-fd requires --anonymous-input-fd")
    # This launcher owns exactly one target in EVERY mode. A file-list or
    # additional positional target can redirect clamscan to original files;
    # --remove/--move would act before postscan report validation could refuse.
    # ClamAV also accepts unique long-option abbreviations, so reject prefixes
    # of these names, including ambiguous ones, rather than guessing resolution.
    forbidden = ("file-list", "remove", "move", "copy")
    reserved = ("ram-consumed-fd", "ram-consumed-bytes",
                "ram-consumed-sha256", "ram-consumed-ack-fd", "ram-residency", "ram-stored-view", "ram-terminal-residency", "ram-sealed-input",
                "ram-initial-userns-fd", "ram-initial-userns-dev", "ram-initial-userns-ino",
                "ram-allocation-domain-fd", "ram-allocation-domain-sha256", "ram-allocation-domain-nonce",
                "ram-engine-gate-fd", "ram-engine-gate-nonce", "ram-scan-lease-fd",
                "ram-scan-lease-dev", "ram-scan-lease-ino")
    bare_flags = {"debug", "verbose", "quiet", "infected", "suppress-ok-results",
                  "allmatch", "stdout", "no-summary", "bell", "recursive"}
    for arg in scanner_args:
        if arg in ("", "-", "--") or not arg.startswith("-"):
            raise ValueError("RAM launcher accepts scanner options only; use --option=value, "
                             "with no positional inputs or -- terminator")
        if not arg.startswith("--"):
            # Only these known argument-free flags can be clustered. In
            # particular -f, -fLIST and -vfLIST must never select other inputs.
            if any(flag not in "viorz" for flag in arg[1:]):
                raise ValueError("RAM launcher accepts only -v/-i/-o/-r/-z short flags; "
                                 "use full --option=value for other scanner options")
            continue
        name, separator, value = arg[2:].partition("=")
        if not name:
            raise ValueError("scanner long option needs a name")
        if name.startswith("ram-consumed") or any(option.startswith(name) for option in reserved):
            raise ValueError("RAM ownership, residency, engine-gate, and lease options are reserved for the coordinator")
        if any(option.startswith(name) for option in forbidden):
            raise ValueError("RAM launcher forbids alternate inputs and file actions: " + arg)
        if name != "report-json" and "report-json".startswith(name):
            raise ValueError("use full --report-json spelling so report destination is explicit")
        if name != "allmatch" and "allmatch".startswith(name):
            raise ValueError("use full --allmatch spelling so report mode is explicit")
        # A required option with no value could consume our appended staged
        # target, making clamscan fall back to its default input. Explicit
        # values also avoid confusing split option values with extra targets.
        if not separator and name not in bare_flags:
            raise ValueError("use full --option=value; only known flags may omit a value")
        if separator and not value:
            raise ValueError("scanner option value must be nonempty")
    explicit_allmatch(scanner_args)  # Reject conflicting mode selectors before staging.


def _process_start_ticks() -> int:
    fields = Path('/proc/self/stat').read_text().rsplit(')', 1)[1].split()
    if len(fields) <= 19 or not fields[19].isdecimal():
        raise RuntimeError('could not pin the coordinator process generation')
    return int(fields[19])


def acquire_scan_lease(args):
    """Acquire the pinned shared scan/update lock and leave a crash latch."""
    if os.geteuid() == 0 or os.getuid() != os.geteuid():
        raise RuntimeError('engine-first scan lease requires a trusted nonroot coordinator')
    directory = args.scan_lease_directory
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        directory_fd = os.open(directory, flags)
    except OSError as error:
        raise RuntimeError('could not open the pinned scan-lease directory') from error
    held = None
    try:
        directory_stat = os.fstat(directory_fd)
        if ((directory_stat.st_dev, directory_stat.st_ino) !=
                (args.scan_lease_dir_dev, args.scan_lease_dir_ino)):
            raise RuntimeError('scan-lease directory differs from its trusted device/inode pins')
        lock_stat = os.stat('scan.lock', dir_fd=directory_fd, follow_symlinks=False)
        if ((lock_stat.st_dev, lock_stat.st_ino) !=
                (args.scan_lease_lock_dev, args.scan_lease_lock_ino)):
            raise RuntimeError('scan-lease lock differs from its trusted device/inode pins')
        namespace = os.stat('/proc/self/ns/mnt')
        pins = LeasePins(directory_stat.st_dev, directory_stat.st_ino,
                         lock_stat.st_dev, lock_stat.st_ino,
                         namespace.st_dev, namespace.st_ino, os.geteuid())
        held = ScanLease.acquire(directory_fd, 'scan.lock', pins)
        marker = {
            'schema': 'clamav-ram-scan-marker-v1',
            'operation': 'database-scan',
            'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
            'supervisor_pid': os.getpid(),
            'supervisor_start_ticks': _process_start_ticks(),
            'mount_namespace_device': namespace.st_dev,
            'mount_namespace_inode': namespace.st_ino,
            'lease_lock_device': lock_stat.st_dev,
            'lease_lock_inode': lock_stat.st_ino,
            'input_bytes': args.bytes,
            'input_sha256': args.sha256,
            'created_ns': time.time_ns(),
        }
        marker_bytes = (json.dumps(marker, sort_keys=True, separators=(',', ':')) + '\n').encode('ascii')
        marker_identity = held.create_active_marker(marker_bytes)
        return held, {
            'acquired': True,
            'directory_device': directory_stat.st_dev,
            'directory_inode': directory_stat.st_ino,
            'lock_device': lock_stat.st_dev,
            'lock_inode': lock_stat.st_ino,
            'mount_namespace_device': namespace.st_dev,
            'mount_namespace_inode': namespace.st_ino,
            'active_marker_device': marker_identity[0],
            'active_marker_inode': marker_identity[1],
            'active_marker_sha256': hashlib.sha256(marker_bytes).hexdigest(),
            'cooperation_scope': 'shared pinned scan/update flock plus crash-visible active marker; unmanaged entrypoints are not excluded',
            'released_after_cleanup': False,
            'coordinator_descriptors_closed': False,
            'active_marker_removed': False,
        }
    except BaseException:
        if held is not None:
            try:
                held.close()
            except BaseException:
                pass
        raise
    finally:
        os.close(directory_fd)


class ConsumedInputHandoff:
    """Own producer capabilities until the scanner can exclusively take the fd.

    None means relinquished/close attempted, never a descriptor to retry. An
    unsuccessful close is deliberately NOT sufficient to authorize an ACK.
    The record describes producer actions, not independent scanner residency.
    """
    def __init__(self, fd: int, locator: Path, record: dict, timeline: dict):
        self.data_fd = fd
        self.ack_read = None
        self.ack_write = None
        self.locator = locator
        self.record = record
        self.timeline = timeline
        record.update(protocol="CLAMAV_ROI_TAKE_V1", locator_removed=False,
                      parent_data_fd_closed=False, ack_sent=False,
                      ack_write_attempted=False,
                      handoff_complete=False, scanner_report_validated=False,
                      independent_postscan_full_residency=False)

    def prepare(self) -> None:
        self.ack_read, self.ack_write = os.pipe2(os.O_CLOEXEC)

    def scanner_options(self, size: int, digest: str) -> list[str]:
        if self.data_fd is None or self.ack_read is None or self.ack_write is None:
            raise RuntimeError("consumed handoff descriptors are not ready")
        return [f"--ram-consumed-fd={self.data_fd}", f"--ram-consumed-bytes={size}",
                f"--ram-consumed-sha256={digest}", f"--ram-consumed-ack-fd={self.ack_read}"]

    def _close_once(self, field: str) -> None:
        fd = getattr(self, field)
        if fd is None:
            return
        # A failed close (including EINTR) can already have relinquished fd.
        # Clear BEFORE the syscall: never retry a possibly reused fd number.
        setattr(self, field, None)
        self.record[field + "_close_attempted"] = True
        try:
            os.close(fd)
        except OSError as error:
            self.record[field + "_close_error"] = str(error)
            raise
        self.record[field + "_closed"] = True
        if field == "data_fd":
            self.record["parent_data_fd_closed"] = True
            self.timeline["parent_data_fd_closed"] = time.time_ns()

    def acknowledge(self, *, deadline_ns=None, check=None) -> None:
        def within():
            if check is not None:check()
            if deadline_ns is not None and time.monotonic_ns() >= deadline_ns:
                raise RuntimeError('authenticated startup/ACK absolute endpoint crossed')
        within()
        self._close_once("ack_read")
        within()
        self.locator.unlink()  # Missing locator is also a failed handoff.
        self.record["locator_removed"] = True
        self.timeline["descriptor_locator_removed"] = time.time_ns()
        within()
        self._close_once("data_fd")
        within()
        if not self.record["parent_data_fd_closed"] or not self.record["locator_removed"]:
            raise RuntimeError("consumed handoff prerequisites not met")
        # One atomic pipe-sized message, with no retry of an ambiguous write.
        self.record["ack_write_attempted"] = True
        if os.write(self.ack_write, CONSUMED_ACK) != len(CONSUMED_ACK):
            raise RuntimeError("short consumed-input ACK write")
        self.record["ack_sent"] = True
        self.record["ack_sent_monotonic_ns"] = time.monotonic_ns()
        within()
        self.timeline["consumed_ack_sent"] = time.time_ns()
        self._close_once("ack_write")
        within()
        self.record["handoff_complete"] = True

    def cleanup(self) -> list[str]:
        errors = []
        # Close the writer first to deliver EOF on a failed handoff. Always
        # attempt every remaining capability even if another close fails.
        for field in ("ack_write", "ack_read", "data_fd"):
            try:
                self._close_once(field)
            except OSError as error:
                errors.append(f"{field}: {error}")
        return errors

    def pre_ack_cleanup_verified(self) -> bool:
        """Prove this producer has no remaining handoff capability or ACK ambiguity.

        This is only one input to lease-release admission. The caller must also
        prove child-tree/capture cleanup, absence of a scanner report, and
        removal of staging/backing names. An attempted ACK is always ambiguous
        unless the ordinary validated-report path succeeds.
        """
        return bool(
            self.record.get("ack_write_attempted") is False and
            self.record.get("ack_sent") is False and
            self.record.get("handoff_complete") is False and
            self.record.get("parent_data_fd_closed") is True and
            self.data_fd is None and self.ack_read is None and self.ack_write is None and
            not any(field + "_close_error" in self.record
                    for field in ("data_fd", "ack_read", "ack_write")))


def wait_engine_gate_ready(gate, nonce, process, capture, check):
    """Wait for the exact diagnostic gate packet while draining child output.

    The supplied check owns the absolute deadline and domain checks. The
    nonce and socket capability distinguish requests; neither proves the
    loaded database, a machine-wide lease, or a trustworthy peer by itself.
    """
    expected = ('CLAMAV_ENGINE_READY_V1 ' + nonce + '\n').encode('ascii')
    while True:
        check()
        if process.poll() is not None:
            raise RuntimeError('scanner exited before engine readiness')
        capture.pump(0.05)
        try:
            packet, ancillary, flags, _ = gate.recvmsg(128)
        except BlockingIOError:
            continue
        if ancillary or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
            raise RuntimeError('engine-ready gate packet refused')
        if packet == b'':
            # EOF means the scanner closed its inherited gate. During a real
            # cl_load failure the child can close this descriptor before its
            # own cleanup and exit complete. Drain output and wait for that
            # natural exit under the existing producer deadline; do not turn
            # the close/exit race into an unnecessary SIGKILL. If the child
            # does not exit before check() refuses, ordinary cleanup remains
            # fail-closed and retains the scan lease.
            while True:
                check()
                if process.poll() is not None:
                    raise RuntimeError('scanner exited before engine readiness')
                capture.pump(0.05)
        if packet != expected:
            raise RuntimeError('engine-ready gate packet refused')
        check()
        if process.poll() is not None:
            raise RuntimeError('scanner exited at engine readiness')
        return


def stop_consumed_scanner(process) -> list[str]:
    """Kill a failed live handoff's process group and reap the exact child."""
    errors = []
    if process.poll() is None:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError as error:
            errors.append(f"kill scanner group: {error}")
            try:
                process.kill()
            except OSError as kill_error:
                errors.append(f"kill scanner child: {kill_error}")
    try:
        process.wait(timeout=10)
    except (OSError, subprocess.TimeoutExpired) as error:
        errors.append(f"reap scanner child: {error}")
    return errors


def tmpfs(path: Path) -> bool:
    return subprocess.run(["findmnt", "-n", "-o", "FSTYPE", "-T", str(path)],
                          check=True, capture_output=True, text=True).stdout.strip() == "tmpfs"


def statm_kb(pid: int) -> int:
    """Read RSS strictly; an unavailable or malformed observation is an error."""
    values = Path(f"/proc/{pid}/statm").read_text(encoding="ascii").split()
    if len(values) != 7:
        raise ValueError(f"malformed statm for scanner-tree PID {pid}")
    pages = [int(value) for value in values]
    if any(value < 0 for value in pages) or pages[1] > pages[0]:
        raise ValueError(f"invalid statm counts for scanner-tree PID {pid}")
    page_size = os.sysconf("SC_PAGESIZE")
    if page_size <= 0 or page_size % 1024:
        raise RuntimeError("unsupported page size for RSS observation")
    return pages[1] * (page_size // 1024)


def source_allocation_observation(pid: int, fd: int, expected: dict) -> dict:
    """Sample metadata only; never retain an input capability or grant RAM credit.

    FD disappearance/reuse is normal after scanner release. Missing samples
    prove neither zero allocation nor physical retirement. st_blocks describes
    filesystem allocation, not RSS or an independently measured RAM total.
    """
    result = {"available": False, "allocated_bytes": None,
              "device": None, "inode": None, "bytes": None,
              "method": "proc_scanner_input_fd_stat_metadata_only"}
    try:
        observed = os.stat(f"/proc/{pid}/fd/{fd}")
    except OSError as error:
        result["reason"] = f"stat_unavailable: {type(error).__name__}: {error}"
        return result
    result.update(device=observed.st_dev, inode=observed.st_ino, bytes=observed.st_size)
    if ((observed.st_dev, observed.st_ino, observed.st_size, observed.st_nlink) !=
            (expected["device"], expected["inode"], expected["bytes"], 0)):
        result["reason"] = "input_identity_size_or_unlinked_state_mismatch"
    elif observed.st_blocks < 0:
        result["reason"] = "invalid_allocated_block_count"
    else:
        result.update(available=True, allocated_bytes=observed.st_blocks * 512)
    return result


def cgroup_peak_bytes() -> int | None:
    path = Path("/sys/fs/cgroup/memory.peak")
    try:
        return int(path.read_text(encoding="ascii").strip())
    except (OSError, ValueError):
        return None


def descendants(root: int, journal: list | None = None, *,
                sample_identity=None, bindings=None, check=None, retain=None) -> set[int]:
    """Traverse only scanner-owned task children; never hide read failures.

    Enumerate every thread because a child need not belong to the leader.
    Disappearance is an incomplete census, even if the scanner root exits.
    Optional bounded journal preserves actual task-child reads on rejection.
    """
    # The optional sampler path binds generations and PPIDs. Cleanup callers
    # retain their original PID-only traversal and behavior.
    def checkpoint():
        if check is not None:
            check()

    def record(entry, key, value):
        if retain is None:
            entry[key] = value
        else:
            retain(entry, key, value)

    pending, found = [(root, None)], set()
    parents = {root: None}
    while pending:
        checkpoint()
        pid, parent = pending.pop()
        if pid in found:
            continue
        if len(found) >= 256:
            raise RuntimeError("owned process census exceeds 256")
        entry = {"pid": pid, "tasks": []}
        if journal is not None:
            journal.append(entry)
        before = sample_identity(pid, entry, 'before') if sample_identity else None
        checkpoint()
        tasks = list((Path("/proc") / str(pid) / "task").iterdir())
        checkpoint()
        if len(tasks) > 4096:
            raise RuntimeError("owned task census exceeds 4096 per process")
        if not tasks:
            raise RuntimeError(f"empty task observation for scanner-tree PID {pid}")
        children = set()
        for task in tasks:
            checkpoint()
            if sample_identity and len(task.name) > 10:
                raise ValueError('sampler task identity exceeds bound')
            if not task.name.isdecimal() or int(task.name) <= 0:
                raise ValueError(f"malformed scanner task path: {task}")
            task_entry = {"tid": int(task.name)}
            entry["tasks"].append(task_entry)
            text = (task / "children").read_text(encoding="ascii")
            record(task_entry, "children_raw", text[:16384])
            checkpoint()
            if len(text) > 16384:
                task_entry["children_raw"] = text[:16384]
                raise RuntimeError("owned task children metadata exceeds bound")
            for value in text.split():
                checkpoint()
                if sample_identity and len(value) > 10:
                    raise ValueError('sampler child identity exceeds bound')
                if not value.isdecimal() or int(value) <= 0:
                    raise ValueError(f"malformed children for scanner-tree PID {pid}")
                children.add(int(value))
        if sample_identity:
            after = sample_identity(pid, entry, 'after')
            if before != after:
                raise RuntimeError('census process generation/parent changed')
            start, ppid = before
            if parent is not None and ppid != parent:
                raise RuntimeError('census PPID differs from owning parent')
            bindings[pid] = (start, ppid, None if parent is None else bindings[parent][0])
            record(entry, 'generation_binding', bindings[pid])
        checkpoint()
        found.add(pid)
        for child in children:
            if sample_identity and child in parents and parents[child] != pid:
                raise RuntimeError('census changed parent or cyclic ownership')
            parents[child] = pid
            if child not in found:
                pending.append((child, pid))
    return found


class ProcessObservationError(RuntimeError):
    """Incomplete observation with bounded raw metadata, never a partial total."""

    def __init__(self, observation):
        self.observation = observation
        super().__init__("incomplete scanner RSS metadata: " +
                         json.dumps(observation, sort_keys=True))


def observer_adoption_scope() -> str:
    """Read process-local adoption state; never enable subreaping/host settings."""
    if os.getpid() == 1:
        return "private_PID1_caller_contract"
    libc = ctypes.CDLL(None, use_errno=True)
    enabled = ctypes.c_int()
    if libc.prctl(37, ctypes.byref(enabled), 0, 0, 0) != 0:  # PR_GET_CHILD_SUBREAPER
        raise OSError(ctypes.get_errno(), "cannot query observer child-subreaper state")
    if enabled.value != 1:
        raise RuntimeError("full owned-tree observation requires PID1 or an existing child subreaper")
    return "existing_child_subreaper"


RSS_OBSERVATION_MAX_BYTES = 4 * 1024 * 1024


def scanner_tree_rss_observation(process, *, check=None, gate=None) -> tuple[int | None, dict]:
    """All observer-owned descendants, excluding separately charged observer.

    Based on R91 R3's validated brackets, with real module dependencies. Root
    exit never excuses a failed/live child read. This is not atomic, an exec
    closure certificate, ECHILD proof, or a hard whole-lifetime RSS measurement.
    PID1 isolation/no unrelated children is a caller contract; subreaper state
    is queried, not changed. Scalar users get errors rather than invented zero.
    """
    owner = os.getpid()
    row = {"schema": "RAM-owned-process-state-v1", "begin_ns": time.time_ns(),
           "begin_monotonic_ns": time.monotonic_ns(), "owner_pid": owner,
           "scope": "all_observer_owned_descendants", "processes": [],
           "census_before": [], "census_after": [], "complete": False,
           "any_nonterminal": False, "process_tree_atomic": False,
           "payload_read": False, "total_rss_bytes": None,
           "observer_rss_bytes": None}
    coordination = None
    reconciliation_end = None
    reconciliation_reads = 0
    census_end = row['begin_monotonic_ns'] + 25_000_000
    row['census_reconciliation_endpoint_ns'] = census_end
    row['reconciliation_passes'] = []
    bindings = {}
    maxima = {}
    observer_max = 0
    # Reserve wrapper/error/aggregate space within the existing 4MiB row cap.
    # Charge raw fields plus structural overhead cumulatively across passes.
    evidence_bytes = 16384

    def require(condition, message):
        if not condition:
            raise RuntimeError(message)

    def checkpoint():
        if check is not None:
            check()  # Same producer deadline/cancellation for every pass/read.
        require(time.monotonic_ns() < census_end, 'census reconciliation exceeded 25ms')

    def retain(entry, key, value):
        nonlocal evidence_bytes
        cost = len(json.dumps({key: value}, ensure_ascii=True).encode('ascii')) + 512
        require(evidence_bytes + cost <= RSS_OBSERVATION_MAX_BYTES,
                'cumulative process observation metadata exceeds row bound')
        evidence_bytes += cost
        entry[key] = value

    def identity(pid, entry, suffix):
        checkpoint()
        raw = (Path('/proc') / str(pid) / 'stat').read_text(encoding='ascii')
        retain(entry, 'stat_' + suffix, raw[:4096])
        checkpoint()
        close = raw.rfind(')')
        require(0 < close and len(raw) <= 4096 and
                raw.split('(', 1)[0].strip() == str(pid), 'process stat PID/format/bound mismatch')
        fields = raw[close+1:].split()
        require(len(fields) >= 20 and fields[0] in 'RSDZTtXxKWPIN' and
                len(fields[0]) == 1 and fields[19].isascii() and fields[19].isdecimal() and
                len(fields[19]) <= 20 and fields[1].isascii() and fields[1].isdecimal() and
                len(fields[1]) <= 10,
                'process stat state/start identity unavailable')
        entry['state_' + suffix] = fields[0]
        entry['start_ticks_' + suffix] = int(fields[19])
        entry['ppid_' + suffix] = int(fields[1])
        return fields[0], int(fields[19])

    def census_identity(pid, entry, suffix):
        _, start = identity(pid, entry, suffix)
        return start, entry['ppid_' + suffix]

    def census(journal):
        acquired = {}
        descendants(owner, journal=journal, sample_identity=census_identity,
                    bindings=acquired, check=checkpoint, retain=retain)
        checkpoint()
        return acquired

    def bound_identity(pid, entry, suffix):
        state, start = identity(pid, entry, suffix)
        require((start, entry['ppid_' + suffix]) == bindings[pid][:2],
                'RSS process generation changed or parent changed from census')
        return state, start

    def memory(pid, entry):
        checkpoint()
        raw = (Path('/proc') / str(pid) / 'statm').read_text(encoding='ascii')
        retain(entry, 'statm', raw[:512])
        checkpoint()
        fields = raw.split()
        require(len(raw) <= 512 and len(fields) == 7 and
                all(v.isascii() and v.isdecimal() for v in fields), 'process statm unavailable/malformed')
        pages = [int(v) for v in fields]
        require(pages[1] <= pages[0], 'RSS exceeds virtual size')
        return pages

    def reconcile_exit(pid, entry, start):
        nonlocal reconciliation_end, reconciliation_reads
        # One shared 5ms/eight-bracket allowance for this entire tree sample.
        # An all-zero live bracket is unknown, never retroactively measured zero.
        entry['rss_bytes'] = None
        transition = {'original_statm_rss_bytes': 0, 'original_sample_unresolved': True,
                      'confirmed': False, 'rechecks': []}
        entry['exit_transition'] = transition
        if reconciliation_end is None:
            reconciliation_end = time.monotonic_ns() + 5_000_000
            row['exit_reconciliation_endpoint_ns'] = reconciliation_end

        def exit_checkpoint():
            checkpoint()
            now = time.monotonic_ns()
            require(now < reconciliation_end, 'zero RSS exit reconciliation exceeded 5ms')
            return now

        while reconciliation_reads < 8:
            began = exit_checkpoint()
            reconciliation_reads += 1
            probe = {'attempt': reconciliation_reads, 'begin_monotonic_ns': began}
            transition['rechecks'].append(probe)
            before, before_start = bound_identity(pid, probe, 'before')
            require(before_start == start, 'RSS process generation changed during exit reconciliation')
            exit_checkpoint()
            pages = memory(pid, probe)
            exit_checkpoint()
            after, after_start = bound_identity(pid, probe, 'after')
            require(after_start == start, 'RSS process generation changed during exit reconciliation')
            probe['end_monotonic_ns'] = exit_checkpoint()
            require(not any(pages), 'zero RSS exit reconciliation recovered nonzero memory')
            # Observe terminal identity BEFORE a fresh all-zero statm read and
            # confirm it again afterwards. R->Z in a probe needs another bracket.
            if before in ('Z', 'X', 'x') and after in ('Z', 'X', 'x'):
                transition.update(confirmed=True, terminal_rss_bytes=0,
                                  confirmed_monotonic_ns=probe['end_monotonic_ns'])
                entry['rss_bytes'] = 0
                entry['rss_basis'] = 'later_same_generation_terminal_bracket'
                return 0, False
            if reconciliation_reads < 8:
                remaining = reconciliation_end - exit_checkpoint()
                time.sleep(min(0.0005, remaining / 1_000_000_000))
                exit_checkpoint()
        raise RuntimeError('zero RSS exit reconciliation exhausted eight rechecks')

    def sample_pid(pid, entry, page):
        before, start = bound_identity(pid, entry, 'before')
        pages = memory(pid, entry)
        rss = pages[1] * page
        entry['rss_bytes'] = rss
        after, end_start = bound_identity(pid, entry, 'after')
        require(start == end_start, 'RSS process generation changed during sample')
        terminal = before in ('Z', 'X', 'x') or after in ('Z', 'X', 'x')
        entry['zero_terminal_state_observed'] = rss == 0 and terminal
        if rss == 0 and not terminal and not any(pages) and pid != owner:
            return reconcile_exit(pid, entry, start)
        require(rss > 0 or terminal, 'zero RSS without observed terminal process state')
        return rss, after not in ('Z', 'X', 'x')

    try:
        require(process is not None, 'scanner not spawned; no RSS sample')
        if gate is not None:
            # The original25ms deadline starts above, BEFORE waiting for the
            # lease. No pause subtraction, sample retry or deadline extension.
            coordination = row['observer_coordination'] = {}
            gate.acquire('shared', coordination, checkpoint)
        row['root_pid'] = process.pid
        row['adoption_scope'] = observer_adoption_scope()
        checkpoint()
        bindings = census(row['census_before'])
        pids = sorted(set(bindings) - {owner})
        row['census_pids'] = pids
        require(len(pids) <= 256, 'owned process census exceeds bound')
        if process.pid not in pids:
            row['root_terminal_returncode'] = process.poll()
            require(row['root_terminal_returncode'] is not None, 'live scanner root missing from owner census')
        page = os.sysconf('SC_PAGESIZE')
        require(page > 0 and page % 1024 == 0, 'RSS page size invalid')
        for attempt in range(1, 5):
            checkpoint()
            current = row if attempt == 1 else {'processes': [], 'census_after': []}
            if attempt != 1:
                row['reconciliation_passes'].append(current)
            current['pass'] = attempt
            live_states = []
            for pid in sorted(set(bindings) - {owner}):
                entry = {'pid': pid}
                current['processes'].append(entry)
                rss, live = sample_pid(pid, entry, page)
                generation = (pid, bindings[pid][0])
                maxima[generation] = max(maxima.get(generation, 0), rss)
                live_states.append(live)
            observer = {'pid': owner}
            current['observer_process'] = observer
            observer_rss, observer_live = sample_pid(owner, observer, page)
            require(observer_live and observer_rss > 0, 'observer is not verifiably live')
            observer_max = max(observer_max, observer_rss)
            after = census(current['census_after'])
            current['census_pids_after'] = sorted(set(after) - {owner})
            require(set(bindings) <= set(after), 'owned process census changed: removal')
            require(all(after[pid] == binding for pid, binding in bindings.items()),
                    'owned process census generation changed or parent changed')
            if after == bindings:
                row['any_nonterminal'] = any(live_states)
                break
            current['original_census_unresolved'] = True
            require(attempt < 4, 'census reconciliation exhausted four total passes')
            bindings = after  # Strict additions only; obligations never shrink.
        checkpoint()
        total = sum(maxima.values())
        row['rss_maxima'] = [{'pid': pid, 'start_ticks': start, 'rss_bytes': rss}
                             for (pid, start), rss in sorted(maxima.items())]
        row['rss_basis'] = 'conservative_per_generation_and_observer_maxima'
        row['any_nonterminal_basis'] = 'final_pass_validated_rss_brackets'
        row['final_census_pids'] = sorted(set(bindings) - {owner})
        row['passes'] = attempt
        row.update(complete=True, total_rss_bytes=total, observer_rss_bytes=observer_max,
                   end_ns=time.time_ns(), end_monotonic_ns=time.monotonic_ns())
        if not maxima:
            row['zero_reason'] = 'root_terminal_and_owner_descendant_census_empty'
        checkpoint()
        return total, row
    except Exception as error:
        row.update(complete=False, total_rss_bytes=None, end_ns=time.time_ns(),
                   end_monotonic_ns=time.monotonic_ns(), reason='incomplete_process_metadata',
                   error_type=type(error).__name__, error=str(error))
        raise ProcessObservationError(row) from error
    finally:
        if coordination is not None and coordination.get('acquired') and not coordination.get('released'):
            try:
                gate.release(coordination)
                checkpoint()  # Release/verification time also counts in25ms.
                row['end_monotonic_ns'] = time.monotonic_ns()
                row['end_ns'] = time.time_ns()
            except BaseException as error:
                row.update(complete=False, total_rss_bytes=None,
                           end_ns=time.time_ns(), end_monotonic_ns=time.monotonic_ns(),
                           reason='observer_coordination_release_failed',
                           error_type=type(error).__name__, error=str(error))
                raise ProcessObservationError(row) from error


def scanner_tree_rss_bytes(process) -> int | None:
    """Compatibility scalar: complete owned-tree total, or explicit failure.

    A confirmed empty terminal census returns 0; unknown never returns 0/None.
    Detailed callers should retain scanner_tree_rss_observation's raw brackets.
    """
    return scanner_tree_rss_observation(process)[0]


def _process_identity(pid: int) -> dict:
    raw = (Path('/proc') / str(pid) / 'stat').read_text(encoding='ascii')
    close = raw.rfind(')')
    if len(raw) > 4096 or close <= 0 or raw.split('(', 1)[0].strip() != str(pid):
        raise RuntimeError('owned process identity malformed')
    fields = raw[close+1:].split()
    if len(fields) < 20 or not fields[1].isdecimal() or not fields[19].isdecimal():
        raise RuntimeError('owned process generation/parent unavailable')
    return {'pid': pid, 'state': fields[0], 'ppid': int(fields[1]),
            'start_ticks': int(fields[19]), 'raw_stat': raw}


def _subreaper(value=None) -> int:
    libc = ctypes.CDLL(None, use_errno=True)
    observed = ctypes.c_int()
    if value is None:
        rc = libc.prctl(37, ctypes.byref(observed), 0, 0, 0)
    else:
        rc = libc.prctl(36, int(value), 0, 0, 0)
    if rc != 0:
        raise OSError(ctypes.get_errno(), 'process-local child subreaper prctl failed')
    return observed.value if value is None else int(value)


def _sigchld_reapable() -> dict:
    # This diagnostic layout is the Linux x86-64 glibc ABI of the pinned image.
    # Other ABIs fail before any setting/staging rather than guessing offsets.
    if os.uname().machine != 'x86_64' or ctypes.sizeof(ctypes.c_void_p) != 8:
        raise RuntimeError('reapable SIGCHLD preflight requires reviewed Linux x86-64 ABI')
    class Sigaction(ctypes.Structure):
        _fields_ = [('handler', ctypes.c_void_p), ('mask', ctypes.c_ulong * 16),
                    ('flags', ctypes.c_int), ('restorer', ctypes.c_void_p)]
    libc = ctypes.CDLL(None, use_errno=True)
    action = Sigaction()
    libc.sigaction.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.POINTER(Sigaction)]
    libc.sigaction.restype = ctypes.c_int
    if libc.sigaction(signal.SIGCHLD, None, ctypes.byref(action)) != 0:
        raise OSError(ctypes.get_errno(), 'cannot inspect SIGCHLD disposition')
    if (signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL or action.handler not in (None, 0)
            or action.flags & 2):  # Linux SA_NOCLDWAIT; no disposition is changed.
        raise RuntimeError('observer requires default reapable SIGCHLD without SA_NOCLDWAIT')
    return {'handler': 0, 'flags': action.flags, 'SA_NOCLDWAIT': False}


def _owner_empty() -> dict:
    owner = os.getpid()
    tasks = list((Path('/proc') / str(owner) / 'task').iterdir())
    if len(tasks) != 1:
        raise RuntimeError('observer adoption setup/restoration requires a single thread')
    journal = []
    if descendants(owner, journal=journal) != {owner}:
        raise RuntimeError('observer has preexisting/unresolved children: ' + json.dumps(journal))
    try:
        value = os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    except ChildProcessError:
        return {'ECHILD': True, 'census': journal}
    raise RuntimeError('nonreaping kernel child check is not ECHILD: ' + str(value))


class ObserverAdoptionLease:
    """Exclusive, single-threaded producer scope, retained until checked ECHILD.

    No preexisting child/other waiter/CHLD handler is allowed. Only this process
    may spawn/reap during the lease. The prior subreaper flag is preserved;
    ownership does not derive merely from a root Popen returncode.
    """
    def __init__(self):
        self.record = {'established': False, 'restore_required': False,
                       'restored': False, 'cleanup_authority': False}

    def setup(self):
        self.record['sigchld'] = _sigchld_reapable()
        self.record['empty_before'] = _owner_empty()
        self.record['owner'] = _process_identity(os.getpid())
        self.record['previous_subreaper'] = _subreaper()
        if self.record['previous_subreaper'] not in (0, 1):
            raise RuntimeError('invalid current subreaper flag')
        self.record['cleanup_authority'] = True  # Empty scope proved, before any mutation.
        if os.getpid() != 1 and self.record['previous_subreaper'] == 0:
            # Publish restoration responsibility BEFORE the syscall/async signal.
            self.record['restore_required'] = True
            _subreaper(1)
        self.record['active_scope'] = observer_adoption_scope()
        if os.getpid() != 1 and _subreaper() != 1:
            raise RuntimeError('process-local subreaper readback failed')
        self.record['established'] = True

    def finish(self, closure):
        if not self.record['cleanup_authority']:
            return  # Admission refused before any setting or run-owned child.
        if not closure.get('ECHILD'):
            raise RuntimeError('unresolved owned children: adoption flag retained, not restored')
        self.record['empty_after'] = _owner_empty()
        if self.record['restore_required']:
            _subreaper(self.record['previous_subreaper'])
            if _subreaper() != self.record['previous_subreaper']:
                raise RuntimeError('subreaper restoration readback failed')
        self.record['restored'] = True


def _direct_children(owner: int) -> list[int]:
    tasks = list((Path('/proc') / str(owner) / 'task').iterdir())
    if len(tasks) != 1:
        raise RuntimeError('owned cleanup requires a single observer/wait owner')
    raw = (tasks[0] / 'children').read_text(encoding='ascii')
    fields = raw.split()
    if len(raw) > 16384 or len(fields) > 256 or any(not v.isascii() or not v.isdecimal() or int(v) <= 0 for v in fields):
        raise RuntimeError('direct owned-child census malformed/over bound')
    return sorted(set(map(int, fields)))


def _kill_owned_child(owner: int, pid: int) -> dict:
    before = _process_identity(pid)
    if before['ppid'] != owner or pid not in _direct_children(owner):
        raise RuntimeError('refuse signal: process is not this exclusive observer direct child')
    fd = None
    receipt = {'before': before, 'signal': int(signal.SIGKILL), 'sent': False}
    try:
        if hasattr(os, 'pidfd_open') and hasattr(signal, 'pidfd_send_signal'):
            try:
                fd = os.pidfd_open(pid, 0)
            except OSError as error:
                if error.errno not in (errno.ENOSYS, errno.EINVAL):
                    raise  # No privilege/capability workaround.
        after = _process_identity(pid)
        receipt['after'] = after
        if (after['start_ticks'] != before['start_ticks'] or after['ppid'] != owner
                or pid not in _direct_children(owner)):
            raise RuntimeError('refuse signal: owned process generation/parent changed')
        if fd is not None:
            signal.pidfd_send_signal(fd, signal.SIGKILL, None, 0)
            receipt['method'] = 'pidfd_and_generation'
        else:
            # Single thread, default reapable CHLD, sole wait owner: an exited
            # direct child cannot reuse its PID until THIS code reaps it. No
            # reaping occurs between the identity brackets and this syscall.
            os.kill(pid, signal.SIGKILL)
            receipt['method'] = 'unreaped_direct_child_and_generation'
        receipt['sent'] = True
        return receipt
    finally:
        if fd is not None:
            os.close(fd)  # Exactly once, no EINTR retry/reused-FD close.


def cleanup_owned_workers(process, lease, deadline: float) -> dict:
    result = {'ECHILD': False, 'intervened': False, 'reaped': [], 'signals': [], 'errors': []}
    if lease is None or not lease.record['cleanup_authority']:
        result['reason'] = 'no run ownership established; unrelated children untouched'
        return result
    owner = os.getpid()
    expected = lease.record['owner']
    current = _process_identity(owner)
    if current['start_ticks'] != expected['start_ticks'] or current['pid'] != expected['pid']:
        raise RuntimeError('observer generation changed; no cleanup authority')
    _sigchld_reapable()
    while time.monotonic() < deadline:
        # One wait owner, including Popen root: every waitpid result is retained
        # and a root result updates its Popen rather than leaving two waiters.
        try:
            for unused in range(256):
                try:
                    pid, status = os.waitpid(-1, os.WNOHANG)
                except ChildProcessError:
                    result['empty'] = _owner_empty()
                    result['ECHILD'] = True
                    return result
                if pid == 0:
                    break
                result['reaped'].append({'pid': pid, 'raw_status': status})
                if process is not None and pid == process.pid:
                    process.returncode = os.waitstatus_to_exitcode(status)
            children = _direct_children(owner)
            for pid in children:
                if time.monotonic() >= deadline:
                    break
                try:
                    signal_record = _kill_owned_child(owner, pid)
                    result['signals'].append(signal_record)
                    result['intervened'] |= signal_record['sent']
                except (FileNotFoundError, ProcessLookupError):
                    # Not closure evidence; next kernel wait/census must prove it.
                    continue
                except Exception as error:
                    result['errors'].append(str(error))
            if len(result['errors']) > 64 or len(result['signals']) > 512:
                break
        except Exception as error:
            result['errors'].append(str(error))
            break
        time.sleep(min(.02, max(0, deadline - time.monotonic())))
    result['reason'] = 'owned cleanup unresolved within finite budget'
    return result


class ProducerBudget:
    """Finite monotonic work/cleanup budgets; outer hard containment still required.

    Python cannot guarantee interruption of blocked kernel/filesystem I/O.
    Existing active interval timers are refused before staging, never weakened.
    """
    def __init__(self, seconds):
        self.deadline = time.monotonic() + seconds
        self.publishing = False
        self.cleaning = False
        self.deferred_signal = None
        self.handlers = {}
        self.timer_owned = False
        self.startup_rollback_errors = []

    def start(self):
        if signal.getitimer(signal.ITIMER_REAL) != (0.0, 0.0):
            raise RuntimeError('producer cannot replace a caller active interval timer')
        def interrupted(number, frame):
            # Never raise asynchronously: an exception at finally entry or
            # during restoration could bypass owned-child/descriptor cleanup.
            # Work checkpoints and the post-restoration commit check refuse.
            if self.deferred_signal is None:
                self.deferred_signal = number
        try:
            for number in (signal.SIGALRM, signal.SIGTERM, signal.SIGINT):
                self.handlers[number] = signal.signal(number, interrupted)
            # Claim before arming: a failing call is not proof that no timer
            # was installed. Handler restoration does not discharge this debt.
            self.timer_owned = True
            signal.setitimer(signal.ITIMER_REAL, max(.001, self.deadline - time.monotonic()))
        except BaseException:
            try:
                self.startup_rollback_errors.extend(self.close())
            except BaseException as error:
                self.startup_rollback_errors.append('rollback: ' + repr(error))
            raise  # Preserve the original installation/arming failure.

    def check(self):
        if self.deferred_signal is not None or time.monotonic() >= self.deadline:
            raise RuntimeError('finite producer work budget/interruption reached')

    def close(self):
        # Attempt every restoration even if one operation fails. Remaining
        # handlers/explicit errors mean incomplete, never successful closure.
        errors = []
        if self.timer_owned:
            try:
                signal.setitimer(signal.ITIMER_REAL, 0)
            except BaseException as error:
                errors.append('disarm: ' + repr(error))
            else:
                self.timer_owned = False
        for number, handler in list(self.handlers.items()):
            try:
                signal.signal(number, handler)
            except BaseException as error:
                errors.append('restore ' + str(number) + ': ' + repr(error))
            else:
                del self.handlers[number]
        return errors


def retain_process_sample(report: dict, evidence: Path, sample: dict) -> None:
    # Preserve acquired raw brackets before any later fallible aggregation.
    report['sample_count'] = report.get('sample_count', 0) + 1
    report['samples'].append(sample)
    del report['samples'][:-4]
    report['sample_retention'] = 'last4_in_report; complete_prewrite_capped_jsonl'
    append_jsonl(evidence / 'ram-raw-process-observations.jsonl', sample)


RAM_ROOT_MAX_BYTES = 32 * (1 << 30)
RAM_STORED_ZIP_BACKING_MAX_BYTES = RAM_ROOT_MAX_BYTES + (64 << 20)


def r38_backing_limit_bytes(args) -> int:
    """Return the pinned input-backing ceiling for this launch contract."""
    if (getattr(args, "host_controller_gate_fd", None) is not None and
            getattr(args, "stored_zip_views", False)):
        return RAM_STORED_ZIP_BACKING_MAX_BYTES
    return RAM_ROOT_MAX_BYTES


def uses_domain_memory_accounting(args) -> bool:
    """R38 always budgets the measured cgroup charge for its bounded worker."""
    return (getattr(args, "experimental_domain_memory_accounting", False) or
            getattr(args, "host_controller_gate_fd", None) is not None)


def validate_engine_first_profile(args) -> None:
    """Keep legacy diagnostics small and admit only the closed R38 envelopes."""
    gate = (getattr(args, "host_controller_gate_fd", None),
            getattr(args, "host_controller_gate_nonce", None),
            getattr(args, "host_controller_run_id", None))
    if any(value is not None for value in gate) and any(value is None for value in gate):
        raise ValueError("host-controller gate requires FD, nonce, and run ID")
    if gate[0] is None:
        if getattr(args, "ram_profile", None) is not None:
            raise ValueError("RAM profile requires the pinned R38 host-controller gate")
        if (getattr(args, "experimental_engine_first", False) and
                (args.bytes > (4 << 30) or args.process_rss_ceiling_gib > 2 or
                 args.test_owned_cap_gib > 2)):
            raise ValueError("ungated engine-first diagnostics remain capped at 4 GiB, 2-GiB RSS, and 2-GiB owned memory")
        return

    if not getattr(args, "experimental_engine_first", False):
        raise ValueError("host-controller gate requires engine-first mode")
    if gate[0] <= 2 or not isinstance(gate[1], str) or len(gate[1]) != 64 or \
            any(char not in "0123456789abcdef" for char in gate[1]):
        raise ValueError("host-controller gate FD or nonce is invalid")
    if (not isinstance(gate[2], str) or not gate[2] or len(gate[2]) > 128 or
            not gate[2][0].isalnum() or
            any(not (char.isalnum() or char in "._-") for char in gate[2])):
        raise ValueError("host-controller run ID is invalid")
    if getattr(args, "ram_profile", None) not in ("40-gib", "48-gib"):
        raise ValueError("R38 host-controller gate requires a 40-gib or 48-gib RAM profile")

    if args.bytes <= (2 << 30):
        if args.process_rss_ceiling_gib > 2 or args.test_owned_cap_gib > 2:
            raise ValueError("R38 control input requires process RSS and owned-memory caps at or below 2 GiB")
        return

    if args.stored_zip_views:
        if not (RAM_ROOT_MAX_BYTES < args.bytes <= RAM_STORED_ZIP_BACKING_MAX_BYTES):
            raise ValueError("exact32 Stored-ZIP backing must be 32 GiB plus at most 64 MiB structure")
    elif args.bytes != RAM_ROOT_MAX_BYTES:
        raise ValueError("exact32 raw input must be exactly 32 GiB")
    if args.process_rss_ceiling_gib != 32 or args.test_owned_cap_gib != 38:
        raise ValueError("exact32 R38 input requires a 32-GiB RSS ceiling and 38-GiB owned-memory cap")


def host_controller_gate_payload(*, args, process, ready, lease, lease_receipt,
                                 allocation_domain, source_preflight,
                                 database_observation_sha256, budget):
    """Build the closed request consumed by the R38 independent host verifier."""
    if os.getpid() != 1:
        raise RuntimeError("R38 host-controller request requires the coordinator at namespace PID 1")
    if lease is None or allocation_domain is None or not isinstance(lease_receipt, dict):
        raise RuntimeError("R38 host-controller request lacks the pinned lease or allocation domain")
    if (not isinstance(database_observation_sha256, str) or len(database_observation_sha256) != 64 or
            any(char not in "0123456789abcdef" for char in database_observation_sha256)):
        raise RuntimeError("R38 host-controller request lacks the observed database identity")

    namespaces = {}
    for name in ("mnt", "pid", "user", "cgroup"):
        identity = os.stat("/proc/self/ns/" + name)
        namespaces[name] = {"device": identity.st_dev, "inode": identity.st_ino}

    cgroup_identity = allocation_domain.before["cgroup"]["identity"]
    host = allocation_domain.receipt.get("host")
    marker = lease.marker_identity
    if (not isinstance(host, dict) or not isinstance(host.get("container_id"), str) or
            len(host["container_id"]) != 64 or marker is None or
            (marker[0], marker[1]) !=
            (lease_receipt.get("active_marker_device"), lease_receipt.get("active_marker_inode"))):
        raise RuntimeError("R38 host-controller request lease or allocation identity is incomplete")
    membership = allocation_domain.check_member(process.pid, ready["start_ticks"])
    lock_device, lock_inode = lease.lock_identity
    lease.validate_active_marker()

    return {
        "coordinator": {
            "pid": 1,
            "start_ticks": _process_start_ticks(),
            "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip(),
            "namespaces": namespaces,
        },
        "scanner": {
            "pid": process.pid,
            "start_ticks": ready["start_ticks"],
            "allocation_cgroup_device": cgroup_identity[0],
            "allocation_cgroup_inode": cgroup_identity[1],
            "allocation_cgroup_cap_bytes": allocation_domain.memory_cap,
            "allocation_container_id": host["container_id"],
            "membership_observation": membership,
        },
        "scan_lease": {
            "lock_device": lock_device,
            "lock_inode": lock_inode,
            "active_marker_device": marker[0],
            "active_marker_inode": marker[1],
            "active_marker_sha256": lease_receipt["active_marker_sha256"],
        },
        "input": {
            "bytes": args.bytes,
            "sha256": args.sha256,
            "source_device": source_preflight["device"],
            "source_inode": source_preflight["inode"],
        },
        "database_observation_sha256": database_observation_sha256,
        "ram_profile": args.ram_profile,
        "budget_at_request": {
            "available_bytes": budget["available_bytes"],
            "scanner_tree_rss_bytes": budget["scanner_tree_rss_bytes"],
            "producer_rss_bytes": budget["producer_rss_bytes"],
            "test_owned_charge_bytes": budget["test_owned_charge_bytes"],
            "test_owned_cap_bytes": budget["test_owned_cap_bytes"],
            "host_available_floor_bytes": budget["host_available_floor_bytes"],
        },
        "request_monotonic_ns": time.monotonic_ns(),
    }


def has_archive_override(scanner_args):
    # ClamAV's getopt accepts single/double-dash long-option abbreviations.
    for value in scanner_args:
        name = value.split("=", 1)[0]
        if name.startswith("--"):
            name = name[2:]
        elif name.startswith("-"):
            name = name[1:]
        else:
            continue
        if name and "scan-archive".startswith(name):
            return True
    return False


def source_admission_snapshot(reader, expected_bytes: int,
                              max_bytes: int = RAM_ROOT_MAX_BYTES) -> dict:
    """Metadata only, on the descriptor that will supply staging bytes."""
    if not 0 < expected_bytes <= max_bytes:
        raise RuntimeError("declared root exceeds 32-GiB or its pinned backing limit; no staging permitted")
    observed = os.fstat(reader.fileno())
    if not stat.S_ISREG(observed.st_mode):
        raise RuntimeError("RAM source must be a regular file; no staging permitted")
    if observed.st_size > max_bytes:
        raise RuntimeError("source exceeds its pinned backing limit; no staging permitted")
    if observed.st_size != expected_bytes:
        raise RuntimeError("source size differs from declared size before staging")
    return {'device': observed.st_dev, 'inode': observed.st_ino,
            'bytes': observed.st_size, 'mode': observed.st_mode,
            'mtime_ns': observed.st_mtime_ns, 'ctime_ns': observed.st_ctime_ns}


def open_admitted_source(source: Path, expected_bytes: int,
                         max_bytes: int = RAM_ROOT_MAX_BYTES):
    # Refuse a declared N+1 without opening the source. O_PATH allows a type
    # check before opening an unexpected device for data I/O. Reopening the
    # pin uses trusted procfs and preserves the existing symlink behavior.
    if not 0 < expected_bytes <= max_bytes:
        raise RuntimeError("declared root exceeds 32-GiB or its pinned backing limit; no staging permitted")
    path_fd = os.open(source, os.O_PATH | os.O_CLOEXEC)
    try:
        observed = os.fstat(path_fd)
        if not stat.S_ISREG(observed.st_mode):
            raise RuntimeError("RAM source must be a regular file; no staging permitted")
        fd = os.open(f"/proc/self/fd/{path_fd}", os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            reader = os.fdopen(fd, "rb", buffering=0)
        except BaseException:
            os.close(fd)
            raise
        try:
            receipt = source_admission_snapshot(reader, expected_bytes, max_bytes)
            if ((receipt['device'], receipt['inode'], receipt['bytes'], receipt['mode'],
                 receipt['mtime_ns'], receipt['ctime_ns']) !=
                    (observed.st_dev, observed.st_ino, observed.st_size, observed.st_mode,
                     observed.st_mtime_ns, observed.st_ctime_ns)):
                raise RuntimeError("source changed while opening; no staging permitted")
        except BaseException:
            reader.close()
            raise
        held_path_fd, path_fd = path_fd, -1
        try:
            os.close(held_path_fd)
        except BaseException:
            reader.close()
            raise
        return reader
    finally:
        if path_fd >= 0:
            os.close(path_fd)


def write_staging_chunk(writer, chunk, check=None):
    """Complete a chunk or fail; raw file writes may legally be short."""
    remaining = memoryview(chunk)
    while remaining:
        if check is not None:
            check()
        written = writer.write(remaining)
        if type(written) is not int or written <= 0 or written > len(remaining):
            raise RuntimeError("staging write made no valid progress")
        remaining = remaining[written:]


def stage(source: Path, destination: Path, expected_bytes: int, expected_hash: str,
          ceiling: int, check=None, *, source_reader=None, destination_fd=None,
          source_cache_advice=None, max_source_bytes=RAM_ROOT_MAX_BYTES) -> None:
    if source_cache_advice is not None and (source_reader is None or
            source_cache_advice.fd != source_reader.fileno() or
            source_cache_advice.backing_fd != destination_fd or source_cache_advice.expected != expected_bytes):
        raise RuntimeError('source cache advice descriptor binding differs')
    if source_reader is None:
        with open_admitted_source(source, expected_bytes, max_source_bytes) as reader:
            return stage(source, destination, expected_bytes, expected_hash,
                         ceiling, check=check, source_reader=reader,
                         destination_fd=destination_fd, source_cache_advice=source_cache_advice,
                         max_source_bytes=max_source_bytes)
    if destination_fd is not None:
        snapshot = lambda reader, expected: source_admission_snapshot(
            reader, expected, max_source_bytes)
        return fill_and_seal(destination_fd, source_reader, expected_bytes, expected_hash,
                             ceiling, check, meminfo, snapshot,
                             **({"source_cache_advice": source_cache_advice} if source_cache_advice is not None else {}))
    if source_cache_advice is not None:
        raise RuntimeError('source cache advice requires sealed input')
    # Recheck immediately before any destination creation. Keep this exact
    # source descriptor through copying; never reopen by pathname for bytes.
    reader = source_reader
    before = source_admission_snapshot(reader, expected_bytes, max_source_bytes)
    def private_output(path, flags):
        # Never inherit group/other access from the launching process's umask.
        # O_EXCL from "xb" and NOFOLLOW preserve no-clobber staging semantics.
        fd = os.open(path, flags | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            os.fchmod(fd, 0o600)  # Also handle an umask that masks owner bits.
        except BaseException:
            os.close(fd)
            raise
        return fd

    digest = hashlib.sha256()
    count = 0
    with open(destination, "xb", buffering=0, opener=private_output) as writer:
        while True:
            if check is not None:check()
            chunk = reader.read(4 * 1024 * 1024)
            if not chunk:
                break
            if count + len(chunk) > expected_bytes:
                raise RuntimeError("source exceeds declared size")
            write_staging_chunk(writer, chunk, check)
            digest.update(chunk)
            count += len(chunk)
            if meminfo()["MemAvailable"] < ceiling:
                raise RuntimeError("host available-memory floor crossed while staging")
        writer.flush()
        os.fsync(writer.fileno())
    if source_admission_snapshot(reader, expected_bytes, max_source_bytes) != before:
        raise RuntimeError("source metadata changed during staging")
    if count != expected_bytes or digest.hexdigest() != expected_hash:
        raise RuntimeError("staged input size or SHA-256 mismatch")


def stage_with_phase(source, destination, expected_bytes, expected_hash, ceiling,
                     check, phase, presence, report, *, source_reader=None, destination_fd=None,
                     source_cache_advice=None, max_source_bytes=RAM_ROOT_MAX_BYTES):
    """Stage under an optional no-child phase; never authorizes scanning."""
    if (phase is None) != (presence is None):
        raise RuntimeError('stage phase and presence must be supplied together')
    if phase is None:
        stage(source, destination, expected_bytes, expected_hash, ceiling,
              check=check, source_reader=source_reader, destination_fd=destination_fd,
              source_cache_advice=source_cache_advice, max_source_bytes=max_source_bytes)
        return
    if source_cache_advice is not None:
        raise RuntimeError('source cache advice requires engine-first staging without phase interlock')
    # The separate presence lease is relinquished even if transition fails.
    # The supervisor must probe its exact inode under the phase lease both
    # before and after a staging sample; S by itself is never sufficient.
    with presence.hold(check):
        _stage_with_presence(source, destination, expected_bytes, expected_hash,
                             ceiling, check, phase, report, source_reader=source_reader,
                             destination_fd=destination_fd,
                             max_source_bytes=max_source_bytes)


def _stage_with_presence(source, destination, expected_bytes, expected_hash, ceiling,
                         check, phase, report, *, source_reader=None, destination_fd=None,
                         max_source_bytes=RAM_ROOT_MAX_BYTES):
    try:
        report['stage_phase'] = {'scope': 'stage only; not continuous RSS proof',
                                 'published': False, 'transitioned': False}
        phase.publish_staging(check)
        report['stage_phase']['published'] = True
        stage(source, destination, expected_bytes, expected_hash, ceiling,
              check=check, source_reader=source_reader, destination_fd=destination_fd,
              max_source_bytes=max_source_bytes)
    finally:
        # This bounded lock wait still runs after the producer deadline.
        report['stage_phase']['transitioned'] = phase.finish_staging(lambda: None)


def validate_terminal_residency(report: dict, admitted: dict, scanner: dict, *, kernel_seals_required=False, domain=None) -> dict:
    """Validate native endpoints against producer identity and pinned scanner generation.

    This does not establish continuity and never changes overall qualification.
    The exact native module already validates the bridge's full custody protocol;
    repeat its scalar success checks here and bind them to this root and process.
    """
    def uint(value):
        return type(value) is int and 0 <= value < (1 << 64)
    pair = report.get('ram_terminal_residency')
    if not isinstance(pair, dict) or not isinstance(admitted, dict) or not isinstance(scanner, dict):
        raise RuntimeError('missing bound native terminal residency receipts')
    expected_pair = {'version': 1, 'required': 1, 'scan_started': 1, 'scan_returned': 1,
                     'observations_started': 1, 'verification_attempted': 1,
                     'verification_status': 0, 'continuous_residency_proven': 0}
    if any(not uint(pair.get(k)) or pair[k] != v for k, v in expected_pair.items()):
        raise RuntimeError('native terminal residency lifecycle incomplete or unsupported')
    initial = admitted.get('residency_observation', {})
    binding = {k: admitted.get(k) for k in ('device', 'inode', 'bytes', 'allocated_bytes', 'page_size')}
    if any(not uint(v) or v == 0 for v in binding.values()) or not admitted.get('passed'):
        raise RuntimeError('missing initial residency identity for terminal binding')
    pid, preack = scanner.get('pid'), scanner.get('observed_monotonic_ns')
    nsdev, nsino = initial.get('expected_namespace_dev'), initial.get('expected_namespace_ino')
    if any(not uint(v) or v == 0 for v in (pid, preack, nsdev, nsino)):
        raise RuntimeError('missing native scanner or namespace identity for terminal binding')
    pages = (binding['bytes'] + binding['page_size'] - 1) // binding['page_size']
    previous_end = preack
    for name in ('before_teardown_verification', 'after_teardown_verification'):
        phase = pair.get(name)
        required = {**binding, 'epoch': 0, 'attempted': 1, 'successful': 1,
                    'status': 0, 'observer_status': 1, 'cleanup_complete': 1,
                    'expected_pages': pages, 'resident_pages': pages}
        if not isinstance(phase, dict) or any(not uint(phase.get(k)) or phase[k] != v for k, v in required.items()):
            raise RuntimeError('native terminal residency observation or root identity refused: ' + name)
        if kernel_seals_required and any(type(phase.get(k)) is not int or phase[k] != 15
                for k in ('kernel_seals_required', 'kernel_seals')):
            raise RuntimeError('native terminal immutable seal policy refused: ' + name)
        if domain is not None:
            for key, expected in domain["native_record"].items():
                observed = phase.get(key)
                if type(observed) is not type(expected) or observed != expected:
                    raise RuntimeError("native allocation-domain terminal binding refused: " + key)
        begin, end = phase.get('started_ns'), phase.get('finished_ns')
        if not uint(begin) or not uint(end) or begin < previous_end or end < begin or end > time.monotonic_ns():
            raise RuntimeError('native terminal residency phase ordering refused')
        previous_end = end
        words = phase.get('native_words')
        if (not isinstance(words, list) or len(words) != 128 or
                any(not isinstance(w, str) or not w.isascii() or not w.isdigit() or
                    len(w) > 20 or str(int(w)) != w or not uint(int(w)) for w in words)):
            raise RuntimeError('native terminal bridge encoding refused')
        w = [int(v) for v in words]
        ones = (3,5,6,7,14,15,17,20,26,28,29,30,31,32,33,34,44,45,51,52,53,54,56)
        zeros = (4,8,9,10,11,12,13,16,18,19,27,46,47,48,49,55,57,61,62,63,64,65,66,67,68,69,70,71,72,73,74,77,78,79)
        exact = {0:1,1:128,2:1,21:binding['bytes'],22:nsdev,24:nsdev,35:nsdev,
                 23:nsino,25:nsino,36:nsino,37:binding['device'],38:binding['inode'],
                 39:binding['bytes'],40:binding['allocated_bytes'],41:binding['page_size'],
                 42:pages,58:binding['bytes'],59:pages,60:pages,75:pid,76:pid}
        if (any(w[i] != 1 for i in ones) or any(w[i] != 0 for i in zeros) or
                any(w[i] != value for i,value in exact.items()) or any(w[118:])):
            raise RuntimeError('native terminal bridge custody or identity refused')
    return pair


def read_scan_report(path: Path, limit: int) -> bytes:
    """Read a stable, bounded regular report while checking its named inode.

    This detects observed replacement; a trusted parent directory is still
    required to bind the report to the scanner that created it.
    """
    # O_PATH pins the object without opening an unexpected device for I/O.
    # Reopening that pin requires trusted procfs and does not establish that
    # the containing directory is protected against privileged writers.
    path_fd = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        first = os.fstat(path_fd)
        def stamp(st):
            return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid,
                    st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        if (not stat.S_ISREG(first.st_mode) or first.st_nlink != 1 or
                first.st_size < 0 or first.st_size > limit or
                stamp(os.stat(path, follow_symlinks=False)) != stamp(first)):
            raise RuntimeError("scanner report identity or size refused")
        fd = os.open(f"/proc/self/fd/{path_fd}", os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            if stamp(os.fstat(fd)) != stamp(first):
                raise RuntimeError("scanner report changed before reading")
            chunks = []
            count = 0
            while True:
                chunk = os.read(fd, min(65536, limit - count + 1))
                if not chunk:
                    break
                count += len(chunk)
                if count > limit:
                    raise RuntimeError("scanner report exceeds size limit")
                chunks.append(chunk)
            if (count != first.st_size or stamp(os.fstat(fd)) != stamp(first) or
                    stamp(os.fstat(path_fd)) != stamp(first) or
                    stamp(os.stat(path, follow_symlinks=False)) != stamp(first)):
                raise RuntimeError("scanner report changed while reading")
            return b"".join(chunks)
        finally:
            os.close(fd)
    finally:
        os.close(path_fd)


def validate_scan_report(path: Path, scanner_exit: int, expected_bytes: int,
                         expected_target: Path, *, allmatch: bool = False,
                         require_cleanup_counter: bool = False,
                         require_owned_residency: bool = False,
                         raw_report: bytes | None = None) -> dict:
    """Accept only a complete clean scan or an unskipped, explicit detection."""
    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate scanner report key: " + key)
            result[key] = value
        return result
    def reject_constant(value):
        raise ValueError("non-finite scanner report value: " + value)
    try:
        if raw_report is None:
            raw_report = read_scan_report(path, 1024 * 1024)
        if type(raw_report) is not bytes or len(raw_report) > 1024 * 1024:
            raise ValueError("invalid bounded scanner report bytes")
        report = json.loads(raw_report.decode("utf-8"),
                            object_pairs_hook=unique_object, parse_constant=reject_constant)
    except (OSError, UnicodeError, ValueError) as error:
        raise RuntimeError(f"scanner structured report missing or invalid: {error}") from error
    if not isinstance(report, dict) or type(report.get("version")) is not int or report["version"] != 1:
        raise RuntimeError("scanner structured report has unsupported format")
    for field in ("root_size", "files_scanned", "skipped_operations", "status", "verdict"):
        if type(report.get(field)) is not int:
            raise RuntimeError("scanner structured report has invalid integer field: " + field)
    if require_owned_residency:
        counts = [report.get('native_residency_observations_' + name)
                  for name in ('total', 'complete', 'empty', 'refused', 'terminal')]
        if (report.get('native_residency_backend') != 'owned-mincore-v1' or
                report.get('native_residency_terminal') is not False or
                any(type(value) is not int or value < 0 for value in counts) or
                counts[1] < 1 or counts[3:] != [0, 0] or
                counts[0] != sum(counts[1:])):
            raise RuntimeError('scanner lacks complete owned-residency observations with checked cleanup')
    # Consumed ownership requires the new native report contract. Missing is
    # not zero; an old binary cannot silently certify final worker cleanup.
    # Zero records no observed failure, not an independent cleanup witness.
    if require_cleanup_counter or "required_cleanup_failures" in report:
        cleanup_failures = report.get("required_cleanup_failures")
        if type(cleanup_failures) is not int or cleanup_failures != 0:
            raise RuntimeError("scanner required-cleanup counter is missing, invalid, or nonzero")
    if (report.get("root_size") != expected_bytes or
            report.get("target") != str(expected_target) or
            not isinstance(report.get("files_scanned"), int) or
            report["files_scanned"] < 1):
        raise RuntimeError("scanner structured report does not cover the staged root")
    if report.get("skipped_operations") != 0:
        raise RuntimeError("scanner reported skipped operations")
    if scanner_exit == 0:
        if (report.get("status") != 0 or report.get("verdict") != 0 or
                report.get("completion") != "COMPLETE"):
            raise RuntimeError("scanner success exit lacks a complete clean verdict")
    elif scanner_exit == 1:
        # Allmatch retains detections in evidence while the scan's native
        # status may be success. Never infer that mode from the report itself.
        allowed_statuses = (0, 1) if allmatch else (1,)
        if (report.get("status") not in allowed_statuses or report.get("verdict") != 2 or
                report.get("completion") != "DETECTION_TERMINATED" or
                not isinstance(report.get("last_alert"), str) or
                not report["last_alert"].strip()):
            raise RuntimeError("scanner detection exit lacks an explicit unskipped detection")
    else:
        raise RuntimeError(f"scanner failed with exit {scanner_exit}")
    return report


def explicit_allmatch(scanner_args: list[str]) -> bool:
    """Match the admitted native allmatch mode without resolving duplicates."""
    selections = []
    for arg in scanner_args:
        if arg == "--allmatch":
            selections.append(True)
        elif arg.startswith("--allmatch="):
            value = arg.partition("=")[2].lower()
            if value not in ("yes", "true", "1", "no", "false", "0"):
                raise ValueError("invalid --allmatch boolean")
            selections.append(value in ("yes", "true", "1"))
        elif arg.startswith("-") and not arg.startswith("--"):
            selections.extend(True for flag in arg[1:] if flag == "z")
    if len(selections) > 1:
        raise ValueError("supply allmatch only once, using --allmatch=value or one -z")
    return bool(selections and selections[0])


def virtual_normalization_environment(base: dict[str, str], *, enabled: bool,
                                      consumed: bool, sealed: bool,
                                      residency_backend: str, terminal: bool,
                                      stored_views: bool, zip_resident: bool,
                                      allocation_domain: bool) -> dict[str, str]:
    """Select the experimental tested path only through explicit admission.

    This is a diagnostic configuration, not evidence of complete coverage,
    continuous residency or either advertised whole-machine memory profile.
    """
    environment = dict(base)
    # Never allow a caller's inherited environment to silently select replay.
    environment.pop("CLAMAV_RAM_VIRTUAL_SCRIPT", None)
    if enabled:
        if not (consumed and sealed and residency_backend == "owned-mincore"
                and terminal and stored_views and zip_resident and allocation_domain):
            raise ValueError("virtual normalization requires consumed sealed input, "
                             "owned-mincore, terminal residency, required Stored views "
                             "and allocation-domain binding")
        environment["CLAMAV_RAM_VIRTUAL_SCRIPT"] = "1"
    return environment


def virtual_normalization_report(requested: bool) -> dict[str, bool | str]:
    """Report configuration separately from unverified runtime behavior."""
    return {
        # Retained for consumers of earlier experimental reports: this is a
        # configuration value, not evidence that any virtual scan occurred.
        "virtual_normalization_enabled": requested,
        "virtual_normalization_requested": requested,
        "virtual_normalization_actual_route": "unverified",
        "virtual_normalization_scope": "experimental, unqualified" if requested else "disabled",
    }


def scanner_report_paths(scanner_args: list[str], evidence: Path,
                         *, pre_ack_no_report: Path | None = None) -> tuple[Path | None, Path]:
    """Bind a required scan report or an absent pre-ACK report sentinel."""
    report_arguments = [value for value in scanner_args
                        if value == "--report-json" or value.startswith("--report-json=")]
    report_options = [value.split("=", 1)[1] for value in report_arguments
                      if value.startswith("--report-json=")]
    if pre_ack_no_report is not None:
        if report_arguments:
            raise ValueError("pre-ACK no-report mode must omit --report-json")
        report_path = None
        sentinel = pre_ack_no_report
    else:
        if len(report_arguments) != 1 or len(report_options) != 1:
            raise ValueError("exactly one --report-json=PATH scanner option is required")
        report_path = Path(report_options[0])
        sentinel = report_path
    if not sentinel.is_absolute() or sentinel.parent != evidence.parent:
        raise ValueError("scanner report sentinel must be a sibling of the runner evidence directory")
    if os.path.lexists(sentinel):
        raise ValueError("scanner report path already exists; fresh evidence required")
    return report_path, sentinel


def test_owned_charge(*, domain_mode, domain, root_charge, rss, producer_rss,
                      temporary, before_staging):
    """Keep RSS separate from either conservative or domain-charge accounting.

    Domain charges count pages charged to the pinned cgroup once. They are not
    a whole-host or installed-RAM measurement; the host baseline, shared pages
    charged elsewhere, platform costs and reserve need separate accounting.
    """
    if not domain_mode:
        return root_charge + rss + producer_rss + temporary, None
    if domain is None:
        raise RuntimeError('domain memory accounting requires an admitted allocation domain')
    observation = domain.experimental_memory_charge()
    charge = observation['current_bytes'] + (root_charge if before_staging else 0)
    return charge, observation


def fully_staged_domain_charge(domain, root_charge):
    """Record an obvious lower bound, not attribution of individual pages."""
    observation = domain.experimental_memory_charge()
    if observation['current_bytes'] < root_charge:
        raise RuntimeError('fully staged backing exceeds observed domain charge')
    return observation


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--ram-dir", type=Path, required=True)
    parser.add_argument("--temp-dir", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--bytes", type=int, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--host-available-floor-gib", type=int, default=4)
    parser.add_argument("--process-rss-ceiling-gib", type=int, default=32)
    parser.add_argument("--test-owned-cap-gib", type=int, default=55)
    parser.add_argument("--producer-deadline-seconds", type=int, default=3000)
    parser.add_argument("--cleanup-deadline-seconds", type=int, default=30)
    parser.add_argument("--allocation-domain-control", type=Path)
    parser.add_argument("--allocation-domain-nonce")
    parser.add_argument("--experimental-broker-heartbeat", action="store_true",
                        help="diagnostic only: fail on stale protected broker heartbeat; does not replace the pinned scan lease")
    parser.add_argument("--experimental-broker-terminal-challenge", action="store_true",
                        help="diagnostic only: request a fresh provisional broker response before success")
    parser.add_argument("--sealed-input", action="store_true",
                        help="stage directly into one kernel-sealed memfd; continuous residency remains separately unqualified")
    parser.add_argument("--terminal-residency", action="store_true",
                        help="require native root residency observations before and after final integrity verification")
    parser.add_argument("--stored-zip-views", action="store_true",
                        help="require no-copy Stored views of the fully resident consumed input")
    parser.add_argument("--experimental-virtual-normalization", action="store_true",
                        help="explicitly enable unqualified virtual normalization for the protected Stored-view configuration")
    parser.add_argument("--zip-members-resident", action="store_true",
                        help="require ClamAV's opt-in no-swap tmpfs ZIP member guard")
    parser.add_argument("--anonymous-input-fd", action="store_true",
                        help="retain an unlinked private tmpfs inode through an inherited descriptor")
    parser.add_argument("--consume-input-fd", action="store_true",
                        help="transfer the anonymous private fd exclusively using the scanner ACK protocol")
    parser.add_argument("--experimental-engine-first", action="store_true",
                        help="coordinated diagnostic only: require the shared scan lease and start the gated engine before staging; exact32 requires the pinned host controller")
    parser.add_argument("--ram-profile", choices=("40-gib", "48-gib"),
                        help="R38 host-controller RAM profile; requires a one-shot host staging permit")
    parser.add_argument("--host-controller-gate-fd", type=int,
                        help="inherited one-shot AF_UNIX SOCK_SEQPACKET staging-permit capability")
    parser.add_argument("--host-controller-gate-nonce",
                        help="fresh host-controller gate nonce")
    parser.add_argument("--host-controller-run-id",
                        help="pinned R38 host-controller run ID")
    parser.add_argument("--experimental-pre-ack-no-report", type=Path,
                        help="diagnostic only: require engine-load failure before readiness, omit --report-json, and keep this sibling report path absent")
    parser.add_argument("--scan-lease-directory", type=Path,
                        help="trusted coordinator-owned shared scan/update lease directory")
    parser.add_argument("--scan-lease-dir-dev", type=int,
                        help="independent device pin for the shared lease directory")
    parser.add_argument("--scan-lease-dir-ino", type=int,
                        help="independent inode pin for the shared lease directory")
    parser.add_argument("--scan-lease-lock-dev", type=int,
                        help="independent device pin for scan.lock")
    parser.add_argument("--scan-lease-lock-ino", type=int,
                        help="independent inode pin for scan.lock")
    parser.add_argument("--experimental-source-cache-advice", action="store_true",
                        help="diagnostic: advise release of consumed source-file cache pages")
    parser.add_argument("--experimental-domain-memory-accounting", action="store_true",
                        help="diagnostic: budget pinned cgroup charges separately from whole-process RSS")
    parser.add_argument("--experimental-db-directory", type=Path,
                        help="diagnostic: observe one explicit read-only database mount around engine loading")
    parser.add_argument("--experimental-db-sha256",
                        help="independent expected database-observation SHA-256")
    parser.add_argument("--experimental-db-max-bytes", type=int,
                        help="maximum bytes to read in each database observation")
    parser.add_argument("--native-manifest", type=Path,
                        help="reviewed RAM-native-closure-v1 JSON; required for consumed mode")
    parser.add_argument("--native-manifest-sha256",
                        help="independently supplied expected manifest SHA256; never learned from maps")
    parser.add_argument("--residency-backend", choices=("cachestat", "owned-mincore"), default="cachestat")
    parser.add_argument("--residency-bridge", type=Path)
    parser.add_argument("--residency-bridge-sha256")
    parser.add_argument("--initial-userns-fd", type=int)
    parser.add_argument("--initial-userns-dev", type=int)
    parser.add_argument("--initial-userns-ino", type=int)
    parser.add_argument("--observer-gate-fd", type=int)
    parser.add_argument("--observer-gate-dev", type=int)
    parser.add_argument("--observer-gate-ino", type=int)
    parser.add_argument("--observer-gate-sha256")
    # Internal, opt-in qualification handoff; absent in ordinary raw scans.
    parser.add_argument("--stage-phase-path", type=Path)
    parser.add_argument("--stage-phase-dev", type=int)
    parser.add_argument("--stage-phase-ino", type=int)
    parser.add_argument("--stage-phase-nonce")
    parser.add_argument("--stage-presence-path", type=Path)
    parser.add_argument("--stage-presence-dev", type=int)
    parser.add_argument("--stage-presence-ino", type=int)
    parser.add_argument("scanner", type=Path)
    parser.add_argument("scanner_args", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    try:
        validate_engine_first_profile(args)
    except ValueError as error:
        parser.error(str(error))
    backing_limit_bytes = r38_backing_limit_bytes(args)
    try:
        virtual_normalization_environment(
            {}, enabled=args.experimental_virtual_normalization,
            consumed=args.consume_input_fd, sealed=args.sealed_input,
            residency_backend=args.residency_backend, terminal=args.terminal_residency,
            stored_views=args.stored_zip_views, zip_resident=args.zip_members_resident,
            allocation_domain=(args.allocation_domain_control is not None and
                               args.allocation_domain_nonce is not None))
    except ValueError as error:
        parser.error(str(error))
    stage_phase_settings = (args.stage_phase_path, args.stage_phase_dev,
                            args.stage_phase_ino, args.stage_phase_nonce,
                            args.stage_presence_path, args.stage_presence_dev,
                            args.stage_presence_ino)
    if any(v is not None for v in stage_phase_settings) and any(v is None for v in stage_phase_settings):
        parser.error("stage phase requires path, dev, ino and nonce")
    if args.stage_phase_path is not None and (
            not args.stage_phase_path.is_absolute() or args.stage_phase_dev < 0 or
            args.stage_phase_ino <= 0 or len(args.stage_phase_nonce) != 64 or
            any(c not in "0123456789abcdef" for c in args.stage_phase_nonce) or
            not args.stage_presence_path.is_absolute() or args.stage_presence_dev < 0 or
            args.stage_presence_ino <= 0 or
            (args.stage_phase_dev, args.stage_phase_ino) ==
            (args.stage_presence_dev, args.stage_presence_ino)):
        parser.error("invalid stage phase identity")
    scan_lease_settings = (args.scan_lease_directory, args.scan_lease_dir_dev,
                           args.scan_lease_dir_ino, args.scan_lease_lock_dev,
                           args.scan_lease_lock_ino)
    if args.experimental_engine_first and any(value is None for value in scan_lease_settings):
        parser.error("experimental engine-first mode requires trusted directory and lock device/inode pins")
    if not args.experimental_engine_first and any(value is not None for value in scan_lease_settings):
        parser.error("scan-lease pins require experimental engine-first mode")
    if args.experimental_engine_first and (
            not args.scan_lease_directory.is_absolute() or args.scan_lease_dir_dev < 0 or
            args.scan_lease_dir_ino <= 0 or args.scan_lease_lock_dev < 0 or
            args.scan_lease_lock_ino <= 0):
        parser.error("invalid scan-lease path or device/inode pins")
    if args.experimental_engine_first and (
            not args.consume_input_fd or not args.sealed_input or not args.terminal_residency or
            args.residency_backend != 'owned-mincore' or args.allocation_domain_control is None or
            args.allocation_domain_nonce is None or args.stage_phase_path is not None or
            (args.host_controller_gate_fd is None and args.bytes > (4 << 30))):
        parser.error("experimental engine-first mode requires consumed sealed owned-mincore input, allocation domain, a scan lease, no stage interlock, and either at most 4 GiB or the pinned host gate")
    if args.host_controller_gate_fd is not None and args.experimental_db_directory is None:
        parser.error("R38 host-controller staging permit requires a pinned production database observation")
    if args.experimental_pre_ack_no_report is not None and (
            not args.experimental_engine_first or args.experimental_db_directory is None):
        parser.error("pre-ACK no-report mode requires experimental engine-first mode and a pinned database observation")
    if args.experimental_broker_heartbeat and not args.experimental_engine_first:
        parser.error("experimental broker heartbeat requires experimental engine-first mode")
    if args.experimental_broker_terminal_challenge and not args.experimental_broker_heartbeat:
        parser.error("experimental broker terminal challenge requires broker heartbeat")
    if args.experimental_source_cache_advice and not (args.experimental_engine_first and uses_domain_memory_accounting(args)):
        parser.error("experimental source cache advice requires engine-first domain accounting")
    if args.experimental_domain_memory_accounting and not args.experimental_engine_first:
        parser.error("experimental domain memory accounting requires the engine-first allocation domain")
    from largefile_ram_database_observation import validate_options as validate_database_observation
    try:
        observe_database = validate_database_observation(
            args.experimental_db_directory, args.experimental_db_sha256,
            args.experimental_db_max_bytes, args.scanner_args, args.experimental_engine_first)
    except ValueError as error:
        parser.error(str(error))
    try:
        validate_input_mode(args.anonymous_input_fd, args.consume_input_fd, args.scanner_args)
    except ValueError as error:
        parser.error(str(error))
    gate_settings = (args.observer_gate_fd, args.observer_gate_dev,
                     args.observer_gate_ino, args.observer_gate_sha256)
    if any(v is not None for v in gate_settings) and any(v is None for v in gate_settings):
        parser.error("observer gate requires all four trusted FD/dev/ino/SHA256 settings")
    if args.observer_gate_fd is not None:
        if (args.observer_gate_fd <= 2 or args.observer_gate_dev < 0 or
                args.observer_gate_ino <= 0 or len(args.observer_gate_sha256) != 64 or
                any(c not in "0123456789abcdef" for c in args.observer_gate_sha256)):
            parser.error("invalid observer gate capability/identity")
    residency_settings = (args.residency_bridge, args.residency_bridge_sha256,
                          args.initial_userns_fd, args.initial_userns_dev, args.initial_userns_ino)
    if args.residency_backend == "owned-mincore":
        if not args.consume_input_fd or any(value is None for value in residency_settings):
            parser.error("owned-mincore requires consumed-input mode, an independently hashed bridge, and trusted host namespace FD/dev/ino")
        if args.initial_userns_fd <= 2:
            parser.error("trusted namespace capability must be an inherited descriptor >2")
    elif any(value is not None for value in residency_settings):
        parser.error("bridge and namespace settings require explicit owned-mincore selection")
    if (args.allocation_domain_control is None) != (args.allocation_domain_nonce is None):
        parser.error("allocation domain requires control path and fresh nonce")
    if args.allocation_domain_control is not None and not args.sealed_input:
        parser.error("allocation domain requires direct sealed input")
    if args.sealed_input and not args.terminal_residency:
        parser.error("sealed input requires terminal residency and consumed owned-mincore mode")
    if args.terminal_residency and (not args.consume_input_fd or args.residency_backend != "owned-mincore"):
        parser.error("terminal residency requires consumed input and owned-mincore backend")
    if args.stored_zip_views and (not args.consume_input_fd or not args.zip_members_resident):
        parser.error("--stored-zip-views requires --consume-input-fd and --zip-members-resident")
    if args.consume_input_fd and (args.native_manifest is None or args.native_manifest_sha256 is None):
        parser.error("--consume-input-fd requires --native-manifest and --native-manifest-sha256; no inferred native pins")
    if (args.native_manifest is None) != (args.native_manifest_sha256 is None):
        parser.error("native manifest path and SHA256 must be supplied together")
    if args.native_manifest_sha256 is not None and (len(args.native_manifest_sha256) != 64 or
            any(c not in "0123456789abcdef" for c in args.native_manifest_sha256)):
        parser.error("expected native-manifest lowercase SHA256")
    if not 1 <= args.process_rss_ceiling_gib <= 32:
        parser.error("process RSS ceiling must be between 1 and 32 GiB inclusive")
    if not 1 <= args.test_owned_cap_gib <= 55:
        parser.error("test-owned RAM cap must be between 1 and 55 GiB inclusive")
    if (args.experimental_engine_first and args.host_controller_gate_fd is None and
            (args.process_rss_ceiling_gib > 2 or args.test_owned_cap_gib > 2)):
        parser.error("small engine-first diagnostics require process RSS and test-owned caps at or below 2 GiB")
    if not 1 <= args.host_available_floor_gib <= 55:
        parser.error("host available-memory floor must be between 1 and 55 GiB inclusive")
    if sys.platform != "linux" or args.bytes <= 0:
        parser.error("Linux and positive size required")
    if not 1 <= args.producer_deadline_seconds <= 3000 or not 1 <= args.cleanup_deadline_seconds <= 240:
        parser.error("producer work must be 1..3000s and cleanup 1..240s")
    if len(args.sha256) != 64 or any(c not in "0123456789abcdef" for c in args.sha256):
        parser.error("expected lowercase SHA-256")
    if (args.zip_members_resident or args.consume_input_fd) and has_archive_override(args.scanner_args):
        parser.error("ZIP member residency requires the default archive scanning setting; omit --scan-archive")
    try:
        report_path, scanner_report_sentinel = scanner_report_paths(
            args.scanner_args, args.evidence,
            pre_ack_no_report=args.experimental_pre_ack_no_report)
    except ValueError as error:
        parser.error(str(error))
    if os.path.lexists(args.evidence):
        parser.error("evidence path already exists")
    # Perform root-size/type admission before RAM capacity checks, evidence
    # creation, staging allocation, payload reads, or scanner startup. A later
    # opened source is revalidated against this receipt before staging.
    try:
        with open_admitted_source(args.source, args.bytes, backing_limit_bytes) as source_reader:
            source_preflight = source_admission_snapshot(source_reader, args.bytes, backing_limit_bytes)
    except (OSError, RuntimeError) as error:
        parser.error(f"root admission refused: {error}")
    if not all(tmpfs(path) for path in (args.ram_dir, args.temp_dir)):
        parser.error("both staging and scanner temporary directories must be tmpfs")
    if args.consume_input_fd and not args.sealed_input and args.ram_dir.stat().st_dev != args.temp_dir.stat().st_dev:
        parser.error("consumed physical-accounting mode requires staging/temp on the same private tmpfs")
    try:
        require_no_swap()  # Strict metadata/close check before any staging allocation.
    except (OSError, RuntimeError) as error:
        parser.error(f"swap prerequisite failed: {error}")
    if not args.sealed_input and shutil.disk_usage(args.ram_dir).free < args.bytes:
        parser.error("insufficient free tmpfs space")
    if meminfo()["MemAvailable"] < args.bytes + args.host_available_floor_gib * (1 << 30):
        parser.error("insufficient available host RAM for full staging and safety floor")
    args.evidence.mkdir(parents=False)
    run_dir = args.ram_dir / f"clamav-ram-raw-{uuid.uuid4().hex}"
    staged = run_dir / "input.bin"
    process = None
    process_owner = {'process': None}
    adoption = None
    budget = None
    retained_fd = None
    handoff = None
    capture = None
    native_guard = None
    residency_backend = None
    allocation_domain = None
    namespace_fd = None
    observer_gate = None
    stage_phase = None
    stage_presence = None
    engine_gate_parent = None
    engine_gate_child = None
    host_controller_gate = None
    lease = None
    worker_lease_fd = None
    bridge_cleanup_ok = True
    peak_observer_rss = 0
    descriptor_cleanup_ok = True
    run_dir_created = False
    result = 2
    temp_baseline = shutil.disk_usage(args.temp_dir).used
    root_charge = ((args.bytes + os.sysconf("SC_PAGESIZE") - 1) // os.sysconf("SC_PAGESIZE")
                   * os.sysconf("SC_PAGESIZE")) if args.sealed_input else args.bytes
    child_rss_baseline_kb = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    report = {"source": str(args.source), "staged": str(staged),
              "expected_bytes": args.bytes, "expected_sha256": args.sha256,
              "root_size_limit_bytes": backing_limit_bytes,
              "source_admission_before_staging": source_preflight,
              "process_rss_ceiling_bytes": args.process_rss_ceiling_gib << 30,
              "test_owned_cap_bytes": args.test_owned_cap_gib << 30,
              "temporary_baseline_bytes": temp_baseline,
              "backing_kind": "sealed_memfd" if args.sealed_input else "private_tmpfs_file",
              "root_physical_charge_bytes": root_charge,
              "kernel_seals_required": args.sealed_input,
              "source_cache_advice_requested": args.experimental_source_cache_advice,
              "allocation_domain_required": args.allocation_domain_control is not None,
              "zip_members_resident_required": args.zip_members_resident or args.consume_input_fd,
              "anonymous_input_fd": args.anonymous_input_fd,
              "consume_input_fd": args.consume_input_fd,
              "ram_profile": args.ram_profile,
              "host_controller_gate_required": args.host_controller_gate_fd is not None,
              "host_controller_gate_closed": args.host_controller_gate_fd is None,
              "samples": [], "errors": [], "timeline_ns": {}, "status": "incomplete",
              "scanner_report_mode": ("expected_absent_before_engine_ready"
                                      if report_path is None else "required_json_result"),
              "qualification": False, "native_manifest_sha256": args.native_manifest_sha256,
              "test_owned_accounting_scope": ("sampled allocation-domain cgroup charges; host baseline, external shared charges, and the host supervisor are accounted separately"
                  if uses_domain_memory_accounting(args) else "conservative backing plus RSS plus temporary"),
              "whole_RSS_scope": "producer_plus_all_owned_descendants; external_supervisor_not_measured"}
    def allocation_check():
        budget.check()
        if lease is not None:
            lease.validate_active_marker()
        if allocation_domain is not None:
            allocation_domain.check()
    def observe_input(target, descriptor=False):
        nonlocal bridge_cleanup_ok
        call = inspect_fd if descriptor else inspect
        if residency_backend is None:
            return call(target, args.bytes, args.sha256)
        # An unexpected Python failure may prevent publication of native state.
        # Never infer checked input-backing cleanup from absent diagnostics.
        bridge_cleanup_ok = False
        try:
            if args.sealed_input:
                if not descriptor: raise RuntimeError("sealed input requires descriptor observation")
                observed = call(target, args.bytes, args.sha256, backend=residency_backend,
                                kernel_seals_required=True)
            else:
                observed = call(target, args.bytes, args.sha256, backend=residency_backend)
        except BaseException as error:
            diagnostic = getattr(error, 'observation', None)
            report['producer_residency_failure'] = (dict(diagnostic) if diagnostic is not None else
                {'passed': False, 'cleanup_success': False, 'custody': 'unconfirmed',
                 'reason': 'verifier did not publish a complete bridge observation'})
            bridge_cleanup_ok = (report['producer_residency_failure'].get('cleanup_success') is True and
                                 'python_descriptor_close_error' not in report['producer_residency_failure'])
            raise
        bridge_cleanup_ok = observed['residency_observation'].get('cleanup_success') is True
        report.setdefault('producer_residency_observations', []).append(observed['residency_observation'])
        if not bridge_cleanup_ok:
            raise RuntimeError('owned residency did not confirm bridge resource cleanup')
        return observed
    try:
        budget = ProducerBudget(args.producer_deadline_seconds)
        budget.start()
        if args.experimental_engine_first:
            lease, lease_receipt = acquire_scan_lease(args)
            report['scan_update_lease'] = lease_receipt
        if args.host_controller_gate_fd is not None:
            from largefile_ram_host_controller_gate import HostControllerGate
            host_controller_gate = HostControllerGate(
                args.host_controller_gate_fd, args.host_controller_gate_nonce,
                args.host_controller_run_id)
            report['host_controller_gate_closed'] = False
        if args.observer_gate_fd is not None:
            from largefile_ram_observer_coordination import ObservationGate
            # Defer producer cancellation through descriptor publication, as
            # for native process publication. The same deadline is checked next.
            budget.publishing = True
            try:
                observer_gate = ObservationGate.__new__(ObservationGate)
                observer_gate.fd = None
                observer_gate.__init__(args.observer_gate_fd, device=args.observer_gate_dev,
                                       inode=args.observer_gate_ino, sha256=args.observer_gate_sha256)
            finally:
                budget.publishing = False
            budget.check()
            report['observer_coordination'] = {
                'identity': dict(observer_gate.identity),
                'scope': 'source RSS reads only; coordinator separately holds the shared scan/update lease',
                'deadline': 'unchanged25ms including acquisition and release',
                'freeze_guarantee': False}
        adoption = ObserverAdoptionLease()
        report['observer_adoption'] = adoption.record
        adoption.setup()  # BEFORE any staging, scanner spawn or ownership ACK.
        if args.native_manifest is not None:
            native_guard = NativeManifest(args.native_manifest, args.native_manifest_sha256, args.scanner, budget.check)
            report['native_prehashed_files'] = native_guard.files
        if args.residency_backend == 'owned-mincore':
            from largefile_ram_owned_backend import OwnedMincoreBackend
            # Own this duplicate only. The externally supplied capability stays
            # borrowed; the same stable duplicate is inherited by the scanner.
            namespace_fd = os.dup(args.initial_userns_fd)
            residency_backend = OwnedMincoreBackend(args.residency_bridge,
                args.residency_bridge_sha256, namespace_fd,
                args.initial_userns_dev, args.initial_userns_ino)
            report['residency_backend'] = {'method': 'linux-owned-mincore-bridge-v1',
                'bridge_sha256': args.residency_bridge_sha256,
                'namespace_dev': args.initial_userns_dev, 'namespace_ino': args.initial_userns_ino,
                'namespace_authority': 'trusted external host launcher; equality alone is not provenance'}
        budget.check()
        if args.allocation_domain_control is not None:
            from largefile_ram_allocation_domain import AllocationDomain
            report["allocation_domain_attempted"] = True
            allocation_domain = AllocationDomain(args.allocation_domain_control,
                args.allocation_domain_nonce, args.evidence,
                {"bytes": args.bytes, "sha256": args.sha256, "metadata": source_preflight},
                args.test_owned_cap_gib << 30,
                (args.initial_userns_dev, args.initial_userns_ino), budget.check,
                experimental_broker_heartbeat=args.experimental_broker_heartbeat)
            report["allocation_domain"] = allocation_domain.receipt
            if args.experimental_broker_heartbeat:
                report["allocation_domain"]["broker_heartbeat_scope"] = (
                    "experimental sampled liveness only; not lease ownership or watchdog")
            budget.publishing = True
            try:
                allocation_domain.open_native()
            finally:
                budget.publishing = False
            budget.check()
        allocation_check()
        if args.experimental_engine_first:
            # The pinned scan/update lease now spans engine startup through
            # cleanup. Loaded-database identity and machine-wide exclusion
            # remain unproven; this is still diagnostic-only.
            report['engine_first'] = {'scope': ('R38 host-gated control or exact32 diagnostic; not qualification'
                                               if host_controller_gate is not None else
                                               'coordinated up-to-4-GiB diagnostic; not qualification'),
                                      'lease_verified': False, 'database_identity_bound': False,
                                      'database_load_attestation_required': host_controller_gate is not None,
                                      'engine_ready': False, 'budget_admitted': False,
                                      'commit_sent': False}
            report['terminal_residency_required'] = True
            if observe_database:
                from largefile_ram_database_observation import observe as observe_database_directory
                database_before = observe_database_directory(
                    args.experimental_db_directory, byte_limit=args.experimental_db_max_bytes,
                    check=allocation_check)
                report['engine_first']['database_observation_before'] = database_before
                if database_before['sha256'] != args.experimental_db_sha256:
                    raise RuntimeError('database observation differs from independently supplied identity')
            with open_admitted_source(args.source, args.bytes, backing_limit_bytes) as source_reader:
                if source_admission_snapshot(source_reader, args.bytes, backing_limit_bytes) != source_preflight:
                    raise RuntimeError('source changed before engine startup')
                run_dir.mkdir(mode=0o700)
                run_dir_created = True
                retained_fd = os.memfd_create('clamav-resident-root', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
                os.fchmod(retained_fd, 0o600)
                staged.symlink_to(f'/proc/self/fd/{retained_fd}')
                report['timeline_ns']['empty_backing_created'] = time.time_ns()
                report['ownership_transfer'] = {'source_charge_bytes': args.bytes,
                                                'retirement_enabled': None,
                                                'retirement_observation': 'not_independently_observed'}
                report['producer_cleanup_scope'] = 'staging_names_and_parent_descriptors_only'
                handoff = ConsumedInputHandoff(retained_fd, staged, report['ownership_transfer'],
                                               report['timeline_ns'])
                retained_fd = None
                handoff.prepare()
                engine_gate_parent, engine_gate_child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                engine_gate_parent.setblocking(False)
                gate_nonce = secrets.token_hex(32)
                if lease is None:
                    raise RuntimeError('engine-first worker cannot start without its coordinator lease')
                worker_lease_fd = lease.duplicate_for_worker()
                lease_device, lease_inode = lease.lock_identity
                command = [str(args.scanner), *args.scanner_args, f'--tempdir={args.temp_dir}',
                           *handoff.scanner_options(args.bytes, args.sha256),
                           '--ram-residency=owned-mincore-v1',
                           f'--ram-initial-userns-fd={namespace_fd}',
                           f'--ram-initial-userns-dev={args.initial_userns_dev}',
                           f'--ram-initial-userns-ino={args.initial_userns_ino}',
                           *allocation_domain.native_options(), '--ram-sealed-input=required',
                           '--ram-terminal-residency=required',
                           f'--ram-scan-lease-fd={worker_lease_fd}',
                           f'--ram-scan-lease-dev={lease_device}',
                           f'--ram-scan-lease-ino={lease_inode}',
                           f'--ram-engine-gate-fd={engine_gate_child.fileno()}',
                           '--ram-engine-gate-nonce=' + gate_nonce]
                if args.stored_zip_views:
                    command.append('--ram-stored-view=required')
                    report['stored_member_policy'] = 'required_resident_view'
                command.append(str(staged))
                scanner_env = virtual_normalization_environment(
                    dict(os.environ), enabled=args.experimental_virtual_normalization,
                    consumed=True, sealed=True, residency_backend=args.residency_backend,
                    terminal=True, stored_views=args.stored_zip_views,
                    zip_resident=args.zip_members_resident, allocation_domain=True)
                scanner_env['CLAMAV_RAM_RESIDENT_ZIP'] = '1'
                report.update(virtual_normalization_report(args.experimental_virtual_normalization))
                budget.check()
                spawn_ns = time.monotonic_ns()
                budget.publishing = True
                try:
                    inherited_fds = (handoff.data_fd, handoff.ack_read, namespace_fd,
                                     allocation_domain.native_fd, engine_gate_child.fileno(),
                                     worker_lease_fd)
                    process_owner['process'] = subprocess.Popen(
                        command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        start_new_session=True, env=scanner_env, close_fds=True, pass_fds=inherited_fds)
                    process = process_owner['process']
                finally:
                    budget.publishing = False
                    if worker_lease_fd is not None:
                        fd, worker_lease_fd = worker_lease_fd, None
                        try:
                            os.close(fd)
                            report['worker_lease_duplicate_closed'] = True
                        except OSError as error:
                            report['worker_lease_duplicate_close_error'] = str(error)
                            raise RuntimeError('coordinator could not close its worker lease duplicate') from error
                engine_gate_child.close()
                engine_gate_child = None
                capture = BoundedCapture.__new__(BoundedCapture)
                capture.__init__(process, args.evidence)
                budget.check()
                try:
                    ready = native_guard.ready(process, spawn_ns, int(budget.deadline * 1000000000),
                                               budget.check, capture)
                    report['native_preACK'] = ready
                except Exception:
                    report['native_preACK_failure_observation'] = native_guard.last_observation
                    raise
                report['allocation_scanner_preACK'] = allocation_domain.check_member(process.pid, ready['start_ticks'])
                wait_engine_gate_ready(engine_gate_parent, gate_nonce, process, capture, allocation_check)
                if args.experimental_pre_ack_no_report is not None:
                    raise RuntimeError('scanner reached engine readiness in pre-ACK no-report mode')
                lease.validate_active_marker()
                report['engine_first']['lease_verified'] = True
                report['scan_update_lease']['worker_verified_before_engine_ready'] = True
                report['engine_first']['engine_ready'] = True
                report['timeline_ns']['engine_ready'] = time.time_ns()
                if observe_database:
                    if process.poll() is not None:
                        raise RuntimeError('engine exited before database reobservation')
                    database_after = observe_database_directory(
                        args.experimental_db_directory, byte_limit=args.experimental_db_max_bytes,
                        check=allocation_check)
                    report['engine_first']['database_observation_after'] = database_after
                    if database_after != database_before or process.poll() is not None:
                        raise RuntimeError('database changed or engine exited during loading observation')
                    report['engine_first']['database_identity_bound'] = True
                    report['engine_first']['database_identity_scope'] = (
                        'pinned read-only directory and explicit --database path observed unchanged '
                        'before and after engine readiness; exact loaded-byte consumption is not independently proven')
                if host_controller_gate is not None:
                    if database_after is None or database_before != database_after:
                        raise RuntimeError('database-load attestation lacks a stable before/after directory identity')
                    database_attestation = capture.wait_for_database_load_attestation(
                        process, allocation_check, timeout_seconds=5.0)
                    database_attestation['database_directory_sha256'] = database_after['sha256']
                    database_attestation['database_observation_stable_before_after'] = True
                    report['database_load_attestation'] = database_attestation
                    report['engine_first']['database_load_attestation_bound'] = True
                allocation_domain.check_member(process.pid, ready['start_ticks'])
                native_guard.check_paths()
                require_no_swap()
                rss, observed = scanner_tree_rss_observation(process, check=budget.check, gate=observer_gate)
                producer_rss = observed['observer_rss_bytes']
                if type(producer_rss) is not int or producer_rss <= 0:
                    raise RuntimeError('unknown producer RSS at engine admission')
                available = meminfo()['MemAvailable']
                temporary = temporary_bytes(shutil.disk_usage(args.temp_dir).used, temp_baseline,
                                            root_charge, False)
                admission_charge, domain_charge = test_owned_charge(
                    domain_mode=uses_domain_memory_accounting(args), domain=allocation_domain,
                    root_charge=root_charge, rss=rss, producer_rss=producer_rss,
                    temporary=temporary, before_staging=True)
                if (available < args.bytes + (args.host_available_floor_gib << 30) or
                        rss + producer_rss >= args.process_rss_ceiling_gib << 30 or
                        admission_charge > args.test_owned_cap_gib << 30):
                    raise RuntimeError('loaded-engine diagnostic budget refused before staging')
                report['engine_first']['budget_admitted'] = True
                report['engine_first']['admission'] = {'scanner_tree_rss_bytes': rss,
                    'producer_rss_bytes': producer_rss, 'available_bytes': available,
                    'temporary_bytes': temporary, 'root_charge_bytes': root_charge,
                    'test_owned_charge_bytes': admission_charge, 'domain_charge': domain_charge,
                    'scope': 'sampled diagnostic only; no installed-memory proof'}
                def engine_staging_check():
                    allocation_check()
                    require_no_swap()
                    if process.poll() is not None:
                        raise RuntimeError('engine exited during staging')
                    allocation_domain.check_member(process.pid, ready['start_ticks'])
                    native_guard.check_paths()
                    capture.pump(0)
                    stage_rss, stage_observed = scanner_tree_rss_observation(
                        process, check=budget.check, gate=observer_gate)
                    stage_producer_rss = stage_observed['observer_rss_bytes']
                    if type(stage_producer_rss) is not int or stage_producer_rss <= 0:
                        raise RuntimeError('unknown producer RSS during engine-first staging')
                    stage_temporary = temporary_bytes(shutil.disk_usage(args.temp_dir).used,
                                                       temp_baseline, root_charge, False)
                    stage_charge, _ = test_owned_charge(
                        domain_mode=uses_domain_memory_accounting(args), domain=allocation_domain,
                        root_charge=root_charge, rss=stage_rss, producer_rss=stage_producer_rss,
                        temporary=stage_temporary, before_staging=False)
                    if (stage_rss + stage_producer_rss >= args.process_rss_ceiling_gib << 30 or
                            stage_charge > args.test_owned_cap_gib << 30 or
                            meminfo()['MemAvailable'] < args.host_available_floor_gib << 30):
                        raise RuntimeError('diagnostic budget crossed during engine-first staging')
                if host_controller_gate is not None:
                    if not observe_database or database_after is None:
                        raise RuntimeError('host-controller staging permit lacks the post-load database observation')
                    gate_payload = host_controller_gate_payload(
                        args=args, process=process, ready=ready, lease=lease,
                        lease_receipt=lease_receipt, allocation_domain=allocation_domain,
                        source_preflight=source_preflight,
                        database_observation_sha256=database_after['sha256'],
                        budget={
                            'available_bytes': available,
                            'scanner_tree_rss_bytes': rss,
                            'producer_rss_bytes': producer_rss,
                            'test_owned_charge_bytes': admission_charge,
                            'test_owned_cap_bytes': args.test_owned_cap_gib << 30,
                            'host_available_floor_bytes': args.host_available_floor_gib << 30,
                        })
                    gate_receipt = host_controller_gate.wait_for_permit(
                        gate_payload, check=allocation_check, process=process, capture=capture)
                    report['host_controller_gate'] = gate_receipt
                    report['host_controller_gate']['permit_received'] = True
                    try:
                        host_controller_gate.close()
                    except BaseException:
                        report['host_controller_gate_close_failed'] = True
                        report['host_controller_gate_closed'] = False
                        raise
                    else:
                        host_controller_gate = None
                        report['host_controller_gate_closed'] = True
                        report['host_controller_gate']['coordinator_descriptor_closed'] = True
                    # Recheck local ownership, scanner health, resource ceilings,
                    # swap, database pins, and the held source identity after the
                    # remote permit and immediately before the first payload read.
                    engine_staging_check()
                    source_after_permit = source_admission_snapshot(
                        source_reader, args.bytes, backing_limit_bytes)
                    if source_after_permit != source_preflight:
                        raise RuntimeError('source changed after host permit; no staging permitted')
                    report['host_controller_gate'].update({
                        'post_permit_recheck': {
                            'status': 'passed',
                            'monotonic_ns': time.monotonic_ns(),
                            'source_identity_unchanged': True,
                        },
                    })
                report['timeline_ns']['ram_representation_create'] = time.time_ns()
                report['host_available_before_stage_bytes'] = available
                advice = (ExperimentalSourceCacheAdvice(source_reader.fileno(), handoff.data_fd, args.bytes)
                          if args.experimental_source_cache_advice else None)
                if advice is not None:
                    report['engine_first']['source_cache_advice'] = advice.observation()
                try:
                    stage_with_phase(args.source, staged, args.bytes, args.sha256,
                                     args.host_available_floor_gib << 30, engine_staging_check,
                                     None, None, report, source_reader=source_reader,
                                     destination_fd=handoff.data_fd,
                                     source_cache_advice=advice,
                                     max_source_bytes=backing_limit_bytes)
                finally:
                    if advice is not None:
                        report['engine_first']['source_cache_advice'] = advice.observation()
                engine_staging_check()
                report['timeline_ns']['ram_representation_complete'] = time.time_ns()
                report['host_available_after_stage_bytes'] = meminfo()['MemAvailable']
                report['residency_before_scan'] = observe_input(handoff.data_fd, descriptor=True)
                if not report['residency_before_scan']['passed']:
                    raise RuntimeError('staged input failed full-residency proof')
                require_seals(handoff.data_fd)
                engine_staging_check()
                if uses_domain_memory_accounting(args):
                    report['engine_first']['fully_staged_domain_charge'] = fully_staged_domain_charge(
                        allocation_domain, root_charge)
                    report['timeline_ns']['fully_staged_domain_charge'] = time.time_ns()
                    report['engine_first']['fully_staged_domain_breakdown'] = allocation_domain.experimental_memory_breakdown()
                native_guard.check_paths()
                scanner_input_fd = handoff.data_fd
                source_identity = dict(report['residency_before_scan'])
                commit = ('CLAMAV_ENGINE_COMMIT_V1 ' + gate_nonce + '\n').encode('ascii')
                if engine_gate_parent.send(commit) != len(commit):
                    raise RuntimeError('short engine gate commit')
                report['engine_first']['commit_sent'] = True
                commit_ns = time.monotonic_ns()
                engine_gate_parent.close()
                engine_gate_parent = None
                handoff.acknowledge(deadline_ns=min(commit_ns + ACK_NS,
                                    int(budget.deadline * 1000000000)), check=budget.check)
                report['timeline_ns']['scan_start'] = time.time_ns()
        else:
            with open_admitted_source(args.source, args.bytes, backing_limit_bytes) as source_reader:
                if source_admission_snapshot(source_reader, args.bytes, backing_limit_bytes) != source_preflight:
                    raise RuntimeError("source changed after root admission; no staging permitted")
                # Atomic private directory creation prevents another user on a
                # shared tmpfs from claiming the staging name between checks.
                run_dir.mkdir(mode=0o700)
                run_dir_created = True
                report["timeline_ns"]["ram_representation_create"] = time.time_ns()
                report["host_available_before_stage_bytes"] = meminfo()["MemAvailable"]
                if args.stage_phase_path is not None:
                    from largefile_ram_phase_interlock import PhaseInterlock, StagePresence
                    stage_phase = PhaseInterlock(args.stage_phase_path, device=args.stage_phase_dev,
                                                 inode=args.stage_phase_ino, nonce=args.stage_phase_nonce)
                    stage_presence = StagePresence(args.stage_presence_path, device=args.stage_presence_dev,
                                                   inode=args.stage_presence_ino, nonce=args.stage_phase_nonce)
                stage_options = {}
                if args.sealed_input:
                    retained_fd = os.memfd_create("clamav-resident-root", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
                    os.fchmod(retained_fd, 0o600)
                    staged.symlink_to(f"/proc/self/fd/{retained_fd}")
                    stage_options["destination_fd"] = retained_fd
                stage_with_phase(args.source, staged, args.bytes, args.sha256,
                                 args.host_available_floor_gib << 30, allocation_check,
                                 stage_phase, stage_presence, report, source_reader=source_reader,
                                 max_source_bytes=backing_limit_bytes, **stage_options)
            budget.check()  # A staged-byte loop/blocked I/O is not a hard timer.
            report["timeline_ns"]["ram_representation_complete"] = time.time_ns()
            report["host_available_after_stage_bytes"] = meminfo()["MemAvailable"]
            report["residency_before_scan"] = (observe_input(retained_fd, descriptor=True)
                                               if args.sealed_input else observe_input(staged))
            budget.check()
            if not report["residency_before_scan"]["passed"]:
                raise RuntimeError("staged input failed full-residency proof")
            if args.anonymous_input_fd and not args.sealed_input:
                report["named_residency_before_handoff"] = report["residency_before_scan"]
                retained_fd = private_fd_alias(staged, args.bytes)
                report["residency_before_scan"] = observe_input(retained_fd, descriptor=True)
                current = report["residency_before_scan"]
                original = report["named_residency_before_handoff"]
                if (not current["passed"] or current["links"] != 0 or
                        (current["device"], current["inode"]) != (original["device"], original["inode"])):
                    raise RuntimeError("anonymous staging residency or inode identity mismatch")
                report["timeline_ns"]["anonymous_handoff_ready"] = time.time_ns()
            allocation_check()
            command = [str(args.scanner), *args.scanner_args, f"--tempdir={args.temp_dir}"]
            if args.consume_input_fd:
                report["ownership_transfer"] = {"source_charge_bytes": args.bytes,
                                                "retirement_enabled": None,
                                                "retirement_observation": "not_independently_observed"}
                report["producer_cleanup_scope"] = "staging_names_and_parent_descriptors_only"
                handoff = ConsumedInputHandoff(retained_fd, staged, report["ownership_transfer"],
                                               report["timeline_ns"])
                retained_fd = None  # The handoff now owns all close responsibility.
                handoff.prepare()
                command.extend(handoff.scanner_options(args.bytes, args.sha256))
            if residency_backend is not None:
                command.extend(['--ram-residency=owned-mincore-v1',
                                f'--ram-initial-userns-fd={namespace_fd}',
                                f'--ram-initial-userns-dev={args.initial_userns_dev}',
                                f'--ram-initial-userns-ino={args.initial_userns_ino}'])
            if allocation_domain is not None:
                command.extend(allocation_domain.native_options())
            if args.sealed_input:
                require_seals(handoff.data_fd)
                command.append("--ram-sealed-input=required")
            if args.terminal_residency:
                command.append("--ram-terminal-residency=required")
                report["terminal_residency_required"] = True
            if args.stored_zip_views:
                command.append("--ram-stored-view=required")
                report["stored_member_policy"] = "required_resident_view"
            command.append(str(staged))  # Display label only in consumed mode.
            scanner_env = virtual_normalization_environment(
                dict(os.environ), enabled=args.experimental_virtual_normalization,
                consumed=args.consume_input_fd, sealed=args.sealed_input,
                residency_backend=args.residency_backend, terminal=args.terminal_residency,
                stored_views=args.stored_zip_views, zip_resident=args.zip_members_resident,
                allocation_domain=(allocation_domain is not None))
            if args.zip_members_resident or args.consume_input_fd:
                scanner_env["CLAMAV_RAM_RESIDENT_ZIP"] = "1"
            else:
                scanner_env.pop("CLAMAV_RAM_RESIDENT_ZIP", None)
            report.update(virtual_normalization_report(args.experimental_virtual_normalization))
            report["timeline_ns"]["scan_start"] = time.time_ns()
            budget.check()
            spawn_ns = time.monotonic_ns()
            budget.publishing = True
            try:
                inherited_fds = ((handoff.data_fd, handoff.ack_read) if handoff is not None
                                  else () if retained_fd is None else (retained_fd,))
                if namespace_fd is not None:
                    inherited_fds += (namespace_fd,)
                if allocation_domain is not None:
                    inherited_fds += (allocation_domain.native_fd,)
                process_owner["process"] = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                           start_new_session=True, env=scanner_env, close_fds=True,
                                           pass_fds=inherited_fds)
                process = process_owner['process']
            finally:
                budget.publishing = False
            capture = BoundedCapture.__new__(BoundedCapture)
            capture.__init__(process, args.evidence)  # Published before fallible selector/output setup.
            budget.check()  # Capture ownership precedes deferred cancellation/deadline refusal.
            if native_guard is not None:
                try:
                    ready = native_guard.ready(process, spawn_ns,
                        int(budget.deadline * 1000000000), budget.check, capture)
                    report['native_preACK'] = ready
                except Exception:
                    report['native_preACK_failure_observation'] = native_guard.last_observation
                    raise
            if allocation_domain is not None:
                report["allocation_scanner_preACK"] = allocation_domain.check_member(process.pid, ready["start_ticks"])
            if handoff is not None:
                # Keep only the inherited integer, never a duplicate payload FD.
                scanner_input_fd = handoff.data_fd
                source_identity = dict(report["residency_before_scan"])
                ack_end = min(spawn_ns + NATIVE_READY_NS,
                              ready['observed_monotonic_ns'] + ACK_NS,
                              int(budget.deadline * 1000000000))
                report['ownership_transfer']['startup_endpoint_ns'] = spawn_ns + NATIVE_READY_NS
                report['ownership_transfer']['ACK_endpoint_ns'] = ack_end
                handoff.acknowledge(deadline_ns=ack_end, check=budget.check)
        while True:
            allocation_check()
            capture.pump(0)
            try:
                rss, observation = scanner_tree_rss_observation(process, check=budget.check,
                                                                 gate=observer_gate)
            except ProcessObservationError as error:
                retain_process_sample(report, args.evidence, {
                    'time_ns': time.time_ns(), 'tree_rss_bytes': None,
                    'observation_valid': False, 'aggregate_status': 'process_observation_failed',
                    'process_observation': error.observation})
                raise
            sample = {'time_ns': time.time_ns(), 'tree_rss_bytes': rss,
                      'observer_rss_bytes': observation['observer_rss_bytes'],
                      'observation_valid': True, 'aggregate_status': 'pending',
                      'process_observation': observation}
            retain_process_sample(report, args.evidence, sample)
            try:
                root_terminal = process.poll() is not None
                temporary = temporary_bytes(shutil.disk_usage(args.temp_dir).used, temp_baseline,
                    root_charge, not args.sealed_input and
                    os.stat(args.temp_dir).st_dev == os.stat(args.ram_dir).st_dev)
                available = meminfo()['MemAvailable']
                sample.update(temporary_used_bytes=temporary, host_available_bytes=available,
                              staged_bytes=args.bytes)
                if handoff is not None:
                    sample['source_allocation_observation'] = source_allocation_observation(
                        process.pid, scanner_input_fd, source_identity)
                observer_rss = observation['observer_rss_bytes']
                if type(observer_rss) is not int or observer_rss <= 0:
                    raise RuntimeError('unknown/livezero producer RSS')
                whole_rss = rss + observer_rss
                peak_observer_rss = max(peak_observer_rss, observer_rss)
                sample['whole_job_rss_bytes'] = whole_rss
                sample['aggregate_status'] = 'complete'
            except Exception as error:
                sample.update(aggregate_status='failed', aggregate_error=str(error))
                raise
            finally:
                # Separate finalization event; acquired raw brackets were
                # durably journaled already, including when these metrics fail.
                append_jsonl(args.evidence / 'ram-raw-process-observations.jsonl',
                    {'event': 'aggregate_finalization', 'sample': sample})
            if whole_rss >= args.process_rss_ceiling_gib << 30:
                raise RuntimeError("producer+all-owned-descendant whole RSS ceiling crossed")
            owned_charge, domain_charge = test_owned_charge(
                domain_mode=uses_domain_memory_accounting(args), domain=allocation_domain,
                root_charge=root_charge, rss=rss, producer_rss=observer_rss,
                temporary=temporary, before_staging=False)
            if domain_charge is not None:
                append_jsonl(args.evidence / 'ram-domain-memory-observations.jsonl', domain_charge)
            if owned_charge > args.test_owned_cap_gib << 30:
                raise RuntimeError("test-owned RAM accounting cap crossed")
            if available < args.host_available_floor_gib << 30:
                raise RuntimeError("host available-memory floor crossed")
            if root_terminal and not observation["any_nonterminal"]:
                report["timeline_ns"]["terminal_owned_process_observation"] = time.time_ns()
                break
            capture.pump(0.1)
        if allocation_domain is not None:
            allocation_domain.check()
            report["allocation_domain"]["producer_terminal_checked"] = True
            report["allocation_domain"]["terminal_time_ns"] = time.time_ns()
        report["scanner_exit_code"] = process.returncode
        report["timeline_ns"]["scan_end"] = time.time_ns()
        report["direct_child_peak_rss_bytes"] = (
            resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss * 1024)
        report["child_rss_baseline_bytes"] = child_rss_baseline_kb * 1024
        report["cgroup_peak_bytes"] = cgroup_peak_bytes()
        report["peak_observer_rss_bytes"] = peak_observer_rss
        report["HWM_scope"] = "max_single_child_RUSAGE_CHILDREN_plus_peak_observer; not aggregate_tree_HWM"
        if report["direct_child_peak_rss_bytes"] + peak_observer_rss >= args.process_rss_ceiling_gib << 30:
            raise RuntimeError("direct-child high-water RSS ceiling crossed")
        budget.check()
        if report_path is None:
            raise RuntimeError('pre-ACK no-report diagnostic unexpectedly reached scan-report validation')
        scanner_report_bytes = read_scan_report(report_path, 1024 * 1024)
        report["scanner_report_artifact"] = {
            "path": str(report_path), "bytes": len(scanner_report_bytes),
            "sha256": hashlib.sha256(scanner_report_bytes).hexdigest(),
            "validated": False,
            "identity_scope": "observed pathname and inode; scanner origin not independently proven"}
        report["scan_report"] = validate_scan_report(report_path, process.returncode,
                                                     args.bytes, staged,
                                                     allmatch=explicit_allmatch(args.scanner_args),
                                                     require_cleanup_counter=args.consume_input_fd,
                                                     require_owned_residency=residency_backend is not None,
                                                     raw_report=scanner_report_bytes)
        report["scanner_report_artifact"]["validated"] = True
        if args.terminal_residency:
            report["native_terminal_residency_verified"] = validate_terminal_residency(
                report["scan_report"], report["residency_before_scan"], report.get("native_preACK"),
                kernel_seals_required=args.sealed_input,
                domain=allocation_domain.receipt if allocation_domain is not None else None)
            if allocation_domain is not None:
                report["allocation_domain"]["native_domain_binding"] = True
        if handoff is not None:
            if not handoff.record["handoff_complete"]:
                raise RuntimeError("scanner report cannot substitute for a failed ownership handoff")
            handoff.record["scanner_report_validated"] = True
            report["postscan_verification"] = {
                "method": "ownership_transfer_and_checked_scanner_report",
                "independent_parent_full_residency": False,
                "independent_native_terminal_residency": bool(args.terminal_residency),
                "continuous_residency_proven": False,
                "reason": "producer relinquished the input capability before ACK; native endpoints are separately bound when required",
            }
        else:
            report["residency_after_scan"] = (observe_input(staged) if retained_fd is None
                                              else observe_input(retained_fd, descriptor=True))
            if not report["residency_after_scan"]["passed"]:
                raise RuntimeError("staged input lost residency or integrity during scan")
            if retained_fd is not None and report["residency_after_scan"]["links"] != 0:
                raise RuntimeError("anonymous input acquired an unexpected filesystem link")
        budget.check()
        if args.experimental_broker_terminal_challenge:
            def terminal_challenge_check():
                budget.check()
                capture.pump(0)
            report['engine_first']['terminal_challenge'] = allocation_domain.experimental_terminal_challenge(
                args.evidence, terminal_challenge_check)
        report["status"] = "scanner_exited"
        result = process.returncode
    except BaseException as error:
        report["error"] = str(error)
        report["errors"].append({"stage": "work", "error": repr(error)})
        report["status"] = "incomplete"
        result = 2  # Also refuse exceptions after a provisional success result.
    finally:
        process = process_owner['process']
        cleanup_end = min(time.monotonic() + args.cleanup_deadline_seconds,
                          (budget.deadline if budget is not None else time.monotonic()) + args.cleanup_deadline_seconds)
        def final_error(stage, error):
            nonlocal result
            report['errors'].append({'stage': stage, 'error': repr(error)})
            report['status'] = 'incomplete'
            result = 2
        if budget is not None:budget.cleaning = True
        for gate_name in ('engine_gate_child', 'engine_gate_parent'):
            gate = engine_gate_child if gate_name == 'engine_gate_child' else engine_gate_parent
            if gate is not None:
                try: gate.close()
                except BaseException as error: final_error(gate_name + ' close', error)
        if host_controller_gate is not None:
            gate, host_controller_gate = host_controller_gate, None
            try:
                gate.close()
                report['host_controller_gate_closed'] = (
                    report.get('host_controller_gate_close_failed') is not True)
            except BaseException as error:
                report['host_controller_gate_closed'] = False
                final_error('host-controller gate close', error)
        if worker_lease_fd is not None:
            fd, worker_lease_fd = worker_lease_fd, None
            try:
                os.close(fd)
                report['worker_lease_duplicate_closed'] = True
            except BaseException as error:
                report['worker_lease_duplicate_closed'] = False
                final_error('worker lease duplicate close', error)
        if handoff is not None:
            try:
                errors = handoff.cleanup()
                descriptor_cleanup_ok = handoff.record['parent_data_fd_closed']
                report['anonymous_descriptor_closed'] = descriptor_cleanup_ok
                if errors:raise RuntimeError(repr(errors))
            except BaseException as error:final_error('handoff descriptor cleanup',error)
        closure = {'ECHILD': False}
        try:
            closure = cleanup_owned_workers(process, adoption, cleanup_end)
            report['owned_process_cleanup'] = closure
            if adoption is not None and adoption.record['cleanup_authority']:
                if not closure['ECHILD'] or closure['intervened'] or closure['errors']:
                    raise RuntimeError('owned process cleanup unresolved/intervened/failed')
        except BaseException as error:final_error('owned process cleanup',error)
        try:
            if adoption is not None:adoption.finish(closure)
        except BaseException as error:final_error('process-local adoption restoration',error)
        # Actual EOF + fsync/close attempted independently even after sampler,
        # native status, closure or restoration failure. No uncapped fallback.
        try:
            if capture is not None:
                report['scanner_capture'] = capture.finish(cleanup_end)
                if not report['scanner_capture']['complete']:
                    raise RuntimeError('bounded scanner capture incomplete: '+repr(report['scanner_capture']['errors']))
            elif process is not None:raise RuntimeError('native spawned without published capture')
        except BaseException as error:final_error('capture terminal custody',error)
        if retained_fd is not None:
            fd, retained_fd = retained_fd, None
            try:os.close(fd);report['anonymous_descriptor_closed'] = True
            except BaseException as error:descriptor_cleanup_ok=False;final_error('anonymous descriptor close',error)
        if allocation_domain is not None:
            try:
                allocation_domain.close_native()
                report["allocation_domain"]["native_descriptor_closed"] = True
            except BaseException as error:
                final_error("allocation domain descriptor close", error)
        if observer_gate is not None:
            try:
                observer_gate.close()
                report['observer_coordination_closed'] = True
            except BaseException as error:
                report['observer_coordination_closed'] = False
                final_error('observer coordination close', error)
        if stage_phase is not None:
            try:
                stage_phase.close()
                report['stage_phase_closed'] = True
            except BaseException as error:
                report['stage_phase_closed'] = False
                final_error('stage phase close', error)
        if stage_presence is not None:
            try:
                stage_presence.close()
                report['stage_presence_closed'] = True
            except BaseException as error:
                report['stage_presence_closed'] = False
                final_error('stage presence close', error)
        if namespace_fd is not None:
            owned_namespace, namespace_fd = namespace_fd, None
            try:
                os.close(owned_namespace)
                report['producer_namespace_duplicate_closed'] = True
            except BaseException as error:
                report['producer_namespace_duplicate_closed'] = False
                final_error('producer namespace duplicate close', error)
        if run_dir_created:
            try:
                staged.unlink(missing_ok=True);run_dir.rmdir()
                report['timeline_ns']['producer_staging_names_removed' if args.consume_input_fd or not bridge_cleanup_ok else 'ram_representation_removed'] = time.time_ns()
            except BaseException as error:final_error('staging cleanup',error)
        report['staged_cleaned'] = (not os.path.lexists(staged) and not os.path.lexists(run_dir) and
                                    descriptor_cleanup_ok and bridge_cleanup_ok)
        if residency_backend is not None:
            report['producer_bridge_cleanup_complete'] = bridge_cleanup_ok
            if not bridge_cleanup_ok:
                final_error('producer proof custody', RuntimeError('native backing/mapping cleanup retained or unconfirmed; removed names do not prove release'))
        if handoff is not None:
            report['consumed_cleanup_verified_by_scanner_report'] = bool(
                handoff.record['handoff_complete'] and handoff.record['scanner_report_validated'] and
                closure.get('ECHILD') and not closure.get('intervened') and not closure.get('errors'))
            report['consumed_cleanup_verified_by_pre_ack_teardown'] = False
        if native_guard is not None:
            try:
                report['native_terminal_files'] = native_guard.terminal(budget.check)
            except BaseException as error:final_error('terminal native/manifest collection',error)
        if process is not None:
            report['terminal_native_returncode'] = process.returncode
            if result in (0,1) and process.returncode != result:
                final_error('native returncode',RuntimeError('terminal native status differs from validated report'))
        if budget is not None:
            try:
                errors = budget.close() or []
                report['producer_startup_rollback_errors'] = list(budget.startup_rollback_errors)
                report['producer_handler_restoration_errors'] = errors
                report['producer_timer_owned'] = budget.timer_owned
                if errors or budget.startup_rollback_errors or budget.timer_owned:
                    raise RuntimeError('producer timer/handler restoration incomplete')
            except BaseException as error:final_error('producer terminal timer/cancellation',error)
            # Restoration failure must not hide a cancellation recorded while
            # restoring handlers. Preserve both causes before sealing failure.
            try:budget.check()
            except BaseException as error:final_error('producer terminal cancellation',error)
        if lease is not None:
            process_cleanup_safe = (process is None or
                (closure.get('ECHILD') is True and not closure.get('intervened') and
                 not closure.get('errors')))
            capture_cleanup_safe = (process is None or
                report.get('scanner_capture', {}).get('complete') is True)
            scanner_report_absent = False
            try:
                scanner_report_absent = (report.get('scanner_report_artifact') is None and
                                         not os.path.lexists(scanner_report_sentinel))
            except OSError as error:
                report['scanner_report_absence_error'] = str(error)
            pre_ack_cleanup_safe = bool(
                handoff is not None and handoff.pre_ack_cleanup_verified() and
                report.get('consumed_cleanup_verified_by_scanner_report') is not True and
                scanner_report_absent and process_cleanup_safe and capture_cleanup_safe and
                report.get('staged_cleaned') is True and descriptor_cleanup_ok and bridge_cleanup_ok)
            if handoff is not None:
                report['consumed_cleanup_verified_by_pre_ack_teardown'] = pre_ack_cleanup_safe
            handoff_cleanup_safe = (handoff is None or
                report.get('consumed_cleanup_verified_by_scanner_report') is True or
                pre_ack_cleanup_safe)
            if report.get('consumed_cleanup_verified_by_scanner_report') is True:
                handoff_cleanup_evidence = 'validated-scanner-report'
            elif pre_ack_cleanup_safe:
                handoff_cleanup_evidence = 'no-ack-complete-teardown-no-scanner-report'
            else:
                handoff_cleanup_evidence = 'unverified'
            domain_cleanup_safe = (allocation_domain is None or
                report.get('allocation_domain', {}).get('native_descriptor_closed') is True)
            native_cleanup_safe = (native_guard is None or 'native_terminal_files' in report)
            auxiliary_cleanup_safe = all((
                report.get('host_controller_gate_closed', True),
                report.get('observer_coordination_closed', True),
                report.get('stage_phase_closed', True),
                report.get('stage_presence_closed', True),
                report.get('producer_namespace_duplicate_closed', True),
                report.get('worker_lease_duplicate_closed', True),
            ))
            release_ready = (process_cleanup_safe and capture_cleanup_safe and
                handoff_cleanup_safe and domain_cleanup_safe and native_cleanup_safe and
                auxiliary_cleanup_safe and report.get('staged_cleaned') is True and
                descriptor_cleanup_ok and bridge_cleanup_ok)
            report['scan_update_lease']['cleanup_release_predicate'] = {
                'process_tree': process_cleanup_safe,
                'scanner_capture': capture_cleanup_safe,
                'consumed_input_handoff': handoff_cleanup_safe,
                'consumed_input_handoff_evidence': handoff_cleanup_evidence,
                'allocation_domain_descriptor': domain_cleanup_safe,
                'native_terminal_collection': native_cleanup_safe,
                'auxiliary_descriptors': auxiliary_cleanup_safe,
                'staging_and_backing': report.get('staged_cleaned') is True and bridge_cleanup_ok,
                'release_ready': release_ready,
            }
            try:
                lease.validate_active_marker()
                if release_ready:
                    lease.clear_active_marker()
                    report['scan_update_lease']['active_marker_removed'] = True
                else:
                    report['scan_update_lease']['active_marker_retained'] = True
                    report['scan_update_lease']['retention_reason'] = (
                        'one or more scanner/backing cleanup predicates were not established')
            except BaseException as error:
                report['scan_update_lease']['active_marker_retained'] = True
                final_error('scan lease marker verification/removal', error)
            try:
                lease.close()
                report['scan_update_lease']['coordinator_descriptors_closed'] = True
                report['scan_update_lease']['released_after_cleanup'] = bool(
                    release_ready and report['scan_update_lease'].get('active_marker_removed'))
            except BaseException as error:
                report['scan_update_lease']['coordinator_descriptors_closed'] = False
                report['scan_update_lease']['released_after_cleanup'] = False
                final_error('scan lease descriptor close', error)
        if result in (0,1):
            if report['errors'] or report['status'] != 'scanner_exited' or not report.get('scanner_capture',{}).get('complete') or not closure.get('ECHILD'):
                final_error('terminal success predicate',RuntimeError('success requires exited/error-empty/actualEOF/ECHILD'))
        report['terminal_status'] = 'exited' if result in (0,1) and not report['errors'] else 'incomplete'
        report['frontend_returncode'] = result
        report['terminal_persistence_provisional'] = True
        # Samples/capture/native failure diagnostics survive independently of
        # failed final collection. Fresh exclusive reports, never overwrite.
        try:
            persist_report(args.evidence / 'ram-raw-scan.json',report)
            if budget is not None:budget.check()
            if time.monotonic() >= cleanup_end:raise RuntimeError('original cleanup endpoint exceeded by persistence')
            digest = hashlib.sha256(bounded_bytes(args.evidence / 'ram-raw-scan.json',32*(1<<20))).hexdigest()
            commit = {'schema':'RAM-frontend-terminal-v1','status':report['terminal_status'],
                      'frontend_returncode':result,'native_returncode':None if process is None else process.returncode,
                      'report_sha256':digest,'errors':report['errors'],'capture_complete':report.get('scanner_capture',{}).get('complete',False),
                      'ECHILD':closure.get('ECHILD',False),'qualification':False}
            persist_report(args.evidence / 'ram-raw-terminal.json',commit)
            if budget is not None:budget.check()
            if time.monotonic() >= cleanup_end:raise RuntimeError('original endpoint crossed by terminal seal')
        except BaseException as error:
            final_error('terminal persistence/final endpoint',error)
            try:persist_report(args.evidence / 'ram-raw-terminal-failure.json',report)
            except BaseException:pass  # Failed persistence is never return0/1.
    return result


if __name__ == "__main__":
    raise SystemExit(main())
