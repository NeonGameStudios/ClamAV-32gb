#!/usr/bin/env python3
import argparse
import os
import sys
import tempfile
import unittest
from pathlib import Path
from io import StringIO
from unittest import mock

import largefile_acceptance_resource_capture as capture


class AcceptanceResourceCaptureTests(unittest.TestCase):
    def test_phase_identity_rejects_oversized_and_noncanonical_numbers(self):
        for value in ("9" * 5000, "18446744073709551616", "01"):
            with self.subTest(value=value[:30]), self.assertRaises(capture.CaptureError):
                capture.parse_phase_event(f"scan-start\t{value}\t0\t1")
        with self.assertRaises(capture.CaptureError):
            capture.parse_phase_event("scan-start\t0\t4294967296\t1")

    def test_phase_file_over_cap_is_refused(self):
        with tempfile.TemporaryDirectory(prefix="largefile-phase-") as directory:
            phase = Path(directory) / "phase"
            phase.write_bytes(b"x" * (1024 * 1024 + 1))
            with self.assertRaisesRegex(capture.CaptureError, "size limit"):
                capture.phase_events(phase)

    def test_non_ascii_phase_identity_fails_before_ack_creation(self):
        with self.assertRaises(capture.CaptureError):
            capture.parse_phase_event("scan-start\t١\t0\t1")
        with tempfile.TemporaryDirectory(prefix="largefile-ack-") as directory:
            ack = Path(directory) / "ack"
            with self.assertRaises(capture.CaptureError):
                capture.write_phase_ack(ack, "scan-start\t١\t0\t1")
            self.assertFalse(os.path.lexists(ack))

    def test_phase_ack_writes_checked_regular_file(self):
        with tempfile.TemporaryDirectory(prefix="largefile-ack-") as directory:
            ack = Path(directory) / "ack"
            capture.write_phase_ack(ack, "scan-start\t0\t0\t1")
            self.assertEqual(ack.read_text(encoding="ascii"), "scan-start\t0\t0\t1\n")
            with self.assertRaises(capture.CaptureError):
                capture.write_phase_ack(ack, "different-event")
            self.assertEqual(ack.read_text(encoding="ascii"), "scan-start\t0\t0\t1\n")

    def test_phase_ack_refuses_symlink_without_truncating_target(self):
        with tempfile.TemporaryDirectory(prefix="largefile-ack-") as directory:
            root = Path(directory)
            target = root / "target"
            target.write_text("retain", encoding="ascii")
            ack = root / "ack"
            ack.symlink_to(target)
            with self.assertRaises(capture.CaptureError):
                capture.write_phase_ack(ack, "scan-start\t0\t0\t1")
            self.assertEqual(target.read_text(encoding="ascii"), "retain")

    @unittest.skipUnless(hasattr(os, "mkfifo") and hasattr(os, "O_NONBLOCK"), "FIFO unavailable")
    def test_phase_ack_refuses_fifo_even_with_reader(self):
        with tempfile.TemporaryDirectory(prefix="largefile-ack-") as directory:
            ack = Path(directory) / "ack"
            os.mkfifo(ack)
            reader = os.open(ack, os.O_RDONLY | os.O_NONBLOCK)
            try:
                with self.assertRaises(capture.CaptureError):
                    capture.write_phase_ack(ack, "scan-start\t0\t0\t1")
                self.assertEqual(os.read(reader, 32), b"")
            finally:
                os.close(reader)

    def test_short_limit_case_waits_for_a_real_start_boundary_sample(self):
        self.assert_short_start_boundary('clamscan', 'file',
            'clamscan:file:limit-edge', 34359738369, 2)

    def test_short_fuzzy_case_waits_for_a_real_start_boundary_sample(self):
        self.assert_short_start_boundary('matcher', 'fuzzy-image',
            'matcher:fuzzy-image:required-behavior', 25476, 1)

    def assert_short_start_boundary(self, kind, identifier, case_id, size, exit_code):
        # The scanner may reject a known-size input before an external procfs
        # sampler can start. Model the existing scanner rendezvous and make
        # sampling deliberately slower than the command's remaining lifetime.
        script = (
            "import os, sys, time\n"
            f"event = 'scan-start\\t0\\t0\\t{size}\\n'\n"
            "phase = os.environ['CLAMAV_LARGEFILE_RESOURCE_PHASE_FILE']\n"
            "ack = os.environ['CLAMAV_LARGEFILE_RESOURCE_PHASE_ACK_FILE']\n"
            "with open(phase, 'a') as stream:\n"
            "    stream.write(event)\n"
            "deadline = time.monotonic() + 5\n"
            "while time.monotonic() < deadline:\n"
            "    try:\n"
            "        with open(ack) as stream:\n"
            "            if stream.read() == event:\n"
            "                os.unlink(ack)\n"
            f"                sys.exit({exit_code})\n"
            "    except FileNotFoundError:\n"
            "        pass\n"
            "    time.sleep(0.001)\n"
            "sys.exit(125)\n"
        )
        oom = {
            "oom_events": 0, "oom_kill_events": 0,
            "oom_cgroup_count": 1, "oom_cgroup_digest": "0" * 64,
        }

        def slow_metric(pid):
            capture.time.sleep(0.05)
            return {
                "root_rss_kb": 10, "rss_kb": 10, "pss_kb": 10,
                "vas_kb": 20, "swap_kb": 0, "minor_faults": 0,
                "major_faults": 0, "read_bytes": 0, "write_bytes": 0,
                "cancelled_write_bytes": 0, "process_count": 1,
                "root_pid": pid, "sampled_pids": str(pid),
            }

        with tempfile.TemporaryDirectory(prefix="largefile-short-limit-") as directory:
            root = Path(directory)
            (root / "provenance").mkdir()
            (root / "temporary").mkdir()
            for name in ("source", "build", "config"):
                (root / name).write_text(name, encoding="utf-8")
            args = argparse.Namespace(
                evidence_root=root, source_manifest=Path("source"),
                build_identity=Path("build"), config=Path("config"),
                temporary_root=Path("temporary"),
                output=Path("provenance/resources.tsv"), phase_file=None,
                process_log=Path("provenance/scan.log"),
                sample_log=Path("provenance/samples.tsv"),
                sample_interval_ms=10, kind=kind, id=identifier,
                case_id=case_id,
                command=[sys.executable, "-c", script],
            )
            with mock.patch.object(capture, "metric_sample", side_effect=slow_metric), \
                    mock.patch.object(capture, "oom_sample", return_value=oom), \
                    mock.patch.object(capture.os, "uname", return_value=mock.Mock(
                        sysname="Linux", machine="x86_64")):
                self.assertEqual(capture.capture(args), exit_code)
            row = capture.resources.read_resources(
                root / "provenance/resources.tsv")[0]
            self.assertGreaterEqual(int(row["sample_count"]), 1)
            self.assertEqual(row["pcre_rss_peak_kb"], "-")
            self.assertEqual(row["post_pcre_rss_peak_kb"], "-")
            samples = (root / "provenance/samples.tsv").read_text().splitlines()[1:]
            self.assertTrue(any(
                line.split("\t")[2] == "workload" and
                line.split("\t")[8:11] == ["0", "0", str(size)]
                for line in samples
            ))
            self.assertFalse(any((root / "provenance").glob(".*.ack")))

    def test_limit_case_rejects_samples_without_start_boundary(self):
        self.assert_missing_start_boundary('clamscan', 'file', 'clamscan:file:limit-edge')

    def test_fuzzy_case_rejects_samples_without_start_boundary(self):
        self.assert_missing_start_boundary('matcher', 'fuzzy-image',
            'matcher:fuzzy-image:required-behavior')

    def test_short_case_rejects_marker_without_watcher_sample(self):
        # Model an early-exiting child that writes the marker but never waits
        # for the independent watcher's sample or its acknowledgement.  The
        # regular process sampler is successful, so a marker-only check would
        # incorrectly accept this case.
        with tempfile.TemporaryDirectory(prefix="largefile-marker-only-") as directory:
            root = Path(directory)
            (root / "provenance").mkdir()
            (root / "temporary").mkdir()
            for name in ("source", "build", "config"):
                (root / name).write_text(name, encoding="utf-8")
            script = (
                "import os,time\n"
                "with open(os.environ['CLAMAV_LARGEFILE_RESOURCE_PHASE_FILE'], 'a') as stream:\n"
                "    stream.write('scan-start\\t0\\t0\\t34359738369\\n')\n"
                "time.sleep(0.2)\n"
            )
            args = argparse.Namespace(
                evidence_root=root, source_manifest=Path("source"),
                build_identity=Path("build"), config=Path("config"),
                temporary_root=Path("temporary"),
                output=Path("provenance/resources.tsv"), phase_file=None,
                process_log=None, sample_log=None, sample_interval_ms=10,
                kind="clamscan", id="file", case_id="clamscan:file:limit-edge",
                command=[sys.executable, "-c", script],
            )
            metric = {
                "root_rss_kb": 10, "rss_kb": 10, "pss_kb": 10,
                "vas_kb": 20, "swap_kb": 0, "minor_faults": 0,
                "major_faults": 0, "read_bytes": 0, "write_bytes": 0,
                "cancelled_write_bytes": 0, "process_count": 1,
                "root_pid": 1, "sampled_pids": "1",
            }
            oom = {
                "oom_events": 0, "oom_kill_events": 0,
                "oom_cgroup_count": 1, "oom_cgroup_digest": "0" * 64,
            }
            with mock.patch.object(capture, "metric_sample", return_value=metric), \
                    mock.patch.object(capture, "oom_sample", return_value=oom), \
                    mock.patch.object(capture, "watch_phase_events", return_value=None):
                with self.assertRaisesRegex(ValueError, "sampled scan-start boundary"):
                    capture.capture(args)
            self.assertFalse((root / "provenance/resources.tsv").exists())

    def test_short_case_rejects_written_but_unconsumed_acknowledgement(self):
        # A successful watcher acknowledgement must not be enough if the
        # child exits without consuming it. The watcher is mocked deliberately
        # so the test isolates the collector's post-join acceptance gate.
        with tempfile.TemporaryDirectory(prefix="largefile-unconsumed-ack-") as directory:
            root = Path(directory)
            (root / "provenance").mkdir()
            (root / "temporary").mkdir()
            for name in ("source", "build", "config"):
                (root / name).write_text(name, encoding="utf-8")
            script = (
                "import os,time\n"
                "with open(os.environ['CLAMAV_LARGEFILE_RESOURCE_PHASE_FILE'], 'a') as stream:\n"
                "    stream.write('scan-start\\t0\\t0\\t34359738369\\n')\n"
                "time.sleep(0.2)\n"
            )
            args = argparse.Namespace(
                evidence_root=root, source_manifest=Path("source"),
                build_identity=Path("build"), config=Path("config"),
                temporary_root=Path("temporary"),
                output=Path("provenance/resources.tsv"), phase_file=None,
                process_log=None, sample_log=None, sample_interval_ms=10,
                kind="clamscan", id="file", case_id="clamscan:file:limit-edge",
                command=[sys.executable, "-c", script],
            )
            metric = {
                "root_rss_kb": 10, "rss_kb": 10, "pss_kb": 10,
                "vas_kb": 20, "swap_kb": 0, "minor_faults": 0,
                "major_faults": 0, "read_bytes": 0, "write_bytes": 0,
                "cancelled_write_bytes": 0, "process_count": 1,
                "root_pid": 1, "sampled_pids": "1",
            }
            oom = {
                "oom_events": 0, "oom_kill_events": 0,
                "oom_cgroup_count": 1, "oom_cgroup_digest": "0" * 64,
            }

            def watcher_with_unconsumed_ack(*watch_args):
                ack_file = watch_args[8]
                boundaries = watch_args[11]
                ack_file.write_text("scan-start\t0\t0\t34359738369\n", encoding="ascii")
                boundaries.append("scan-start")

            with mock.patch.object(capture, "metric_sample", return_value=metric), \
                    mock.patch.object(capture, "oom_sample", return_value=oom), \
                    mock.patch.object(capture, "watch_phase_events", side_effect=watcher_with_unconsumed_ack):
                with self.assertRaisesRegex(ValueError, "acknowledgement remains unconsumed"):
                    capture.capture(args)
            self.assertFalse((root / "provenance/resources.tsv").exists())

    def test_short_ack_observation_does_not_follow_dangling_symlink(self):
        with tempfile.TemporaryDirectory(prefix="largefile-ack-symlink-") as directory:
            ack = Path(directory) / "ack"
            ack.symlink_to(Path(directory) / "missing")
            with self.assertRaisesRegex(ValueError, "acknowledgement remains unconsumed"):
                capture.verify_short_start_ack_consumed(ack, ["scan-start"])

    def test_short_ack_observation_fails_closed_on_directory_open_error(self):
        with mock.patch.object(capture.os, "open", side_effect=PermissionError("denied")):
            with self.assertRaisesRegex(ValueError, "cannot inspect phase acknowledgement"):
                capture.verify_short_start_ack_consumed(Path("ack"), ["scan-start"])

    def assert_missing_start_boundary(self, kind, identifier, case_id):
        with tempfile.TemporaryDirectory(prefix="largefile-missing-start-") as directory:
            root = Path(directory)
            (root / "provenance").mkdir()
            (root / "temporary").mkdir()
            for name in ("source", "build", "config"):
                (root / name).write_text(name, encoding="utf-8")
            args = argparse.Namespace(
                evidence_root=root, source_manifest=Path("source"),
                build_identity=Path("build"), config=Path("config"),
                temporary_root=Path("temporary"),
                output=Path("provenance/resources.tsv"), phase_file=None,
                process_log=None, sample_log=None, sample_interval_ms=10,
                kind=kind, id=identifier, case_id=case_id,
                command=[sys.executable, "-c",
                         "import sys,time; time.sleep(0.1); sys.exit(2)"],
            )
            metric = {
                "root_rss_kb": 10, "rss_kb": 10, "pss_kb": 10,
                "vas_kb": 20, "swap_kb": 0, "minor_faults": 0,
                "major_faults": 0, "read_bytes": 0, "write_bytes": 0,
                "cancelled_write_bytes": 0, "process_count": 1,
                "root_pid": 1, "sampled_pids": "1",
            }
            oom = {
                "oom_events": 0, "oom_kill_events": 0,
                "oom_cgroup_count": 1, "oom_cgroup_digest": "0" * 64,
            }
            with mock.patch.object(capture, "metric_sample", return_value=metric), \
                    mock.patch.object(capture, "oom_sample", return_value=oom):
                with self.assertRaisesRegex(ValueError, "scan-start boundary"):
                    capture.capture(args)
            self.assertFalse((root / "provenance/resources.tsv").exists())

    def test_phase_protocol_tracks_only_ordered_events(self):
        with tempfile.TemporaryDirectory(prefix="largefile-resource-phase-") as directory:
            path = Path(directory) / "phase"
            path.write_text(
                "subject-map-start\t7\t0\t128\n"
                "pcre-start\t7\t0\t128\n"
                "post-pcre\t7\t0\t128\ncomplete\n", encoding="utf-8")
            self.assertEqual(capture.phase_state(path), "complete")
            path.write_text(
                "subject-map-start\t7\t0\t128\n"
                "pcre-start\t7\t0\t128\n"
                "post-pcre\t7\t0\t128\n"
                "deep-parse\t7\t0\t0\n", encoding="utf-8")
            self.assertEqual(capture.phase_state(path), "deep-parse")
            path.write_text("post-pcre\t7\t0\t128\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "without matching PCRE"):
                capture.phase_state(path)

    def test_phase_protocol_preserves_zero_root_object_identity(self):
        with tempfile.TemporaryDirectory(prefix="largefile-resource-phase-") as directory:
            path = Path(directory) / "phase"
            path.write_text(
                "scan-start\t0\t0\t128\n"
                "subject-map-start\t0\t0\t128\n"
                "pcre-start\t0\t0\t128\n"
                "post-pcre\t0\t0\t128\n"
                "deep-parse\t0\t0\t0\n", encoding="utf-8")
            self.assertEqual(
                capture.phase_event_identity("pcre-start\t0\t0\t128", path),
                (0, 0, 128),
            )
            self.assertEqual(
                capture.phase_event_identity("deep-parse\t0\t0\t0", path),
                (0, 0, 128),
            )
            self.assertEqual(
                capture.phase_snapshot(path),
                ("deep-parse", (0, 0, 128)),
            )

    def test_phase_protocol_rejects_symlink_replacement(self):
        with tempfile.TemporaryDirectory(prefix="largefile-resource-phase-") as directory:
            root = Path(directory)
            target = root / "target"
            target.write_text("subject-map-start\t7\t0\t128\n", encoding="utf-8")
            path = root / "phase"
            path.symlink_to(target)
            with self.assertRaisesRegex(ValueError, "cannot read phase protocol"):
                capture.phase_state(path)

    def test_append_phase_event_writes_terminal_event(self):
        with tempfile.TemporaryDirectory(prefix="largefile-resource-phase-") as directory:
            path = Path(directory) / "phase"
            path.write_text(
                "subject-map-start\t7\t0\t128\n"
                "pcre-start\t7\t0\t128\n"
                "post-pcre\t7\t0\t128\n", encoding="utf-8")
            capture.append_phase_event(path, "complete")
            self.assertEqual(
                path.read_text(encoding="utf-8"),
                "subject-map-start\t7\t0\t128\n"
                "pcre-start\t7\t0\t128\n"
                "post-pcre\t7\t0\t128\ncomplete\n",
            )
            self.assertEqual(capture.phase_state(path), "complete")

    def test_append_phase_event_rejects_symlink(self):
        with tempfile.TemporaryDirectory(prefix="largefile-resource-phase-") as directory:
            root = Path(directory)
            target = root / "target"
            target.write_text("post-pcre\t7\t0\t128\n", encoding="utf-8")
            path = root / "phase"
            path.symlink_to(target)
            with self.assertRaisesRegex(ValueError, "symlinked"):
                capture.append_phase_event(path, "complete")

    def test_process_log_rejects_symlink(self):
        with tempfile.TemporaryDirectory(prefix="largefile-resource-log-") as directory:
            root = Path(directory)
            (root / "provenance").mkdir()
            (root / "temporary").mkdir()
            for name in ("source", "build", "config"):
                (root / name).write_text(name, encoding="utf-8")
            target = root / "provenance/target.log"
            target.write_text("", encoding="utf-8")
            (root / "provenance/process.log").symlink_to(target)
            args = argparse.Namespace(
                evidence_root=root,
                source_manifest=Path("source"),
                build_identity=Path("build"),
                config=Path("config"),
                temporary_root=Path("temporary"),
                output=Path("provenance/resources.tsv"),
                phase_file=None,
                process_log=Path("provenance/process.log"),
                sample_interval_ms=10,
                kind="parser",
                id="CL_TYPE_DATA",
                case_id="parser:CL_TYPE_DATA:valid-complete",
                command=["synthetic-command"],
            )
            with mock.patch.object(capture.subprocess, "Popen") as start:
                with self.assertRaisesRegex(ValueError, "process log is symlinked"):
                    capture.capture(args)
            start.assert_not_called()

    def test_sample_log_rejects_symlink(self):
        with tempfile.TemporaryDirectory(prefix="largefile-resource-samples-") as directory:
            root = Path(directory)
            (root / "provenance").mkdir()
            (root / "temporary").mkdir()
            for name in ("source", "build", "config"):
                (root / name).write_text(name, encoding="utf-8")
            target = root / "provenance/target.tsv"
            target.write_text("", encoding="utf-8")
            (root / "provenance/samples.tsv").symlink_to(target)
            args = argparse.Namespace(
                evidence_root=root,
                source_manifest=Path("source"),
                build_identity=Path("build"),
                config=Path("config"),
                temporary_root=Path("temporary"),
                output=Path("provenance/resources.tsv"),
                phase_file=None,
                process_log=None,
                sample_log=Path("provenance/samples.tsv"),
                sample_interval_ms=10,
                kind="parser",
                id="CL_TYPE_DATA",
                case_id="parser:CL_TYPE_DATA:valid-complete",
                command=["synthetic-command"],
            )
            with mock.patch.object(capture.subprocess, "Popen") as start:
                with self.assertRaisesRegex(ValueError, "sample trace is symlinked"):
                    capture.capture(args)
            start.assert_not_called()

    def test_sample_trace_is_timestamped_and_root_bounded(self):
        stream = StringIO()
        with mock.patch.object(capture.time, "time_ns", return_value=123456789):
            capture.append_sample_trace(
                stream, 1, "pcre", 7, 11, 2, 101, "101,102", (7, 0, 128))
        self.assertEqual(
            stream.getvalue(),
            "1\t123456789\tpcre\t7\t11\t2\t101\t101,102\t7\t0\t128\n")

    def test_sample_trace_rejects_pid_count_or_root_mismatch(self):
        with self.assertRaisesRegex(ValueError, "invalid resource values"):
            capture.append_sample_trace(StringIO(), 1, "pcre", 7, 11, 2, 101, "102")
        with self.assertRaisesRegex(ValueError, "invalid resource values"):
            capture.append_sample_trace(StringIO(), 1, "pcre", 7, 11, 2, 101, "102,103")

    def test_metric_sample_retains_procfs_pid_set(self):
        fields = ["7", "11", "10", "12", "0", "1", "0", "0", "0", "0", "2", "101,102"]
        with mock.patch.object(capture, "run_sampler", return_value=fields):
            metric = capture.metric_sample(101)
        self.assertEqual(metric["root_pid"], 101)
        self.assertEqual(metric["sampled_pids"], "101,102")

    def test_complete_is_retained_without_fabricating_deep_parse(self):
        with tempfile.TemporaryDirectory(prefix="largefile-resource-complete-") as directory:
            root = Path(directory)
            temporary = root / "temporary"
            temporary.mkdir()
            phase = root / "phase"
            phase.write_text(
                "subject-map-start\t7\t0\t128\n"
                "pcre-start\t7\t0\t128\n"
                "post-pcre\t7\t0\t128\ncomplete\n", encoding="utf-8")
            current = {
                "sample_count": 0,
                **{field: 0 for field in capture.METRIC_FIELDS},
                "temporary_peak_bytes": 0,
                "oom_events_peak": 0,
                "oom_kill_events_peak": 0,
                "oom_cgroup_count": 0,
                "oom_cgroup_digest": "",
            }
            metric = {
                "rss_kb": 7,
                "pss_kb": 7,
                "vas_kb": 7,
                "swap_kb": 0,
                "minor_faults": 0,
                "major_faults": 0,
                "read_bytes": 0,
                "write_bytes": 0,
                "cancelled_write_bytes": 0,
                "root_rss_kb": 7,
                "process_count": 1,
                "root_pid": 1,
                "sampled_pids": "1",
            }
            oom = {
                "oom_events": 0,
                "oom_kill_events": 0,
                "oom_cgroup_count": 1,
                "oom_cgroup_digest": "0" * 64,
            }
            stream = StringIO()
            with mock.patch.object(capture, "metric_sample", return_value=metric), \
                    mock.patch.object(capture, "oom_sample", return_value=oom):
                capture.sample_row(
                    1, temporary, phase,
                    oom.copy(), current,
                    {"pcre_rss_peak_kb": None, "post_pcre_rss_peak_kb": None},
                    stream,
                )
            self.assertEqual(stream.getvalue().split("\t")[2], "complete")

    def test_sample_row_retries_when_phase_changes_during_metric_capture(self):
        with tempfile.TemporaryDirectory(prefix="largefile-resource-phase-race-") as directory:
            root = Path(directory)
            temporary = root / "temporary"
            temporary.mkdir()
            phase = root / "phase"
            phase.write_text("scan-start\t7\t0\t128\n", encoding="utf-8")
            metric = {
                "rss_kb": 10,
                "pss_kb": 10,
                "vas_kb": 10,
                "swap_kb": 0,
                "minor_faults": 0,
                "major_faults": 0,
                "read_bytes": 0,
                "write_bytes": 0,
                "cancelled_write_bytes": 0,
                "root_rss_kb": 10,
                "process_count": 1,
                "root_pid": 101,
                "sampled_pids": "101",
            }
            oom = {
                "oom_events": 0,
                "oom_kill_events": 0,
                "oom_cgroup_count": 1,
                "oom_cgroup_digest": "0" * 64,
            }
            current = {
                "sample_count": 0,
                **{field: 0 for field in capture.METRIC_FIELDS},
                "temporary_peak_bytes": 0,
                "oom_events_peak": 0,
                "oom_kill_events_peak": 0,
                "oom_cgroup_count": 0,
                "oom_cgroup_digest": "",
            }
            phase_peaks = {
                "pcre_rss_peak_kb": None,
                "post_pcre_rss_peak_kb": None,
            }
            stream = StringIO()
            metric_calls = 0

            def append_phase_during_first_metric(_pid):
                nonlocal metric_calls
                metric_calls += 1
                if metric_calls == 1:
                    with phase.open("a", encoding="utf-8") as phase_stream:
                        phase_stream.write("subject-map-start\t7\t0\t128\n")
                return metric.copy()

            with mock.patch.object(
                capture, "metric_sample", side_effect=append_phase_during_first_metric
            ), mock.patch.object(capture, "oom_sample", return_value=oom):
                capture.sample_row(
                    101, temporary, phase, oom.copy(), current, phase_peaks, stream
                )

            self.assertEqual(metric_calls, 2)
            fields = stream.getvalue().strip().split("\t")
            self.assertEqual(fields[2], "before-pcre")
            self.assertEqual(fields[8:11], ["7", "0", "128"])

    def test_phase_watcher_retains_fast_boundary_events(self):
        metric = {
            "rss_kb": 10,
            "pss_kb": 10,
            "vas_kb": 10,
            "swap_kb": 0,
            "minor_faults": 0,
            "major_faults": 0,
            "read_bytes": 0,
            "write_bytes": 0,
            "cancelled_write_bytes": 0,
            "root_rss_kb": 10,
            "process_count": 1,
            "root_pid": 1,
            "sampled_pids": "1",
        }
        oom = {
            "oom_events": 0,
            "oom_kill_events": 0,
            "oom_cgroup_count": 1,
            "oom_cgroup_digest": "0" * 64,
        }
        script = (
            "import os, time\n"
            "phase = os.environ['CLAMAV_LARGEFILE_RESOURCE_PHASE_FILE']\n"
            "for event in (\n"
            "    'scan-start\\t7\\t0\\t128',\n"
            "    'subject-map-start\\t7\\t0\\t128',\n"
            "    'pcre-start\\t7\\t0\\t128',\n"
            "    'post-pcre\\t7\\t0\\t128',\n"
            "    'deep-parse\\t7\\t0\\t0',\n"
            "    'scan-start\\t9\\t1\\t64',\n"
            "    'subject-map-start\\t9\\t1\\t64',\n"
            "    'pcre-start\\t9\\t1\\t64',\n"
            "    'post-pcre\\t9\\t1\\t64',\n"
            "    'deep-parse\\t9\\t1\\t0',\n"
            "):\n"
            "    with open(phase, 'a', encoding='ascii') as stream:\n"
            "        stream.write(event + '\\n')\n"
            "        stream.flush()\n"
            "    time.sleep(0.05)\n"
        )
        with tempfile.TemporaryDirectory(prefix="largefile-phase-watch-") as directory:
            root = Path(directory)
            (root / "provenance").mkdir()
            (root / "temporary").mkdir()
            for name in ("source", "build", "config"):
                (root / name).write_text(name, encoding="utf-8")
            args = argparse.Namespace(
                evidence_root=root,
                source_manifest=Path("source"),
                build_identity=Path("build"),
                config=Path("config"),
                temporary_root=Path("temporary"),
                output=Path("provenance/resources.tsv"),
                phase_file=Path("provenance/phase"),
                process_log=None,
                sample_log=Path("provenance/samples.tsv"),
                sample_interval_ms=100,
                kind="matcher",
                id="pcre",
                case_id="matcher:pcre:full-subject-phase-watch",
                command=[sys.executable, "-c", script],
            )
            with mock.patch.object(capture, "metric_sample", return_value=metric), \
                    mock.patch.object(capture, "oom_sample", return_value=oom), \
                    mock.patch.object(
                        capture.os, "uname",
                        return_value=mock.Mock(sysname="Linux", machine="x86_64"),
                    ):
                self.assertEqual(capture.capture(args), 0)
            trace = (root / "provenance/samples.tsv").read_text(encoding="utf-8")
            sample_rows = [line.split("\t") for line in trace.splitlines()[1:]]
            phases = [row[2] for row in sample_rows]
            self.assertEqual(
                set(phases),
                {"workload", "before-pcre", "pcre",
                 "post-pcre-before-deep-parse", "deep-parse"},
            )
            pcre_index = phases.index("pcre")
            post_index = phases.index("post-pcre-before-deep-parse")
            deep_index = phases.index("deep-parse")
            self.assertLess(pcre_index, post_index)
            self.assertLess(post_index, deep_index)
            pcre_identities = {
                tuple(row[8:11]) for row in sample_rows if row[2] == "pcre"
            }
            self.assertEqual(pcre_identities, {("7", "0", "128"), ("9", "1", "64")})
            post_identities = {
                tuple(row[8:11]) for row in sample_rows
                if row[2] == "post-pcre-before-deep-parse"
            }
            self.assertEqual(post_identities, {("7", "0", "128"), ("9", "1", "64")})
            workload_identities = {
                tuple(row[8:11]) for row in sample_rows if row[2] == "workload"
            }
            self.assertEqual(workload_identities, {("7", "0", "128"), ("9", "1", "64")})
            self.assertTrue((root / "provenance/resources.tsv").is_file())

    def test_post_pcre_boundary_waits_for_headroom(self):
        high = {
            "rss_kb": capture.POST_PCRE_RSS_BUDGET_KB + 1,
            "pss_kb": capture.POST_PCRE_RSS_BUDGET_KB + 1,
            "vas_kb": capture.POST_PCRE_RSS_BUDGET_KB + 1,
            "swap_kb": 0,
            "minor_faults": 0,
            "major_faults": 0,
            "read_bytes": 0,
            "write_bytes": 0,
            "cancelled_write_bytes": 0,
            "root_rss_kb": capture.POST_PCRE_RSS_BUDGET_KB + 1,
            "process_count": 1,
        }
        low = dict(high)
        low.update({
            "rss_kb": capture.POST_PCRE_RSS_BUDGET_KB - 1,
            "pss_kb": capture.POST_PCRE_RSS_BUDGET_KB - 1,
            "vas_kb": capture.POST_PCRE_RSS_BUDGET_KB - 1,
            "root_rss_kb": capture.POST_PCRE_RSS_BUDGET_KB - 1,
        })
        with tempfile.TemporaryDirectory(prefix="largefile-phase-ack-") as directory:
            phase_file = Path(directory) / "phase"
            phase_file.write_text(
                "subject-map-start\t7\t0\t128\n"
                "pcre-start\t7\t0\t128\n"
                "post-pcre\t7\t0\t128\n"
                "scan-start\t9\t1\t256\n",
                encoding="utf-8",
            )
            with mock.patch.object(capture, "metric_sample", side_effect=[high, low]), \
                    mock.patch.object(capture.time, "sleep"):
                measurement = capture.phase_event_measurement(
                    "post-pcre\t7\t0\t128",
                    123,
                    {"oom_cgroup_digest": "0" * 64},
                    phase_file,
                )
            self.assertIsNotNone(measurement)
            self.assertEqual(measurement[1]["rss_kb"], capture.POST_PCRE_RSS_BUDGET_KB - 1)
            self.assertEqual(measurement[4], (7, 0, 128))

    def test_deep_parse_event_identity_uses_its_own_subject_map(self):
        with tempfile.TemporaryDirectory(prefix="largefile-phase-identity-") as directory:
            phase_file = Path(directory) / "phase"
            phase_file.write_text(
                "subject-map-start\t7\t0\t128\n"
                "pcre-start\t7\t0\t128\n"
                "post-pcre\t7\t0\t128\n"
                "deep-parse\t7\t0\t0\n"
                "scan-start\t9\t1\t256\n",
                encoding="utf-8",
            )
            self.assertEqual(
                capture.phase_event_identity("deep-parse\t7\t0\t0", phase_file),
                (7, 0, 128),
            )

    def test_transitional_post_pcre_sample_counts_as_pcre(self):
        current = {
            "sample_count": 0,
            **{field: 0 for field in capture.METRIC_FIELDS},
            "temporary_peak_bytes": 0,
            "oom_events_peak": 0,
            "oom_kill_events_peak": 0,
            "oom_cgroup_count": 0,
            "oom_cgroup_digest": "",
        }
        metric = {
            "rss_kb": capture.POST_PCRE_RSS_BUDGET_KB + 1,
            "pss_kb": capture.POST_PCRE_RSS_BUDGET_KB + 1,
            "vas_kb": capture.POST_PCRE_RSS_BUDGET_KB + 1,
            "swap_kb": 0,
            "minor_faults": 0,
            "major_faults": 0,
            "read_bytes": 0,
            "write_bytes": 0,
            "cancelled_write_bytes": 0,
        }
        oom = {
            "oom_events": 0,
            "oom_kill_events": 0,
            "oom_cgroup_count": 1,
            "oom_cgroup_digest": "0" * 64,
        }
        phase_peaks = {"pcre_rss_peak_kb": None, "post_pcre_rss_peak_kb": None}
        capture.record_sample_measurement(
            metric, oom, 0, "post-pcre", oom.copy(), current, phase_peaks
        )
        self.assertEqual(phase_peaks["pcre_rss_peak_kb"], metric["rss_kb"])
        self.assertIsNone(phase_peaks["post_pcre_rss_peak_kb"])

    def test_live_sampler_failure_is_fail_closed(self):
        class FakeProcess:
            pid = 4242

            def __init__(self):
                self.alive = True

            def poll(self):
                return None if self.alive else -15

            def wait(self, timeout=None):
                self.alive = False
                return -15

        with tempfile.TemporaryDirectory(prefix="largefile-resource-capture-") as directory:
            root = Path(directory)
            (root / "provenance").mkdir()
            (root / "temporary").mkdir()
            for name in ("source", "build", "config"):
                (root / name).write_text(name, encoding="utf-8")
            args = argparse.Namespace(
                evidence_root=root,
                source_manifest=Path("source"),
                build_identity=Path("build"),
                config=Path("config"),
                temporary_root=Path("temporary"),
                output=Path("provenance/resources.tsv"),
                phase_file=None,
                process_log=None,
                sample_log=None,
                sample_interval_ms=10,
                kind="parser",
                id="CL_TYPE_DATA",
                case_id="parser:CL_TYPE_DATA:valid-complete",
                command=["synthetic-command"],
            )
            process = FakeProcess()

            def terminate(fake_process):
                fake_process.alive = False

            with mock.patch.object(capture.subprocess, "Popen", return_value=process), \
                    mock.patch.object(capture, "oom_sample", return_value={
                        "oom_events": 0,
                        "oom_kill_events": 0,
                        "oom_cgroup_count": 1,
                        "oom_cgroup_digest": "0" * 64,
                    }), \
                    mock.patch.object(
                        capture, "sample_row",
                        side_effect=capture.CaptureError("synthetic sampler failure"),
                    ), \
                    mock.patch.object(capture, "terminate_child", side_effect=terminate) as stop:
                with self.assertRaisesRegex(ValueError, "while command was alive"):
                    capture.capture(args)
            stop.assert_called_once_with(process)

    def test_sampler_classifies_only_selected_root_disappearance(self):
        result = mock.Mock(
            returncode=3,
            stderr="requested process root disappeared from procfs: 4242\n",
            stdout="",
        )
        with mock.patch.object(capture.subprocess, "run", return_value=result):
            with self.assertRaises(capture.ProcessRootDisappeared):
                capture.run_sampler(Path("metrics.py"), 4242)
            with self.assertRaises(capture.CaptureError) as other:
                capture.run_sampler(Path("metrics.py"), 4243)
        self.assertNotIsInstance(other.exception, capture.ProcessRootDisappeared)

    def test_disappeared_root_requires_confirmed_child_exit(self):
        disappeared = capture.ProcessRootDisappeared("selected root disappeared")
        exiting = mock.Mock()
        exiting.poll.return_value = None
        exiting.wait.return_value = 0
        self.assertTrue(capture.sampler_failure_raced_exit(exiting, disappeared))
        exiting.wait.assert_called_once_with(timeout=0.25)

        live = mock.Mock()
        live.poll.return_value = None
        live.wait.side_effect = capture.subprocess.TimeoutExpired("scanner", 0.25)
        self.assertFalse(capture.sampler_failure_raced_exit(live, disappeared))

        ordinary = mock.Mock()
        ordinary.poll.return_value = None
        self.assertFalse(capture.sampler_failure_raced_exit(
            ordinary, capture.CaptureError("another sampling failure")
        ))
        ordinary.wait.assert_not_called()

    def test_temporary_size_is_recursive_and_rejects_symlink(self):
        with tempfile.TemporaryDirectory(prefix="largefile-resource-tree-") as directory:
            root = Path(directory)
            nested = root / "nested"
            nested.mkdir()
            (nested / "payload").write_bytes(b"1234")
            self.assertEqual(capture.temporary_size(root), 4)
            link = root / "link"
            link.symlink_to(nested / "payload")
            with self.assertRaisesRegex(ValueError, "symlink"):
                capture.temporary_size(root)

    def test_temporary_size_deduplicates_hardlink_owner_but_not_copy(self):
        with tempfile.TemporaryDirectory(prefix="largefile-resource-hardlink-") as directory:
            root = Path(directory)
            nested = root / "nested"
            nested.mkdir()
            spool = root / "spool"
            spool.write_bytes(b"1234")
            (nested / "spool.owner").hardlink_to(spool)
            self.assertEqual(capture.temporary_size(root), 4)
            (nested / "separate-copy").write_bytes(b"1234")
            self.assertEqual(capture.temporary_size(root), 8)

    def test_temporary_size_restarts_after_vanishing_entry(self):
        with tempfile.TemporaryDirectory(prefix="largefile-resource-vanish-") as directory:
            root = Path(directory)
            (root / "first").write_bytes(b"1234")
            (root / "second").write_bytes(b"123456")
            original_scandir = capture.os.scandir
            calls = 0

            class VanishingEntry:
                path = str(root / "gone")

                def stat(self, *, follow_symlinks):
                    raise FileNotFoundError(self.path)

            def scandir_with_one_race(path):
                nonlocal calls
                calls += 1
                entries = list(original_scandir(path))
                if calls == 1:
                    entries.append(VanishingEntry())
                return entries

            with mock.patch.object(capture.os, "scandir", side_effect=scandir_with_one_race), \
                    mock.patch.object(capture.time, "sleep"):
                self.assertEqual(capture.temporary_size(root), 10)
            self.assertEqual(calls, 2)

    def test_temporary_size_fails_closed_on_persistent_churn(self):
        with tempfile.TemporaryDirectory(prefix="largefile-resource-churn-") as directory:
            root = Path(directory)

            class VanishingEntry:
                path = str(root / "gone")

                def stat(self, *, follow_symlinks):
                    raise FileNotFoundError(self.path)

            with mock.patch.object(capture.os, "scandir", return_value=[VanishingEntry()]) as scan, \
                    mock.patch.object(capture.time, "sleep"):
                with self.assertRaisesRegex(ValueError, "five snapshot attempts"):
                    capture.temporary_size(root)
            self.assertEqual(scan.call_count, 5)

    def test_temporary_size_does_not_retry_other_filesystem_errors(self):
        with tempfile.TemporaryDirectory(prefix="largefile-resource-errors-") as directory:
            root = Path(directory)
            with mock.patch.object(capture.os, "scandir", side_effect=PermissionError("denied")) as scan:
                with self.assertRaisesRegex(ValueError, "cannot enumerate temporary root"):
                    capture.temporary_size(root)
            scan.assert_called_once_with(root)

    def test_path_under_rejects_escape(self):
        with tempfile.TemporaryDirectory(prefix="largefile-resource-path-") as directory:
            root = Path(directory).resolve()
            with self.assertRaisesRegex(ValueError, "escapes"):
                capture.path_under(root, Path("..") / "outside", "artifact")


if __name__ == "__main__":
    unittest.main(verbosity=2)
