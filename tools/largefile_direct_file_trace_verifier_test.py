"""Controls for the post-freeze direct-file raw-trace verifier; not qualification."""

from __future__ import annotations

from pathlib import Path
import shutil
import tempfile
import unittest

import largefile_direct_file_trace_verifier as verifier


REPO = Path(__file__).resolve().parent.parent
CONTROL = (REPO / "docs/largefile-task-receipts" /
           "R04-r10-limit-resource-reconciliation-2026-10-13")
CASE = "clamscan:file:limit-edge"
SOURCE = "7f6aac7bec2c921a2944cd9147d74d1f5a3893f96c9f22b7c86b6d0c52150b74"


class DirectFileTraceVerifierTest(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        for name in ("samples.tsv", "acceptance-case-resources.tsv"):
            shutil.copyfile(CONTROL / name, self.root / name)

    def audit(self):
        return verifier.audit(self.root, CASE, SOURCE)

    def replace(self, name: str, before: str, after: str) -> None:
        path = self.root / name
        data = path.read_text(encoding="utf-8")
        self.assertIn(before, data)
        path.write_text(data.replace(before, after, 1), encoding="utf-8")

    def test_real_retained_control(self) -> None:
        result = self.audit()
        self.assertEqual(result["sample_count"], 2)
        self.assertEqual(result["rss_peak_kb"], 21640)
        self.assertEqual(result["samples_sha256"],
                         "2848570dad4d59a7c5b073888eb32ce2f4706bbd8fc61757dabe52a7c72fe708")

    def test_missing_raw_sample_rejected(self) -> None:
        trace = self.root / "samples.tsv"
        trace.write_text("\n".join(trace.read_text().splitlines()[:2]) + "\n")
        with self.assertRaisesRegex(ValueError, "does not match"):
            self.audit()

    def test_summary_peak_mismatch_rejected(self) -> None:
        self.replace("acceptance-case-resources.tsv", "\t2\t21640\t17798\t",
                     "\t2\t21641\t17798\t")
        with self.assertRaisesRegex(ValueError, "does not match"):
            self.audit()

    def test_repeated_sequence_rejected(self) -> None:
        self.replace("samples.tsv", "\n2\t1791929273391624536", "\n1\t1791929273391624536")
        with self.assertRaisesRegex(ValueError, "inconsistent trace"):
            self.audit()

    def test_changed_root_pid_rejected(self) -> None:
        self.replace("samples.tsv", "\t1\t8\t8\t0\t0\t34359738369\n",
                     "\t1\t9\t9\t0\t0\t34359738369\n")
        with self.assertRaisesRegex(ValueError, "inconsistent trace"):
            self.audit()

    def test_oom_event_rejected(self) -> None:
        self.replace("acceptance-case-resources.tsv", "\t0\t0\t1\t8a5ed", "\t1\t0\t1\t8a5ed")
        with self.assertRaisesRegex(ValueError, "nonzero oom_events_peak"):
            self.audit()

    def test_wrong_source_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "wrong source manifest"):
            verifier.audit(self.root, CASE, "0" * 64)

    def test_symlinked_raw_trace_rejected(self) -> None:
        trace = self.root / "samples.tsv"
        trace.unlink()
        trace.symlink_to(CONTROL / "samples.tsv")
        with self.assertRaisesRegex(ValueError, "symlinked samples.tsv"):
            self.audit()


if __name__ == "__main__":
    unittest.main()
