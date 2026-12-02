#!/usr/bin/env python3
"""Check that the inventory covers packaged source, not external receipts."""

from __future__ import annotations

from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("largefile_inventory.sh")


class InventoryScopeTests(unittest.TestCase):
    def test_external_receipt_code_is_excluded(self) -> None:
        with tempfile.TemporaryDirectory(prefix="clamav-inventory-scope-") as directory:
            root = Path(directory)
            for relative, text in (
                ("libclamav/packaged.c", "uint64_t packaged_source;\n"),
                ("qualification-evidence/packaged-harness.c", "uint64_t packaged_harness;\n"),
                ("docs/largefile-task-receipts/old/harness.c", "uint64_t external_receipt;\n"),
            ):
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")
            result = subprocess.run(
                ["sh", str(SCRIPT), "."], cwd=root,
                capture_output=True, text=True, check=True, timeout=20,
            )
            self.assertIn("packaged_source", result.stdout)
            self.assertIn("packaged_harness", result.stdout)
            self.assertNotIn("external_receipt", result.stdout)
            self.assertNotIn("largefile-task-receipts", result.stdout)


if __name__ == "__main__":
    unittest.main()
