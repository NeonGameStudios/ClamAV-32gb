#!/usr/bin/env python3
"""Tiny-fixture tests for the pre-scan PCRE exact-tail oracle handoff."""

from __future__ import annotations

import json
import sys
import unittest

sys.dont_write_bytecode = True
import largefile_acceptance_cases as cases
import largefile_pcre_exact_tail_oracle_preflight as preflight
import largefile_pcre_phase_evidence_test as phase_tests


class ExactTailOraclePreflightTests(unittest.TestCase):
    def setUp(self) -> None:
        fixture = phase_tests.PcrePhaseEvidenceTests(
            "test_r04_exact_tail_derivation_binds_original_phase_proof_and_native_offset")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.root = fixture.root
        self.fixture = self.root / "artifacts/fixture.bin"
        self.signature = "LargeFile.PCRE.Tail.UNOFFICIAL"
        self.offset = 64
        self.marker_hex = b"fixture\n".hex()

    def test_predeclares_exact_root_marker_and_source_identity(self) -> None:
        oracle_path, receipt_path = preflight.prepare(
            self.root, self.fixture, self.signature, self.offset, self.marker_hex)
        oracle = cases.load_json_object(oracle_path.read_text(), "test oracle")
        receipt = cases.load_json_object(receipt_path.read_text(), "test preflight")
        self.assertEqual(oracle["fixture_sha256"], cases.sha256(self.fixture))
        self.assertEqual(oracle["offset"], self.offset)
        self.assertEqual(receipt["oracle_sha256"], cases.sha256(oracle_path))
        self.assertEqual(receipt["source_manifest_sha256"], cases.sha256(
            self.root / "provenance/source-manifest.txt"))
        self.assertEqual(receipt["fixture_size"], 128)
        self.assertGreaterEqual(receipt["fixture_allocated_bytes"], 128)

    def test_missing_predeclared_marker_writes_nothing(self) -> None:
        with self.assertRaisesRegex(ValueError, "marker is absent"):
            preflight.prepare(self.root, self.fixture, self.signature,
                              self.offset, b"not-here".hex())
        self.assertFalse((self.root / preflight.ORACLE_NAME).exists())
        self.assertFalse((self.root / preflight.PREFLIGHT_NAME).exists())

    def test_non_exact_fixture_writes_nothing(self) -> None:
        self.fixture.write_bytes(b"fixture\n")
        with self.assertRaisesRegex(ValueError, "exact-size root"):
            preflight.prepare(self.root, self.fixture, self.signature,
                              self.offset, self.marker_hex)
        self.assertFalse((self.root / preflight.ORACLE_NAME).exists())

    def test_offset_before_tail_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "exact-size tail"):
            preflight.prepare(self.root, self.fixture, self.signature,
                              -1, self.marker_hex)
        self.assertFalse((self.root / preflight.ORACLE_NAME).exists())

    def test_existing_different_oracle_is_never_replaced(self) -> None:
        oracle_path = self.root / preflight.ORACLE_NAME
        oracle_path.write_text(json.dumps({"different": True}) + "\n", encoding="utf-8")
        before = oracle_path.read_bytes()
        with self.assertRaisesRegex(ValueError, "refusing to replace"):
            preflight.prepare(self.root, self.fixture, self.signature,
                              self.offset, self.marker_hex)
        self.assertEqual(oracle_path.read_bytes(), before)
        self.assertFalse((self.root / preflight.PREFLIGHT_NAME).exists())


if __name__ == "__main__":
    unittest.main()
