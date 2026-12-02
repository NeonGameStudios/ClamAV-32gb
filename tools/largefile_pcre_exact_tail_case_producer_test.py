#!/usr/bin/env python3
"""Small synthetic tests for the write-once R04 PCRE derivation producer."""

from __future__ import annotations

import csv
import json
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
import largefile_acceptance_cases as cases
import largefile_acceptance_resources as resources
import largefile_pcre_exact_tail_case_producer as producer
import largefile_pcre_exact_tail_oracle_preflight as preflight
import largefile_pcre_phase_evidence_test as phase_tests


class ExactTailProducerTests(unittest.TestCase):
    def setUp(self) -> None:
        fixture = phase_tests.PcrePhaseEvidenceTests(
            "test_r04_exact_tail_derivation_binds_original_phase_proof_and_native_offset")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fixture = fixture
        self.expected, _ = fixture.exact_tail_case()
        self.root = fixture.root
        self.output = self.root / producer.RECORD_NAME
        self.sidecar = self.root / resources.RESOURCE_PATH

    def create_preflight(self) -> tuple[str, str]:
        oracle_path = self.root / producer.ORACLE_NAME
        oracle_path.unlink()  # Only the newly created synthetic temporary file.
        oracle_path, receipt_path = preflight.prepare(
            self.root, self.root / "artifacts/fixture.bin",
            "LargeFile.PCRE.Tail.UNOFFICIAL", 64, b"fixture\n".hex())
        return cases.sha256(oracle_path), cases.sha256(receipt_path)

    def make_release_fixture(self, oracle_hash: str | None,
                             preflight_hash: str | None) -> None:
        """Rebind the synthetic v5 proof after changing its launch config."""
        build = self.root / "provenance/build-identity.txt"
        build.write_text(
            build.read_text(encoding="utf-8") +
            "CMAKE_BUILD_TYPE:STRING=Release\n"
            "ENABLE_LARGE_FILE_DEFAULTS:BOOL=ON\n", encoding="utf-8")
        build_hash = cases.sha256(build)
        for run in ("detection", "continuation"):
            config_path = self.fixture.artifact(run, "config")
            config = json.loads(config_path.read_text(encoding="utf-8"))
            config["build_identity_sha256"] = build_hash
            if run == "detection" and oracle_hash is not None:
                config["exact_tail_oracle_sha256"] = oracle_hash
            if run == "detection" and preflight_hash is not None:
                config["exact_tail_preflight_sha256"] = preflight_hash
            config_path.write_text(json.dumps(config), encoding="utf-8")
            resource_path = self.fixture.artifact(run, "resource-row")
            row = resources.read_resources(resource_path)[0]
            row["build_identity_sha256"] = build_hash
            row["config_sha256"] = cases.sha256(config_path)
            with resource_path.open("w", newline="", encoding="utf-8") as stream:
                writer = csv.DictWriter(stream, fieldnames=resources.RESOURCE_HEADER,
                                        delimiter="\t", lineterminator="\n")
                writer.writeheader()
                writer.writerow(row)
        self.fixture.write(self.fixture.document())
        self.sidecar.unlink()  # Only the newly created synthetic temporary file.

    def test_emits_and_revalidates_one_case_without_replacing_same_evidence(self) -> None:
        # The synthetic fixture already contains an identical derived sidecar.
        output = producer.produce(self.root)
        self.assertEqual(output, self.output.resolve())
        row = cases.read_tsv(output, cases.RECORD_HEADER)[0]
        self.assertEqual(row["case_id"], producer.CASE_ID)
        self.assertEqual(row["sanitizer"], "development")
        self.assertEqual(row["alert_offset"], self.expected["alert_offset"])
        self.assertEqual(resources.resource_marker(row["resource_phase"]),
                         cases.sha256(self.sidecar))
        before = output.read_bytes(), self.sidecar.read_bytes()
        self.assertEqual(producer.produce(self.root), output)
        self.assertEqual((output.read_bytes(), self.sidecar.read_bytes()), before)

    def test_creates_absent_sidecar_from_original_measurements(self) -> None:
        self.sidecar.unlink()  # Only the newly created synthetic temporary file.
        producer.produce(self.root)
        derived = resources.read_resources(self.sidecar)[0]
        original = resources.read_resources(
            self.fixture.artifact("detection", "resource-row"))[0]
        self.assertEqual(derived["case_id"], producer.CASE_ID)
        self.assertEqual({key: value for key, value in derived.items() if key != "case_id"},
                         {key: value for key, value in original.items() if key != "case_id"})

    def test_rejects_changed_existing_sidecar_without_writing_case(self) -> None:
        row = resources.read_resources(self.sidecar)[0]
        row["rss_peak_kb"] = "1"
        with self.sidecar.open("w", newline="", encoding="utf-8") as stream:
            writer = csv.DictWriter(stream, fieldnames=resources.RESOURCE_HEADER,
                                    delimiter="\t", lineterminator="\n")
            writer.writeheader()
            writer.writerow(row)
        with self.assertRaisesRegex(ValueError, "refusing to replace"):
            producer.produce(self.root)
        self.assertFalse(self.output.exists())

    def test_rejects_forged_oracle_marker_before_writing(self) -> None:
        path = self.root / producer.ORACLE_NAME
        oracle = json.loads(path.read_text(encoding="utf-8"))
        oracle["marker_hex"] = b"not-present".hex()
        path.write_text(json.dumps(oracle) + "\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "oracle marker is absent"):
            producer.produce(self.root)
        self.assertFalse(self.output.exists())

    def test_release_label_requires_retained_release_cache(self) -> None:
        with self.assertRaisesRegex(ValueError, "Release CMake build identity"):
            producer.produce(self.root, "release")
        self.assertFalse(self.output.exists())

    def test_release_label_requires_oracle_hash_in_detection_launch_config(self) -> None:
        _, receipt_hash = self.create_preflight()
        self.make_release_fixture(None, receipt_hash)
        with self.assertRaisesRegex(ValueError, "detection launch config"):
            producer.produce(self.root, "release")
        self.assertFalse(self.output.exists())
        self.assertFalse(self.sidecar.exists())

    def test_release_label_rejects_a_different_launch_oracle_hash(self) -> None:
        _, receipt_hash = self.create_preflight()
        self.make_release_fixture("0" * 64, receipt_hash)
        with self.assertRaisesRegex(ValueError, "detection launch config"):
            producer.produce(self.root, "release")
        self.assertFalse(self.output.exists())
        self.assertFalse(self.sidecar.exists())

    def test_release_label_requires_a_preflight_receipt(self) -> None:
        oracle_hash = cases.sha256(self.root / producer.ORACLE_NAME)
        self.make_release_fixture(oracle_hash, None)
        with self.assertRaisesRegex(ValueError, "pre-scan receipt"):
            producer.produce(self.root, "release")
        self.assertFalse(self.output.exists())
        self.assertFalse(self.sidecar.exists())

    def test_release_label_rejects_receipt_for_a_different_fixture(self) -> None:
        oracle_hash, _ = self.create_preflight()
        path = self.root / preflight.PREFLIGHT_NAME
        declaration = json.loads(path.read_text(encoding="utf-8"))
        declaration["fixture_sha256"] = "0" * 64
        path.write_text(json.dumps(declaration) + "\n", encoding="utf-8")
        self.make_release_fixture(oracle_hash, cases.sha256(path))
        with self.assertRaisesRegex(ValueError, "does not bind source, fixture and oracle"):
            producer.produce(self.root, "release")
        self.assertFalse(self.output.exists())
        self.assertFalse(self.sidecar.exists())

    def test_release_label_rejects_changed_fixture_identity(self) -> None:
        oracle_hash, _ = self.create_preflight()
        path = self.root / preflight.PREFLIGHT_NAME
        declaration = json.loads(path.read_text(encoding="utf-8"))
        declaration["fixture_inode"] += 1
        path.write_text(json.dumps(declaration) + "\n", encoding="utf-8")
        self.make_release_fixture(oracle_hash, cases.sha256(path))
        with self.assertRaisesRegex(ValueError, "does not bind source, fixture and oracle"):
            producer.produce(self.root, "release")
        self.assertFalse(self.output.exists())
        self.assertFalse(self.sidecar.exists())

    def test_release_label_accepts_bound_oracle_and_unchanged_measurements(self) -> None:
        oracle_hash, receipt_hash = self.create_preflight()
        self.make_release_fixture(oracle_hash, receipt_hash)
        output = producer.produce(self.root, "release")
        row = cases.read_tsv(output, cases.RECORD_HEADER)[0]
        self.assertEqual(row["sanitizer"], "release")
        self.assertEqual(row["oracle_sha256"], oracle_hash)
        original = resources.read_resources(
            self.fixture.artifact("detection", "resource-row"))[0]
        derived = resources.read_resources(self.sidecar)[0]
        self.assertEqual({key: value for key, value in derived.items() if key != "case_id"},
                         {key: value for key, value in original.items() if key != "case_id"})

    def test_general_validator_rejects_promoted_development_row(self) -> None:
        producer.produce(self.root)
        row = cases.read_tsv(self.output, cases.RECORD_HEADER)[0]
        row["sanitizer"] = "release"
        with self.output.open("w", newline="", encoding="utf-8") as stream:
            writer = csv.DictWriter(stream, fieldnames=cases.RECORD_HEADER,
                                    delimiter="\t", lineterminator="\n")
            writer.writeheader()
            writer.writerow(row)
        mapping = [{"kind": "matcher", "id": "pcre",
                    "required_case_ids": producer.CASE_ID}]
        with self.assertRaisesRegex(ValueError, "lacks retained preflight"):
            cases.validate_records(self.output, mapping, evidence_root=self.root)

    def test_general_verifier_rejects_unproduced_sanitizer_label(self) -> None:
        producer.produce(self.root)
        row = cases.read_tsv(self.output, cases.RECORD_HEADER)[0]
        row["sanitizer"] = "release+c-asan-ubsan+rust-asan"
        with self.assertRaisesRegex(ValueError, "unsupported sanitizer identity"):
            cases.verify_pcre_exact_tail_derivation(
                row, self.root, set(row["artifacts"].split(",")), 2)

    def test_general_verifier_rechecks_release_receipt_identity(self) -> None:
        oracle_hash, receipt_hash = self.create_preflight()
        self.make_release_fixture(oracle_hash, receipt_hash)
        producer.produce(self.root, "release")
        row = cases.read_tsv(self.output, cases.RECORD_HEADER)[0]
        receipt_path = self.root / preflight.PREFLIGHT_NAME
        declaration = json.loads(receipt_path.read_text(encoding="utf-8"))
        declaration["fixture_inode"] += 1
        receipt_path.write_text(json.dumps(declaration) + "\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "does not bind source, fixture and oracle"):
            cases.verify_pcre_exact_tail_derivation(
                row, self.root, set(row["artifacts"].split(",")), 2)

    def test_refuses_to_overwrite_changed_case(self) -> None:
        producer.produce(self.root)
        self.output.write_text("different\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "refusing to replace"):
            producer.produce(self.root)


if __name__ == "__main__":
    unittest.main()
