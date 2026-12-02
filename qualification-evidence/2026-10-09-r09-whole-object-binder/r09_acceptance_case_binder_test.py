"""Offline contract tests; fixtures are synthetic and no scanner is invoked."""

from __future__ import annotations

import csv
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest


BINDER_PATH = Path(__file__).with_name("r09_acceptance_case_binder.py")
SPEC = importlib.util.spec_from_file_location("r09_acceptance_case_binder", BINDER_PATH)
assert SPEC is not None and SPEC.loader is not None
binder = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(binder)


class OutcomeContractTests(unittest.TestCase):
    class Cases:
        @staticmethod
        def case_completion_contract(case_id: str):
            suffix = case_id.rsplit(":", 1)[-1]
            if suffix == "required-behavior":
                return {"COMPLETE", "DETECTION_TERMINATED"}
            if suffix == "required-failure":
                return {
                    "LIMIT_INCOMPLETE", "UNSUPPORTED", "MALFORMED_CONFIRMED",
                    "RESOURCE_FAILURE", "APPLICATION_ABORT",
                }
            return None

    def test_behavior_accepts_only_complete_or_detection(self):
        binder.outcome_for_case(
            "matcher:fuzzy-image:required-behavior", "DETECTION_TERMINATED", self.Cases,
        )
        with self.assertRaisesRegex(ValueError, "does not permit completion"):
            binder.outcome_for_case(
                "matcher:fuzzy-image:required-behavior", "MALFORMED_CONFIRMED", self.Cases,
            )

    def test_failure_rejects_clean_or_detection_outcomes(self):
        binder.outcome_for_case(
            "parser:CL_TYPE_RAR:required-failure", "MALFORMED_CONFIRMED", self.Cases,
        )
        with self.assertRaisesRegex(ValueError, "does not permit completion"):
            binder.outcome_for_case(
                "parser:CL_TYPE_RAR:required-failure", "DETECTION_TERMINATED", self.Cases,
            )

    def test_non_r09_case_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "not an R09 case"):
            binder.outcome_for_case("parser:CL_TYPE_RAR:limit", "LIMIT_INCOMPLETE", self.Cases)


class CapabilityCaseContractTests(unittest.TestCase):
    def test_contracts_partition_fourteen_pairs_between_scanner_and_ffi_harness(self):
        suffixes = {"required-behavior", "required-failure"}
        expected = {
            (kind, identifier, suffix)
            for kind, identifier in (
                ("matcher", "fuzzy-image"),
                ("matcher", "rust-fuzzy-image-ffi-admission"),
                ("parser", "CL_TYPE_AI_MODEL"),
                ("parser", "CL_TYPE_IGNORED"),
                ("parser", "CL_TYPE_PYTHON_COMPILED"),
                ("parser", "CL_TYPE_RAR"),
                ("parser", "CL_TYPE_RARSFX"),
            )
            for suffix in suffixes
        }
        specialized = {
            ("matcher", "rust-fuzzy-image-ffi-admission", suffix)
            for suffix in suffixes
        }
        self.assertEqual(set(binder.R09_CASE_CONTRACTS), expected - specialized)
        self.assertEqual(binder.R09_SPECIALIZED_HARNESS_CASES, specialized)

    def test_scanner_capture_cannot_stand_in_for_rust_ffi_cases(self):
        with self.assertRaisesRegex(ValueError, "requires a dedicated production-linked Rust FFI harness"):
            binder.validate_capability_case(
                "matcher", "rust-fuzzy-image-ffi-admission",
                "matcher:rust-fuzzy-image-ffi-admission:required-behavior",
                "image-fuzzy-hash-match", "CL_TYPE_PNG", "DETECTION_TERMINATED",
                "logo.png.good", "0",
            )

    def test_ai_failure_binds_fixture_role_type_and_observed_unsupported_outcome(self):
        case_id = "parser:CL_TYPE_AI_MODEL:required-failure"
        binder.validate_capability_case(
            "parser", "CL_TYPE_AI_MODEL", case_id,
            "malformed-model-without-raw-match", "CL_TYPE_AI_MODEL",
            "UNSUPPORTED", "-", "-",
        )
        with self.assertRaisesRegex(ValueError, "must use file type CL_TYPE_AI_MODEL"):
            binder.validate_capability_case(
                "parser", "CL_TYPE_AI_MODEL", case_id,
                "malformed-model-without-raw-match", "CL_TYPE_RAR",
                "UNSUPPORTED", "-", "-",
            )
        with self.assertRaisesRegex(ValueError, "requires completion UNSUPPORTED"):
            binder.validate_capability_case(
                "parser", "CL_TYPE_AI_MODEL", case_id,
                "malformed-model-without-raw-match", "CL_TYPE_AI_MODEL",
                "MALFORMED_CONFIRMED", "-", "-",
            )
        with self.assertRaisesRegex(ValueError, "must use fixture role"):
            binder.validate_capability_case(
                "parser", "CL_TYPE_AI_MODEL", case_id,
                "malformed-rar-without-raw-match", "CL_TYPE_AI_MODEL",
                "UNSUPPORTED", "-", "-",
            )

    def test_fuzzy_image_failure_is_a_resource_failure_on_png(self):
        binder.validate_capability_case(
            "matcher", "fuzzy-image", "matcher:fuzzy-image:required-failure",
            "image-over-contiguous-limit", "CL_TYPE_PNG", "RESOURCE_FAILURE", "-", "-",
        )
        with self.assertRaisesRegex(ValueError, "requires completion RESOURCE_FAILURE"):
            binder.validate_capability_case(
                "matcher", "fuzzy-image", "matcher:fuzzy-image:required-failure",
                "image-over-contiguous-limit", "CL_TYPE_PNG", "UNSUPPORTED", "-", "-",
            )

    def test_detection_contract_binds_exact_signature_and_numeric_offset(self):
        case_id = "parser:CL_TYPE_RAR:required-behavior"
        arguments = (
            "parser", "CL_TYPE_RAR", case_id,
            "rar-with-raw-match", "CL_TYPE_RAR", "DETECTION_TERMINATED",
        )
        binder.validate_capability_case(*arguments, "RAR.Raw", "0")
        with self.assertRaisesRegex(ValueError, "requires signature RAR.Raw"):
            binder.validate_capability_case(*arguments, "Unrelated.Raw", "0")
        with self.assertRaisesRegex(ValueError, "exact numeric detection offset"):
            binder.validate_capability_case(*arguments, "RAR.Raw", "-")
        with self.assertRaisesRegex(ValueError, "requires detection offset 0"):
            binder.validate_capability_case(*arguments, "RAR.Raw", "4096")

    def test_all_scanner_behavior_cases_have_reviewed_signature_contracts(self):
        behavior_keys = {
            key for key in binder.R09_CASE_CONTRACTS
            if key[2] == "required-behavior"
        }
        self.assertEqual(set(binder.R09_REQUIRED_SIGNATURES), behavior_keys)
        for (kind, identifier, suffix), signature in binder.R09_REQUIRED_SIGNATURES.items():
            case_key = (kind, identifier, suffix)
            binder.validate_capability_case(
                kind, identifier, f"{kind}:{identifier}:{suffix}",
                binder.R09_CASE_CONTRACTS[(kind, identifier, suffix)][0],
                binder.R09_CASE_CONTRACTS[(kind, identifier, suffix)][1],
                "DETECTION_TERMINATED", signature,
                "-" if case_key in binder.R09_NONPOSITIONAL_DETECTIONS else
                binder.R09_REQUIRED_OFFSETS.get(case_key, "0"),
            )

    def test_rar_failure_contracts_use_observed_unsupported_and_root_report_types(self):
        binder.validate_capability_case(
            "parser", "CL_TYPE_RAR", "parser:CL_TYPE_RAR:required-failure",
            "malformed-rar-without-raw-match", "CL_TYPE_RAR", "UNSUPPORTED", "-", "-",
        )
        binder.validate_capability_case(
            "parser", "CL_TYPE_RARSFX", "parser:CL_TYPE_RARSFX:required-failure",
            "malformed-rarsfx-without-raw-match", "CL_TYPE_BINARY_DATA",
            "UNSUPPORTED", "-", "-",
        )
        with self.assertRaisesRegex(ValueError, "requires completion UNSUPPORTED"):
            binder.validate_capability_case(
                "parser", "CL_TYPE_RARSFX", "parser:CL_TYPE_RARSFX:required-failure",
                "malformed-rarsfx-without-raw-match", "CL_TYPE_BINARY_DATA",
                "MALFORMED_CONFIRMED", "-", "-",
            )

    def test_fuzzy_image_behavior_is_explicitly_whole_object_and_nonpositional(self):
        case_id = "matcher:fuzzy-image:required-behavior"
        binder.validate_capability_case(
            "matcher", "fuzzy-image", case_id,
            "matching-image", "CL_TYPE_PNG", "DETECTION_TERMINATED",
            "logo.png.good", "-",
        )
        with self.assertRaisesRegex(ValueError, "whole-object detection with no byte offset"):
            binder.validate_capability_case(
                "matcher", "fuzzy-image", case_id,
                "matching-image", "CL_TYPE_PNG", "DETECTION_TERMINATED",
                "logo.png.good", "0",
            )

    def test_fuzzy_image_database_rule_is_exact_and_root_targeted(self):
        case_id = "matcher:fuzzy-image:required-behavior"
        with tempfile.TemporaryDirectory(prefix="r09-fuzzy-ldb-contract-") as temporary:
            database = Path(temporary) / "fuzzy-image.ldb"
            database.write_text(binder.R09_FUZZY_IMAGE_LDB_RULE + "\n", encoding="utf-8")
            binder.validate_database_signature(database, "logo.png.good", case_id, "-")
            database.write_text(
                "logo.png.good;Engine:150-255,Target:0;0;fuzzy_img#deadbeefdeadbeef#0\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "fixed root-target fuzzy-image hash rule"):
                binder.validate_database_signature(database, "logo.png.good", case_id, "-")

    def test_rar_behavior_requires_parser_execution_counters(self):
        binder.validate_minimum_parser_operations(
            "parser:CL_TYPE_RAR:required-behavior", {"parser_operations": 2},
        )
        binder.validate_minimum_parser_operations(
            "parser:CL_TYPE_RARSFX:required-behavior", {"parser_operations": 3},
        )
        with self.assertRaisesRegex(ValueError, "expected at least 3"):
            binder.validate_minimum_parser_operations(
                "parser:CL_TYPE_RARSFX:required-behavior", {"parser_operations": 1},
            )


class FixtureTypeContractTests(unittest.TestCase):
    def test_supported_r09_fixture_headers_are_bound_to_file_type(self):
        samples = {
            "CL_TYPE_PNG": b"\x89PNG\r\n\x1a\nfixture",
            "CL_TYPE_AI_MODEL": b"\x08\x01\x12\x04onnx",
            "CL_TYPE_IGNORED": b"ID3fixture",
            "CL_TYPE_PYTHON_COMPILED": b"B\x0d\x0d\x0afixture",
            "CL_TYPE_RAR": b"Rar!\x1a\x07\x00fixture",
        }
        with tempfile.TemporaryDirectory(prefix="r09-format-contract-") as temporary:
            path = Path(temporary) / "fixture.bin"
            for file_type, contents in samples.items():
                path.write_bytes(contents)
                binder.validate_fixture_type(path, file_type, "r09:fixture")

            path.write_bytes(b"SFX-STUB-QUALIFICATION\x00Rar!\x1a\x07\x00fixture")
            binder.validate_fixture_type(
                path, "CL_TYPE_BINARY_DATA", "parser:CL_TYPE_RARSFX:required-behavior",
            )

            with self.assertRaisesRegex(ValueError, "do not match expected file type CL_TYPE_RAR"):
                binder.validate_fixture_type(
                    path, "CL_TYPE_RAR", "parser:CL_TYPE_RAR:required-failure",
                )
            path.write_bytes(b"SFX-STUB-QUALIFICATION\x00without archive signature")
            with self.assertRaisesRegex(
                ValueError,
                "fixture bytes do not match expected file type CL_TYPE_BINARY_DATA",
            ):
                binder.validate_fixture_type(
                    path, "CL_TYPE_BINARY_DATA", "parser:CL_TYPE_RARSFX:required-failure",
                )


class DatabaseSignatureContractTests(unittest.TestCase):
    def test_detection_label_must_be_declared_by_the_captured_synthetic_ldb(self):
        with tempfile.TemporaryDirectory(prefix="r09-ldb-contract-") as temporary:
            path = Path(temporary) / "capture.ldb"
            path.write_text(
                "# synthetic R09 detection signature\n"
                "RAR.Raw;Engine:150-255,Target:0;0;ClamAV-Test-Token\n",
                encoding="utf-8",
            )
            binder.validate_database_signature(path, "RAR.Raw", "parser:CL_TYPE_RAR")
            with self.assertRaisesRegex(ValueError, "does not declare expected signature"):
                binder.validate_database_signature(
                    path, "Unrelated.Raw", "parser:CL_TYPE_RAR",
                )
            path.write_bytes(b"\xff\xfe")
            with self.assertRaisesRegex(ValueError, "cannot be read as UTF-8"):
                binder.validate_database_signature(path, "RAR.Raw", "parser:CL_TYPE_RAR")

    def test_ndb_rule_binds_exact_name_and_numeric_offset(self):
        with tempfile.TemporaryDirectory(prefix="r09-ndb-contract-") as temporary:
            path = Path(temporary) / "capture.ndb"
            path.write_text("RARSFX.Raw:0:23:526172211a0700\n", encoding="utf-8")
            binder.validate_database_signature(
                path, "RARSFX.Raw", "parser:CL_TYPE_RARSFX:required-behavior", "23",
            )
            with self.assertRaisesRegex(ValueError, "offset 23 does not match.*24"):
                binder.validate_database_signature(
                    path, "RARSFX.Raw", "parser:CL_TYPE_RARSFX:required-behavior", "24",
                )
            path.write_text("RARSFX.Raw:0:*:526172211a0700\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, r"offset \* does not match.*23"):
                binder.validate_database_signature(
                    path, "RARSFX.Raw", "parser:CL_TYPE_RARSFX:required-behavior", "23",
                )
            path.write_text("RARSFX.Raw:1:23:526172211a0700\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "must target the root object"):
                binder.validate_database_signature(
                    path, "RARSFX.Raw", "parser:CL_TYPE_RARSFX:required-behavior", "23",
                )
            with self.assertRaisesRegex(ValueError, "does not declare expected signature"):
                path.write_text("RARSFX.Raw:0:23:526172211a0700\n", encoding="utf-8")
                binder.validate_database_signature(
                    path, "Other.Raw", "parser:CL_TYPE_RARSFX:required-behavior", "23",
                )


class ContainerProvenanceTests(unittest.TestCase):
    def test_requires_terminal_container_and_read_only_source_mount(self):
        valid = {
            "runs": {
                "test": {
                    "container_id": "b" * 64,
                    "image_id": "sha256:" + "c" * 64,
                    "running": False,
                    "mounts": [{"destination": "/work/source", "read_only": True}],
                },
            },
        }
        with tempfile.TemporaryDirectory(prefix="r09-container-contract-") as temporary:
            path = Path(temporary) / "container.json"
            path.write_text(json.dumps(valid), encoding="utf-8")
            binder.validate_container_provenance(path)
            valid["runs"]["test"]["mounts"][0]["read_only"] = False
            path.write_text(json.dumps(valid), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "read-only source mount"):
                binder.validate_container_provenance(path)


class SyntheticAssemblyTests(unittest.TestCase):
    """Exercise R04 binding with disposable fake evidence, not scanner output."""

    def test_synthetic_whole_object_r09_case_binds_and_validates(self):
        source_tools_text = os.environ.get("CLAMAV_R09_CANDIDATE_SOURCE_TOOLS")
        if not source_tools_text:
            self.skipTest("set CLAMAV_R09_CANDIDATE_SOURCE_TOOLS to the candidate tools directory")
        source_tools = Path(source_tools_text)
        source_root = source_tools.parent
        manifest = source_root / "docs/largefile-capabilities.tsv"
        mapping = source_root / "docs/largefile-capability-case-map.tsv"
        resource_module = binder.load_frozen_tools(source_tools)[1]

        with tempfile.TemporaryDirectory(prefix="r09-binder-contract-") as temporary:
            root = Path(temporary)
            provenance = root / "provenance"
            artifacts = root / "artifacts"
            provenance.mkdir()
            artifacts.mkdir()

            def put(relative: str, contents: bytes) -> Path:
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(contents)
                return path

            source_manifest = put("provenance/source-manifest.txt", b"synthetic source identity\n")
            build_identity = put("provenance/build-identity.txt", b"synthetic build identity\n")
            config = put("provenance/CMakeCache.txt", b"synthetic config\n")
            put("provenance/execution-platform.txt", b"Linux-x86_64\n")
            container = {
                "runs": {
                    "synthetic-test-only": {
                        "container_id": "b" * 64,
                        "image_id": "sha256:" + "c" * 64,
                        "running": False,
                        "mounts": [{"destination": "/work/source", "read_only": True}],
                    },
                },
            }
            put("provenance/container-provenance.json", json.dumps(container).encode())
            fixture = put("artifacts/fuzzy-image.png", b"\x89PNG\r\n\x1a\nsynthetic image bytes")
            database = put(
                "artifacts/r09-test.ldb",
                (binder.R09_FUZZY_IMAGE_LDB_RULE + "\n").encode(),
            )
            report_rel = "artifacts/fuzzy-image-report.jsonl"
            log_rel = "artifacts/fuzzy-image.log"
            report = {
                "version": 1,
                "completion": "DETECTION_TERMINATED",
                "file_type": "CL_TYPE_PNG",
                "status": 1,
                "verdict": 2,
                "root_size": fixture.stat().st_size,
                "logical_bytes": fixture.stat().st_size,
                "max_scan_size": 64 * 1024 * 1024 * 1024,
                "matcher_bytes": fixture.stat().st_size,
                "contiguous_bytes": 0,
                "temporary_bytes": 0,
                "files_scanned": 1,
                "max_recursion_depth": 0,
                "elapsed_ms": 1,
                "parser_operations": 1,
                "detector_operations": 1,
                "skipped_operations": 0,
                "last_alert": "logo.png.good.UNOFFICIAL",
            }
            put(report_rel, (json.dumps(report, sort_keys=True) + "\n").encode())
            put(log_rel, b"synthetic fixture: logo.png.good.UNOFFICIAL FOUND\n")

            case_id = "matcher:fuzzy-image:required-behavior"
            capture = {
                "kind": "matcher", "id": "fuzzy-image", "case_id": case_id,
                "fixture_role": "matching-image",
                "fixture": "artifacts/fuzzy-image.png",
                "fixture_sha256": hashlib.sha256(fixture.read_bytes()).hexdigest(),
                "database": "artifacts/r09-test.ldb",
                "database_sha256": hashlib.sha256(database.read_bytes()).hexdigest(),
                "report": report_rel, "log": log_rel,
                "expected_root_size": str(fixture.stat().st_size),
                "expected_file_type": "CL_TYPE_PNG",
                "expected_completion": "DETECTION_TERMINATED", "expected_exit": "1",
                "expected_signature": "logo.png.good", "expected_offset": "-",
            }
            oracle_path = provenance / "r09-oracle.tsv"
            with oracle_path.open("w", newline="", encoding="utf-8") as stream:
                writer = csv.DictWriter(
                    stream, fieldnames=binder.CAPTURE_HEADER,
                    delimiter="\t", lineterminator="\n",
                )
                writer.writeheader()
                writer.writerow(capture)
            oracle_bytes = oracle_path.read_bytes()
            put("provenance/r09-oracle-before.tsv", oracle_bytes)
            put("provenance/r09-oracle-after.tsv", oracle_bytes)
            identity_row = {
                "kind": "matcher", "id": "fuzzy-image", "case_id": case_id,
                "fixture_sha256": capture["fixture_sha256"],
                "fixture_size": str(fixture.stat().st_size),
                "database_sha256": capture["database_sha256"],
            }
            for suffix in ("before", "after"):
                with (provenance / f"r09-inputs-{suffix}.tsv").open(
                    "w", newline="", encoding="utf-8",
                ) as stream:
                    writer = csv.DictWriter(
                        stream, fieldnames=binder.INPUT_IDENTITY_HEADER,
                        delimiter="\t", lineterminator="\n",
                    )
                    writer.writeheader()
                    writer.writerow(identity_row)
            lifecycle_path = provenance / "r09-process-lifecycle.tsv"
            with lifecycle_path.open("w", newline="", encoding="utf-8") as stream:
                oracle_hash = hashlib.sha256(oracle_bytes).hexdigest()
                writer = csv.DictWriter(
                    stream, fieldnames=binder.LIFECYCLE_HEADER,
                    delimiter="\t", lineterminator="\n",
                )
                writer.writeheader()
                writer.writerow({
                    "kind": "matcher", "id": "fuzzy-image", "case_id": case_id,
                    "started_unix_ns": "100", "finished_unix_ns": "200",
                    "oracle_sha256_at_start": oracle_hash,
                    "oracle_sha256_at_end": oracle_hash,
                    "exit_code": "1", "process_tree_empty": "yes", "temp_clean": "yes",
                })

            report_path = root / report_rel
            log_path = root / log_rel
            run_row = {
                "kind": "matcher", "id": "fuzzy-image", "case_id": case_id,
                "container_id": "b" * 64, "image_id": "sha256:" + "c" * 64,
                "source_manifest_sha256": hashlib.sha256(source_manifest.read_bytes()).hexdigest(),
                "build_identity_sha256": hashlib.sha256(build_identity.read_bytes()).hexdigest(),
                "config_sha256": hashlib.sha256(config.read_bytes()).hexdigest(),
                "fixture_sha256": capture["fixture_sha256"],
                "database_sha256": capture["database_sha256"],
                "report_sha256": hashlib.sha256(report_path.read_bytes()).hexdigest(),
                "log_sha256": hashlib.sha256(log_path.read_bytes()).hexdigest(),
                "exit_code": "1",
            }
            with (provenance / "r09-case-runs.tsv").open(
                "w", newline="", encoding="utf-8",
            ) as stream:
                writer = csv.DictWriter(
                    stream, fieldnames=binder.RUN_HEADER,
                    delimiter="\t", lineterminator="\n",
                )
                writer.writeheader()
                writer.writerow(run_row)

            resource_values = {
                "kind": "matcher", "id": "fuzzy-image", "case_id": case_id,
                "source_manifest_sha256": hashlib.sha256(source_manifest.read_bytes()).hexdigest(),
                "build_identity_sha256": hashlib.sha256(build_identity.read_bytes()).hexdigest(),
                "config_sha256": hashlib.sha256(config.read_bytes()).hexdigest(),
                "platform": "Linux-x86_64", "sample_source": "procfs-process-tree",
                "sample_count": "1", "rss_peak_kb": "1024", "pss_peak_kb": "512",
                "vas_peak_kb": "2048", "swap_peak_kb": "0", "minor_faults_peak": "1",
                "major_faults_peak": "0", "read_bytes_peak": "0", "write_bytes_peak": "0",
                "cancelled_write_bytes_peak": "0", "temporary_peak_bytes": "0",
                "oom_events_peak": "0", "oom_kill_events_peak": "0",
                "oom_cgroup_count": "1", "oom_cgroup_digest": "a" * 64,
                "pcre_rss_peak_kb": "-", "post_pcre_rss_peak_kb": "-",
            }
            with (provenance / "acceptance-case-resources.tsv").open(
                "w", newline="", encoding="utf-8",
            ) as stream:
                writer = csv.DictWriter(
                    stream, fieldnames=resource_module.RESOURCE_HEADER,
                    delimiter="\t", lineterminator="\n",
                )
                writer.writeheader()
                writer.writerow(resource_values)

            records_rel = Path("provenance/r09-acceptance-cases.tsv")
            run_manifest_path = provenance / "r09-case-runs.tsv"
            run_manifest_bytes = run_manifest_path.read_bytes()
            run_row["report_sha256"] = "0" * 64
            with run_manifest_path.open("w", newline="", encoding="utf-8") as stream:
                writer = csv.DictWriter(
                    stream, fieldnames=binder.RUN_HEADER,
                    delimiter="\t", lineterminator="\n",
                )
                writer.writeheader()
                writer.writerow(run_row)
            with self.assertRaisesRegex(ValueError, "mismatched report_sha256"):
                binder.assemble(
                    root, source_tools, manifest, mapping, records_rel, "release",
                    expected_source_sha256=hashlib.sha256(source_manifest.read_bytes()).hexdigest(),
                )
            run_manifest_path.write_bytes(run_manifest_bytes)

            with self.assertRaisesRegex(ValueError, "missing required behavior/failure cases"):
                binder.assemble(
                    root, source_tools, manifest, mapping, records_rel, "release",
                    require_r09=True,
                    expected_source_sha256=hashlib.sha256(source_manifest.read_bytes()).hexdigest(),
                )
            count = binder.assemble(
                root, source_tools, manifest, mapping, records_rel, "release",
                expected_source_sha256=hashlib.sha256(source_manifest.read_bytes()).hexdigest(),
            )
            self.assertEqual(count, 1)
            with (root / records_rel).open(encoding="utf-8") as stream:
                rows = list(csv.DictReader(stream, delimiter="\t"))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["completion"], "DETECTION_TERMINATED")
            self.assertEqual(rows[0]["verdict"], "DETECTED")
            self.assertEqual(rows[0]["alert_offset"], "-")
            self.assertEqual(rows[0]["alert_offset_scope"], "whole-object")
            self.assertEqual(rows[0]["alert_offset_source"], "fuzzy-image-hash")
            self.assertIn("resource-records=", rows[0]["resource_phase"])
            with self.assertRaisesRegex(ValueError, "refusing to replace existing"):
                binder.assemble(
                    root, source_tools, manifest, mapping, records_rel, "release",
                    expected_source_sha256=hashlib.sha256(source_manifest.read_bytes()).hexdigest(),
                )


if __name__ == "__main__":
    unittest.main()
