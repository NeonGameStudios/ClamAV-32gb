import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest

from largefile_ram_fullsize_pair_join import (
    EXACT_BYTES,
    PROCESS_RSS_LIMIT_BYTES,
    PairJoinError,
    _read_pinned_json,
    verify_exact32_raw_stored_positive_pair,
)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                   allow_nan=False).encode()).hexdigest()


def outer(coordinator_sha, run_id):
    return {
        "phase": "complete",
        "run_id": run_id,
        "identity_join": {
            "schema": "clamav-ram-r38-integrated-run-identity-join-v1",
            "status": "passed",
            "qualification": False,
            "run_id": run_id,
            "base_identity_join": {
                "schema": "clamav-ram-r38-run-identity-join-v1",
                "status": "passed",
                "qualification": False,
                "run_id": run_id,
                "report_pins": {"coordinator_sha256": coordinator_sha},
                "gates": {"full_size_scan_qualification": False},
            },
            "host_stage_gate": {
                "schema": "clamav-ram-r38-live-gate-terminal-join-v1",
                "status": "passed",
                "qualification": False,
                "run_id": run_id,
            },
        },
    }


def make_pair():
    profile = "48-gib"
    db_sha = "d" * 64
    native_sha = "e" * 64
    raw_input_sha = "a" * 64
    zip_input_sha = "b" * 64
    archive_bytes = EXACT_BYTES + 128

    raw_coordinator = {
        "qualification": False, "terminal_status": "exited", "errors": [],
        "expected_bytes": EXACT_BYTES, "expected_sha256": raw_input_sha,
        "ram_profile": profile, "native_manifest_sha256": native_sha,
        "engine_first": {
            "ram_profile": profile,
            "database_observation_before": {"sha256": db_sha},
            "database_observation_after": {"sha256": db_sha},
        },
        "scan_report": {
            "root_size": EXACT_BYTES, "file_type": "CL_TYPE_DATA",
            "completion": "DETECTION_TERMINATED", "verdict": 2,
            "status": 1, "files_scanned": 1,
            "skipped_operations": 0, "last_alert": "Raw.Test.Positive",
        },
    }
    raw_coordinator_sha = digest(raw_coordinator)
    raw_binding = {
        "schema": "clamav-ram-r38-raw-input-binding-v1",
        "passed": True, "qualification": False, "profile": profile,
        "coordinator_report_sha256": raw_coordinator_sha,
        "input_bytes": EXACT_BYTES, "input_sha256": raw_input_sha,
        "scan_outcome": "detection",
    }
    raw_binding_sha = digest(raw_binding)
    raw_rss = {
        "schema": "clamav-ram-r38-whole-workload-process-rss-hwm-v2",
        "passed": True, "qualification": False,
        "coordinator_report_sha256": raw_coordinator_sha,
        "supervisor_report_sha256": "f" * 64,
        "process_rss_limit_bytes": PROCESS_RSS_LIMIT_BYTES,
        "whole_workload_process_rss_highwater_bytes": 31 * (1 << 30),
        "strictly_below_limit": True,
    }
    raw_outer = outer(raw_coordinator_sha, "raw-run-001")

    zip_coordinator = {
        "qualification": False, "terminal_status": "exited", "errors": [],
        "expected_bytes": archive_bytes, "expected_sha256": zip_input_sha,
        "ram_profile": profile, "native_manifest_sha256": native_sha,
        "engine_first": {
            "ram_profile": profile,
            "database_observation_before": {"sha256": db_sha},
            "database_observation_after": {"sha256": db_sha},
        },
        "scan_report": {
            "file_type": "CL_TYPE_ZIP", "root_size": archive_bytes,
            "logical_bytes": archive_bytes + EXACT_BYTES,
            "contiguous_bytes": EXACT_BYTES, "files_scanned": 2,
            "last_alert": "Stored.Test.Positive", "last_alert_offset": 123456,
            "temporary_bytes": 0, "skipped_operations": 0,
            "required_cleanup_failures": 0,
            "completion": "DETECTION_TERMINATED", "status": 1, "verdict": 2,
        },
    }
    zip_coordinator_sha = digest(zip_coordinator)
    zip_outer = outer(zip_coordinator_sha, "zip-run-001")
    zip_outer_sha = digest(zip_outer)
    zip_gate = {
        "schema": "clamav-production-database-exact-32gib-zip-stored-positive-r38-v2",
        "status": "passed", "qualification": False,
        "input_binding": {
            "profile": profile, "archive_bytes": archive_bytes,
            "input_sha256": zip_input_sha,
            "coordinator_receipt_sha256": zip_coordinator_sha,
        },
        "member": {"method": 0, "member_bytes": EXACT_BYTES},
        "report_pins": {"coordinator_sha256": zip_coordinator_sha},
        "gates": {
            "exact_32gib_stored_payload": True,
            "sealed_backing_and_full_pre_scan_residency": True,
            "production_database_inventory_and_load_attestation": True,
            "positive_detection_at_pinned_member_offset": True,
            "supervisor_inclusive_process_rss_strictly_below_32gib": True,
            "terminal_residency_observed_before_and_after_scan": True,
            "lease_and_staging_cleanup": True,
            "continuous_residency_proven": False,
            "no_complete_duplicate_materialization_proven": False,
            "all_required_detector_coverage_proven": False,
            "current_run_pcre_and_post_pcre_limits_proven": False,
            "source_and_build_provenance_proven": False,
            "installed_40gib_or_48gib_profile_verified": False,
            "full_32gib_scanner_qualification": False,
        },
        "whole_workload_process_rss_hwm": {
            "schema": "clamav-ram-r38-whole-workload-process-rss-hwm-v2",
            "passed": True, "qualification": False,
            "strictly_below_limit": True,
            "process_rss_limit_bytes": PROCESS_RSS_LIMIT_BYTES,
            "whole_workload_process_rss_highwater_bytes": 30 * (1 << 30),
        },
        "production_database": {
            "stable_across_engine_load": True,
            "inventory": {"database_observation_sha256": db_sha},
        },
        "positive_scan": {
            "expected_alert": "Stored.Test.Positive",
            "expected_alert_offset": 123456,
            "stored_view_events_report_zero_materialization": True,
        },
    }
    zip_gate_sha = digest(zip_gate)
    zip_identity = {
        "schema": "clamav-ram-r38-zip-db-outer-identity-join-v1",
        "status": "passed", "qualification": False,
        "run_id": "zip-run-001",
        "joined_gates": {
            "exact_32gib_zip_stored_production_database_subgate": True,
            "outer_runner_v6_process_cleanup_and_live_gate_identity": True,
            "same_coordinator_report_bytes": True, "same_run_id": True,
        },
        "qualification_gaps": {
            "continuous_residency": False,
            "absence_of_all_complete_member_copies": False,
            "full_detector_coverage": False,
            "current_run_pcre_and_post_pcre_limits": False,
            "source_and_build_provenance": False,
            "installed_40gib_or_48gib_profile": False,
            "multiple_and_nested_stored_members": False,
            "full_32gib_scanner_qualification": False,
        },
        "report_pins": {
            "zip_gate_receipt_sha256": zip_gate_sha,
            "outer_run_report_sha256": zip_outer_sha,
            "coordinator_report_sha256": zip_coordinator_sha,
        },
    }
    return {
        "profile": profile,
        "raw_binding": raw_binding, "raw_binding_sha256": raw_binding_sha,
        "raw_coordinator": raw_coordinator, "raw_coordinator_sha256": raw_coordinator_sha,
        "raw_rss": raw_rss, "raw_outer": raw_outer,
        "raw_outer_sha256": digest(raw_outer),
        "zip_gate": zip_gate, "zip_gate_sha256": zip_gate_sha,
        "zip_coordinator": zip_coordinator, "zip_coordinator_sha256": zip_coordinator_sha,
        "zip_identity_join": zip_identity, "zip_identity_join_sha256": digest(zip_identity),
        "zip_outer": zip_outer, "zip_outer_sha256": zip_outer_sha,
    }


def verify(case):
    return verify_exact32_raw_stored_positive_pair(**case)


class FullSizePairJoinTests(unittest.TestCase):
    def test_joins_positive_raw_and_stored_cases_without_qualifying_them(self):
        receipt = verify(make_pair())
        self.assertEqual(receipt["status"], "joined")
        self.assertIs(receipt["qualification"], False)
        self.assertTrue(receipt["shared_identity"]["same_profile"])
        self.assertEqual(receipt["runs"]["raw"]["database_observation_sha256"],
                         receipt["runs"]["zip_stored_single"]["database_observation_sha256"])
        self.assertTrue(all(value is False for value in receipt["qualification_gaps"].values()))

    def test_profile_mismatch_is_refused(self):
        case = make_pair()
        case["profile"] = "40-gib"
        with self.assertRaisesRegex(PairJoinError, "selected profile"):
            verify(case)

    def test_raw_rss_equal_to_limit_is_refused(self):
        case = make_pair()
        case["raw_rss"]["whole_workload_process_rss_highwater_bytes"] = PROCESS_RSS_LIMIT_BYTES
        with self.assertRaisesRegex(PairJoinError, "RSS HWM"):
            verify(case)

    def test_raw_and_zip_database_observations_must_match(self):
        case = make_pair()
        case["raw_coordinator"]["engine_first"]["database_observation_before"]["sha256"] = "c" * 64
        case["raw_coordinator"]["engine_first"]["database_observation_after"]["sha256"] = "c" * 64
        with self.assertRaisesRegex(PairJoinError, "same production database"):
            verify(case)

    def test_native_manifest_identity_must_match(self):
        case = make_pair()
        case["zip_coordinator"]["native_manifest_sha256"] = "c" * 64
        with self.assertRaisesRegex(PairJoinError, "same native manifest"):
            verify(case)

    def test_outer_identity_must_pin_raw_coordinator(self):
        case = make_pair()
        case["raw_outer"]["identity_join"]["base_identity_join"]["report_pins"]["coordinator_sha256"] = "c" * 64
        with self.assertRaisesRegex(PairJoinError, "outer identity"):
            verify(case)

    def test_zip_identity_join_must_pin_all_supplied_reports(self):
        case = make_pair()
        case["zip_identity_join"]["report_pins"]["zip_gate_receipt_sha256"] = "c" * 64
        with self.assertRaisesRegex(PairJoinError, "does not pin the supplied reports"):
            verify(case)

    def test_missing_zip_member_object_is_refused(self):
        case = make_pair()
        case["zip_gate"]["member"] = None
        with self.assertRaisesRegex(PairJoinError, "selected profile and exact 32-GiB"):
            verify(case)

    def test_stable_reader_checks_pin_and_rejects_duplicate_json_keys(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "evidence.json"
            path.write_text('{"a":1,"a":2}', encoding="utf-8")
            path.chmod(0o600)
            pin = hashlib.sha256(path.read_bytes()).hexdigest()
            with self.assertRaisesRegex(PairJoinError, "evidence JSON is invalid"):
                _read_pinned_json(path.resolve(), pin, os.geteuid())


if __name__ == "__main__":
    unittest.main()
