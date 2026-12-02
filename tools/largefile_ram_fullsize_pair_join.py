#!/usr/bin/env python3
"""Join exact-32-GiB raw and Stored-ZIP positive subgates for one RAM tier.

This post-run join binds two distinct R38 scan runs to their coordinator,
supervisor RSS, and host identity records. It also requires the same profile,
native manifest identity, and observed production-database snapshot. A joined
pair is still only an intermediate subgate: it does not claim full
qualification.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
from typing import Any


GIB = 1 << 30
EXACT_BYTES = 32 * GIB
PROCESS_RSS_LIMIT_BYTES = 32 * GIB
MAX_JSON_BYTES = 32 << 20
HEX = re.compile(r"[0-9a-f]{64}\Z")
RUN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
RAW_BINDING_SCHEMA = "clamav-ram-r38-raw-input-binding-v1"
ZIP_GATE_SCHEMA = "clamav-production-database-exact-32gib-zip-stored-positive-r38-v2"
ZIP_IDENTITY_SCHEMA = "clamav-ram-r38-zip-db-outer-identity-join-v1"
RSS_SCHEMA = "clamav-ram-r38-whole-workload-process-rss-hwm-v2"


class PairJoinError(ValueError):
    """The raw/Stored positive subgates do not form one coherent pair."""


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise PairJoinError(message)


def _sha(value: Any, label: str) -> str:
    _need(isinstance(value, str) and HEX.fullmatch(value) is not None,
          f"{label} is not a lowercase SHA-256 digest")
    return value


def _positive_int(value: Any) -> bool:
    return type(value) is int and value > 0


def _validate_outer_identity(outer: dict[str, Any], coordinator_sha256: str,
                             label: str) -> str:
    _need(outer.get("phase") == "complete" and
          isinstance(outer.get("run_id"), str) and
          RUN_ID.fullmatch(outer["run_id"]) is not None,
          f"{label} outer-run report is not a completed identified run")
    run_id = outer["run_id"]
    integrated = outer.get("identity_join")
    _need(isinstance(integrated, dict) and
          integrated.get("schema") == "clamav-ram-r38-integrated-run-identity-join-v1" and
          integrated.get("status") == "passed" and
          integrated.get("qualification") is False and
          integrated.get("run_id") == run_id,
          f"{label} outer report lacks the passed integrated identity join")
    base = integrated.get("base_identity_join")
    stage = integrated.get("host_stage_gate")
    _need(isinstance(base, dict) and
          base.get("schema") == "clamav-ram-r38-run-identity-join-v1" and
          base.get("status") == "passed" and
          base.get("qualification") is False and base.get("run_id") == run_id and
          isinstance(stage, dict) and
          stage.get("schema") == "clamav-ram-r38-live-gate-terminal-join-v1" and
          stage.get("status") == "passed" and
          stage.get("qualification") is False and stage.get("run_id") == run_id,
          f"{label} outer report has incomplete process or stage-gate identity")
    pins = base.get("report_pins")
    gates = base.get("gates")
    _need(isinstance(pins, dict) and
          _sha(pins.get("coordinator_sha256"), f"{label} coordinator pin") == coordinator_sha256 and
          isinstance(gates, dict) and gates.get("full_size_scan_qualification") is False,
          f"{label} outer identity does not pin this coordinator report")
    return run_id


def _database_observation(coordinator: dict[str, Any], label: str) -> str:
    engine = coordinator.get("engine_first")
    before = engine.get("database_observation_before") if isinstance(engine, dict) else None
    after = engine.get("database_observation_after") if isinstance(engine, dict) else None
    _need(isinstance(before, dict) and before == after,
          f"{label} engine database observations are missing or unstable")
    return _sha(before.get("sha256"), f"{label} database observation")


def _validate_raw(*, binding: dict[str, Any], binding_sha256: str,
                  coordinator: dict[str, Any], coordinator_sha256: str,
                  rss: dict[str, Any], outer: dict[str, Any],
                  outer_sha256: str, profile: str) -> dict[str, Any]:
    _need(binding.get("schema") == RAW_BINDING_SCHEMA and
          binding.get("passed") is True and binding.get("qualification") is False,
          "raw input receipt is not a passed non-qualification R38 binding")
    _need(binding.get("profile") == profile and
          type(binding.get("input_bytes")) is int and binding["input_bytes"] == EXACT_BYTES,
          "raw input receipt does not bind the selected profile and exact 32-GiB size")
    coordinator_sha256 = _sha(coordinator_sha256, "raw coordinator report")
    _need(binding.get("coordinator_report_sha256") == coordinator_sha256,
          "raw input receipt pins different coordinator bytes")
    _need(coordinator.get("qualification") is False and
          coordinator.get("terminal_status") == "exited" and
          coordinator.get("errors") == [] and
          coordinator.get("expected_bytes") == EXACT_BYTES and
          coordinator.get("expected_sha256") == binding.get("input_sha256") and
          coordinator.get("ram_profile") == profile,
          "raw coordinator does not match the pinned exact-size input/profile")
    scan = coordinator.get("scan_report")
    _need(isinstance(scan, dict) and scan.get("root_size") == EXACT_BYTES and
          scan.get("file_type") != "CL_TYPE_ZIP" and
          scan.get("completion") == "DETECTION_TERMINATED" and
          type(scan.get("status")) is int and scan.get("status") in (0, 1) and
          scan.get("verdict") == 2 and type(scan.get("files_scanned")) is int and
          scan.get("files_scanned") >= 1 and scan.get("skipped_operations") == 0 and
          isinstance(scan.get("last_alert"), str) and bool(scan["last_alert"].strip()) and
          binding.get("scan_outcome") == "detection",
          "raw run is not an unskipped exact-size positive scan")
    _need(rss.get("schema") == RSS_SCHEMA and rss.get("passed") is True and
          rss.get("qualification") is False and
          rss.get("coordinator_report_sha256") == coordinator_sha256 and
          HEX.fullmatch(rss.get("supervisor_report_sha256", "")) is not None and
          rss.get("process_rss_limit_bytes") == PROCESS_RSS_LIMIT_BYTES and
          rss.get("strictly_below_limit") is True and
          type(rss.get("whole_workload_process_rss_highwater_bytes")) is int and
          0 < rss["whole_workload_process_rss_highwater_bytes"] < PROCESS_RSS_LIMIT_BYTES,
          "raw run lacks a passing supervisor-inclusive strict RSS HWM receipt")
    run_id = _validate_outer_identity(outer, coordinator_sha256, "raw")
    database_sha256 = _database_observation(coordinator, "raw")
    native_manifest_sha256 = _sha(coordinator.get("native_manifest_sha256"),
                                  "raw native manifest")
    return {
        "run_id": run_id,
        "binding_sha256": binding_sha256,
        "coordinator_sha256": coordinator_sha256,
        "rss_sha256": rss.get("supervisor_report_sha256"),
        "outer_sha256": outer_sha256,
        "input_sha256": _sha(binding.get("input_sha256"), "raw input"),
        "database_observation_sha256": database_sha256,
        "native_manifest_sha256": native_manifest_sha256,
        "whole_workload_rss_highwater_bytes": rss["whole_workload_process_rss_highwater_bytes"],
        "alert": scan["last_alert"],
    }


def _validate_zip(*, gate: dict[str, Any], gate_sha256: str,
                  coordinator: dict[str, Any], coordinator_sha256: str,
                  identity_join: dict[str, Any], outer: dict[str, Any],
                  outer_sha256: str, identity_join_sha256: str,
                  profile: str) -> dict[str, Any]:
    _need(gate.get("schema") == ZIP_GATE_SCHEMA and gate.get("status") == "passed" and
          gate.get("qualification") is False,
          "ZIP receipt is not a passed non-qualification R38 production-database subgate")
    binding = gate.get("input_binding")
    member = gate.get("member")
    _need(isinstance(binding, dict) and isinstance(member, dict) and
          binding.get("profile") == profile and
          type(member.get("method")) is int and member.get("method") == 0 and
          type(member.get("member_bytes")) is int and member.get("member_bytes") == EXACT_BYTES,
          "ZIP receipt does not bind the selected profile and exact 32-GiB Stored member")
    archive_bytes = binding.get("archive_bytes")
    _need(type(archive_bytes) is int and
          EXACT_BYTES < archive_bytes <= EXACT_BYTES + (64 << 20),
          "ZIP backing is not the exact Stored member plus bounded structure")
    coordinator_sha256 = _sha(coordinator_sha256, "ZIP coordinator report")
    pins = gate.get("report_pins")
    _need(isinstance(pins, dict) and pins.get("coordinator_sha256") == coordinator_sha256 and
          binding.get("coordinator_receipt_sha256") == coordinator_sha256,
          "ZIP subgate does not pin the supplied coordinator bytes")
    required_gates = (
        "exact_32gib_stored_payload",
        "sealed_backing_and_full_pre_scan_residency",
        "production_database_inventory_and_load_attestation",
        "positive_detection_at_pinned_member_offset",
        "supervisor_inclusive_process_rss_strictly_below_32gib",
        "terminal_residency_observed_before_and_after_scan",
        "lease_and_staging_cleanup",
    )
    subgates = gate.get("gates")
    _need(isinstance(subgates, dict) and all(subgates.get(key) is True for key in required_gates),
          "ZIP production-database or runtime subgate is incomplete")
    rss = gate.get("whole_workload_process_rss_hwm")
    _need(isinstance(rss, dict) and rss.get("passed") is True and
          rss.get("qualification") is False and rss.get("strictly_below_limit") is True and
          rss.get("process_rss_limit_bytes") == PROCESS_RSS_LIMIT_BYTES and
          type(rss.get("whole_workload_process_rss_highwater_bytes")) is int and
          0 < rss["whole_workload_process_rss_highwater_bytes"] < PROCESS_RSS_LIMIT_BYTES,
          "ZIP receipt lacks a passing strict whole-workload RSS result")
    scan = gate.get("positive_scan")
    _need(isinstance(scan, dict) and isinstance(scan.get("expected_alert"), str) and
          bool(scan["expected_alert"]) and type(scan.get("expected_alert_offset")) is int and
          scan.get("stored_view_events_report_zero_materialization") is True,
          "ZIP receipt lacks the pinned positive Stored-view result")
    coordinator_scan = coordinator.get("scan_report")
    _need(isinstance(coordinator_scan, dict) and
          coordinator_scan.get("file_type") == "CL_TYPE_ZIP" and
          coordinator_scan.get("root_size") == archive_bytes and
          coordinator_scan.get("logical_bytes") == archive_bytes + EXACT_BYTES and
          coordinator_scan.get("contiguous_bytes") == EXACT_BYTES and
          coordinator_scan.get("files_scanned") == 2 and
          coordinator_scan.get("last_alert") == scan["expected_alert"] and
          coordinator_scan.get("last_alert_offset") == scan["expected_alert_offset"] and
          coordinator_scan.get("temporary_bytes") == 0 and
          coordinator_scan.get("skipped_operations") == 0 and
          coordinator_scan.get("required_cleanup_failures") == 0 and
          coordinator_scan.get("completion") == "DETECTION_TERMINATED" and
          coordinator_scan.get("status") == 1 and coordinator_scan.get("verdict") == 2,
          "ZIP coordinator report does not match the exact positive Stored scan")
    db = gate.get("production_database")
    inventory = db.get("inventory") if isinstance(db, dict) else None
    _need(isinstance(db, dict) and db.get("stable_across_engine_load") is True and
          isinstance(inventory, dict),
          "ZIP receipt lacks the stable production database inventory")
    database_sha256 = _sha(inventory.get("database_observation_sha256"),
                           "ZIP database observation")
    _need(coordinator.get("qualification") is False and
          coordinator.get("terminal_status") == "exited" and
          coordinator.get("errors") == [] and
          type(binding.get("archive_bytes")) is int and
          coordinator.get("expected_bytes") == binding.get("archive_bytes") and
          coordinator.get("expected_sha256") == binding.get("input_sha256") and
          coordinator.get("ram_profile") == profile,
          "ZIP coordinator is not a clean terminal run for the selected profile")
    observed_database_sha256 = _database_observation(coordinator, "ZIP")
    _need(observed_database_sha256 == database_sha256,
          "ZIP coordinator and production database receipt disagree")
    native_manifest_sha256 = _sha(coordinator.get("native_manifest_sha256"),
                                  "ZIP native manifest")
    _need(identity_join.get("schema") == ZIP_IDENTITY_SCHEMA and
          identity_join.get("status") == "passed" and
          identity_join.get("qualification") is False,
          "ZIP outer-identity join is not a passed non-qualification receipt")
    joined_gates = identity_join.get("joined_gates")
    qualification_gaps = identity_join.get("qualification_gaps")
    _need(isinstance(joined_gates, dict) and
          all(joined_gates.get(key) is True for key in (
              "exact_32gib_zip_stored_production_database_subgate",
              "outer_runner_v6_process_cleanup_and_live_gate_identity",
              "same_coordinator_report_bytes", "same_run_id")) and
          isinstance(qualification_gaps, dict) and
          all(qualification_gaps.get(key) is False for key in (
              "continuous_residency", "absence_of_all_complete_member_copies",
              "full_detector_coverage", "current_run_pcre_and_post_pcre_limits",
              "source_and_build_provenance", "installed_40gib_or_48gib_profile",
              "multiple_and_nested_stored_members", "full_32gib_scanner_qualification")),
          "ZIP outer-identity receipt has unexpected gate or qualification markers")
    join_pins = identity_join.get("report_pins")
    _need(isinstance(join_pins, dict) and
          join_pins.get("zip_gate_receipt_sha256") == gate_sha256 and
          join_pins.get("outer_run_report_sha256") == outer_sha256 and
          join_pins.get("coordinator_report_sha256") == coordinator_sha256,
          "ZIP outer-identity join does not pin the supplied reports")
    run_id = _validate_outer_identity(outer, coordinator_sha256, "ZIP")
    _need(identity_join.get("run_id") == run_id,
          "ZIP identity-join run ID differs from the outer-run report")
    return {
        "run_id": run_id,
        "gate_sha256": gate_sha256,
        "coordinator_sha256": coordinator_sha256,
        "identity_join_sha256": identity_join_sha256,
        "outer_sha256": outer_sha256,
        "input_sha256": _sha(binding.get("input_sha256"), "ZIP input"),
        "database_observation_sha256": database_sha256,
        "native_manifest_sha256": native_manifest_sha256,
        "whole_workload_rss_highwater_bytes": rss["whole_workload_process_rss_highwater_bytes"],
        "alert": scan["expected_alert"],
    }


def verify_exact32_raw_stored_positive_pair(*, profile: str,
        raw_binding: dict[str, Any], raw_binding_sha256: str,
        raw_coordinator: dict[str, Any], raw_coordinator_sha256: str,
        raw_rss: dict[str, Any], raw_outer: dict[str, Any], raw_outer_sha256: str,
        zip_gate: dict[str, Any], zip_gate_sha256: str,
        zip_coordinator: dict[str, Any], zip_coordinator_sha256: str,
        zip_identity_join: dict[str, Any], zip_identity_join_sha256: str,
        zip_outer: dict[str, Any], zip_outer_sha256: str) -> dict[str, Any]:
    """Join one raw and one single-member Stored positive run at the same tier."""
    _need(profile in ("40-gib", "48-gib"), "RAM profile must be 40-gib or 48-gib")
    pins = {
        "raw_binding_sha256": _sha(raw_binding_sha256, "raw binding receipt"),
        "raw_coordinator_sha256": _sha(raw_coordinator_sha256, "raw coordinator"),
        "raw_outer_sha256": _sha(raw_outer_sha256, "raw outer run"),
        "zip_gate_sha256": _sha(zip_gate_sha256, "ZIP gate receipt"),
        "zip_coordinator_sha256": _sha(zip_coordinator_sha256, "ZIP coordinator"),
        "zip_identity_join_sha256": _sha(zip_identity_join_sha256, "ZIP identity join"),
        "zip_outer_sha256": _sha(zip_outer_sha256, "ZIP outer run"),
    }
    raw = _validate_raw(
        binding=raw_binding, binding_sha256=pins["raw_binding_sha256"],
        coordinator=raw_coordinator, coordinator_sha256=pins["raw_coordinator_sha256"],
        rss=raw_rss, outer=raw_outer, outer_sha256=pins["raw_outer_sha256"],
        profile=profile)
    zipped = _validate_zip(
        gate=zip_gate, gate_sha256=pins["zip_gate_sha256"],
        coordinator=zip_coordinator, coordinator_sha256=pins["zip_coordinator_sha256"],
        identity_join=zip_identity_join, outer=zip_outer,
        outer_sha256=pins["zip_outer_sha256"],
        identity_join_sha256=pins["zip_identity_join_sha256"], profile=profile)
    _need(raw["database_observation_sha256"] == zipped["database_observation_sha256"],
          "raw and ZIP positive runs did not observe the same production database snapshot")
    _need(raw["native_manifest_sha256"] == zipped["native_manifest_sha256"],
          "raw and ZIP positive runs did not use the same native manifest identity")
    return {
        "schema": "clamav-ram-r38-exact32-raw-stored-positive-pair-v1",
        "status": "joined",
        "qualification": False,
        "scope": (
            "same-profile exact-32-GiB raw and single-member ZIP Stored positive subgates; "
            "not full scanner qualification"),
        "profile": profile,
        "runs": {"raw": raw, "zip_stored_single": zipped},
        "shared_identity": {
            "database_observation_sha256": raw["database_observation_sha256"],
            "native_manifest_sha256": raw["native_manifest_sha256"],
            "same_profile": True,
        },
        "report_pins": pins,
        "qualification_gaps": {
            "exact_size_clean_cases": False,
            "oversized_admission_cases": False,
            "multiple_and_nested_stored_cases": False,
            "all_required_detector_coverage": False,
            "continuous_residency": False,
            "absence_of_complete_member_materialization": False,
            "current_run_pcre_and_post_pcre_limits": False,
            "source_to_binary_provenance": False,
            "installed_ram_profile_verified": False,
            "full_32gib_scanner_qualification": False,
        },
    }


def _read_pinned_json(path: Path, expected_sha256: str,
                      expected_uid: int | None) -> tuple[dict[str, Any], str]:
    _sha(expected_sha256, "expected file pin")
    _need(path.is_absolute() and path.resolve(strict=True) == path,
          "evidence path must be absolute and canonical")
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(path, flags)
    try:
        before = os.fstat(fd)
        _need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
              before.st_size <= MAX_JSON_BYTES and before.st_mode & 0o022 == 0 and
              (expected_uid is None or before.st_uid == expected_uid),
              "evidence file identity, size, owner, or mode refused")
        chunks: list[bytes] = []
        total = 0
        while total <= MAX_JSON_BYTES:
            chunk = os.read(fd, min(65536, MAX_JSON_BYTES + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        after = os.fstat(fd)
        current = os.stat(path, follow_symlinks=False)
        identity = lambda item: (item.st_dev, item.st_ino, item.st_mode, item.st_uid,
                                 item.st_gid, item.st_nlink, item.st_size,
                                 item.st_mtime_ns, item.st_ctime_ns)
        _need(total <= MAX_JSON_BYTES and total == before.st_size and
              identity(before) == identity(after) == identity(current),
              "evidence changed while being read")
    finally:
        os.close(fd)
    raw = b"".join(chunks)
    digest = hashlib.sha256(raw).hexdigest()
    _need(digest == expected_sha256, "evidence SHA-256 differs from independent pin")
    try:
        value = json.loads(raw.decode("utf-8", errors="strict"),
                           object_pairs_hook=_unique_object,
                           parse_constant=lambda v: (_ for _ in ()).throw(
                               ValueError("non-finite JSON value: " + v)))
    except (UnicodeError, json.JSONDecodeError, ValueError) as error:
        raise PairJoinError("evidence JSON is invalid") from error
    _need(isinstance(value, dict), "evidence JSON root is not an object")
    return value, digest


def _unique_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate JSON key: " + key)
        value[key] = item
    return value


def _write_exclusive(path: Path, document: dict[str, Any]) -> None:
    _need(path.is_absolute() and path.parent.resolve(strict=True) == path.parent and
          not os.path.lexists(path), "output must be a new canonical absolute path")
    parent = path.parent.stat(follow_symlinks=False)
    _need(stat.S_ISDIR(parent.st_mode) and parent.st_uid == os.geteuid() and
          parent.st_mode & 0o022 == 0, "output parent must be private and owned by the caller")
    payload = (json.dumps(document, sort_keys=True, separators=(",", ":"),
                          allow_nan=False) + "\n").encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                 os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        view = memoryview(payload)
        while view:
            count = os.write(fd, view)
            if count <= 0:
                raise OSError("short full-size pair receipt write")
            view = view[count:]
        os.fsync(fd)
    finally:
        os.close(fd)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=("40-gib", "48-gib"), required=True)
    parser.add_argument("--raw-binding", type=Path, required=True)
    parser.add_argument("--raw-binding-sha256", required=True)
    parser.add_argument("--raw-binding-uid", type=int)
    parser.add_argument("--raw-coordinator", type=Path, required=True)
    parser.add_argument("--raw-coordinator-sha256", required=True)
    parser.add_argument("--raw-coordinator-uid", type=int)
    parser.add_argument("--raw-rss", type=Path, required=True)
    parser.add_argument("--raw-rss-sha256", required=True)
    parser.add_argument("--raw-rss-uid", type=int)
    parser.add_argument("--raw-outer", type=Path, required=True)
    parser.add_argument("--raw-outer-sha256", required=True)
    parser.add_argument("--raw-outer-uid", type=int)
    parser.add_argument("--zip-gate", type=Path, required=True)
    parser.add_argument("--zip-gate-sha256", required=True)
    parser.add_argument("--zip-gate-uid", type=int)
    parser.add_argument("--zip-coordinator", type=Path, required=True)
    parser.add_argument("--zip-coordinator-sha256", required=True)
    parser.add_argument("--zip-coordinator-uid", type=int)
    parser.add_argument("--zip-identity-join", type=Path, required=True)
    parser.add_argument("--zip-identity-join-sha256", required=True)
    parser.add_argument("--zip-identity-join-uid", type=int)
    parser.add_argument("--zip-outer", type=Path, required=True)
    parser.add_argument("--zip-outer-sha256", required=True)
    parser.add_argument("--zip-outer-uid", type=int)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    items = (
        ("raw_binding", args.raw_binding, args.raw_binding_sha256, args.raw_binding_uid),
        ("raw_coordinator", args.raw_coordinator, args.raw_coordinator_sha256, args.raw_coordinator_uid),
        ("raw_rss", args.raw_rss, args.raw_rss_sha256, args.raw_rss_uid),
        ("raw_outer", args.raw_outer, args.raw_outer_sha256, args.raw_outer_uid),
        ("zip_gate", args.zip_gate, args.zip_gate_sha256, args.zip_gate_uid),
        ("zip_coordinator", args.zip_coordinator, args.zip_coordinator_sha256, args.zip_coordinator_uid),
        ("zip_identity_join", args.zip_identity_join, args.zip_identity_join_sha256, args.zip_identity_join_uid),
        ("zip_outer", args.zip_outer, args.zip_outer_sha256, args.zip_outer_uid),
    )
    try:
        loaded = {name: _read_pinned_json(path, digest, uid)[0]
                  for name, path, digest, uid in items}
        receipt = verify_exact32_raw_stored_positive_pair(
            profile=args.profile,
            raw_binding=loaded["raw_binding"], raw_binding_sha256=args.raw_binding_sha256,
            raw_coordinator=loaded["raw_coordinator"], raw_coordinator_sha256=args.raw_coordinator_sha256,
            raw_rss=loaded["raw_rss"], raw_outer=loaded["raw_outer"], raw_outer_sha256=args.raw_outer_sha256,
            zip_gate=loaded["zip_gate"], zip_gate_sha256=args.zip_gate_sha256,
            zip_coordinator=loaded["zip_coordinator"], zip_coordinator_sha256=args.zip_coordinator_sha256,
            zip_identity_join=loaded["zip_identity_join"], zip_identity_join_sha256=args.zip_identity_join_sha256,
            zip_outer=loaded["zip_outer"], zip_outer_sha256=args.zip_outer_sha256)
        # Re-open every input after the joins to refuse evidence replacement
        # during the finalization window.
        for _, path, digest, uid in items:
            _read_pinned_json(path, digest, uid)
        _write_exclusive(args.output, receipt)
    except (OSError, PairJoinError, ValueError, TypeError, KeyError, AttributeError) as error:
        print(json.dumps({"status": "refused", "qualification": False,
                          "scope": "R38 exact-size raw/Stored positive pair join",
                          "error": str(error)}, sort_keys=True), file=sys.stderr)
        return 2
    print(json.dumps(receipt, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
