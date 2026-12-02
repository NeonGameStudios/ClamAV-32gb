#!/usr/bin/env python3
"""Bind retained R09 scanner captures into frozen-R5 R04 case records.

This is an evidence adapter, not a scanner or a qualification shortcut. It
requires an unchanged independent oracle, raw structured reports and logs,
fixture/database bytes, process-lifecycle evidence, and the independent
per-case resource sidecar. It delegates outcome, record, and resource policy
to the exact frozen-source validators supplied with --source-tools.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import sys

CAPTURE_HEADER = [
    "kind", "id", "case_id", "fixture_role", "fixture", "fixture_sha256",
    "database", "database_sha256", "report", "log", "expected_root_size",
    "expected_file_type", "expected_completion", "expected_exit",
    "expected_signature", "expected_offset",
]
LIFECYCLE_HEADER = [
    "kind", "id", "case_id", "started_unix_ns", "finished_unix_ns",
    "oracle_sha256_at_start", "oracle_sha256_at_end", "exit_code",
    "process_tree_empty", "temp_clean",
]
RUN_HEADER = [
    "kind", "id", "case_id", "container_id", "image_id",
    "source_manifest_sha256", "build_identity_sha256", "config_sha256",
    "fixture_sha256", "database_sha256", "report_sha256", "log_sha256",
    "exit_code",
]
INPUT_IDENTITY_HEADER = [
    "kind", "id", "case_id", "fixture_sha256", "fixture_size", "database_sha256",
]
REPORT_NUMERIC_FIELDS = (
    "logical_bytes", "matcher_bytes", "contiguous_bytes", "temporary_bytes",
    "files_scanned", "max_recursion_depth", "elapsed_ms", "parser_operations",
    "detector_operations", "skipped_operations",
)
MAX_SYNTHETIC_DATABASE_BYTES = 16 * 1024 * 1024
HASH_RE = re.compile(r"[0-9a-f]{64}\Z")
RAR_SIGNATURE = b"Rar!\x1a\x07"
EXPECTED_EXIT = {
    "COMPLETE": "0",
    "DETECTION_TERMINATED": "1",
    "LIMIT_INCOMPLETE": "2",
    "UNSUPPORTED": "2",
    "MALFORMED_CONFIRMED": "2",
    "RESOURCE_FAILURE": "2",
    "APPLICATION_ABORT": "2",
}
R09_CASE_CONTRACTS = {
    ("matcher", "fuzzy-image", "required-behavior"): (
        "matching-image", "CL_TYPE_PNG", "DETECTION_TERMINATED",
    ),
    ("matcher", "fuzzy-image", "required-failure"): (
        "image-over-contiguous-limit", "CL_TYPE_PNG", "RESOURCE_FAILURE",
    ),
    ("parser", "CL_TYPE_AI_MODEL", "required-behavior"): (
        "malformed-model-with-raw-match", "CL_TYPE_AI_MODEL", "DETECTION_TERMINATED",
    ),
    ("parser", "CL_TYPE_AI_MODEL", "required-failure"): (
        "malformed-model-without-raw-match", "CL_TYPE_AI_MODEL", "UNSUPPORTED",
    ),
    ("parser", "CL_TYPE_IGNORED", "required-behavior"): (
        "ignored-type-with-raw-match", "CL_TYPE_IGNORED", "DETECTION_TERMINATED",
    ),
    ("parser", "CL_TYPE_IGNORED", "required-failure"): (
        "ignored-type-without-raw-match", "CL_TYPE_IGNORED", "UNSUPPORTED",
    ),
    ("parser", "CL_TYPE_PYTHON_COMPILED", "required-behavior"): (
        "malformed-pyc-with-raw-match", "CL_TYPE_PYTHON_COMPILED", "DETECTION_TERMINATED",
    ),
    ("parser", "CL_TYPE_PYTHON_COMPILED", "required-failure"): (
        "malformed-pyc-without-raw-match", "CL_TYPE_PYTHON_COMPILED", "UNSUPPORTED",
    ),
    ("parser", "CL_TYPE_RAR", "required-behavior"): (
        "rar-with-raw-match", "CL_TYPE_RAR", "DETECTION_TERMINATED",
    ),
    ("parser", "CL_TYPE_RAR", "required-failure"): (
        "malformed-rar-without-raw-match", "CL_TYPE_RAR", "UNSUPPORTED",
    ),
    ("parser", "CL_TYPE_RARSFX", "required-behavior"): (
        "rarsfx-with-raw-match", "CL_TYPE_BINARY_DATA", "DETECTION_TERMINATED",
    ),
    ("parser", "CL_TYPE_RARSFX", "required-failure"): (
        "malformed-rarsfx-without-raw-match", "CL_TYPE_BINARY_DATA", "UNSUPPORTED",
    ),
}
R09_SPECIALIZED_HARNESS_CASES = {
    ("matcher", "rust-fuzzy-image-ffi-admission", "required-behavior"),
    ("matcher", "rust-fuzzy-image-ffi-admission", "required-failure"),
}
R09_REQUIRED_SIGNATURES = {
    ("matcher", "fuzzy-image", "required-behavior"): "logo.png.good",
    ("parser", "CL_TYPE_AI_MODEL", "required-behavior"): "AI.Raw",
    ("parser", "CL_TYPE_IGNORED", "required-behavior"): "Ignored.Raw",
    ("parser", "CL_TYPE_PYTHON_COMPILED", "required-behavior"): "Python.Raw",
    ("parser", "CL_TYPE_RAR", "required-behavior"): "RAR.Raw",
    ("parser", "CL_TYPE_RARSFX", "required-behavior"): "RARSFX.Raw",
}
R09_REQUIRED_OFFSETS = {
    ("parser", "CL_TYPE_AI_MODEL", "required-behavior"): "13",
    ("parser", "CL_TYPE_IGNORED", "required-behavior"): "0",
    ("parser", "CL_TYPE_PYTHON_COMPILED", "required-behavior"): "8",
    ("parser", "CL_TYPE_RAR", "required-behavior"): "0",
    ("parser", "CL_TYPE_RARSFX", "required-behavior"): "23",
}
R09_NONPOSITIONAL_DETECTIONS = {
    ("matcher", "fuzzy-image", "required-behavior"),
}
R09_FUZZY_IMAGE_LDB_RULE = (
    "logo.png.good;Engine:150-255,Target:0;0;fuzzy_img#af2ad01ed42993c7#0"
)
R09_MIN_PARSER_OPERATIONS = {
    ("parser", "CL_TYPE_RAR", "required-behavior"): 2,
    ("parser", "CL_TYPE_RARSFX", "required-behavior"): 3,
}


def fail(message: str) -> None:
    raise ValueError(message)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_frozen_tools(source_tools: Path):
    tools = source_tools.resolve()
    if not tools.is_dir() or tools.is_symlink():
        fail(f"frozen source tools directory is missing or symlinked: {tools}")
    sys.path.insert(0, str(tools))
    import largefile_acceptance_cases as cases
    import largefile_acceptance_resources as resources
    import largefile_service_workload_check as workload
    return cases, resources, workload


def require_regular(root: Path, relative: str, label: str, cases) -> Path:
    path = cases.safe_evidence_file(root, relative, label)
    if not path.is_file() or path.is_symlink():
        fail(f"{label} is missing, not a regular file, or symlinked: {relative}")
    return path


def read_rows(path: Path, header: list[str], label: str, cases) -> list[dict[str, str]]:
    try:
        return cases.read_tsv(path, header)
    except (OSError, ValueError, csv.Error) as error:
        raise ValueError(f"{label} is invalid: {error}") from error


def outcome_for_case(case_id: str, completion: str, cases) -> None:
    suffix = case_id.rsplit(":", 1)[-1]
    allowed = cases.case_completion_contract(case_id)
    if suffix not in {"required-behavior", "required-failure"} or allowed is None:
        fail(f"not an R09 case with a reviewed completion contract: {case_id}")
    if completion not in allowed:
        fail(f"{case_id} does not permit completion {completion}")
    if suffix == "required-behavior" and completion not in {
        "COMPLETE", "DETECTION_TERMINATED",
    }:
        fail(f"{case_id} does not prove required behavior")
    if suffix == "required-failure" and completion not in {
        "LIMIT_INCOMPLETE", "UNSUPPORTED", "MALFORMED_CONFIRMED",
        "RESOURCE_FAILURE", "APPLICATION_ABORT",
    }:
        fail(f"{case_id} does not prove a required failure")


def validate_capability_case(
    kind: str,
    identifier: str,
    case_id: str,
    fixture_role: str,
    file_type: str,
    completion: str,
    signature: str,
    offset: str,
) -> None:
    suffix = case_id.rsplit(":", 1)[-1]
    case_key = (kind, identifier, suffix)
    if case_key in R09_SPECIALIZED_HARNESS_CASES:
        fail(
            f"{kind}:{identifier}:{case_id} requires a dedicated production-linked "
            "Rust FFI harness; a scanner report cannot qualify it"
        )
    expected = R09_CASE_CONTRACTS.get(case_key)
    if expected is None:
        fail(f"no reviewed capability-specific R09 contract: {kind}:{identifier}:{case_id}")
    expected_role, expected_type, expected_completion = expected
    if fixture_role != expected_role:
        fail(
            f"{kind}:{identifier}:{case_id} must use fixture role "
            f"{expected_role}, not {fixture_role}"
        )
    if file_type != expected_type:
        fail(
            f"{kind}:{identifier}:{case_id} must use file type "
            f"{expected_type}, not {file_type}"
        )
    if completion != expected_completion:
        fail(
            f"{kind}:{identifier}:{case_id} requires completion "
            f"{expected_completion}, not {completion}"
        )
    if expected_completion == "DETECTION_TERMINATED":
        expected_signature = R09_REQUIRED_SIGNATURES.get(case_key)
        if signature != expected_signature:
            fail(
                f"{kind}:{identifier}:{case_id} requires signature "
                f"{expected_signature}, not {signature}"
            )
        if case_key in R09_NONPOSITIONAL_DETECTIONS:
            if offset != "-":
                fail(f"{kind}:{identifier}:{case_id} is a whole-object detection with no byte offset")
        else:
            if not offset.isdigit():
                fail(f"{kind}:{identifier}:{case_id} requires an exact numeric detection offset")
            expected_offset = R09_REQUIRED_OFFSETS.get(case_key)
            if expected_offset is not None and offset != expected_offset:
                fail(
                    f"{kind}:{identifier}:{case_id} requires detection offset "
                    f"{expected_offset}, not {offset}"
                )
    elif signature != "-" or offset != "-":
        fail(f"{kind}:{identifier}:{case_id} must not carry detection fields")


def validate_fixture_type(path: Path, file_type: str, case_id: str) -> None:
    """Check format bytes so an oracle cannot relabel one parser as another."""
    try:
        with path.open("rb") as stream:
            prefix = stream.read(64 * 1024)
    except OSError as error:
        raise ValueError(f"{case_id} fixture format cannot be read: {error}") from error

    if file_type == "CL_TYPE_PNG":
        valid = prefix.startswith(b"\x89PNG\r\n\x1a\n")
    elif file_type == "CL_TYPE_AI_MODEL":
        # These R09 cases are the malformed ONNX ModelProto pair.
        valid = prefix.startswith(b"\x08\x01\x12")
    elif file_type == "CL_TYPE_IGNORED":
        # The selected ignored-type fixture is an ID3-tagged MP3.
        valid = prefix.startswith(b"ID3")
    elif file_type == "CL_TYPE_PYTHON_COMPILED":
        valid = len(prefix) >= 4 and prefix[1:4] == b"\x0d\x0d\x0a"
    elif file_type == "CL_TYPE_RAR":
        valid = prefix.startswith(RAR_SIGNATURE)
    elif case_id.startswith("parser:CL_TYPE_RARSFX:"):
        valid = prefix.startswith(b"SFX-STUB-QUALIFICATION\x00") and \
            (RAR_SIGNATURE + b"\x00") in prefix
    else:
        fail(f"{case_id} has no byte-level format check for file type {file_type}")

    if not valid:
        fail(f"{case_id} fixture bytes do not match expected file type {file_type}")


def validate_database_signature(
    path: Path,
    expected_signature: str,
    case_id: str,
    expected_offset: str | None = None,
) -> None:
    """Bind an oracle to its declared synthetic LDB/NDB signature rule."""
    nonpositional_fuzzy = case_id == "matcher:fuzzy-image:required-behavior"
    try:
        if path.stat().st_size > MAX_SYNTHETIC_DATABASE_BYTES:
            fail(
                f"{case_id} synthetic database exceeds the "
                f"{MAX_SYNTHETIC_DATABASE_BYTES}-byte evidence limit"
            )
    except OSError as error:
        raise ValueError(f"{case_id} synthetic database cannot be stat'ed: {error}") from error

    declared_names = set()
    try:
        with path.open(encoding="utf-8") as stream:
            for line in stream:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if path.suffix.lower() == ".ldb":
                    name = line.split(";", 1)[0].strip()
                    declared_names.add(name)
                    if nonpositional_fuzzy and name == expected_signature and \
                            line != R09_FUZZY_IMAGE_LDB_RULE:
                        fail(
                            f"{case_id} LDB must bind the fixed root-target fuzzy-image hash rule"
                        )
                elif path.suffix.lower() == ".ndb":
                    if nonpositional_fuzzy:
                        fail(f"{case_id} requires a whole-object fuzzy-image LDB rule, not NDB")
                    fields = line.split(":")
                    if len(fields) < 4 or not fields[1].isdigit() or \
                            not (fields[2] == "*" or fields[2].isdigit()) or \
                            not re.fullmatch(r"[0-9A-Fa-f]+", fields[3]) or len(fields[3]) % 2:
                        fail(f"{case_id} has a malformed synthetic NDB rule")
                    name, target, rule_offset = fields[0].strip(), fields[1], fields[2]
                    if target != "0":
                        fail(f"{case_id} synthetic NDB rule must target the root object (target 0)")
                    declared_names.add(name)
                    if name == expected_signature and expected_offset is not None and \
                            rule_offset != expected_offset:
                        fail(
                            f"{case_id} synthetic NDB offset {rule_offset} does not match "
                            f"the captured offset {expected_offset}"
                        )
                else:
                    fail(f"{case_id} synthetic database must use .ldb or .ndb format")
    except (OSError, UnicodeError) as error:
        raise ValueError(f"{case_id} synthetic database cannot be read as UTF-8: {error}") from error
    if expected_signature not in declared_names:
        fail(
            f"{case_id} synthetic database does not declare expected signature "
            f"{expected_signature}"
        )


def validate_minimum_parser_operations(case_id: str, report: dict) -> None:
    case_key = ("parser", case_id.split(":", 2)[1], case_id.rsplit(":", 1)[-1])
    minimum = R09_MIN_PARSER_OPERATIONS.get(case_key)
    if minimum is not None and report.get("parser_operations", 0) < minimum:
        fail(
            f"{case_id} has {report.get('parser_operations')} parser operations; "
            f"expected at least {minimum} to exercise the parser path"
        )


def validate_container_provenance(path: Path) -> dict[str, str]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise ValueError(f"container provenance is invalid: {error}") from error
    runs = value.get("runs") if isinstance(value, dict) else None
    if not isinstance(runs, dict) or not runs:
        fail("container provenance has no run records")
    containers: dict[str, str] = {}
    for name, run in runs.items():
        if not isinstance(name, str) or not isinstance(run, dict):
            fail("container provenance has a malformed run record")
        if not re.fullmatch(r"[0-9a-f]{64}", str(run.get("container_id", ""))):
            fail(f"container provenance has an invalid container identity: {name}")
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", str(run.get("image_id", ""))):
            fail(f"container provenance has an invalid image identity: {name}")
        container_id = run["container_id"]
        if container_id in containers:
            fail(f"container provenance duplicates container identity: {name}")
        containers[container_id] = run["image_id"]
        if run.get("running") is not False:
            fail(f"container provenance does not show a terminal run: {name}")
        mounts = run.get("mounts")
        if not isinstance(mounts, list) or not any(
            isinstance(mount, dict)
            and isinstance(mount.get("destination"), str)
            and mount["destination"].rstrip("/").endswith("/source")
            and mount.get("read_only") is True
            for mount in mounts
        ):
            fail(f"container provenance lacks a read-only source mount: {name}")
    return containers


def assemble(
    evidence_root: Path,
    source_tools: Path,
    manifest: Path,
    mapping_path: Path,
    records_path: Path,
    sanitizer: str,
    require_r09: bool = False,
    expected_source_sha256: str | None = None,
) -> int:
    root = evidence_root.resolve()
    if not root.is_dir() or root.is_symlink():
        fail(f"evidence root is missing or symlinked: {root}")
    cases, resources, workload = load_frozen_tools(source_tools)
    mapping = cases.validate_map(manifest, mapping_path)
    required = {
        (row["kind"], row["id"]): set(row["required_case_ids"].split(","))
        for row in mapping
    }
    r09_caps = set(cases.R09_REQUIRED_CAPABILITIES)
    if len(r09_caps) != 7:
        fail("frozen R09 capability list is not the reviewed seven-capability set")
    r09_case_ids = {
        (kind, identifier, case_id)
        for kind, identifier in r09_caps
        for case_id in required.get((kind, identifier), set())
        if case_id.endswith((":required-behavior", ":required-failure"))
    }
    if len(r09_case_ids) != 14:
        fail("frozen R09 map does not contain exactly fourteen paired cases")

    oracle_path = require_regular(root, "provenance/r09-oracle.tsv", "R09 oracle", cases)
    before_path = require_regular(root, "provenance/r09-oracle-before.tsv", "pre-run R09 oracle", cases)
    after_path = require_regular(root, "provenance/r09-oracle-after.tsv", "post-run R09 oracle", cases)
    oracle_bytes = oracle_path.read_bytes()
    if before_path.read_bytes() != oracle_bytes or after_path.read_bytes() != oracle_bytes:
        fail("R09 oracle changed during the captured cases")
    input_before = require_regular(
        root, "provenance/r09-inputs-before.tsv", "pre-run input identities", cases,
    )
    input_after = require_regular(
        root, "provenance/r09-inputs-after.tsv", "post-run input identities", cases,
    )
    input_before_bytes = input_before.read_bytes()
    if input_after.read_bytes() != input_before_bytes:
        fail("R09 fixture/database identities changed during the captured cases")
    input_rows = read_rows(
        input_before, INPUT_IDENTITY_HEADER, "R09 input identities", cases,
    )
    input_identities: dict[tuple[str, str, str], dict[str, str]] = {}
    for row in input_rows:
        key = (row["kind"], row["id"], row["case_id"])
        if key in input_identities:
            fail(f"R09 input identities duplicate case {':'.join(key)}")
        input_identities[key] = row

    lifecycle_path = require_regular(
        root, "provenance/r09-process-lifecycle.tsv", "R09 process lifecycle", cases,
    )
    resource_path = require_regular(
        root, resources.RESOURCE_PATH, "per-case resource sidecar", cases,
    )
    lifecycle_rows = read_rows(lifecycle_path, LIFECYCLE_HEADER, "R09 process lifecycle", cases)
    lifecycle: dict[tuple[str, str, str], dict[str, str]] = {}
    for row in lifecycle_rows:
        key = (row["kind"], row["id"], row["case_id"])
        if key in lifecycle:
            fail(f"R09 process lifecycle duplicates case {':'.join(key)}")
        lifecycle[key] = row

    capture_rows = read_rows(oracle_path, CAPTURE_HEADER, "R09 oracle", cases)
    if not capture_rows:
        fail("R09 oracle has no cases")
    seen: set[tuple[str, str, str]] = set()
    records: list[dict[str, str]] = []
    source_manifest = require_regular(
        root, "provenance/source-manifest.txt", "source manifest", cases,
    )
    build_identity = require_regular(
        root, "provenance/build-identity.txt", "build identity", cases,
    )
    config = require_regular(root, "provenance/CMakeCache.txt", "build config", cases)
    container_path = require_regular(
        root, "provenance/container-provenance.json", "container provenance", cases,
    )
    containers = validate_container_provenance(container_path)
    platform_path = require_regular(
        root, "provenance/execution-platform.txt", "scanner execution platform", cases,
    )
    platform = platform_path.read_text(encoding="utf-8").strip()
    if not platform.startswith("Linux-") or "x86_64" not in platform:
        fail("R09 capture platform is not certified Linux x86-64")
    source_hash = sha256(source_manifest)
    build_hash = sha256(build_identity)
    config_hash = sha256(config)
    oracle_hash = sha256(oracle_path)
    if not isinstance(expected_source_sha256, str) or \
            not HASH_RE.fullmatch(expected_source_sha256):
        fail("an exact expected source-manifest file SHA-256 is required")
    if source_hash != expected_source_sha256:
        fail("captured source manifest does not match the requested candidate")

    run_manifest_path = require_regular(
        root, "provenance/r09-case-runs.tsv", "R09 case-to-container binding", cases,
    )
    run_rows = read_rows(run_manifest_path, RUN_HEADER, "R09 case-to-container binding", cases)
    case_runs: dict[tuple[str, str, str], dict[str, str]] = {}
    for run_row in run_rows:
        key = (run_row["kind"], run_row["id"], run_row["case_id"])
        if key in case_runs:
            fail(f"R09 case-to-container binding duplicates {':'.join(key)}")
        case_runs[key] = run_row
    if not case_runs:
        fail("R09 case-to-container binding has no rows")

    for row in capture_rows:
        kind, identifier, case_id = row["kind"], row["id"], row["case_id"]
        key = (kind, identifier, case_id)
        if key not in r09_case_ids:
            fail(f"oracle names a non-R09 or unrequired case: {':'.join(key)}")
        if key in seen:
            fail(f"R09 oracle duplicates case {':'.join(key)}")
        seen.add(key)
        if case_id not in required.get((kind, identifier), set()):
            fail(f"R09 oracle case is not required by the frozen map: {case_id}")

        completion = row["expected_completion"]
        outcome_for_case(case_id, completion, cases)
        validate_capability_case(
            kind, identifier, case_id, row["fixture_role"],
            row["expected_file_type"], completion,
            row["expected_signature"], row["expected_offset"],
        )
        if row["expected_exit"] != EXPECTED_EXIT.get(completion):
            fail(f"R09 oracle exit code contradicts {case_id}:{completion}")
        signature, offset = row["expected_signature"], row["expected_offset"]
        capability_case_key = (kind, identifier, case_id.rsplit(":", 1)[-1])
        nonpositional = capability_case_key in R09_NONPOSITIONAL_DETECTIONS
        if completion == "DETECTION_TERMINATED":
            if not signature or signature == "-" or \
                    (offset != "-" if nonpositional else not offset.isdigit()):
                fail(f"R09 detection oracle lacks the reviewed signature/position contract: {case_id}")
        elif signature != "-" or offset != "-":
            fail(f"non-detection R09 oracle carries alert fields: {case_id}")
        if not row["expected_root_size"].isdigit() or not row["expected_file_type"]:
            fail(f"R09 oracle lacks size or file-type binding: {case_id}")
        for field in ("fixture_sha256", "database_sha256"):
            if not HASH_RE.fullmatch(row[field]):
                fail(f"R09 oracle has invalid {field}: {case_id}")

        fixture = require_regular(root, row["fixture"], f"{case_id} fixture", cases)
        database = require_regular(root, row["database"], f"{case_id} database", cases)
        report_path = require_regular(root, row["report"], f"{case_id} report", cases)
        log_path = require_regular(root, row["log"], f"{case_id} log", cases)
        if fixture.stat().st_size != int(row["expected_root_size"]):
            fail(f"R09 fixture size differs from oracle: {case_id}")
        validate_fixture_type(fixture, row["expected_file_type"], case_id)
        fixture_hash = sha256(fixture)
        database_hash = sha256(database)
        if fixture_hash != row["fixture_sha256"] or database_hash != row["database_sha256"]:
            fail(f"R09 fixture or database hash differs from oracle: {case_id}")
        if completion == "DETECTION_TERMINATED":
            validate_database_signature(database, signature, case_id, offset)
        identity = input_identities.get(key)
        if identity is None or (
            identity["fixture_sha256"] != fixture_hash
            or identity["fixture_size"] != row["expected_root_size"]
            or identity["database_sha256"] != database_hash
        ):
            fail(f"R09 before/after input identity does not match captured bytes: {case_id}")

        report = workload.load_report(report_path, case_id)
        oracle_tuple = (
            int(row["expected_root_size"]), row["fixture"],
            int(row["expected_exit"]), completion, signature, offset,
            row["expected_file_type"],
        )
        workload.validate_report(report, case_id, oracle_tuple)
        workload.validate_report_log(log_path, case_id, report)
        validate_minimum_parser_operations(case_id, report)

        life = lifecycle.get(key)
        if life is None or life["exit_code"] != row["expected_exit"] or \
                life["process_tree_empty"] != "yes" or life["temp_clean"] != "yes":
            fail(f"R09 process did not exit cleanly or leave its workspace clean: {case_id}")
        if not life["started_unix_ns"].isdigit() or not life["finished_unix_ns"].isdigit() or \
                int(life["started_unix_ns"]) >= int(life["finished_unix_ns"]) or \
                life["oracle_sha256_at_start"] != oracle_hash or \
                life["oracle_sha256_at_end"] != oracle_hash:
            fail(f"R09 oracle was not bound across the complete run interval: {case_id}")

        run_row = case_runs.get(key)
        if run_row is None or containers.get(run_row["container_id"]) != run_row["image_id"]:
            fail(f"R09 case does not bind to a recorded Docker container/image: {case_id}")
        actual_run_hashes = {
            "source_manifest_sha256": source_hash,
            "build_identity_sha256": build_hash,
            "config_sha256": config_hash,
            "fixture_sha256": fixture_hash,
            "database_sha256": database_hash,
            "report_sha256": sha256(report_path),
            "log_sha256": sha256(log_path),
            "exit_code": row["expected_exit"],
        }
        for field, expected in actual_run_hashes.items():
            if run_row[field] != expected:
                fail(f"R09 case-to-container binding has a mismatched {field}: {case_id}")

        alert = report.get("last_alert") or "-"
        alert_offset = report.get("last_alert_offset")
        detection = completion == "DETECTION_TERMINATED"
        nonpositional = capability_case_key in R09_NONPOSITIONAL_DETECTIONS
        if detection and nonpositional and alert_offset is not None:
            fail(f"R09 whole-object detection unexpectedly reports a byte offset: {case_id}")
        if detection and not nonpositional and (alert_offset is None or type(alert_offset) is not int):
            fail(f"R09 positional detection report has no integer alert offset: {case_id}")
        reason = report.get("reason") or f"structured report completion {completion}"
        if not isinstance(reason, str) or not reason:
            fail(f"R09 report has no reason: {case_id}")
        artifact_names = [
            row["report"], row["log"], row["fixture"], row["database"],
            "provenance/source-manifest.txt", "provenance/build-identity.txt",
            "provenance/CMakeCache.txt", "provenance/r09-oracle.tsv",
            "provenance/r09-oracle-before.tsv", "provenance/r09-oracle-after.tsv",
            "provenance/r09-process-lifecycle.tsv", "provenance/execution-platform.txt",
            "provenance/container-provenance.json",
            "provenance/r09-inputs-before.tsv", "provenance/r09-inputs-after.tsv",
            "provenance/r09-case-runs.tsv",
        ]
        for name in artifact_names:
            require_regular(root, name, f"{case_id} artifact", cases)
        report_numeric = {
            field: str(report[field]) for field in REPORT_NUMERIC_FIELDS
        }
        records.append({
            "kind": kind,
            "id": identifier,
            "case_id": case_id,
            "source_manifest_sha256": source_hash,
            "build_identity_sha256": build_hash,
            "config_sha256": config_hash,
            "platform": platform,
            "fixture_role": row["fixture_role"],
            "fixture_sha256": fixture_hash,
            "oracle_sha256": oracle_hash,
            "database_sha256": database_hash,
            "exit_code": row["expected_exit"],
            "verdict": (
                "DETECTED" if completion == "DETECTION_TERMINATED" else
                "CLEAN" if completion == "COMPLETE" else "INCOMPLETE"
            ),
            "completion": completion,
            "reason": reason,
            "alert_signature": alert,
            "alert_offset": str(alert_offset) if detection and not nonpositional else "-",
            "alert_offset_scope": (
                "whole-object" if detection and nonpositional else
                "root-input" if detection else "none"
            ),
            "alert_offset_source": (
                "fuzzy-image-hash" if detection and nonpositional else
                "structured-report" if detection else "none"
            ),
            "alert_offset_evidence": row["report"] if detection else "-",
            **report_numeric,
            "sanitizer": sanitizer,
            "resource_phase": "rss<=33554432;temporary<=68719476736",
            "health": "pass",
            "cleanup": "pass",
            "artifacts": ",".join(artifact_names),
        })

    if set(lifecycle) != seen:
        fail("R09 lifecycle rows do not cover exactly the captured cases")
    if set(input_identities) != seen:
        fail("R09 before/after input identities do not cover exactly the captured cases")
    if set(case_runs) != seen:
        fail("R09 case-to-container bindings do not cover exactly the captured cases")
    if require_r09 and seen != r09_case_ids:
        missing = sorted(r09_case_ids - seen)
        fail(f"R09 oracle is missing required behavior/failure cases: {missing}")
    if not records:
        fail("R09 binder produced no records")

    record_index = {
        (row["kind"], row["id"], row["case_id"]): row for row in records
    }
    resource_rows = resources.read_resources(resource_path)
    resources.validate_resource_rows(resource_rows, record_index)
    resource_keys = {
        (row["kind"], row["id"], row["case_id"]) for row in resource_rows
    }
    if resource_keys != set(record_index):
        fail("per-case resource sidecar must cover exactly the captured R09 records")

    destination_arg = records_path if records_path.is_absolute() else root / records_path
    if destination_arg.is_symlink():
        fail(f"refusing symlinked acceptance record output: {destination_arg}")
    destination = destination_arg.resolve()
    try:
        destination.relative_to(root)
    except ValueError as error:
        raise ValueError("R09 records output escapes the evidence root") from error
    if destination.exists() or destination.is_symlink():
        fail(f"refusing to replace existing acceptance record file: {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    staging = destination.with_name(f".{destination.name}.staging")
    with staging.open("x", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(
            stream, fieldnames=cases.RECORD_HEADER, delimiter="\t",
            lineterminator="\n",
        )
        writer.writeheader()
        writer.writerows(sorted(records, key=lambda item: (item["kind"], item["id"], item["case_id"])))

    cases.validate_records(
        staging, mapping, evidence_root=root,
        expected_source_sha256=expected_source_sha256,
    )
    try:
        os.link(staging, destination)
    except FileExistsError as error:
        fail(f"refusing to replace acceptance records created concurrently: {destination}")
    staging.unlink()
    resources.bind(destination, root, resource_path)
    cases.validate_records(
        destination, mapping, evidence_root=root,
        required_capabilities=tuple(sorted({key[:2] for key in seen})) if require_r09 else (),
        expected_source_sha256=expected_source_sha256,
    )
    return len(records)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence_root", type=Path)
    parser.add_argument("--source-tools", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--map", dest="mapping", type=Path, required=True)
    parser.add_argument("--records", type=Path,
                        default=Path("provenance/r09-acceptance-cases.tsv"))
    parser.add_argument("--sanitizer", choices={
        "development", "release", "c-asan-ubsan", "rust-asan",
        "release+c-asan-ubsan+rust-asan",
    }, required=True)
    parser.add_argument("--require-r09", action="store_true",
                        help="require all seven R09 behavior/failure pairs")
    parser.add_argument("--expected-source-sha256", required=True,
                        help="exact SHA-256 of provenance/source-manifest.txt")
    args = parser.parse_args(argv)
    try:
        count = assemble(
            args.evidence_root, args.source_tools, args.manifest, args.mapping,
            args.records, args.sanitizer, args.require_r09,
            args.expected_source_sha256,
        )
        print(f"R09 acceptance case binder wrote {count} evidence-bound records")
        return 0
    except (OSError, ValueError, KeyError, csv.Error, RuntimeError) as error:
        print(f"R09 acceptance case binder failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
