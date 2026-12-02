#!/usr/bin/env python3
"""Verify retained direct-FFI captures without translating them into R04 rows.

This post-freeze verifier binds the two R09 fuzzy-image FFI modes to their
logs, frozen-source manifest, build/config identities, fixture, process-tree
trace, and the frozen R5 resource validator. Its output is a dedicated FFI
ledger; it is intentionally not an R04 acceptance record or release gate.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
from pathlib import Path
import re
import sys

CAPTURE_HEADER = [
    "case_id", "mcp_request_id", "ssh_docker_exec_exit_code",
    "resource_capture_exit_code", "harness_process_exit_code", "capture_summary",
]
SAMPLE_HEADER = [
    "sequence", "timestamp_ns", "phase", "rss_kb", "tree_rss_kb",
    "process_count", "root_pid", "sampled_pids", "phase_object_id",
    "phase_recursion_level", "phase_subject_bytes",
]
LEDGER_HEADER = [
    "kind", "id", "case_id", "source_manifest_sha256",
    "build_identity_sha256", "config_sha256", "fixture_sha256",
    "operation_status", "completion", "normalized_api_exit_code",
    "harness_process_exit_code", "resource_capture_exit_code",
    "sample_source", "sample_count", "rss_peak_kb", "pss_peak_kb",
    "vas_peak_kb", "swap_peak_kb", "temporary_peak_bytes",
    "oom_events_peak", "oom_kill_events_peak", "process_log",
    "sample_trace", "resource_sidecar",
]
EXPECTED = {
    "matcher:rust-fuzzy-image-ffi-admission:required-behavior": {
        "operation_status": "CL_SUCCESS",
        "completion": "COMPLETE",
        "normalized_api_exit_code": "0",
        "ssh_docker_exec_exit_code": "0",
        "harness_process_exit_code": "0",
        "resource_capture_exit_code": "0",
        "assertions": 5,
        "samples": 19,
        "request_id": "req_d1d6f6f68542427e904c03382705bade",
    },
    "matcher:rust-fuzzy-image-ffi-admission:required-failure": {
        "operation_status": "CL_ERESOURCE",
        "completion": "RESOURCE_FAILURE",
        "normalized_api_exit_code": "2",
        "ssh_docker_exec_exit_code": "0",
        "harness_process_exit_code": "0",
        "resource_capture_exit_code": "0",
        "assertions": 2,
        "samples": 18,
        "request_id": "req_2c4320ac7e4c459f82f4a8710e41dd49",
    },
}
HASH_RE = re.compile(r"[0-9a-f]{64}\Z")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def require_file(path: Path) -> Path:
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"missing, non-regular, or symlinked evidence file: {path}")
    return path


def read_key_value_file(path: Path) -> dict[str, str]:
    result: dict[str, str] = {}
    for line_number, raw in enumerate(require_file(path).read_text(encoding="utf-8").splitlines(), 1):
        if not raw or "=" not in raw:
            raise ValueError(f"invalid key/value line {line_number} in {path}")
        key, value = raw.split("=", 1)
        if not key or key in result:
            raise ValueError(f"duplicate or empty key on line {line_number} in {path}")
        result[key] = value
    return result


def read_tsv(path: Path, header: list[str]) -> list[dict[str, str]]:
    require_file(path)
    with path.open(newline="", encoding="utf-8") as stream:
        reader = csv.DictReader(stream, delimiter="\t")
        if reader.fieldnames != header:
            raise ValueError(f"unexpected TSV header in {path}")
        rows = list(reader)
    return rows


def verify_case(root: Path, case_id: str, expected: dict[str, object],
                identities: dict[str, str], source_sha: str, build_sha: str,
                config_sha: str, resources_module) -> dict[str, str]:
    suffix = case_id.rsplit(":", 1)[-1]
    name = "behavior" if suffix == "required-behavior" else "failure"
    log_rel = f"logs/{name}.log"
    sample_rel = f"samples/{name}.tsv"
    resource_rel = f"provenance/resources-{name}.tsv"
    log = require_file(root / log_rel).read_text(encoding="utf-8")
    case_lines = [line for line in log.splitlines() if line.startswith("R09_FFI_CASE ")]
    if len(case_lines) != 1:
        raise ValueError(f"{case_id} must have exactly one case outcome line")
    fields: dict[str, str] = {}
    for token in case_lines[0].split()[1:]:
        if "=" not in token:
            raise ValueError(f"malformed case outcome token for {case_id}")
        key, value = token.split("=", 1)
        if key in fields:
            raise ValueError(f"duplicate case outcome field for {case_id}: {key}")
        fields[key] = value
    for key in ("case_id", "operation_status", "completion", "normalized_exit_code"):
        expected_key = "normalized_api_exit_code" if key == "normalized_exit_code" else key
        expected_value = case_id if key == "case_id" else str(expected[expected_key])
        if fields.get(key) != expected_value:
            raise ValueError(f"{case_id} has incorrect {key}: {fields.get(key)!r}")

    summary = re.search(r"^SUMMARY passed=([0-9]+) failed=0$", log, re.MULTILINE)
    if summary is None or int(summary.group(1)) != expected["assertions"]:
        raise ValueError(f"{case_id} assertion summary is missing or inconsistent")
    if "INFO r09_process_sample_hold_ms=1500" not in log:
        raise ValueError(f"{case_id} lacks the sampler-visible in-process hold marker")

    capture_rows = read_tsv(root / "provenance/capture-runs.tsv", CAPTURE_HEADER)
    capture_matches = [row for row in capture_rows if row["case_id"] == case_id]
    if len(capture_matches) != 1:
        raise ValueError(f"{case_id} must have exactly one MCP capture-run entry")
    capture = capture_matches[0]
    if capture["mcp_request_id"] != expected["request_id"]:
        raise ValueError(f"{case_id} MCP request identity does not match the receipt")
    for field in ("ssh_docker_exec_exit_code", "resource_capture_exit_code",
                  "harness_process_exit_code"):
        if capture[field] != expected[field]:
            raise ValueError(f"{case_id} has unexpected {field}")
    if capture["capture_summary"] != (
        f"captured acceptance resources for matcher:rust-fuzzy-image-ffi-admission:{case_id} "
        f"({expected['samples']} samples; command exit 0)"
    ):
        raise ValueError(f"{case_id} sampler summary does not match the captured row")

    rows = resources_module.read_resources(root / resource_rel)
    if len(rows) != 1:
        raise ValueError(f"{case_id} must have exactly one frozen-schema resource row")
    resource = rows[0]
    key = (resource["kind"], resource["id"], resource["case_id"])
    if key != ("matcher", "rust-fuzzy-image-ffi-admission", case_id):
        raise ValueError(f"resource row is assigned to the wrong case: {case_id}")
    if int(resource["sample_count"]) != expected["samples"]:
        raise ValueError(f"{case_id} resource sample count does not match the trace")
    for field, expected_hash in (
        ("source_manifest_sha256", source_sha),
        ("build_identity_sha256", build_sha),
        ("config_sha256", config_sha),
    ):
        if resource[field] != expected_hash:
            raise ValueError(f"{case_id} resource row has a mismatched {field}")
    resources_module.validate_resource_rows([resource], {key: resource})

    sample_rows = read_tsv(root / sample_rel, SAMPLE_HEADER)
    if len(sample_rows) != expected["samples"]:
        raise ValueError(f"{case_id} sample trace row count is inconsistent")
    pids = {row["root_pid"] for row in sample_rows}
    if len(pids) != 1 or any(
        row["sampled_pids"] != row["root_pid"] or row["process_count"] != "1"
        for row in sample_rows
    ):
        raise ValueError(f"{case_id} trace does not identify the harness as the sampled root")
    trace_rss_peak = max(int(row["rss_kb"]) for row in sample_rows)
    if trace_rss_peak != int(resource["rss_peak_kb"]):
        raise ValueError(f"{case_id} resource RSS peak differs from its raw trace")

    return {
        "kind": "matcher",
        "id": "rust-fuzzy-image-ffi-admission",
        "case_id": case_id,
        "source_manifest_sha256": source_sha,
        "build_identity_sha256": build_sha,
        "config_sha256": config_sha,
        "fixture_sha256": identities["fixture_sha256"],
        "operation_status": str(expected["operation_status"]),
        "completion": str(expected["completion"]),
        "normalized_api_exit_code": str(expected["normalized_api_exit_code"]),
        "harness_process_exit_code": capture["harness_process_exit_code"],
        "resource_capture_exit_code": capture["resource_capture_exit_code"],
        "sample_source": resource["sample_source"],
        "sample_count": resource["sample_count"],
        "rss_peak_kb": resource["rss_peak_kb"],
        "pss_peak_kb": resource["pss_peak_kb"],
        "vas_peak_kb": resource["vas_peak_kb"],
        "swap_peak_kb": resource["swap_peak_kb"],
        "temporary_peak_bytes": resource["temporary_peak_bytes"],
        "oom_events_peak": resource["oom_events_peak"],
        "oom_kill_events_peak": resource["oom_kill_events_peak"],
        "process_log": log_rel,
        "sample_trace": sample_rel,
        "resource_sidecar": resource_rel,
    }


def verify(root: Path, source_tools: Path, fixture: Path) -> Path:
    root = root.resolve()
    identity = read_key_value_file(root / "build-identity.txt")
    config = require_file(root / "config.txt")
    source = require_file(root / "provenance/source-manifest.txt")
    fixture = require_file(fixture.resolve())
    build_sha = sha256(root / "build-identity.txt")
    config_sha = sha256(config)
    source_sha = sha256(source)
    fixture_sha = sha256(fixture)

    if source_sha != identity.get("generated_source_manifest_sha256"):
        raise ValueError("generated source-manifest hash does not match build identity")
    if fixture_sha != identity.get("fixture_sha256") or \
            fixture.stat().st_size != int(identity.get("fixture_bytes", "-1")):
        raise ValueError("local PNG fixture does not match its frozen build identity")
    local_inputs = {
        "harness_source_sha256": root.parent / "r09_fuzzy_image_ffi_harness.c",
        "harness_cmakelists_sha256": root.parent / "CMakeLists.txt",
        "harness_cmakecache_sha256": root / "provenance/harness-CMakeCache.txt",
        "linked_r5_release_cmakecache_sha256": root / "provenance/r5-release-CMakeCache.txt",
    }
    for field, path in local_inputs.items():
        if sha256(require_file(path)) != identity.get(field):
            raise ValueError(f"build identity does not match retained file: {field}")

    if not re.fullmatch(r"[0-9a-f]{64}", identity.get("candidate_source_content_manifest_sha256", "")):
        raise ValueError("candidate package-content manifest hash is malformed")
    if not HASH_RE.fullmatch(build_sha) or not HASH_RE.fullmatch(config_sha):
        raise ValueError("build/config identity hash is malformed")

    sys.path.insert(0, str(source_tools.resolve()))
    import largefile_acceptance_resources as resources  # frozen R5 validator

    ledgers = [
        verify_case(root, case_id, expected, identity, source_sha, build_sha,
                    config_sha, resources)
        for case_id, expected in EXPECTED.items()
    ]
    output = root / "provenance/ffi-case-evidence.tsv"
    if output.exists() or output.is_symlink():
        raise ValueError(f"refusing to replace existing FFI evidence ledger: {output}")
    with output.open("x", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(
            stream, fieldnames=LEDGER_HEADER, delimiter="\t", lineterminator="\n"
        )
        writer.writeheader()
        writer.writerows(ledgers)
    return output


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence_root", type=Path)
    parser.add_argument("--source-tools", type=Path, required=True)
    parser.add_argument("--fixture", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        output = verify(args.evidence_root, args.source_tools, args.fixture)
    except (OSError, ValueError, csv.Error) as error:
        print(f"R09 FFI capture verification failed: {error}", file=sys.stderr)
        return 1
    print(f"R09 direct-FFI capture checks passed (2 cases, 37 samples): {output}")
    print("This dedicated ledger is not a frozen R04 acceptance record.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
