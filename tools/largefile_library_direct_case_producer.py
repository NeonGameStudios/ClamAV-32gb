#!/usr/bin/env python3
"""Publish one exact-size library API case only after independent evidence checks.

The scanner/probe, input capture, oracle, and process-tree sampler must have
already run. This tool never scans or creates an oracle. It revalidates the
retained evidence and atomically publishes one case row without copying the
32-GiB input. A passing row is not the full capability matrix or release gate.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import largefile_acceptance_cases as cases
import largefile_acceptance_resources as resources


ARTIFACTS = (
    "provenance/source-content.sha256", "provenance/source-manifest.txt",
    "provenance/probe-binary", "provenance/database.ndb",
    "provenance/config.json", "provenance/oracle.json",
    "provenance/inputs-before.json", "provenance/inputs-after.json",
    "provenance/run.json", "provenance/probe-result.txt",
    "provenance/acceptance-case-resources.tsv", "provenance/samples.tsv",
    "scan-report.jsonl",
)
METRICS = (
    "logical_bytes", "matcher_bytes", "contiguous_bytes", "temporary_bytes",
    "files_scanned", "max_recursion_depth", "elapsed_ms", "parser_operations",
    "detector_operations", "skipped_operations",
)
MODES = {"clean": "clean-edge", "detect": "detection-edge", "limit": "limit-edge"}
SANITIZERS = {"release", "c-asan-ubsan", "rust-asan", "release+c-asan-ubsan+rust-asan"}


def evidence(root: Path, relative: str) -> Path:
    return cases.safe_evidence_file(root, relative, "library case evidence")


def one_json(root: Path, relative: str) -> dict:
    path = evidence(root, relative)
    lines = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    if len(lines) != 1:
        raise ValueError(f"library case requires exactly one JSON object: {relative}")
    return cases.load_json_object(lines[0], relative)


def case_row(root: Path, expected_source: str, expected_probe: str,
             sanitizer: str) -> dict[str, str]:
    if not cases.HASH_RE.fullmatch(expected_source) or \
            not cases.HASH_RE.fullmatch(expected_probe):
        raise ValueError("library case expected source/probe hashes are invalid")
    if sanitizer not in SANITIZERS:
        raise ValueError("library case requires a release or sanitizer build")
    oracle = one_json(root, "provenance/oracle.json")
    api, mode = oracle.get("api"), oracle.get("mode")
    if api not in {"path", "fd", "fmap"} or mode not in MODES:
        raise ValueError("library oracle names an unsupported API/mode")
    case_id = f"library:{api}:{MODES[mode]}"
    if oracle.get("case_id") != case_id:
        raise ValueError("library oracle case ID contradicts its API/mode")
    hashes = {name: cases.sha256(evidence(root, name)) for name in ARTIFACTS}
    source_hash = hashes["provenance/source-content.sha256"]
    probe_hash = hashes["provenance/probe-binary"]
    if source_hash != expected_source or probe_hash != expected_probe:
        raise ValueError("library case uses an unapproved source or probe binary")
    if evidence(root, "provenance/source-content.sha256").read_bytes() != \
            evidence(root, "provenance/source-manifest.txt").read_bytes():
        raise ValueError("library release source manifest differs from canonical source")
    inputs = one_json(root, "provenance/inputs-before.json")
    role = oracle.get("fixture_role")
    if not isinstance(role, str) or not role or \
            not isinstance(inputs.get("inputs"), dict) or set(inputs["inputs"]) != {role}:
        raise ValueError("library input role is not uniquely bound")
    resource_rows = resources.read_resources(evidence(root, resources.RESOURCE_PATH))
    if len(resource_rows) != 1:
        raise ValueError("library case requires exactly one measured-resource row")
    resource = resource_rows[0]
    report = one_json(root, "scan-report.jsonl")
    for field in METRICS:
        if type(report.get(field)) is not int or report[field] < 0:
            raise ValueError(f"library report lacks nonnegative {field}")
    verdict = report.get("verdict")
    if mode == "limit":
        verdict_name = "INCOMPLETE"
    elif mode == "detect":
        verdict_name = {2: "DETECTED", 3: "MALWARE"}.get(verdict)
    else:
        verdict_name = {0: "CLEAN", 1: "TRUSTED"}.get(verdict)
    if verdict_name is None:
        raise ValueError("library report has a contradictory verdict")
    completion = {"clean": "COMPLETE", "detect": "DETECTION_TERMINATED",
                  "limit": "LIMIT_INCOMPLETE"}[mode]
    reason = ("Heuristics.Limits.Exceeded.MaxFileSize" if mode == "limit"
              else "signature matched" if mode == "detect" else "complete")
    offset = oracle.get("alert_offset")
    row = {
        "kind": "library", "id": api, "case_id": case_id,
        "source_manifest_sha256": source_hash,
        "build_identity_sha256": probe_hash,
        "config_sha256": hashes["provenance/config.json"],
        "platform": resource["platform"], "fixture_role": role,
        "fixture_sha256": inputs["inputs"][role]["sha256"],
        "oracle_sha256": hashes["provenance/oracle.json"],
        "database_sha256": hashes["provenance/database.ndb"],
        "exit_code": str(oracle.get("case_exit_code")),
        "verdict": verdict_name, "completion": completion, "reason": reason,
        "alert_signature": oracle.get("alert_signature", "-"),
        "alert_offset": str(offset) if mode == "detect" else "-",
        "alert_offset_scope": oracle.get("alert_offset_scope", "none"),
        "alert_offset_source": "structured-report" if mode == "detect" else "none",
        "alert_offset_evidence": "scan-report.jsonl" if mode == "detect" else "-",
        **{field: str(report[field]) for field in METRICS},
        "sanitizer": sanitizer,
        "resource_phase": (
            "rss<33554432;temporary<=68719476736;"
            f"resource-records={hashes[resources.RESOURCE_PATH]}"
        ),
        "health": "pass", "cleanup": "pass", "artifacts": ",".join(ARTIFACTS),
    }
    return row


def produce(root: Path, manifest: Path, mapping_path: Path,
            expected_source: str, expected_probe: str, sanitizer: str) -> Path:
    if root.is_symlink() or not root.is_dir():
        raise ValueError("library evidence root is missing or symlinked")
    root = root.resolve()
    destination = root / "provenance/acceptance-cases.tsv"
    if destination.exists() or destination.is_symlink():
        raise ValueError("library acceptance row already exists; refusing overwrite")
    mapping = cases.validate_map(manifest, mapping_path)
    row = case_row(root, expected_source, expected_probe, sanitizer)
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", newline="", encoding="utf-8", dir=destination.parent,
            prefix=".acceptance-cases-", suffix=".tsv", delete=False,
        ) as stream:
            temporary = Path(stream.name)
            writer = csv.DictWriter(stream, fieldnames=cases.RECORD_HEADER,
                                    delimiter="\t", lineterminator="\n")
            writer.writeheader()
            writer.writerow(row)
        cases.validate_records(
            temporary, mapping, evidence_root=root,
            expected_source_sha256=expected_source,
        )
        resources.validate(temporary, root)
        os.link(temporary, destination)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return destination


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence_root", type=Path)
    parser.add_argument("--manifest", type=Path, default=Path("docs/largefile-capabilities.tsv"))
    parser.add_argument("--map", dest="mapping", type=Path,
                        default=Path("docs/largefile-capability-case-map.tsv"))
    parser.add_argument("--expected-source-sha256", required=True)
    parser.add_argument("--expected-probe-sha256", required=True)
    parser.add_argument("--sanitizer", choices=sorted(SANITIZERS), required=True)
    args = parser.parse_args(argv)
    try:
        output = produce(args.evidence_root, args.manifest, args.mapping,
                         args.expected_source_sha256, args.expected_probe_sha256,
                         args.sanitizer)
    except (OSError, ValueError, KeyError, TypeError, csv.Error, json.JSONDecodeError) as error:
        print(f"library direct case producer failed: {error}", file=sys.stderr)
        return 1
    print(f"library direct case producer wrote one validated case: {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
