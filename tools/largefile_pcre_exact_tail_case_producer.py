#!/usr/bin/env python3
"""Emit one R04 PCRE exact-tail case from a verified, unchanged R13 pair.

The oracle must already exist; this tool never invents marker bytes or an
offset after a scan. It writes only new files (or accepts identical files),
so it cannot silently replace another capability's evidence. A caller must
separately retain proof that the oracle was declared before the scan.
"""

from __future__ import annotations

import argparse
import csv
import io
from pathlib import Path
import re
import sys

import largefile_acceptance_cases as cases
import largefile_acceptance_resources as resources
import largefile_pcre_exact_tail_oracle_preflight as preflight
import largefile_pcre_phase_evidence as pcre

CASE_ID = "matcher:pcre:exact-tail"
ORACLE_NAME = "provenance/pcre-exact-tail-oracle.json"
PROOF_NAME = "provenance/pcre-rss-phase-evidence.json"
RECORD_NAME = "provenance/pcre-exact-tail-case.tsv"
NUMERIC_FIELDS = (
    "logical_bytes", "matcher_bytes", "contiguous_bytes", "temporary_bytes",
    "files_scanned", "max_recursion_depth", "elapsed_ms",
    "parser_operations", "detector_operations", "skipped_operations",
)


def fail(message: str) -> None:
    raise ValueError(message)


def tsv_bytes(header: list[str], row: dict[str, str]) -> bytes:
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=header, delimiter="\t",
                            lineterminator="\n")
    writer.writeheader()
    writer.writerow(row)
    return stream.getvalue().encode("utf-8")


def write_once(path: Path, content: bytes) -> None:
    if path.is_symlink() or (path.exists() and not path.is_file()):
        fail(f"derived evidence path is not a regular file: {path}")
    if path.exists():
        if path.read_bytes() != content:
            fail(f"refusing to replace non-identical derived evidence: {path}")
        return
    with path.open("xb") as stream:
        stream.write(content)


def derive(root: Path, sanitizer: str) -> tuple[dict[str, str], dict[str, str]]:
    """Validate all original inputs before constructing an R04 row."""
    if sanitizer not in {"development", "release"}:
        fail("PCRE case sanitizer must be development or release")
    proof = cases.safe_evidence_file(root, PROOF_NAME, "R13 PCRE phase proof")
    document, _, _ = pcre.validate_with_summary(proof, root)
    by_role = {item["role"]: item for item in document["artifacts"]}
    subject = document["subject"]
    identity = document["identity"]

    oracle_path = cases.safe_evidence_file(root, ORACLE_NAME, "predeclared PCRE oracle")
    oracle = cases.load_json_object(oracle_path.read_text(encoding="utf-8"),
                                    "predeclared PCRE oracle")
    marker_hex = oracle.get("marker_hex")
    if (oracle.get("version") != 1 or oracle.get("case_id") != CASE_ID or
            oracle.get("fixture_sha256") != by_role["fixture"]["sha256"] or
            oracle.get("signature") != subject["expected_signature"] or
            type(oracle.get("offset")) is not int or
            oracle["offset"] != subject["expected_offset"] or
            not isinstance(marker_hex, str) or
            not re.fullmatch(r"(?:[0-9a-f]{2}){1,1048576}", marker_hex)):
        fail("predeclared PCRE oracle does not bind the exact root and signature")
    marker = bytes.fromhex(marker_hex)
    if oracle["offset"] + len(marker) > pcre.EXACT_SIZE_BYTES:
        fail("PCRE oracle marker extends beyond the exact-size root")
    fixture_path = Path(by_role["fixture"]["path"])
    if not fixture_path.is_absolute():
        fixture_path = cases.safe_evidence_file(root, by_role["fixture"]["path"],
                                                "PCRE exact-size fixture")
    with fixture_path.open("rb") as stream:
        stream.seek(oracle["offset"])
        if stream.read(len(marker)) != marker:
            fail("predeclared PCRE oracle marker is absent from the root")

    report_name = by_role["detection-scan-report"]["path"]
    report = cases.load_json_object(
        cases.safe_evidence_file(root, report_name, "PCRE detection report").read_text(
            encoding="utf-8"), "PCRE detection report")
    if (report.get("version") != 1 or
            report.get("completion") != "DETECTION_TERMINATED" or
            report.get("last_alert") != subject["expected_signature"] or
            type(report.get("last_alert_offset")) is not int or
            report["last_alert_offset"] != oracle["offset"] or
            type(report.get("verdict")) is not int or
            report["verdict"] != 2 or
            any(type(report.get(field)) is not int or report[field] < 0
                for field in NUMERIC_FIELDS)):
        fail("PCRE detection report lacks a native, matching exact-tail alert")
    if sanitizer == "release":
        preflight.validate_release_binding(
            root, document, by_role, oracle_path, fixture_path)

    original_name = by_role["detection-resource-row"]["path"]
    original_rows = resources.read_resources(cases.safe_evidence_file(
        root, original_name, "R13 detection resource row"))
    if len(original_rows) != 1:
        fail("R13 detection resource sidecar is not one row")
    derived = dict(original_rows[0], case_id=CASE_ID)
    artifacts = [
        PROOF_NAME, ORACLE_NAME, resources.RESOURCE_PATH, report_name,
        identity["source_manifest"]["path"], identity["build_identity"]["path"],
        by_role["detection-config"]["path"],
        by_role["detection-database"]["path"],
    ]
    if sanitizer == "release":
        artifacts.append(preflight.PREFLIGHT_NAME)
    if any(any(character in name for character in ",\t\r\n")
           for name in artifacts):
        fail("PCRE proof artifact path cannot be encoded in a case record")
    row = {field: "0" for field in cases.RECORD_HEADER}
    row.update({
        "kind": "matcher", "id": "pcre", "case_id": CASE_ID,
        "source_manifest_sha256": document["source_manifest_sha256"],
        "build_identity_sha256": identity["build_identity"]["sha256"],
        "config_sha256": by_role["detection-config"]["sha256"],
        "platform": document["platform"], "fixture_role": "pcre-exact-root",
        "fixture_sha256": by_role["fixture"]["sha256"],
        "oracle_sha256": cases.sha256(oracle_path),
        "database_sha256": by_role["detection-database"]["sha256"],
        "exit_code": str(subject["exit_code"]), "verdict": "DETECTED",
        "completion": "DETECTION_TERMINATED",
        "reason": "native PCRE exact-tail alert in verified R13 detection run",
        "alert_signature": subject["expected_signature"],
        "alert_offset": str(oracle["offset"]),
        "alert_offset_scope": "root-input",
        "alert_offset_source": "structured-report",
        "alert_offset_evidence": report_name,
        "sanitizer": sanitizer, "health": "pass", "cleanup": "pass",
        "artifacts": ",".join(artifacts),
    })
    row.update({field: str(report[field]) for field in NUMERIC_FIELDS})
    return row, derived


def produce(root: Path, sanitizer: str = "development") -> Path:
    root = root.resolve()
    row, derived = derive(root, sanitizer)
    resource_path = root / resources.RESOURCE_PATH
    write_once(resource_path, tsv_bytes(resources.RESOURCE_HEADER, derived))
    row["resource_phase"] = (
        f"rss<={pcre.WHOLE_WORKLOAD_RSS_BUDGET_KB};"
        f"pcre<={pcre.PCRE_RSS_BUDGET_KB};"
        f"post-pcre<{pcre.POST_PCRE_RSS_BUDGET_KB};"
        f"temporary<={resources.MAX_TEMP_BYTES};"
        f"resource-records={cases.sha256(resource_path)}"
    )
    cases.verify_pcre_exact_tail_derivation(
        row, root, set(row["artifacts"].split(",")), 2)
    record_path = root / RECORD_NAME
    write_once(record_path, tsv_bytes(cases.RECORD_HEADER, row))
    mapping = [{"kind": "matcher", "id": "pcre", "required_case_ids": CASE_ID}]
    cases.validate_records(record_path, mapping, evidence_root=root)
    resources.validate(record_path, root)
    return record_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence_root", type=Path)
    parser.add_argument("--sanitizer", choices=("development", "release"),
                        default="development")
    args = parser.parse_args(argv)
    try:
        path = produce(args.evidence_root, args.sanitizer)
        print(f"PCRE exact-tail case written and validated: {path}")
        return 0
    except (OSError, ValueError, KeyError, csv.Error) as error:
        print(f"PCRE exact-tail case producer failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
