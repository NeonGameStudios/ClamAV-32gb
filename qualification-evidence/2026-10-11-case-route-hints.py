#!/usr/bin/env python3
"""Build a non-qualifying route-hints table for the frozen acceptance map.

This inventory links each required R04 case to the existing test names
mentioned in its capability prose and the narrow producers that may emit a
record for its capability. It does not execute ClamAV or generate acceptance
records. All test names are explicitly marked as hints only.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import re
import sys
from pathlib import Path


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_tsv(path: Path) -> tuple[list[str], list[dict[str, str]]]:
    with path.open(newline="", encoding="utf-8") as stream:
        reader = csv.DictReader(stream, delimiter="\t", strict=True)
        if reader.fieldnames is None:
            raise ValueError(f"missing TSV header: {path}")
        rows = list(reader)
    return reader.fieldnames, rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source_root", type=Path)
    parser.add_argument("source_manifest", type=Path,
                        help="source-content.sha256 whose own hash identifies the package")
    parser.add_argument("output", type=Path)
    parser.add_argument("--expected-source-sha256", required=True)
    args = parser.parse_args()

    root = args.source_root.resolve()
    manifest_digest = sha256(args.source_manifest)
    if manifest_digest != args.expected_source_sha256:
        raise ValueError(
            f"source manifest hash mismatch: expected {args.expected_source_sha256}, "
            f"got {manifest_digest}"
        )

    sys.path.insert(0, str(root / "tools"))
    import largefile_acceptance_cases as cases
    import largefile_acceptance_case_producer as service_producer

    capability_path = root / "docs/largefile-capabilities.tsv"
    mapping_path = root / "docs/largefile-capability-case-map.tsv"
    _, capabilities = read_tsv(capability_path)
    mapping = cases.validate_map(capability_path, mapping_path)
    inventory = {(row["kind"], row["id"]): row for row in capabilities}
    mapped = {(row["kind"], row["id"]): row for row in mapping}
    if set(inventory) != set(mapped):
        raise ValueError("capability inventory and case map keys differ")

    runtime_pairs = {("clamscan", "file"), ("clamscan", "stdin")}
    service_pairs = set(service_producer.WORKLOAD_CAPABILITIES.values())
    overlap_pairs = service_pairs & runtime_pairs
    output_fields = [
        "source_manifest_sha256", "kind", "id", "case_id",
        "allowed_completions", "inventory_test_hints", "hint_semantics",
        "existing_producer_scope", "execution_gap",
    ]
    rows: list[dict[str, str]] = []
    for key, map_row in mapped.items():
        cap = inventory[key]
        tests = sorted(set(re.findall(
            r"\btest_[A-Za-z0-9_]+\b", cap.get("evidence_or_required_work", "")
        )))
        is_service_target = key in service_pairs
        is_runtime_target = key in runtime_pairs
        if key in overlap_pairs:
            producer_scope = "both producers recognize capability only; suffix support is not established"
        elif is_service_target:
            producer_scope = "service producer recognizes capability only; suffix support is not established"
        elif is_runtime_target:
            producer_scope = "runtime producer recognizes capability only; suffix support is not established"
        else:
            producer_scope = "no existing R04 producer mapping identified"
        for case_id in map_row["required_case_ids"].split(","):
            allowed = cases.case_completion_contract(case_id)
            if not allowed:
                raise ValueError(f"case lacks completion contract: {case_id}")
            rows.append({
                "source_manifest_sha256": manifest_digest,
                "kind": key[0],
                "id": key[1],
                "case_id": case_id,
                "allowed_completions": ",".join(sorted(allowed)),
                "inventory_test_hints": ",".join(tests) if tests else "-",
                "hint_semantics": "inventory text only; not proof test exists/passed/binds this case",
                "existing_producer_scope": producer_scope,
                "execution_gap": "unexecuted; run exact case and retain fixture/oracle/resource/artifacts",
            })

    expected_count = sum(
        len(row["required_case_ids"].split(",")) for row in mapping
    )
    if len(rows) != expected_count or expected_count != 1814:
        raise ValueError(f"unexpected required-case count: {len(rows)} (expected {expected_count})")
    destination = args.output.resolve()
    if destination.exists() or destination.is_symlink() or not destination.parent.is_dir():
        raise ValueError(f"output must be a new file in an existing directory: {destination}")
    with destination.open("x", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=output_fields, delimiter="\t",
                                lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)

    print(f"case rows (none executed or qualified): {len(rows)}; source: {manifest_digest}")
    print(f"service-producer rows (capability-level hint only): {sum((r['kind'], r['id']) in service_pairs for r in rows)}")
    print(f"runtime-producer rows (capability-level hint only): {sum((r['kind'], r['id']) in runtime_pairs for r in rows)}")
    print(f"distinct producer-recognized capabilities: {len(service_pairs | runtime_pairs)}; suffix coverage is unestablished")
    print(f"inventory test-hint rows (text only, not verified routes): {sum(r['inventory_test_hints'] != '-' for r in rows)}")
    print(f"wrote non-qualifying route hints: {destination}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, csv.Error) as error:
        print(f"case route hints failed: {error}", file=sys.stderr)
        raise SystemExit(1)
