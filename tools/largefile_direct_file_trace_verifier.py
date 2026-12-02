#!/usr/bin/env python3
"""Independently reconcile a direct-file case's retained RSS trace and summary.

This post-freeze evidence verifier does not run a scanner or establish that the
reported samples captured every instantaneous peak. Keep it separate from the
frozen R10 scanner package and its source manifest.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
from pathlib import Path
import re
import sys


TRACE_HEADER = (
    "sequence", "timestamp_ns", "phase", "rss_kb", "tree_rss_kb",
    "process_count", "root_pid", "sampled_pids", "phase_object_id",
    "phase_recursion_level", "phase_subject_bytes",
)
RESOURCE_HEADER = (
    "kind", "id", "case_id", "source_manifest_sha256",
    "build_identity_sha256", "config_sha256", "platform", "sample_source",
    "sample_count", "rss_peak_kb", "pss_peak_kb", "vas_peak_kb",
    "swap_peak_kb", "minor_faults_peak", "major_faults_peak",
    "read_bytes_peak", "write_bytes_peak", "cancelled_write_bytes_peak",
    "temporary_peak_bytes", "oom_events_peak", "oom_kill_events_peak",
    "oom_cgroup_count", "oom_cgroup_digest", "pcre_rss_peak_kb",
    "post_pcre_rss_peak_kb",
)
PHASES = {
    "workload", "before-pcre", "pcre", "post-pcre-before-deep-parse",
    "deep-parse", "complete",
}
WHOLE_RSS_MAX_KB = 32 * 1024 * 1024
TEMPORARY_MAX_BYTES = 64 * 1024**3
HASH = re.compile(r"[0-9a-f]{64}\Z")


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def safe_file(root: Path, name: str) -> Path:
    path = root / name
    require(not path.is_symlink() and path.is_file(), f"missing or symlinked {name}")
    return path


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def number(value: str, label: str) -> int:
    require(isinstance(value, str) and value.isascii() and value.isdecimal(),
            f"invalid {label}")
    return int(value)


def rows(path: Path, header: tuple[str, ...]):
    with path.open(newline="", encoding="utf-8") as stream:
        reader = csv.reader(stream, delimiter="\t")
        require(tuple(next(reader, ())) == header, f"wrong header in {path.name}")
        for line_number, values in enumerate(reader, 2):
            require(len(values) == len(header),
                    f"wrong column count in {path.name}:{line_number}")
            yield dict(zip(header, values))


def audit(root: Path, case_id: str, source_sha256: str) -> dict:
    require(root.is_dir() and not root.is_symlink(), "invalid evidence directory")
    require(case_id in {f"clamscan:file:{suffix}" for suffix in
            ("clean-edge", "detection-edge", "limit-edge")}, "invalid direct-file case")
    require(HASH.fullmatch(source_sha256) is not None, "invalid source hash")
    trace_path = safe_file(root, "samples.tsv")
    resource_path = safe_file(root, "acceptance-case-resources.tsv")
    resource_rows = list(rows(resource_path, RESOURCE_HEADER))
    require(len(resource_rows) == 1, "expected one resource row")
    resource = resource_rows[0]
    require((resource["kind"], resource["id"], resource["case_id"]) ==
            ("clamscan", "file", case_id), "wrong case identity")
    require(resource["source_manifest_sha256"] == source_sha256,
            "wrong source manifest hash")
    for field in ("build_identity_sha256", "config_sha256", "oom_cgroup_digest"):
        require(HASH.fullmatch(resource[field]) is not None, f"invalid {field}")
    require(resource["platform"].startswith("Linux-x86_64") and
            resource["sample_source"] == "procfs-process-tree", "wrong sample source")
    expected_count = number(resource["sample_count"], "sample_count")
    expected_peak = number(resource["rss_peak_kb"], "rss_peak_kb")
    require(expected_count > 0 and expected_peak <= WHOLE_RSS_MAX_KB,
            "empty trace or whole-workload RSS overage")
    require(number(resource["pss_peak_kb"], "pss_peak_kb") <= expected_peak and
            number(resource["vas_peak_kb"], "vas_peak_kb") >= expected_peak,
            "impossible PSS/VAS summary")
    for field in ("swap_peak_kb", "oom_events_peak", "oom_kill_events_peak"):
        require(number(resource[field], field) == 0, f"nonzero {field}")
    require(number(resource["temporary_peak_bytes"], "temporary_peak_bytes") <=
            TEMPORARY_MAX_BYTES, "temporary-space overage")
    require(number(resource["oom_cgroup_count"], "oom_cgroup_count") > 0,
            "missing OOM-cgroup samples")
    require(resource["pcre_rss_peak_kb"] == "-" and
            resource["post_pcre_rss_peak_kb"] == "-", "unexpected PCRE summary")

    count = peak = previous_time = 0
    root_pid = None
    for sample in rows(trace_path, TRACE_HEADER):
        count += 1
        sequence = number(sample["sequence"], "sequence")
        timestamp = number(sample["timestamp_ns"], "timestamp_ns")
        rss = number(sample["rss_kb"], "rss_kb")
        tree_rss = number(sample["tree_rss_kb"], "tree_rss_kb")
        process_count = number(sample["process_count"], "process_count")
        pid = number(sample["root_pid"], "root_pid")
        pids = sample["sampled_pids"].split(",")
        require(sequence == count and timestamp > previous_time and
                0 < pid and (root_pid is None or pid == root_pid) and
                rss <= tree_rss and sample["phase"] in PHASES,
                f"inconsistent trace sample {count}")
        require(process_count > 0 and process_count == len(pids) and
                len(set(pids)) == len(pids) and str(pid) in pids and
                all(number(value, "sampled_pid") > 0 for value in pids),
                f"inconsistent process tree in sample {count}")
        for field in ("phase_object_id", "phase_recursion_level", "phase_subject_bytes"):
            require(sample[field] == "-" or number(sample[field], field) >= 0,
                    f"invalid {field} in sample {count}")
        previous_time = timestamp
        root_pid = pid
        peak = max(peak, tree_rss)
    require(count == expected_count and peak == expected_peak,
            "raw trace does not match reported sample count/RSS peak")
    return {
        "case_id": case_id, "source_manifest_sha256": source_sha256,
        "sample_count": count, "rss_peak_kb": peak, "root_pid": root_pid,
        "samples_sha256": sha256(trace_path),
        "resource_sha256": sha256(resource_path),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence_directory", type=Path)
    parser.add_argument("--case-id", required=True)
    parser.add_argument("--source-manifest-sha256", required=True)
    args = parser.parse_args()
    try:
        result = audit(args.evidence_directory, args.case_id,
                       args.source_manifest_sha256)
    except (ValueError, OSError, UnicodeError, csv.Error) as error:
        print(f"direct-file trace verification failed: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
