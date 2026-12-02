#!/usr/bin/env python3
"""Source-only R28 RAW original-EOF boundary report contract; UNRUN.

This validates one bounded native JSON document, not a qualification run.
The caller must independently bind the real scanner/build, input oracle,
residency, original-EOF hit/history, resource samples and terminal custody.
There is no launcher, fixture generator, or acceptance of observed native
identities as their own expected values here.
"""

import json
import math

N = 34359738368
SIZES = {"below": N - 1, "exact": N, "above": N + 1}
REPORT_CAP = 1 << 20
UINT64_MAX = (1 << 64) - 1
DEFAULT_ALERT = "R27.Raw.Original.UNOFFICIAL"
# These are the existing literal RAW boundary lane's scanner options, not
# permission to raise limits. Memory/RSS gates need their separate observers.
LIMITS = {
    "max_file_size": N,
    "max_scan_size": 2 * N,
    "max_contiguous_size": N,
    "max_pcre_file_size": N,
    "max_matcher_work": 8 * N,
    "max_temporary_size": 2 * N,
    "max_scan_time": 3000000,
}


def _need(condition, message):
    if not condition:
        raise RuntimeError(message)


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        _need(key not in result, "duplicate native report field: " + key)
        result[key] = value
    return result


def _reject_constant(value):
    raise RuntimeError("non-finite native report value: " + value)


def _finite_float(text):
    value = float(text)
    _need(math.isfinite(value), "non-finite native report numeric overflow")
    return value


def _u64(report, key):
    value = report.get(key)
    _need(type(value) is int and 0 <= value <= UINT64_MAX,
          "missing or invalid native unsigned integer: " + key)
    return value


def validate_boundary_report(raw, *, case, native_exit, expected_target,
                             expected_alert=DEFAULT_ALERT):
    """Return report predicates only; never upgrade a refusal to scan coverage.

    Raw bytes are required so duplicate keys, multiple reports and non-finite
    JSON are rejected before information can be lost by a caller's decoder.
    Zero cleanup failures is necessary but not a lifetime/cleanup witness.
    """
    _need(type(case) is str and case in SIZES, "literal RAW boundary case required")
    _need(type(native_exit) is int and native_exit in (1, 2),
          "actual boundary native exit must be integer 1 or 2")
    _need(type(expected_target) is str and bool(expected_target) and
          "\x00" not in expected_target, "independent target label required")
    _need(type(expected_alert) is str and bool(expected_alert.strip()) and
          "\x00" not in expected_alert, "independent alert name required")
    _need(type(raw) is bytes and 0 < len(raw) <= REPORT_CAP,
          "one bounded native report byte document required")
    try:
        report = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs,
                            parse_constant=_reject_constant, parse_float=_finite_float)
    except (UnicodeError, ValueError, RecursionError) as error:
        raise RuntimeError("invalid native report JSON") from error
    _need(type(report) is dict, "native report must be an object")
    _need(_u64(report, "version") == 1, "native report version")
    _need(report.get("target") == expected_target, "native target label mismatch")
    _need(_u64(report, "root_size") == SIZES[case], "native root boundary mismatch")
    _need(_u64(report, "required_cleanup_failures") == 0,
          "native required cleanup failure; expected rejection is not a waiver")
    for key, wanted in LIMITS.items():
        _need(_u64(report, key) == wanted, "native boundary limit mismatch: " + key)
    for key in ("status", "verdict", "skipped_operations", "files_scanned",
                "logical_bytes", "matcher_bytes", "temporary_bytes",
                "contiguous_bytes", "max_recursion_depth",
                "parser_operations", "detector_operations"):
        _u64(report, key)

    if case == "above":
        _need(native_exit == 2 and report["status"] == 24 and report["verdict"] == 0 and
              report.get("completion") == "LIMIT_INCOMPLETE" and
              report["skipped_operations"] >= 1,
              "N+1 requires the actual incomplete size-limit refusal")
        _need(report.get("reason") == "consumed RAM root exceeds configured limits",
              "N+1 requires the pre-scan consumed-root limit reason")
        for key in ("files_scanned", "logical_bytes", "matcher_bytes", "temporary_bytes",
                    "contiguous_bytes", "max_recursion_depth",
                    "parser_operations", "detector_operations"):
            _need(report[key] == 0, "unexpected pre-refusal scanner work: " + key)
        _need(all(key not in report for key in ("last_alert", "last_alert_offset", "file_type")),
              "N+1 pre-scan refusal cannot claim a detection or scanned type")
        outcome = "expected_oversize_refusal"
    else:
        size = SIZES[case]
        _need(native_exit == 1 and report["status"] == 1 and report["verdict"] == 2 and
              report.get("completion") == "DETECTION_TERMINATED" and
              report["skipped_operations"] == 0 and report.get("last_alert") == expected_alert,
              "below/exact require an unskipped explicit original-EOF detection")
        _need(report.get("file_type") == "CL_TYPE_TEXT_ASCII" and
              report["files_scanned"] == 1 and report["logical_bytes"] == size and
              size <= report["matcher_bytes"] <= LIMITS["max_matcher_work"] and
              report["parser_operations"] > 0 and
              report["contiguous_bytes"] <= LIMITS["max_contiguous_size"] and
              report["temporary_bytes"] == 0 and report["max_recursion_depth"] == 0,
              "original root detection metrics; no normalized/member coverage")
        if "last_alert_offset" in report:
            _need(_u64(report, "last_alert_offset") == size - 16,
                  "original marker offset mismatch")
        outcome = "original_eof_detection"

    return {
        "schema": "RAM-raw-boundary-report-predicates-v1",
        "case": case,
        "expected_outcome": outcome,
        "report_predicates_satisfied": True,
        "reported_cleanup_failures": 0,
        "native_worker_cleanup_verified": None,
        "qualification": False,
        "PCRE_qualification": False,
        "runtime_admission": False,
        "report": report,
    }
