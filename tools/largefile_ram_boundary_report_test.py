#!/usr/bin/env python3
"""Report-predicate regression SOURCE; UNRUN during R28 offline development.

Only tiny synthetic in-memory JSON is constructed. N is an integer field, not
an allocated input. These tests call the actual sibling helper when eventually
run; they do not prove native scanning, residency, cleanup, resources or custody.
"""
import json
import unittest
from unittest import mock

import largefile_ram_boundary_report as boundary


# Independent literal contract values; do not derive fixture expectations from
# the helper's tables, which could otherwise make a changed limit self-approve.
N = 34359738368
U64_MAX = 18446744073709551615
SIZES = {"below": 34359738367, "exact": 34359738368, "above": 34359738369}
LIMITS = {
    "max_file_size": 34359738368,
    "max_scan_size": 68719476736,
    "max_contiguous_size": 34359738368,
    "max_pcre_file_size": 34359738368,
    "max_matcher_work": 274877906944,
    "max_temporary_size": 68719476736,
    "max_scan_time": 3000000,
}
METRICS = ("status", "verdict", "skipped_operations", "files_scanned", "logical_bytes",
           "matcher_bytes", "temporary_bytes", "contiguous_bytes", "max_recursion_depth",
           "parser_operations", "detector_operations")
TARGET = "/ram/synthetic-original"
ALERT = "Synthetic.OriginalEOF.UNOFFICIAL"


def document(case):
    """Declared metadata fixture, never an observed native report or oracle."""
    size = SIZES[case]
    report = dict(version=1, target=TARGET, root_size=size,
                  required_cleanup_failures=0, **LIMITS)
    if case == "above":
        report.update({key: 0 for key in METRICS})
        report.update(status=24, verdict=0, skipped_operations=1,
                      completion="LIMIT_INCOMPLETE",
                      reason="consumed RAM root exceeds configured limits")
    else:
        report.update(status=1, verdict=2, skipped_operations=0, files_scanned=1,
                      logical_bytes=size, matcher_bytes=size, temporary_bytes=0,
                      contiguous_bytes=0, max_recursion_depth=0,
                      parser_operations=1, detector_operations=1,
                      completion="DETECTION_TERMINATED", file_type="CL_TYPE_TEXT_ASCII",
                      last_alert=ALERT, last_alert_offset=size - 16)
    return report


def encode(report):
    return json.dumps(report, separators=(",", ":"), allow_nan=False).encode("utf-8")


class BoundaryReportTests(unittest.TestCase):
    def validate(self, report, case="exact", native_exit=None, **expected):
        if native_exit is None:
            native_exit = 2 if case == "above" else 1
        expected.setdefault("expected_target", TARGET)
        expected.setdefault("expected_alert", ALERT)
        raw = report if type(report) is bytes else encode(report)
        return boundary.validate_boundary_report(raw, case=case, native_exit=native_exit, **expected)

    def test_literal_64_bit_boundaries_and_limits_have_not_changed(self):
        self.assertEqual(boundary.N, N)
        self.assertEqual(boundary.SIZES, SIZES)
        self.assertEqual(boundary.LIMITS, LIMITS)
        self.assertEqual(boundary.UINT64_MAX, U64_MAX)
        self.assertEqual(boundary.REPORT_CAP, 1 << 20)
        self.assertGreater(SIZES["below"], (1 << 32) - 1)
        self.assertEqual(SIZES["below"] + 1, SIZES["exact"])
        self.assertEqual(SIZES["exact"] + 1, SIZES["above"])

    def test_three_exact_synthetic_outcomes_preserve_full_width_values(self):
        for case in SIZES:
            with self.subTest(case=case):
                report = document(case)
                result = self.validate(report, case)
                self.assertIs(result["report_predicates_satisfied"], True)
                self.assertEqual(result["report"], report)
                self.assertEqual(result["report"]["root_size"], SIZES[case])
                self.assertEqual(result["expected_outcome"], "expected_oversize_refusal"
                                 if case == "above" else "original_eof_detection")
                self.assertIs(result["qualification"], False)
                self.assertIs(result["PCRE_qualification"], False)
                self.assertIs(result["runtime_admission"], False)
                self.assertIsNone(result["native_worker_cleanup_verified"])
                self.assertEqual(result["reported_cleanup_failures"], 0)

    def test_neighbor_or_32_bit_truncated_root_is_not_the_declared_case(self):
        for case in SIZES:
            for wrong in (0, SIZES[case] - 1, SIZES[case] + 1,
                          SIZES[case] & ((1 << 32) - 1), U64_MAX):
                report = document(case)
                report["root_size"] = wrong
                with self.subTest(case=case, root=wrong), \
                     self.assertRaisesRegex(RuntimeError, "root boundary mismatch"):
                    self.validate(report, case)

    def test_each_required_unsigned_field_rejects_wrong_types_and_ranges(self):
        keys = ("version", "root_size", "required_cleanup_failures", *LIMITS, *METRICS)
        for key in keys:
            for invalid in (True, False, -1, U64_MAX + 1, 1.5, "1", None):
                report = document("exact")
                report[key] = invalid
                with self.subTest(key=key, invalid=invalid), \
                     self.assertRaisesRegex(RuntimeError, "invalid native unsigned integer"):
                    self.validate(report)

    def test_missing_typed_fields_cannot_default_to_zero(self):
        for key in ("version", "root_size", "required_cleanup_failures", *LIMITS, *METRICS):
            report = document("exact")
            del report[key]
            with self.subTest(key=key), self.assertRaisesRegex(RuntimeError, "unsigned integer"):
                self.validate(report)

    def test_unsigned_maximum_diagnostic_counter_is_not_truncated(self):
        # Diagnostic integer preservation only; this asserts no actual work.
        report = document("exact")
        report["detector_operations"] = U64_MAX
        result = self.validate(report)
        self.assertEqual(result["report"]["detector_operations"], U64_MAX)
        self.assertFalse(result["qualification"])

    def test_no_boundary_case_can_raise_or_lower_the_declared_limits(self):
        for case in SIZES:
            for key, expected in LIMITS.items():
                for changed in (expected - 1, expected + 1):
                    report = document(case)
                    report[key] = changed
                    with self.subTest(case=case, key=key, changed=changed), \
                         self.assertRaisesRegex(RuntimeError, "boundary limit mismatch"):
                        self.validate(report, case)

    def test_native_exit_is_typed_and_must_match_the_expected_disposition(self):
        for case in SIZES:
            wrong_exit = 1 if case == "above" else 2
            with self.subTest(case=case, exit=wrong_exit), self.assertRaises(RuntimeError):
                self.validate(document(case), case, native_exit=wrong_exit)
            for invalid in (True, False, 0, 3, -15, 1.0, 2.0, "1"):
                with self.subTest(case=case, exit=invalid), \
                     self.assertRaisesRegex(RuntimeError, "actual boundary native exit"):
                    self.validate(document(case), case, native_exit=invalid)
        with self.assertRaisesRegex(RuntimeError, "actual boundary native exit"):
            boundary.validate_boundary_report(encode(document("exact")), case="exact",
                                               native_exit=None, expected_target=TARGET)

    def test_ordinary_size_limit_or_clean_report_is_not_an_eof_detection(self):
        for case in ("below", "exact"):
            for change in (dict(status=24, verdict=0, completion="LIMIT_INCOMPLETE", skipped_operations=1),
                           dict(status=0, verdict=0, completion="COMPLETE"),
                           dict(status=0), dict(skipped_operations=1)):
                report = document(case)
                report.update(change)
                with self.subTest(case=case, change=change), \
                     self.assertRaisesRegex(RuntimeError, "unskipped explicit original-EOF detection"):
                    self.validate(report, case)

    def test_missing_or_nonzero_cleanup_counter_never_gets_a_refusal_waiver(self):
        for case in SIZES:
            report = document(case)
            del report["required_cleanup_failures"]
            with self.subTest(case=case, missing=True), self.assertRaisesRegex(RuntimeError, "unsigned integer"):
                self.validate(report, case)
            for failures in (1, 2, U64_MAX):
                report = document(case)
                report["required_cleanup_failures"] = failures
                with self.subTest(case=case, failures=failures), \
                     self.assertRaisesRegex(RuntimeError, "expected rejection is not a waiver"):
                    self.validate(report, case)

    def test_positive_zero_parser_or_excess_contiguous_bytes_is_not_source_consistent(self):
        for case in ("below", "exact"):
            for key, value in (("parser_operations", 0),
                               ("contiguous_bytes", LIMITS["max_contiguous_size"] + 1)):
                report = document(case)
                report[key] = value
                with self.subTest(case=case, key=key), \
                     self.assertRaisesRegex(RuntimeError, "original root detection metrics"):
                    self.validate(report, case)
            report = document(case)
            report["contiguous_bytes"] = LIMITS["max_contiguous_size"]
            self.assertTrue(self.validate(report, case)["report_predicates_satisfied"])

    def test_positive_work_metrics_and_optional_marker_offset_are_exact(self):
        for case in ("below", "exact"):
            size = SIZES[case]
            for key, value in (("logical_bytes", size - 1), ("files_scanned", 0),
                               ("matcher_bytes", size - 1), ("matcher_bytes", LIMITS["max_matcher_work"] + 1),
                               ("temporary_bytes", 1), ("max_recursion_depth", 1),
                               ("file_type", "CL_TYPE_BINARY_DATA")):
                report = document(case)
                report[key] = value
                with self.subTest(case=case, key=key, value=value), self.assertRaises(RuntimeError):
                    self.validate(report, case)
            for wrong in (size - 17, size - 15, True, 1.0, -1, U64_MAX + 1):
                report = document(case)
                report["last_alert_offset"] = wrong
                with self.subTest(case=case, offset=wrong), self.assertRaises(RuntimeError):
                    self.validate(report, case)
            report = document(case)
            del report["last_alert_offset"]  # Contract explicitly makes this optional.
            self.assertFalse(self.validate(report, case)["qualification"])

    def test_above_limit_requires_its_exact_reason_and_zero_work(self):
        for reason in (None, "", "different size failure", "private cleanup failed"):
            report = document("above")
            report["reason"] = reason
            with self.subTest(reason=reason), self.assertRaisesRegex(RuntimeError, "pre-scan consumed-root limit reason"):
                self.validate(report, "above")
        for key in ("files_scanned", "logical_bytes", "matcher_bytes", "temporary_bytes",
                    "contiguous_bytes", "max_recursion_depth", "parser_operations", "detector_operations"):
            report = document("above")
            report[key] = 1
            with self.subTest(key=key), self.assertRaisesRegex(RuntimeError, "unexpected pre-refusal scanner work"):
                self.validate(report, "above")
        for key in ("last_alert", "last_alert_offset", "file_type"):
            report = document("above")
            report[key] = None  # Presence, not truthiness, must refuse.
            with self.subTest(key=key), self.assertRaisesRegex(RuntimeError, "cannot claim a detection or scanned type"):
                self.validate(report, "above")
        for change in (dict(status=0), dict(status=1, verdict=2), dict(skipped_operations=0),
                       dict(completion="COMPLETE"), dict(verdict=3)):
            report = document("above")
            report.update(change)
            with self.subTest(change=change), self.assertRaisesRegex(RuntimeError, "actual incomplete size-limit refusal"):
                self.validate(report, "above")

    def test_exact_independent_target_and_alert_are_required(self):
        for key, value in (("target", "/ram/other"), ("last_alert", "Synthetic.Other")):
            report = document("exact")
            report[key] = value
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                self.validate(report)
        for name in ("expected_target", "expected_alert"):
            for invalid in (None, "", "x\x00y", True):
                with self.subTest(name=name, invalid=invalid), self.assertRaises(RuntimeError):
                    self.validate(document("exact"), **{name: invalid})
        for case in (None, True, "EXACT", "unknown"):
            with self.subTest(case=case), self.assertRaisesRegex(RuntimeError, "literal RAW boundary case"):
                self.validate(document("exact"), case)

    def test_duplicate_keys_rejected_even_if_the_duplicate_would_hide_failure(self):
        raw = encode(document("exact"))
        for extra in (b',"required_cleanup_failures":0}', b',"required_cleanup_failures":1}',
                      b',"extension":{"duplicate":0,"duplicate":1}}'):
            with self.subTest(extra=extra), self.assertRaisesRegex(RuntimeError, "duplicate native report field"):
                self.validate(raw[:-1] + extra)

    def test_malformed_multiple_nonobject_or_nonbyte_documents_are_refused(self):
        raw = encode(document("exact"))
        for malformed in (b"", b"{", raw[:-1], raw + raw, raw + b"\n[]",
                          raw[:-1] + b',"bad-utf8":"\xff"}', b"[]", b"null", b"true", b'"text"'):
            with self.subTest(raw=malformed), self.assertRaises(RuntimeError):
                self.validate(malformed)
        for nonbytes in (raw.decode(), bytearray(raw), memoryview(raw)):
            with self.subTest(type=type(nonbytes).__name__), \
                 self.assertRaisesRegex(RuntimeError, "byte document required"):
                boundary.validate_boundary_report(nonbytes, case="exact", native_exit=1,
                                                   expected_target=TARGET, expected_alert=ALERT)

    def test_nonfinite_tokens_and_float_overflow_cannot_be_typed_work(self):
        raw = encode(document("exact"))
        marker = b'"parser_operations":1'
        self.assertEqual(raw.count(marker), 1)
        for token in (b"NaN", b"Infinity", b"-Infinity", b"1e999", b"1.0"):
            with self.subTest(token=token), self.assertRaises(RuntimeError):
                self.validate(raw.replace(marker, b'"parser_operations":' + token))

    def test_nonfinite_unknown_or_nested_extensions_reject_the_whole_document(self):
        raw = encode(document("exact"))
        for token in (b"1e999", b"-1e999", b"NaN", b"Infinity", b"-Infinity"):
            for extension in (b',"extension":' + token + b'}',
                              b',"extension":{"nested":[{"value":' + token + b'}]}}'):
                with self.subTest(token=token, extension=extension), \
                     self.assertRaisesRegex(RuntimeError, "non-finite native report"):
                    self.validate(raw[:-1] + extension)

    def test_byte_cap_is_predecode_and_does_not_require_large_test_data(self):
        raw = encode(document("exact"))
        self.assertLess(len(raw), 4096)
        # Reduce only this test's cap: same actual guard, tiny valid document.
        with mock.patch.object(boundary, "REPORT_CAP", len(raw)):
            self.assertTrue(self.validate(raw)["report_predicates_satisfied"])
            with self.assertRaisesRegex(RuntimeError, "bounded native report byte document"):
                self.validate(raw + b" ")

    def test_default_signature_is_literal_but_confers_no_qualification(self):
        report = document("exact")
        report["last_alert"] = "R27.Raw.Original.UNOFFICIAL"
        result = boundary.validate_boundary_report(encode(report), case="exact", native_exit=1,
                                                   expected_target=TARGET)
        self.assertTrue(result["report_predicates_satisfied"])
        self.assertFalse(result["qualification"])
        self.assertIsNone(result["native_worker_cleanup_verified"])


if __name__ == "__main__":
    unittest.main()
