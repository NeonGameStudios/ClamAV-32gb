#!/usr/bin/env python3
"""SOURCE ONLY / UNRUN: tiny synthetic ROI capture classification tests.

Names, order, statuses and JSON shapes are transcribed from the pinned C
emitters, not imported from validator tables. Counts below are representative
synthetic metadata, not observed native output or hardware evidence. No files,
processes, native fixtures, runner, import-time validation or qualification.
"""
import sys

sys.dont_write_bytecode = True

import hashlib
import json
import unittest

from largefile_ram_roi_results import expected_source_sha256, validate_capture


# Independently recorded raw-file SHA256 pins; never populated through the API.
COMMON_PINS = {
    "libclamav/ram_owned_input.c": "88fc2caf6e6b2de26cfaf79e343742d38fe84e3d389848c3592e34eb0d8304d5",
    "libclamav/ram_owned_input.h": "ff65fbe6f878282c9508451371a1acb33ae7e6045e8d03eee21248f83df5dce2",
    "libclamav/ram_cache_observer.c": "e3f6adcc6db0f6a0ebc0d9927e146911c6e8002e4b95b2475bf46ebdbad702ba",
    "libclamav/ram_cache_observer.h": "99951b093e913c74440cf3879b5fa7795c9dff4949baa136d26abe1f1bfd992a",
    "libclamav/ram_swap_check.c": "882ed91c2fe71b65fa0136d9f0dc104a117306a0f6fa4aee7a91776350c008a8",
    "libclamav/ram_swap_check.h": "e2341b288b3c67db86811968ea8c21a626ee73358cadc5c8619c34b788cc40d9",
    "unit_tests/ram_owned_startup.h": "cbb7ffa2dde72033eafff0b7dac24b80e8ccdcbcb8cb05ec48f057e1f672a837",
    "unit_tests/CMakeLists.txt": "607f1f3e11c22738f2ffbb224d38a2294505cf43b75c44a20211e7408bd12220",
}
EMITTER_PINS = {
    "admission": "649803b32bec00ff91a100f1c94447666d1a8d4fe1510b145406186d399a9a12",
    "range": "952bcc3e9e6b34399e39bb99ccffca4f66f14d03557f15285f3684b3c1458f73",
    "transform": "0ecd14bf976f44c8606cc3397025487f8a5ad3f307a64010c15a9cc48f23ab3d",
}

# check_ram_owned_admission.c: report(), main(), and the four refusal forms.
ADMISSION_CASE_NAMES = (
    "rejected_admission_retains_fd_and_offset",
    "cache_query_refusal_before_hash",
    "cache_count_refusal_before_hash",
    "failed_query_close_overrides_resource_no_retry",
    "positive_query_close_failure_no_retry",
    "named_and_readonly_inputs_not_consumed",
    "uncharged_backing_beyond_EOF_rejected",
    "pins_block_retire_and_close",
    "real_release_and_retired_read_poison",
    "uncopied_partial_alignment_epoch_and_overflow_refused",
    "late_unknown_reader_pin_poison",
    "unknown_metadata_change_poison",
    "failed_punch_poison",
    "uncertain_after_real_punch_poison",
    "page_witness_rejects_corrupted_copy",
    "concurrent_reader_pin_excludes_retirement",
    "remaining_verifier_does_not_grant_copy_or_final_use",
    "remaining_hash_rejects_write_hidden_in_own_epoch",
    "occupied_output_slot_does_not_lose_owner",
    "seal_original_three_digest_oracles_idempotent_no_copy_receipt",
    "seal_preserves_whole_pin_and_existing_LIVE_COPIED_states",
    "seal_metadata_cap_failure_retry_cleanup_original_primitives_live",
    "seal_rehash_detects_corrupted_verified_page_no_partial_publish",
    "sealed_digest_get_checks_current_source_snapshot",
    "health_GONE_exact_epochs_sealed_original_not_punched_zero_digests",
    "unsealed_retirement_no_late_seal_or_hash_fallback",
    "health_future_epoch_poison_sticky",
    "sealed_get_stale_epoch_poison_unchanged_destination",
    "invalid_digest_kind_exact_size_nulls_unchanged_destination",
)

# check_ram_owned_range.c: main/record and the selected fault assertions.
# name, ROI status, queries, reads, digest updates, CRC updates, fault hits.
# ROI enum from ram_owned_input.h: OK0 INVALID1 RESOURCE2 BUSY3 RETIRED4
# INTEGRITY5 IO6. Representative counters do not purport to replay execution.
RANGE_CASE_DATA = (
    ("whole-root", 0, 1, 5, 20, 5, 0),
    ("unaligned-crosspage", 0, 1, 2, 8, 2, 0),
    ("partial-root-EOF", 0, 1, 1, 4, 1, 0),
    ("single-byte", 0, 1, 1, 4, 1, 0),
    ("delegated-short-reads", 0, 1, 1172, 8, 2, 1170),
    ("one-EINTR-retry", 0, 1, 3, 8, 2, 1),
    ("invalid-range", 1, 0, 0, 0, 0, 0),
    ("invalid-range", 1, 0, 0, 0, 0, 0),
    ("invalid-range", 1, 0, 0, 0, 0, 0),
    ("invalid-range", 1, 0, 0, 0, 0, 0),
    ("invalid-null-epoch", 1, 0, 0, 0, 0, 0),
    ("zero-pins", 3, 0, 0, 0, 0, 0),
    ("two-pins", 3, 0, 0, 0, 0, 0),
    ("cap-minus-one", 2, 0, 0, 0, 0, 0),
    ("exact-cap", 0, 1, 5, 20, 5, 0),
    ("real-mutex-contention", 3, 0, 0, 0, 0, 1),
    ("context1-refusal", 2, 1, 0, 0, 0, 1),
    ("context2-refusal", 2, 1, 0, 0, 0, 1),
    ("context3-refusal", 2, 1, 0, 0, 0, 1),
    ("optional-MD5-refusal", 2, 1, 0, 0, 0, 1),
    ("optional-SHA1-refusal", 2, 1, 0, 0, 0, 1),
    ("negative-cache-query-refusal", 2, 1, 0, 0, 0, 1),
    ("negative-witness-read-corruption", 5, 1, 1, 1, 0, 1),
    ("optional-digest-final-refusal", 2, 1, 5, 20, 5, 1),
    ("actual-negative-source-mutation", 5, 0, 0, 0, 0, 0),
    ("retired-unrelated-page-refusal", 4, 0, 0, 0, 0, 0),
)
RANGE_CUSTODY_CASES = (
    "quarantine-unlock", "quarantine-read-error", "quarantine-EOF",
)
# check_ram_owned_transform.c: puts() branches and main's single custody footer.
TRANSFORM_CUSTODY_LINES = (
    ("quarantine-unlock", "EXPECTED_INCOMPLETE_QUARANTINE_NO_OWNER_RECOVERY"),
    ("quarantine-close", "EXPECTED_INCOMPLETE_QUARANTINE_NO_FD_RETRY"),
    ("quarantine-owner-unlock", "EXPECTED_INCOMPLETE_ADMITTED_OWNER_TERMINAL_CUSTODY_NO_RETRY"),
    ("quarantine-owner-destroy", "EXPECTED_INCOMPLETE_ADMITTED_OWNER_TERMINAL_CUSTODY_NO_RETRY"),
    ("quarantine-owner-close", "EXPECTED_INCOMPLETE_ADMITTED_OWNER_TERMINAL_CUSTODY_NO_RETRY"),
    ("quarantine-admission-destroy", "EXPECTED_INCOMPLETE_ADMISSION_DESTROY_PARENT_CUSTODY_NO_OWNER_API"),
)


def pins(harness):
    result = dict(COMMON_PINS)
    result["unit_tests/check_ram_owned_" + harness + ".c"] = EMITTER_PINS[harness]
    return result


def encode_rows(rows):
    return b"".join(
        (json.dumps(row, separators=(",", ":"), allow_nan=False) + "\n").encode("ascii")
        for row in rows
    )


def admission_rows():
    rows = [
        dict(test=name, passed=True, initial_page_size=4096,
             initial_resident_bytes=16384, initial_resident_pages=4,
             physical_released_bytes=0, punch_calls=0)
        for name in ADMISSION_CASE_NAMES
    ]
    # Representative 4096-byte-page metadata from the C case bodies: three
    # partial-tail originals, one failed punch, and the enumerated releases.
    for index in (9, 19, 24):
        rows[index]["initial_resident_bytes"] = 16391
        rows[index]["initial_resident_pages"] = 5
    for index in (8, 10, 13, 15, 16, 17, 20, 21, 25, 26, 27):
        rows[index]["physical_released_bytes"] = 4096
        rows[index]["punch_calls"] = 1
    rows[12]["punch_calls"] = 1
    rows[24]["physical_released_bytes"] = 16384
    rows[24]["punch_calls"] = 4
    rows.append(dict(tests_passed=29, scanner_integrated=False, full_size_qualified=False))
    return rows


def range_rows():
    rows = []
    for ordinal, (name, status, query, reads, updates, crc, faults) in enumerate(RANGE_CASE_DATA, 1):
        rows.append(dict(case=name, ordinal=ordinal, ROI_status=status,
                         cache_calls=query, real_cache_calls=query,
                         pread_calls=reads, digest_updates=updates, crc_updates=crc,
                         fault_hits=faults, scope="diagnostic-only", qualification=False))
    rows.append(dict(status="FINITE_DIAGNOSTIC_CASES_COMPLETED", rows=26,
                     qualification=False, parser_or_Stored_qualification=False))
    return rows


def normal_bytes(harness):
    if harness == "admission":
        return encode_rows(admission_rows())
    if harness == "range":
        return encode_rows(range_rows())
    if harness == "transform":
        return encode_rows([dict(R28_generic_ROI_normal_cases=15,
                                 quarantine_cases_included=False,
                                 scanner_or_reader_qualified=False)])
    raise AssertionError("test helper received an unknown harness")


def quarantine_vectors():
    yield "admission", "quarantine-owner-close", encode_rows([dict(
        case="close_EINTR_does_not_close_reused_descriptor",
        status="EXPECTED_INCOMPLETE_NOT_QUALIFIED", ROI_status=6,
        owner_retained=True, replacement_fd_retained=True,
        owner_retried=False, cleanup_qualified=False)])
    for case in RANGE_CUSTODY_CASES:
        yield "range", case, encode_rows([dict(
            case=case, status="EXPECTED_INCOMPLETE_NOT_QUALIFIED", ROI_status=6,
            owner_quarantined=True, poison_not_inspected=True,
            subsequent_ROI_calls=0, leak_cleanup_claimed=False)])
    for case, marker in TRANSFORM_CUSTODY_LINES:
        yield "transform", case, marker.encode("ascii") + b"\n" + encode_rows([dict(
            R28_parent_custody_retained=True, cleanup_qualified=False, ROI_status=6)])


class ROICaptureClassificationTests(unittest.TestCase):
    def classify(self, harness="transform", **changes):
        arguments = dict(harness=harness, case="normal", profile="release",
                         source_sha256=pins(harness), returncode=0,
                         stdout=normal_bytes(harness), stderr=b"",
                         capture_complete=True, termination="exited")
        arguments.update(changes)
        result = validate_capture(**arguments)
        self.assertEqual(result["schema"], "R28-ROI-capture-classification-v1")
        for key in ("qualification", "cleanup_verified", "sanitizer_verified",
                    "execution_provenance_verified", "startup_verified", "resources_verified"):
            self.assertIs(result[key], False, key)
        return result

    def assert_refused(self, result, classification="invalid_capture"):
        self.assertEqual(result["classification"], classification)
        self.assertIs(result["capture_contract_matched"], False)
        self.assertIs(result["normal_diagnostic_completed"], False)
        self.assertIs(result["expected_incomplete"], False)

    def test_literal_pins_match_api_and_returned_dict_is_independent(self):
        for harness in ("admission", "range", "transform"):
            with self.subTest(harness=harness):
                result = expected_source_sha256(harness)
                self.assertEqual(result, pins(harness))
                result["unit_tests/CMakeLists.txt"] = "0" * 64
                result["invented"] = "1" * 64
                self.assertEqual(expected_source_sha256(harness), pins(harness))

    def test_pin_api_rejects_unknown_or_wrong_type_harness(self):
        for harness in ("", "ROI", "Admission", None, True, [], {}):
            with self.subTest(harness=harness):
                with self.assertRaises(ValueError):
                    expected_source_sha256(harness)

    def test_all_three_normal_emitters_in_both_declared_profiles(self):
        for harness, count, individual in (("admission", 29, True),
                                           ("range", 26, True), ("transform", 15, False)):
            for profile in ("release", "Csan"):
                with self.subTest(harness=harness, profile=profile):
                    stdout = normal_bytes(harness)
                    result = self.classify(harness, profile=profile)
                    self.assertEqual(result["classification"], "normal_diagnostic_completed")
                    self.assertIs(result["declared_source_contract_matched"], True)
                    self.assertIs(result["capture_contract_matched"], True)
                    self.assertIs(result["normal_diagnostic_completed"], True)
                    self.assertIs(result["expected_incomplete"], False)
                    self.assertEqual(result["reported_case_count"], count)
                    self.assertIs(result["individual_case_rows"], individual)
                    self.assertEqual(result["declared_profile"], profile)
                    self.assertIsNone(result["error"])
                    self.assertEqual(result["stdout_sha256"], hashlib.sha256(stdout).hexdigest())
                    self.assertEqual(result["stdout_bytes"], len(stdout))
                    self.assertEqual(result["stderr_sha256"], hashlib.sha256(b"").hexdigest())
                    self.assertEqual(result["stderr_bytes"], 0)

    def test_all_ten_quarantines_are_incomplete_even_under_csan_label(self):
        seen = {"admission": 0, "range": 0, "transform": 0}
        for harness, case, stdout in quarantine_vectors():
            seen[harness] += 1
            for profile in ("release", "Csan"):
                with self.subTest(harness=harness, case=case, profile=profile):
                    result = self.classify(harness, case=case, profile=profile,
                                           stdout=stdout, returncode=86)
                    self.assertEqual(result["classification"], "expected_incomplete_quarantine")
                    self.assertIs(result["capture_contract_matched"], True)
                    self.assertIs(result["expected_incomplete"], True)
                    self.assertIs(result["normal_diagnostic_completed"], False)
                    self.assertNotIn("reported_case_count", result)
                    self.assertNotIn("individual_case_rows", result)
        self.assertEqual(seen, {"admission": 1, "range": 3, "transform": 6})

    def test_bad_missing_extra_and_cross_harness_source_pins(self):
        base = pins("transform")
        variants = [None, [], {}, "a" * 64, pins("admission")]
        for key in base:
            changed = dict(base)
            del changed[key]
            variants.append(changed)
            for bad in ("0" * 64, base[key].upper(), True, 0, None):
                variants.append(dict(base, **{key: bad}))
        variants.append(dict(base, unexpected="0" * 64))
        for supplied in variants:
            with self.subTest(supplied=supplied):
                result = self.classify(source_sha256=supplied)
                self.assert_refused(result)
                self.assertIs(result["declared_source_contract_matched"], False)

    def test_synthetic_capture_and_matching_source_pins_do_not_authenticate_binary(self):
        # These bytes are made here, with no binary, kernel or process involved.
        result = self.classify(profile="Csan")
        self.assertIs(result["declared_source_contract_matched"], True)
        self.assertIs(result["normal_diagnostic_completed"], True)
        self.assertIs(result["execution_provenance_verified"], False)
        self.assertIs(result["sanitizer_verified"], False)
        self.assertIs(result["startup_verified"], False)

    def test_bad_case_profile_and_harness(self):
        for changes in (dict(case="--quarantine-close"), dict(case="quarantine-unmap"),
                        dict(case=""), dict(case=True), dict(profile="csan"),
                        dict(profile="debug"), dict(profile=None)):
            with self.subTest(changes=changes):
                self.assert_refused(self.classify(**changes))
        for harness in ("unknown", None, False, []):
            arguments = dict(harness=harness, case="normal", profile="release",
                             source_sha256=pins("transform"), returncode=0,
                             stdout=normal_bytes("transform"), stderr=b"",
                             capture_complete=True, termination="exited")
            self.assert_refused(validate_capture(**arguments))

    def test_normal_wrong_exit_and_returncode_types(self):
        for harness in ("admission", "range", "transform"):
            for code in (1, 2, 23, 77, 86, -9, -15, False, True, 0.0, "0",
                         None, 1 << 31, -(1 << 31) - 1):
                with self.subTest(harness=harness, code=code):
                    self.assert_refused(self.classify(harness, returncode=code))

    def test_quarantine_wrong_exit_never_becomes_normal_or_clean(self):
        for harness, case, stdout in quarantine_vectors():
            for code in (0, 1, 23, 77, -9, 86.0, True):
                with self.subTest(harness=harness, case=case, code=code):
                    self.assert_refused(self.classify(harness, case=case, stdout=stdout,
                                                     returncode=code))

    def test_incomplete_timeout_signal_and_unknown_termination(self):
        vectors = [("transform", "normal", normal_bytes("transform"), 0)]
        vectors.extend((h, c, b, 86) for h, c, b in quarantine_vectors())
        for harness, case, stdout, code in vectors:
            for complete in (False, None, 1, "true"):
                with self.subTest(case=case, complete=complete):
                    self.assert_refused(self.classify(harness, case=case, stdout=stdout,
                                                     returncode=code, capture_complete=complete))
            for termination in ("timeout", "signal", "observation_failed", "", None, True):
                with self.subTest(case=case, termination=termination):
                    self.assert_refused(self.classify(harness, case=case, stdout=stdout,
                                                     returncode=code, termination=termination))

    def test_late_stderr_refuses_after_complete_looking_stdout(self):
        for harness in ("admission", "range", "transform"):
            for stderr in (b"\n", b"late loader message\n", b"close failed after footer\n"):
                with self.subTest(harness=harness, stderr=stderr):
                    self.assert_refused(self.classify(harness, stderr=stderr), "unexpected_stderr")
        for harness, case, stdout in quarantine_vectors():
            self.assert_refused(self.classify(harness, case=case, stdout=stdout,
                                             returncode=86, stderr=b"late error\n"),
                                "unexpected_stderr")

    def test_sanitizer_diagnostics_in_either_stream_including_exit23(self):
        markers = (b"AddressSanitizer", b"LeakSanitizer", b"UndefinedBehaviorSanitizer",
                   b"MemorySanitizer", b"ThreadSanitizer", b"runtime error:")
        for marker in markers:
            for stream in ("stdout", "stderr"):
                for code in (0, 23, 86):
                    changes = {stream: (normal_bytes("transform") + marker + b"\n"
                                        if stream == "stdout" else marker + b": late failure\n")}
                    with self.subTest(marker=marker, stream=stream, code=code):
                        self.assert_refused(self.classify(returncode=code, **changes),
                                            "sanitizer_diagnostic_failure")

    def test_no_swap_exit77_is_blocked_not_completed_or_quarantined(self):
        stdout = b'{"status":"BLOCKED_noSwap_environment","qualification":false}\n'
        for case in ("normal",) + RANGE_CUSTODY_CASES:
            result = self.classify("range", case=case, stdout=stdout, returncode=77)
            self.assert_refused(result, "blocked_environment")
        for code in (0, 23, 86, -9):
            self.assert_refused(self.classify("range", stdout=stdout, returncode=code))
        for harness in ("admission", "transform"):
            self.assert_refused(self.classify(harness, stdout=stdout, returncode=77))

    def test_omitted_duplicate_reordered_and_extra_rows(self):
        for harness, factory in (("admission", admission_rows), ("range", range_rows)):
            rows = factory()
            duplicated = list(rows)
            duplicated[1] = duplicated[0]
            reordered = list(rows)
            reordered[0], reordered[1] = reordered[1], reordered[0]
            for broken in (rows[1:], rows[:-1], rows + [rows[-1]],
                           duplicated, reordered, [rows[-1]] + rows[:-1]):
                with self.subTest(harness=harness, broken=broken[:2]):
                    self.assert_refused(self.classify(harness, stdout=encode_rows(broken)))

    def test_range_same_name_rows_still_require_exact_ordinals(self):
        for index in (6, 7, 8, 9):
            rows = range_rows()
            rows[index]["ordinal"] = 7
            if index == 6:
                rows[index]["ordinal"] = 8
            with self.subTest(index=index):
                self.assert_refused(self.classify("range", stdout=encode_rows(rows)))

    def test_old_counts_and_mincore_schema_are_not_current_capture(self):
        admission = admission_rows()
        admission[-1]["tests_passed"] = 26
        self.assert_refused(self.classify("admission", stdout=encode_rows(admission)))
        old27 = range_rows()
        old27.insert(-1, dict(old27[-2], ordinal=27, case="obsolete-proof-unmap"))
        old27[-1]["rows"] = 27
        self.assert_refused(self.classify("range", stdout=encode_rows(old27)))
        old_mincore = range_rows()
        for row in old_mincore[:-1]:
            row["mincore_calls"] = row.pop("cache_calls")
            row["munmap_calls"] = row.pop("real_cache_calls")
        self.assert_refused(self.classify("range", stdout=encode_rows(old_mincore)))
        self.assert_refused(self.classify(stdout=encode_rows([dict(
            R13_generic_ROI_normal_cases=12, quarantine_cases_included=False,
            scanner_or_reader_qualified=False)])))

    def test_exact_row_and_footer_keys(self):
        for harness, factory in (("admission", admission_rows), ("range", range_rows)):
            for index in (0, -1):
                for operation in ("missing", "extra"):
                    rows = factory()
                    if operation == "missing":
                        del rows[index][next(iter(rows[index]))]
                    else:
                        rows[index]["qualification_proved"] = False
                    self.assert_refused(self.classify(harness, stdout=encode_rows(rows)))

    def test_admission_bool_float_and_bad_page_arithmetic(self):
        numeric = ("initial_page_size", "initial_resident_bytes",
                   "initial_resident_pages", "physical_released_bytes", "punch_calls")
        for field in numeric:
            for bad in (True, False, 1.0, -1, 1 << 64):
                rows = admission_rows()
                rows[0][field] = bad
                with self.subTest(field=field, bad=bad):
                    self.assert_refused(self.classify("admission", stdout=encode_rows(rows)))
        for field, bad in (("passed", 1), ("passed", False), ("initial_page_size", 0),
                           ("initial_page_size", 65537), ("initial_resident_bytes", 0),
                           ("initial_resident_bytes", 1048577), ("initial_resident_pages", 3)):
            rows = admission_rows()
            rows[0][field] = bad
            self.assert_refused(self.classify("admission", stdout=encode_rows(rows)))
        for field, bad in (("tests_passed", 29.0), ("scanner_integrated", 0),
                           ("full_size_qualified", 0)):
            rows = admission_rows()
            rows[-1][field] = bad
            self.assert_refused(self.classify("admission", stdout=encode_rows(rows)))

    def test_range_bool_float_status_and_counter_invariants(self):
        for field in ("ordinal", "ROI_status", "cache_calls", "real_cache_calls",
                      "pread_calls", "digest_updates", "crc_updates", "fault_hits"):
            for bad in (True, False, 0.0, -1, 1 << 64):
                rows = range_rows()
                rows[0][field] = bad
                with self.subTest(field=field, bad=bad):
                    self.assert_refused(self.classify("range", stdout=encode_rows(rows)))
        mutations = ((0, "ROI_status", 2), (0, "real_cache_calls", 0),
                     (0, "cache_calls", 2), (0, "pread_calls", 0),
                     (0, "digest_updates", 0), (0, "crc_updates", 0),
                     (0, "fault_hits", 1), (5, "fault_hits", 0),
                     (6, "cache_calls", 1), (16, "pread_calls", 1),
                     (21, "crc_updates", 1), (0, "qualification", 0),
                     (-1, "rows", 26.0), (-1, "qualification", 0))
        for index, field, bad in mutations:
            rows = range_rows()
            rows[index][field] = bad
            self.assert_refused(self.classify("range", stdout=encode_rows(rows)))

    def test_transform_is_only_an_aggregate_claim(self):
        result = self.classify()
        self.assertEqual(result["reported_case_count"], 15)
        self.assertIs(result["individual_case_rows"], False)
        valid = normal_bytes("transform")
        for bad in (valid.replace(b":15", b":14"), valid.replace(b":15", b":15.0"),
                    valid.replace(b":false", b":0", 1), valid + valid,
                    b'{"case":"invented-individual-transform-case","passed":true}\n' + valid):
            self.assert_refused(self.classify(stdout=bad))

    def test_quarantine_exact_marker_case_types_and_no_cleanup_claim(self):
        for harness, case, stdout in quarantine_vectors():
            variants = [stdout + stdout, stdout.replace(b'"ROI_status":6', b'"ROI_status":6.0'),
                        stdout.replace(b":true", b":1", 1),
                        stdout.replace(b":false", b":0", 1),
                        stdout.replace(b":false", b":true")]
            if harness == "transform":
                variants.extend([stdout.split(b"\n", 1)[1],
                                 stdout.replace(b"EXPECTED_INCOMPLETE", b"EXPECTED_COMPLETE", 1)])
            else:
                variants.append(stdout.replace(b'"case":"', b'"case":"wrong-', 1))
            for broken in variants:
                with self.subTest(harness=harness, case=case):
                    self.assert_refused(self.classify(harness, case=case, stdout=broken,
                                                     returncode=86))

    def test_byte_capture_types_and_framing(self):
        valid = normal_bytes("transform")
        for value in (valid.decode("ascii"), bytearray(valid), memoryview(valid), None):
            self.assert_refused(self.classify(stdout=value))
            self.assert_refused(self.classify(stderr=value))
        for broken in (b"", valid[:-1], valid[:-2] + b"\n", b"\n" + valid,
                       valid + b"\n", valid + b"trailing text\n",
                       b"\xff\n", b"x" * 8193 + b"\n", b"{}\n" * 31):
            self.assert_refused(self.classify(stdout=broken))

    def test_malformed_nonobject_duplicate_key_and_nonfinite_json(self):
        valid = normal_bytes("transform")
        duplicate = valid.replace(b'"R28_generic_ROI_normal_cases":15',
                                  b'"R28_generic_ROI_normal_cases":14,"R28_generic_ROI_normal_cases":15')
        for broken in (b"{\n", b"not-json\n", b"[]\n", b"null\n", b"true\n",
                       b'"string"\n', duplicate):
            self.assert_refused(self.classify(stdout=broken))
        for token in (b"NaN", b"Infinity", b"-Infinity", b"1e400"):
            stdout = encode_rows(admission_rows()).replace(
                b'"initial_page_size":4096', b'"initial_page_size":' + token, 1)
            self.assert_refused(self.classify("admission", stdout=stdout))
        stdout = encode_rows(range_rows()).replace(
            b'"ordinal":1,', b'"ordinal":2,"ordinal":1,', 1)
        self.assert_refused(self.classify("range", stdout=stdout))

    def test_case_specific_retirement_counts_cannot_be_interchanged(self):
        # Literal final-interval expectations from the C case bodies, at a
        # representative 4096-byte page. No validator retirement table used.
        vectors = (
            ("failed_punch_poison", (1, 0), ((0, 0), (1, 4096), (2, 0))),
            ("real_release_and_retired_read_poison", (1, 4096),
             ((0, 0), (1, 0), (2, 4096), (1, 8192))),
            ("uncertain_after_real_punch_poison", (1, 4096), ((1, 0), (0, 0))),
            ("health_GONE_exact_epochs_sealed_original_not_punched_zero_digests",
             (4, 16384), ((0, 0), (1, 4096), (4, 12288), (3, 16384))),
            ("unknown_metadata_change_poison", (0, 0), ((1, 0), (0, 4096), (1, 4096))),
        )
        for name, expected, rejected in vectors:
            rows = admission_rows()
            row = next(item for item in rows[:-1] if item["test"] == name)
            self.assertEqual((row["punch_calls"], row["physical_released_bytes"]), expected)
            result = self.classify("admission", stdout=encode_rows(rows))
            self.assertIs(result["normal_diagnostic_completed"], True)
            for punches, released in rejected:
                with self.subTest(case=name, punches=punches, released=released):
                    row["punch_calls"], row["physical_released_bytes"] = punches, released
                    self.assert_refused(self.classify("admission", stdout=encode_rows(rows)))

    def test_retirement_release_extent_and_page_alignment(self):
        # Preserve the expected punch/release pair while reducing only the
        # declared extent; valid ceil-page arithmetic must not hide overrelease.
        for name, size, pages in (
            ("real_release_and_retired_read_poison", 4095, 1),
            ("health_GONE_exact_epochs_sealed_original_not_punched_zero_digests", 16383, 4),
        ):
            rows = admission_rows()
            row = next(item for item in rows[:-1] if item["test"] == name)
            row["initial_resident_bytes"] = size
            row["initial_resident_pages"] = pages
            self.assertGreater(row["physical_released_bytes"], size)
            self.assert_refused(self.classify("admission", stdout=encode_rows(rows)))
        # Misaligned values can be rejected by case-specific equality first;
        # these are refusal vectors, not a claim to isolate that branch.
        for released in (1, 4095, 4097):
            rows = admission_rows()
            row = next(item for item in rows[:-1]
                       if item["test"] == "real_release_and_retired_read_poison")
            row["physical_released_bytes"] = released
            self.assertLessEqual(released, row["initial_resident_bytes"])
            self.assertNotEqual(released % row["initial_page_size"], 0)
            self.assert_refused(self.classify("admission", stdout=encode_rows(rows)))

    def test_witness_fault_requires_read_and_digest_before_any_range_crc(self):
        rows = range_rows()
        row = next(item for item in rows[:-1]
                   if item["case"] == "negative-witness-read-corruption")
        self.assertEqual((row["pread_calls"], row["digest_updates"], row["crc_updates"]), (1, 1, 0))
        self.assertIs(self.classify("range", stdout=encode_rows(rows))["normal_diagnostic_completed"], True)
        for reads, digests, crc in ((0, 1, 0), (1, 0, 0), (0, 0, 0), (1, 1, 1)):
            with self.subTest(reads=reads, digests=digests, crc=crc):
                row["pread_calls"], row["digest_updates"], row["crc_updates"] = reads, digests, crc
                self.assert_refused(self.classify("range", stdout=encode_rows(rows)))

    def test_final_digest_fault_requires_all_three_payload_counters(self):
        rows = range_rows()
        row = next(item for item in rows[:-1]
                   if item["case"] == "optional-digest-final-refusal")
        self.assertEqual((row["pread_calls"], row["digest_updates"], row["crc_updates"]), (5, 20, 5))
        self.assertIs(self.classify("range", stdout=encode_rows(rows))["normal_diagnostic_completed"], True)
        for reads, digests, crc in ((0, 20, 5), (5, 0, 5), (5, 20, 0), (0, 0, 0)):
            with self.subTest(reads=reads, digests=digests, crc=crc):
                row["pread_calls"], row["digest_updates"], row["crc_updates"] = reads, digests, crc
                self.assert_refused(self.classify("range", stdout=encode_rows(rows)))

    def test_every_payload_counter_requires_a_real_query_even_for_mutation(self):
        # A metadata-detected mutation can report zero queries and zero reads.
        # If payload was touched, a matching actual query is mandatory instead.
        rows = range_rows()
        mutation = next(item for item in rows[:-1]
                        if item["case"] == "actual-negative-source-mutation")
        self.assertEqual((mutation["cache_calls"], mutation["real_cache_calls"],
                          mutation["pread_calls"], mutation["digest_updates"], mutation["crc_updates"]),
                         (0, 0, 0, 0, 0))
        self.assertIs(self.classify("range", stdout=encode_rows(rows))["normal_diagnostic_completed"], True)
        mutation.update(cache_calls=1, real_cache_calls=1, pread_calls=1, digest_updates=1)
        self.assertIs(self.classify("range", stdout=encode_rows(rows))["normal_diagnostic_completed"], True)
        for name in ("whole-root", "negative-witness-read-corruption",
                     "optional-digest-final-refusal", "actual-negative-source-mutation"):
            for reads, digests, crc in ((1, 0, 0), (0, 1, 0), (0, 0, 1), (1, 1, 1)):
                for query, real in ((0, 0), (1, 0), (0, 1)):
                    with self.subTest(case=name, payload=(reads, digests, crc), query=(query, real)):
                        rows = range_rows()
                        row = next(item for item in rows[:-1] if item["case"] == name)
                        row.update(cache_calls=query, real_cache_calls=real,
                                   pread_calls=reads, digest_updates=digests, crc_updates=crc)
                        self.assert_refused(self.classify("range", stdout=encode_rows(rows)))


if __name__ == "__main__":
    unittest.main()

