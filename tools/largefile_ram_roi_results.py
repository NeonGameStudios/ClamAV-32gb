"""Unrun R28 ROI capture classifier; no process launch or qualification gate.

This pure parser accepts supplied bytes and declared source identities. It does
not authenticate their origin, binaries, startup, resource limits or cleanup.
A runner must establish those separately. In particular, an expected exit86 is
incomplete cleanup, never a passing test or sanitizer result. No CLI is supplied.
"""

import hashlib
import json


COMMON_SOURCE_SHA256 = {
    "libclamav/ram_owned_input.c": "88fc2caf6e6b2de26cfaf79e343742d38fe84e3d389848c3592e34eb0d8304d5",
    "libclamav/ram_owned_input.h": "ff65fbe6f878282c9508451371a1acb33ae7e6045e8d03eee21248f83df5dce2",
    "libclamav/ram_cache_observer.c": "e3f6adcc6db0f6a0ebc0d9927e146911c6e8002e4b95b2475bf46ebdbad702ba",
    "libclamav/ram_cache_observer.h": "99951b093e913c74440cf3879b5fa7795c9dff4949baa136d26abe1f1bfd992a",
    "libclamav/ram_swap_check.c": "882ed91c2fe71b65fa0136d9f0dc104a117306a0f6fa4aee7a91776350c008a8",
    "libclamav/ram_swap_check.h": "e2341b288b3c67db86811968ea8c21a626ee73358cadc5c8619c34b788cc40d9",
    "unit_tests/ram_owned_startup.h": "cbb7ffa2dde72033eafff0b7dac24b80e8ccdcbcb8cb05ec48f057e1f672a837",
    "unit_tests/CMakeLists.txt": "607f1f3e11c22738f2ffbb224d38a2294505cf43b75c44a20211e7408bd12220",
}
HARNESS_SHA256 = {
    "admission": "649803b32bec00ff91a100f1c94447666d1a8d4fe1510b145406186d399a9a12",
    "range": "952bcc3e9e6b34399e39bb99ccffca4f66f14d03557f15285f3684b3c1458f73",
    "transform": "0ecd14bf976f44c8606cc3397025487f8a5ad3f307a64010c15a9cc48f23ab3d",
}
ADMISSION_ROWS = (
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
# These counters describe the final reset/fixture interval of each named case,
# not cumulative activity across replaced fixtures or verified runtime release.
ADMISSION_RETIREMENT = {
    "real_release_and_retired_read_poison": (1, 1),
    "late_unknown_reader_pin_poison": (1, 1),
    "failed_punch_poison": (1, 0),
    "uncertain_after_real_punch_poison": (1, 1),
    "concurrent_reader_pin_excludes_retirement": (1, 1),
    "remaining_verifier_does_not_grant_copy_or_final_use": (1, 1),
    "remaining_hash_rejects_write_hidden_in_own_epoch": (1, 1),
    "seal_preserves_whole_pin_and_existing_LIVE_COPIED_states": (1, 1),
    "seal_metadata_cap_failure_retry_cleanup_original_primitives_live": (1, 1),
    "health_GONE_exact_epochs_sealed_original_not_punched_zero_digests": (4, 4),
    "unsealed_retirement_no_late_seal_or_hash_fallback": (1, 1),
    "health_future_epoch_poison_sticky": (1, 1),
    "sealed_get_stale_epoch_poison_unchanged_destination": (1, 1),
}
RANGE_ROWS = (
    ("whole-root", 0), ("unaligned-crosspage", 0), ("partial-root-EOF", 0),
    ("single-byte", 0), ("delegated-short-reads", 0), ("one-EINTR-retry", 0),
    ("invalid-range", 1), ("invalid-range", 1), ("invalid-range", 1),
    ("invalid-range", 1), ("invalid-null-epoch", 1), ("zero-pins", 3),
    ("two-pins", 3), ("cap-minus-one", 2), ("exact-cap", 0),
    ("real-mutex-contention", 3), ("context1-refusal", 2),
    ("context2-refusal", 2), ("context3-refusal", 2),
    ("optional-MD5-refusal", 2), ("optional-SHA1-refusal", 2),
    ("negative-cache-query-refusal", 2), ("negative-witness-read-corruption", 5),
    ("optional-digest-final-refusal", 2), ("actual-negative-source-mutation", 5),
    ("retired-unrelated-page-refusal", 4),
)
QUARANTINE_CASES = {
    "admission": ("quarantine-owner-close",),
    "range": ("quarantine-unlock", "quarantine-read-error", "quarantine-EOF"),
    "transform": (
        "quarantine-unlock", "quarantine-close", "quarantine-owner-unlock",
        "quarantine-owner-destroy", "quarantine-owner-close",
        "quarantine-admission-destroy",
    ),
}
TRANSFORM_MARKERS = {
    "quarantine-unlock": "EXPECTED_INCOMPLETE_QUARANTINE_NO_OWNER_RECOVERY",
    "quarantine-close": "EXPECTED_INCOMPLETE_QUARANTINE_NO_FD_RETRY",
    "quarantine-owner-unlock": "EXPECTED_INCOMPLETE_ADMITTED_OWNER_TERMINAL_CUSTODY_NO_RETRY",
    "quarantine-owner-destroy": "EXPECTED_INCOMPLETE_ADMITTED_OWNER_TERMINAL_CUSTODY_NO_RETRY",
    "quarantine-owner-close": "EXPECTED_INCOMPLETE_ADMITTED_OWNER_TERMINAL_CUSTODY_NO_RETRY",
    "quarantine-admission-destroy": "EXPECTED_INCOMPLETE_ADMISSION_DESTROY_PARENT_CUSTODY_NO_OWNER_API",
}
MAX_STDOUT = 1 << 20
MAX_STDERR = 8 << 20


def _need(value, message):
    if not value:
        raise ValueError(message)


def expected_source_sha256(harness):
    """Return declared input pins, not an authenticated build identity."""
    _need(type(harness) is str and harness in HARNESS_SHA256, "unknown harness")
    result = dict(COMMON_SOURCE_SHA256)
    result["unit_tests/check_ram_owned_" + harness + ".c"] = HARNESS_SHA256[harness]
    return result


def _same(value, expected):
    """JSON equality with bool/int and exact dictionary schema distinguished."""
    if type(value) is not type(expected):
        return False
    if type(expected) is dict:
        return value.keys() == expected.keys() and all(
            _same(value[key], item) for key, item in expected.items()
        )
    return value == expected


def _uint(value):
    return type(value) is int and 0 <= value <= (1 << 64) - 1


def _object(line):
    def pairs(items):
        result = {}
        for key, value in items:
            _need(key not in result, "duplicate JSON key")
            result[key] = value
        return result

    def constant(_value):
        raise ValueError("non-finite JSON constant")

    result = json.loads(line, object_pairs_hook=pairs, parse_constant=constant)
    _need(type(result) is dict, "JSON object required")
    return result


def _lines(data):
    _need(data.endswith(b"\n"), "missing final newline")
    lines = data[:-1].split(b"\n")
    _need(0 < len(lines) <= 30, "capture row count")
    _need(all(0 < len(line) <= 8192 for line in lines), "empty or oversized row")
    return [line.decode("ascii", "strict") for line in lines]


def _admission_normal(lines):
    _need(len(lines) == 30, "29 admission rows plus footer required")
    fields = {"test", "passed", "initial_page_size", "initial_resident_bytes",
              "initial_resident_pages", "physical_released_bytes", "punch_calls"}
    for name, line in zip(ADMISSION_ROWS, lines):
        row = _object(line)
        _need(set(row) == fields and row["test"] == name and row["passed"] is True,
              "admission row schema/order")
        _need(all(_uint(row[key]) for key in fields - {"test", "passed"}),
              "admission integer counts")
        page, size = row["initial_page_size"], row["initial_resident_bytes"]
        _need(0 < page <= 65536 and 0 < size <= (1 << 20), "admission fixture bounds")
        _need(row["initial_resident_pages"] == (size + page - 1) // page,
              "admission reported page arithmetic")
        punches, released_pages = ADMISSION_RETIREMENT.get(name, (0, 0))
        _need(row["punch_calls"] == punches and
              row["physical_released_bytes"] == released_pages * page,
              "admission case-specific retirement counters")
        _need(row["physical_released_bytes"] <= size and
              row["physical_released_bytes"] % page == 0,
              "admission release extent/alignment")
    _need(_same(_object(lines[-1]), {"tests_passed": 29, "scanner_integrated": False,
                                   "full_size_qualified": False}), "admission footer")


def _range_normal(lines):
    _need(len(lines) == 27, "26 range rows plus footer required")
    counts = {"cache_calls", "real_cache_calls", "pread_calls", "digest_updates",
              "crc_updates", "fault_hits"}
    fields = counts | {"case", "ordinal", "ROI_status", "scope", "qualification"}
    no_read = {"invalid-range", "invalid-null-epoch", "zero-pins", "two-pins",
               "cap-minus-one", "real-mutex-contention", "context1-refusal",
               "context2-refusal", "context3-refusal", "optional-MD5-refusal",
               "optional-SHA1-refusal", "negative-cache-query-refusal",
               "retired-unrelated-page-refusal"}
    no_query = {"invalid-range", "invalid-null-epoch", "zero-pins", "two-pins",
                "cap-minus-one", "real-mutex-contention", "retired-unrelated-page-refusal"}
    one_fault = {"one-EINTR-retry", "real-mutex-contention", "context1-refusal",
                 "context2-refusal", "context3-refusal", "optional-MD5-refusal",
                 "optional-SHA1-refusal", "negative-cache-query-refusal",
                 "negative-witness-read-corruption", "optional-digest-final-refusal"}
    for ordinal, ((name, status), line) in enumerate(zip(RANGE_ROWS, lines), 1):
        row = _object(line)
        _need(set(row) == fields and row["case"] == name, "range row schema/order")
        _need(_same(row["ordinal"], ordinal) and _same(row["ROI_status"], status),
              "range ordinal/status")
        _need(row["scope"] == "diagnostic-only" and row["qualification"] is False,
              "range diagnostic scope")
        _need(all(_uint(row[key]) for key in counts), "range integer counts")
        _need(row["cache_calls"] <= 1 and row["real_cache_calls"] == row["cache_calls"],
              "range actual observer count")
        payload = (row["pread_calls"], row["digest_updates"], row["crc_updates"])
        if any(payload):
            _need(row["cache_calls"] == 1, "range payload requires prior cache observation")
        if name in no_query:
            _need(row["cache_calls"] == 0, "range refusal before query")
        elif name != "actual-negative-source-mutation":
            _need(row["cache_calls"] == 1, "range one query required")
        if name in no_read:
            _need(all(row[key] == 0 for key in ("pread_calls", "digest_updates", "crc_updates")),
                  "range refusal before payload")
        if status == 0:
            _need(all(row[key] > 0 for key in ("pread_calls", "digest_updates", "crc_updates")),
                  "range positive payload counters")
        if name == "negative-witness-read-corruption":
            _need(payload[0] > 0 and payload[1] > 0 and payload[2] == 0,
                  "range first witness mismatch must follow read/hash before range CRC")
        if name == "optional-digest-final-refusal":
            _need(all(value > 0 for value in payload), "range final fault follows payload processing")
        if name in one_fault:
            _need(row["fault_hits"] == 1, "range selected fault count")
        elif name == "delegated-short-reads":
            _need(row["fault_hits"] > 0, "range short read fault count")
        else:
            _need(row["fault_hits"] == 0, "range unexpected injected fault")
    _need(_same(_object(lines[-1]), {"status": "FINITE_DIAGNOSTIC_CASES_COMPLETED",
                                   "rows": 26, "qualification": False,
                                   "parser_or_Stored_qualification": False}), "range footer")


def _quarantine(harness, case, lines):
    if harness == "transform":
        _need(len(lines) == 2 and lines[0] == TRANSFORM_MARKERS[case], "transform custody marker")
        expected = {"R28_parent_custody_retained": True, "cleanup_qualified": False, "ROI_status": 6}
        _need(_same(_object(lines[1]), expected), "transform custody footer")
        return
    _need(len(lines) == 1, "single custody footer required")
    if harness == "admission":
        expected = {"case": "close_EINTR_does_not_close_reused_descriptor",
                    "status": "EXPECTED_INCOMPLETE_NOT_QUALIFIED", "ROI_status": 6,
                    "owner_retained": True, "replacement_fd_retained": True,
                    "owner_retried": False, "cleanup_qualified": False}
    else:
        expected = {"case": case, "status": "EXPECTED_INCOMPLETE_NOT_QUALIFIED",
                    "ROI_status": 6, "owner_quarantined": True, "poison_not_inspected": True,
                    "subsequent_ROI_calls": 0, "leak_cleanup_claimed": False}
    _need(_same(_object(lines[0]), expected), "custody footer")


def validate_capture(*, harness, case, profile, source_sha256, returncode,
                     stdout, stderr, capture_complete, termination):
    """Classify declared current-source captures without granting qualification.

    case is 'normal' or a QUARANTINE_CASES name without leading '--'. profile
    is 'release' or 'Csan', and is only a label: instrumentation is unverified.
    termination must be 'exited'; timeouts/signals/observation failures cannot
    count as completion even if supplied output has a success-looking footer.
    Complete capture and source pins are caller declarations, not facts proven
    here. Nonempty stderr refuses completion (including loader debug output).
    """
    result = {
        "schema": "R28-ROI-capture-classification-v1", "classification": "invalid_capture",
        "declared_source_contract_matched": False, "capture_contract_matched": False,
        "normal_diagnostic_completed": False, "expected_incomplete": False,
        "qualification": False, "cleanup_verified": False, "sanitizer_verified": False,
        "execution_provenance_verified": False, "startup_verified": False,
        "resources_verified": False, "error": None,
    }
    try:
        expected = expected_source_sha256(harness)
        _need(type(case) is str and case in ("normal",) + QUARANTINE_CASES[harness], "unknown case")
        _need(type(profile) is str and profile in ("release", "Csan"), "unknown profile")
        result.update(harness=harness, case=case, declared_profile=profile)
        _need(_same(source_sha256, expected), "declared source contract mismatch")
        result["declared_source_contract_matched"] = True
        _need(type(returncode) is int and -(1 << 31) <= returncode < (1 << 31), "returncode type/range")
        result["returncode"] = returncode
        _need(type(stdout) is bytes and type(stderr) is bytes, "byte captures required")
        _need(len(stdout) <= MAX_STDOUT and len(stderr) <= MAX_STDERR, "capture size bound")
        result.update(stdout_sha256=hashlib.sha256(stdout).hexdigest(),
                      stderr_sha256=hashlib.sha256(stderr).hexdigest(),
                      stdout_bytes=len(stdout), stderr_bytes=len(stderr))
        _need(capture_complete is True, "capture incomplete or unknown")
        _need(type(termination) is str and termination == "exited", "terminal exit unconfirmed")
        diagnostic = (stdout + b"\n" + stderr).lower()
        if any(marker in diagnostic for marker in (
                b"addresssanitizer", b"leaksanitizer", b"undefinedbehaviorsanitizer",
                b"memorysanitizer", b"threadsanitizer", b"runtime error:")):
            result["classification"] = "sanitizer_diagnostic_failure"
            return result
        if stderr:
            result["classification"] = "unexpected_stderr"
            return result
        lines = _lines(stdout)
        if harness == "range" and len(lines) == 1 and _same(_object(lines[0]), {
                "status": "BLOCKED_noSwap_environment", "qualification": False}):
            _need(returncode == 77, "no-swap refusal exit mismatch")
            result["classification"] = "blocked_environment"
            return result
        if case != "normal":
            _quarantine(harness, case, lines)
            _need(returncode == 86, "incomplete custody exit mismatch")
            result.update(classification="expected_incomplete_quarantine",
                          capture_contract_matched=True, expected_incomplete=True)
            return result
        if harness == "admission":
            _admission_normal(lines)
        elif harness == "range":
            _range_normal(lines)
        else:
            _need(len(lines) == 1 and _same(_object(lines[0]), {
                "R28_generic_ROI_normal_cases": 15, "quarantine_cases_included": False,
                "scanner_or_reader_qualified": False}), "transform aggregate footer")
        _need(returncode == 0, "normal diagnostic exit mismatch")
        result.update(classification="normal_diagnostic_completed", capture_contract_matched=True,
                      normal_diagnostic_completed=True,
                      reported_case_count={"admission": 29, "range": 26, "transform": 15}[harness],
                      individual_case_rows=harness != "transform")
    except (ValueError, TypeError, UnicodeError, RecursionError) as error:
        result["error"] = str(error)[:512]
    return result
