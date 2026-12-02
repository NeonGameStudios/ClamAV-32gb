# CUnit test-registration fix candidate R1 — 2026-10-11

## Status

**Frozen candidate; not yet built or tested.** MCP-SSH is currently down for
the announced server upgrade, so no Sonic1 command was attempted. This
candidate does not qualify any capability. Do not reuse the older 2828 build
or sanitizer results as evidence for this new source identity.

## Source identity and preservation

- Local evidence folder:
  `/Volumes/512gbNVME/github-external/ClamAV/qualification-evidence/2026-10-11-test-registration-fix-r1/`.
- Parent tested package retained unchanged: archive SHA-256
  `0777cba99b2f53ee4168419a067ea9a6c1bee0028b808410748c0842b5c6fabb`, source
  manifest SHA-256
  `2828d93fcc8f1b9cc721d9af34759df4aec86e91067ca515d99d0c5a6e5729e5`.
- New candidate archive:
  `clamav32gb-test-registration-fix-r1.tar.gz`, SHA-256
  `662846e59e56becb8441133ad3bececa3edddd3ba5f6f5e88b1cc53e8295f891`,
  113,496,816 bytes.
- New source-content manifest SHA-256
  `05353b9b749b589929cbf69868d1c41be655eb20579bbf4711b0d3465af90ab4`, 1,918
  entries, 210,619 bytes. The deterministic package helper verified every
  packaged file against this manifest, and the archive's embedded manifest
  byte-matches the separately preserved copy.
- The sole source-code change relative to the pre-edit file is five added
  `tcase_add_test` lines in `unit_tests/check_clamav.c`; no deletions or other
  edits to that file. The pre-edit copy is preserved at
  `/private/tmp/ClamAV-32gb-check_clamav-before-registration-20261011.c`,
  SHA-256 `a0a956a01d30a407846bbd64eb29ee33195ca4dc6b38b3acfc79174a760d7b7e`.
  The user's other staged, unstaged, and untracked work was not reset or
  removed.

## Coverage gap and change

The frozen 2828 package's capability inventory contained 374 distinct
`test_*` identifiers. Static inspection found 373 exact `START_TEST`
declarations and 368 matching CUnit registrations. Five declared tests had no
registration, so CTest could not execute them. R1 adds registrations for:

| Capability | Newly registered test |
| --- | --- |
| `arj-direct-extraction-output-status` | `test_arj_direct_extract_output_open_failure_is_fail_visible` |
| `nested-indicator-metadata-array-copy-failure` | `test_nested_indicator_metadata_array_copy_failure_is_fail_visible` |
| `pdf-legacy-asciihex-end-marker` | `test_pdf_legacy_asciihex_missing_end_marker_is_fail_visible` |
| `pdf-exported-metadata` | `test_pdf_unterminated_uri_is_fail_visible` |
| `root-hash-metadata-record-failure` | `test_root_hash_metadata_record_failure_is_fail_visible` |

After the edit, all five identifiers occur both as declarations and CUnit
registrations. This only makes the unit tests runnable; it does not show that
they compile, pass, exercise every required case suffix, or produce R04
acceptance records. One inventory token remains an exact-name mismatch:
`test_msxml_base64_decode_failure` is a prefix of the declared and registered
`test_msxml_base64_decode_failure_is_fail_visible`; semantic equivalence was
not inferred.

## Checks completed, checks pending

Read-only validation on the new candidate passed the 604-capability case-map
check and acceptance-record schema check. The acceptance-record table still
has zero records. The candidate-bound route-hints crosswalk has 1,814 unique
case rows, every row marked unexecuted; 985 rows contain text-only inventory
test-name hints. Producer recognition remains capability-level only (10
distinct pairs, no suffix coverage established). Its SHA-256 is
`9488b4059ba579c0daee30e1562e01fa2508dc8e05ee3a1cbde11ddcad31d95d`.

While MCP-SSH is unavailable, two bounded roadmap control suites were also
run locally against the checkout. `python3 -B
tools/largefile_status_snapshot_test.py` exited 0 with 15/15 tests passing.
`sh tools/largefile_service_evidence_check_test.sh` exited 0 and printed
`service runtime evidence verifier regression passed`; it uses synthetic
evidence in a temporary directory, not ClamAV binaries or a daemon. The nine
test/verifier/gate input files used by these controls match their R1 manifest
hashes. These results verify R01/R02 tooling controls only; they are not
Sonic1 builds, authentic service logs, acceptance cases, or scanner evidence.

Still pending on Sonic1 after MCP-SSH returns:

- current-source guard and readiness checks;
- Release and C/C++ ASan+UBSan builds and the full registered CTest suite;
- focused execution of the five newly registered tests, with raw logs and
  exit statuses preserved;
- current-source R04 case execution, parser/matcher/ingress coverage, and
  validated acceptance records.

No ClamAV scan, production CVD acquisition, canary, fanotify test, or other
host workload was started. No Git staging, commit, or push occurred.
