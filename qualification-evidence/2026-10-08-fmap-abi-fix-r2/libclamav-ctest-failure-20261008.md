# R2 `libclamav` CTest failure record — 2026-10-08

## Status

The ordinary `libclamav` CTest did **not pass** on the frozen R2 candidate.
This is a failed/incomplete test result and remains a blocker. The evidence
does not establish a scanner crash or detection regression. Its missing LZW
Check result remains unexplained. A later direct diagnostic invocation had
six test failures under a missing certificate environment, but that was not
the CTest invocation and must not be used to characterize its failures.

Candidate source manifest SHA-256:
`d67cc5a65efc10093e5521e79891463e62b955677fb7e6911d0809de7511c938`.
The exact-size `largefile_library_exact_32g` test was not part of this
`libclamav`-only selection.

## Observed runs

- The ordinary CTest run is independently identified by
  `Testing/Temporary/LastTest.log`: at 11:38 UTC it ran test 7/34, `libclamav`,
  via `pytest -v libclamav_test.py`; the Python wrapper reported
  `check_clamav` exit 2 and CTest recorded `libclamav` as failed (exit 8).
  The original CTest test log contains no `F` records. It ends after the
  passing `test_pdf_invalid_ascii85_after_prefix_is_fail_visible` record and
  has no Check result for the next registered case,
  `test_pdf_lzw_stream_is_chunked_and_quota_accounted`. Its original stderr
  shows that LZW decoding ran and logged 262,401 decoded bytes from 393,253
  input bytes, then reports Check's `get_result` error. Thus the case executed,
  but its result was not captured.
- The generated `unit_tests/CTestTestfile.cmake` for this build assigns
  `CVD_CERTS_DIR=/evidence/r02-fmap-pager-r2-20261008/source-clean/unit_tests/input/signing/verify`
  to the `libclamav` test. The original CTest stderr contains no invalid
  `/usr/local/etc/certs` fallback diagnostic.
- A later direct diagnostic invocation produced `test.log` and
  `test-stderr.log` (their modification times are about 205 seconds later than
  CTest's `LastTest.log`). Those logs are not the CTest run: the direct-run
  test log has six `F` records, and its stderr shows `CVD_CERTS_DIR` was
  absent, causing the executable to fall back to the nonexistent
  `/usr/local/etc/certs`. The four `CL_ECVD` assertions and two explicit
  missing-variable checks belong to this uncontrolled direct diagnostic.
  They demonstrate why that invocation exits 2, but do not reproduce or
  explain the original CTest failure. Its LZW decoder also ran, without a
  recorded result, but its stderr does not contain the initial run's
  `get_result` diagnostic.
- In the initial captured stderr, the final Check-framework diagnostic is
  `../../src/check_pack.c:534: Error in call to get_result`.
- A separate GDB diagnostic with `CK_FORK=no` stopped at Check's error
  formatter. The captured stack was `eprintf -> punpack ->
  receive_test_result -> tcase_run_tfun_nofork -> srunner_run_tagged -> main`.
  This locates the observed failure in Check's native result-unpacking path;
  it does not identify why the result was unavailable or malformed.

The linked Check 0.15.2 implementation narrows the message further: in
`punpack()`, Check decodes the result-message length and emits `Error in call
to get_result` when that decoded message is longer than the bytes available
in the received buffer ([upstream source, `check_pack.c` lines 490–519](https://github.com/libcheck/check/blob/0.15.2/src/check_pack.c#L490-L519)).
Thus the initial CTest failure is an incomplete/invalid result message at
Check's unpacking boundary. The retained evidence does not establish why those bytes
were unavailable or inconsistent—for example, it does not distinguish a
short result write from earlier memory corruption or another result-channel
fault. This is a narrower diagnosis of the framework failure, not proof that
the LZW test or scanner crashed.

The later direct diagnostic's six explicit failure records (not CTest results)
are:

| Test | Captured result | What is established |
|---|---|---|
| `test_html_normalize_cap_does_not_skip_raw_matching` | Assertion: `cl_load(...)` returned 5 instead of `CL_SUCCESS` (0) | Test failed with `CL_ECVD`; stderr records verifier initialization failing on the invalid default cert path. |
| `test_cl_load` | `CVD_CERTS_DIR not set` | Test precondition/configuration was absent. |
| `test_openioc_malformed_xml_is_fail_visible` | Assertion: returned 5 instead of `CL_EMALFDB` (4) | Test failed with `CL_ECVD`; verifier initialization failed before this fixture could establish the expected malformed-database status. |
| `test_cl_cvdverify` | `CVD_CERTS_DIR not set` | Test precondition/configuration was absent. |
| `test_raw_matching_inspects_nonempty_subfive_byte_input` | Assertion: `cl_load(...)` returned 5 instead of `CL_SUCCESS` (0) | Test failed with `CL_ECVD`; stderr records verifier initialization failing on the invalid default cert path. |
| `test_legacy_file_inspection_materialization_still_runs_raw_matching` | Assertion: `cl_load(...)` returned 5 instead of `CL_SUCCESS` (0) | Test failed with `CL_ECVD`; stderr records verifier initialization failing on the invalid default cert path. |

The source enum assigns value 5 to `CL_ECVD`. In the direct diagnostic stderr,
LibClamAV repeatedly reports `Failed to create a new code-signature verifier`
because `/usr/local/etc/certs` does not exist. The retained CMake cache sets
`CMAKE_INSTALL_PREFIX=/usr/local` and `CVD_CERTS_DIRECTORY=etc/certs`; the
frozen source falls back to compiled `CERTSDIR` when `CVD_CERTS_DIR` is absent
(`libclamav/others.c:616-645`). `cl_load()` initializes the verifier before
processing the selected database and returns `CL_ECVD` if that initialization
fails (`libclamav/readdb.c:5678-5683`). This explains the four `CL_ECVD`
assertion outcomes, including why the malformed-XML case never reached its
expected format result. The two explicit CVD tests independently record that
`CVD_CERTS_DIR` was unset.

The frozen test CMake file does declare
`CVD_CERTS_DIR=${CMAKE_SOURCE_DIR}/unit_tests/input/signing/verify` for the
`libclamav` test (`unit_tests/CMakeLists.txt:458,593-600,680-693`), and the
generated CTest file contains that assignment. The direct diagnostic was
launched outside this CTest property, so its missing-variable failures are
environmental and are not evidence against the frozen CTest setup. The
original CTest's Check `get_result` failure remains unresolved; the retained
logs do not establish why its LZW result message was incomplete or whether a
test-process fault occurred.

Read-only inspection of the frozen R2 test source confirms the LZW case builds
a 262,401-byte expected output, invokes the single-filter PDF decoder, then
asserts status, decoded length, file offset, temporary accounting, and byte
equality before freeing its buffers. The decoder's captured 262,401-byte
diagnostic matches that fixture size. Static inspection did not identify why
Check failed to record the case result; it cannot rule out a runtime fault.
The frozen `unit_tests/CMakeLists.txt` selects `CK_FORK=no` except on AArch64/
ARM64, and the diagnostic stack contains `tcase_run_tfun_nofork`. Thus the
Check case ran in the test-runner process rather than an isolated forked
per-case child; the observed exit 2 belongs to `check_clamav`. This narrows the
execution model but does not distinguish a test assertion/runtime fault from
a Check result-channel problem.

Further read-only inspection of the tagged Check 0.15.2 source shows that its
message channel is a `tmpfile()` (chosen to avoid pipe-volume limits); the
receiver rewinds that file, calls `punpack()`, then closes and recreates the
channel. In the no-fork path, `receive_result_info_nofork()` consumes this
channel after the test and checked teardown. This confirms the failure is at
Check's temporary-file-backed result protocol, but does not establish whether
the bytes were short at write/flush time, corrupted earlier, or misread. The
separate `/tmp` ENOSPC console warning is absent from the original CTest log,
so it is not evidence that this result file ran out of space. See the tagged
[Check message transport](https://github.com/libcheck/check/blob/0.15.2/src/check_msg.c#L33-L50)
and [no-fork runner path](https://github.com/libcheck/check/blob/0.15.2/src/check_run.c#L4-L5).

An earlier console diagnostic reported `cli_writen: write error: No space left
on device` while the container's 512-MiB `/tmp` had about 65 MiB free. That line
is absent from the retained initial-run log hashes below. Treat the ENOSPC
observation as an environmental warning, not as an established explanation
for the original CTest failure.

## Durable raw logs

The unmodified raw logs remain on Sonic1 under its qualification-volume mount
at:

`/tmp/clamav-qualification-disk-lv-v1/clamav-fmap-abi-fix-r1-pcre-20261008/r02-fmap-pager-r2-20261008/release-build/unit_tests/`

Initial captured run:

| File | Bytes | SHA-256 |
|---|---:|---|
| `libclamav-ctest-first-run.log` | 55,810 | `540e9e8500ca994fb0100c33907e98b969c395262377b570d1e6a75fb4424e86` |
| `libclamav-ctest-first-run-stderr.log` | 2,235,773 | `eb8821baa26ef1e0053bbf4193390fd488b1559360eff345cec36391f9feb850` |
| `test_libclamav_00_unit_test.log` (CTest Python wrapper summary) | 576 | `345c47f76fb2bf7424b426050aa79399d0fb6092a4693d8c66e14e360a082433` |

Later direct diagnostic (not the CTest invocation; `TMPDIR` was moved to the evidence volume):

| File | Bytes | SHA-256 |
|---|---:|---|
| `test.log` | 56,364 | `9487d2887bf5d0d695ef3096d9dea33f606d4019ae0625dd4382cf13d67019d2` |
| `test-stderr.log` | 2,175,989 | `bdf49890059da62267686fd1091b8f0691c2883e0e8b9ad701d262e26a3c888e` |

The later direct-diagnostic `test.log` and `test-stderr.log` above are
retained as diagnostic-only evidence. `Testing/Temporary/LastTest.log`
(3,177 bytes) and `LastTestsFailed.log` (12 bytes) identify the CTest
invocation; generated `unit_tests/CTestTestfile.cmake` (46,892 bytes) shows
that the intended `CVD_CERTS_DIR` property was present. These files remain on
the same Sonic1 qualification-volume mount.

## Interpretation and next diagnostic

The ordinary CTest failed, and the CTest logs attribute that result to
Check's missing/incomplete LZW result message; Check 0.15.2's unpacker
diagnostic confirms the received message was shorter than its decoded length.
The cause upstream of that boundary remains unknown. The later direct run's
six assertion/precondition failures are confounded by a missing
`CVD_CERTS_DIR` and are not evidence about the CTest result. The earlier `/tmp`
ENOSPC observation remains an environmental warning, not an established
explanation; relocating `TMPDIR` for the direct run does not make it an
equivalent CTest reproduction. Do not record the general C suite or LZW case
as passing, or claim a confirmed scanner crash or sanitizer result. Focused
diagnosis and a later separately authorized CTest rerun are required. No new
scanner workload was started while reconciling these artifacts, and no R2
source was changed.
