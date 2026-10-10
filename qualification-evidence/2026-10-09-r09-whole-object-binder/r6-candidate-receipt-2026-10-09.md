# R6 whole-object acceptance candidate receipt

**Date:** 2026-10-09 UTC  
**Disposition:** Reviewable development candidate; not qualification or release approval.

## Source identity

- Candidate source snapshot: `qualification-handoff-2026-10-09-r09-whole-object-r6-source/`.
- Deterministic package: `clamav32gb-r09-whole-object-r6-candidate.tar.gz`,
  19,545,714 bytes, SHA-256
  `3b73f69dd521a7abff06f43c2dcb1e224c3f79b4880c2fa83fe8329d4e179d01`.
- Candidate source-manifest file SHA-256:
  `424a7f32bab739818d431df27ae1a5371ca650b300b17783ccb3c2bc742d38f2`.
  It is byte-identical to `provenance/source-content.sha256` embedded in the
  package.
- `r6-source-manifest.txt` is a superseded draft (SHA-256
  `190533bdc9b6ceb3882518d3ec9357195a76a03dbd78c807d727db9214832584`): it
  was generated with the parent workspace's manifest script, not the R6
  snapshot's script. It is preserved but must not be used as R6 identity.
  The candidate-specific file `r6-candidate-source-manifest.txt` above is
  authoritative.
- Comparison with the frozen R5 manifest found no changed entries under
  `libclamav/`, `libclamav_rust/`, `libclamunrar/`, `libclammspack/`, `clamd/`,
  `clamonacc/`, `libfreshclam/`, `common/`, `cmake/`, or `unit_tests/`. The
  R6 delta is the acceptance/report schema, tests, and documentation, not
  scanner implementation.

## Change and local verification

R6 gives only `matcher:fuzzy-image:required-behavior` an explicit
non-positional representation: `alert_offset=-`, scope `whole-object`, source
`fuzzy-image-hash`, and a structured PNG detection report with no byte offset.
All other detections retain mandatory numeric offsets and existing
source-specific evidence. No offset is fabricated from the unrelated IHDR
anchor. The exact LDB rule remains bound by the R09 binder.

- `largefile_acceptance_cases_test.py`: 18/18 passed.
- `largefile_service_workload_check_test.py`: 30 passed, 2 skipped because
  those filesystem-control tests require Linux.
- R09 binder unit tests: 18/18 passed against the R6 candidate tools. These
  tests use synthetic data; they are not scanner qualification.
- `largefile_source_guards.sh`: passed, including the 604-entry capability
  manifest, readiness unit tests, acceptance-map/schema checks, and source
  guards.
- Read-only release status correctly remains blocked: 604 capabilities,
  0 qualified, 147 bounded, 443 pending, 14 unsupported, 590 blocked, and
  80 parser-blocked. The status command's exit 1 is expected for a blocked
  release gate.

## Sonic1 transfer and current sanitizer build

The package was uploaded to Sonic1 with durable transfer
`transfer_07ce603e04ff4a4797bdbd353ff122c1`. The repaired handoff accepted the
raw client POST with HTTP 200 and `source_ready`; atomic commit and an
independent remote SHA-256/size check confirmed the exact package bytes at
`/tmp/clamav-r09-whole-object-r6-3b73f69d.tar.gz`.

A current-R6 C/C++ ASan+UBSan configure/build completed in container
`clamav-r6-qualification-asan-3b73f69d` (container ID
`5e0ff9a4d04c107abccba21b9721ba457e44b38557cf1a1d2a9c4c31ea99c28f`), using
image `sha256:c0c10e2d6e6675c201dc657276543462de64896e53ae44cb9ba725a3a12d86df`.
The candidate source was mounted read-only. The container was network-disabled,
capped at 16 GiB memory, 2 CPUs, and 128 PIDs, and had no added capabilities.
Build outputs are confined to the dedicated `/tmp` scratch tree on Sonic1's
root filesystem; the qualification filesystem was not used for build output.
The existing Rust nightly and offline Cargo cache were used; no software was
installed. CMake cache flags confirm AddressSanitizer and UndefinedBehaviorSanitizer
for C, C++, and executable/shared linking. The cache also confirms
`ENABLE_LARGE_FILE_DEFAULTS=ON`, `ENABLE_LARGE_FILE_QUALIFICATION_TEST=ON`,
`ENABLE_APP=ON`, `ENABLE_CLAMONACC=ON`, `ENABLE_MILTER=ON`, and
`ENABLE_TESTS=ON`. The retained R5 container was not stopped, restarted, or
modified outside its existing build mount.

The initial selected CTest run completed 28/32 tests. Four failed because
temporary helpers or executable checks used the container's `noexec` `/tmp`:
`largefile_runtime_evidence_check`, `largefile_service_evidence_check`,
`largefile_development_acceptance_capture`, and
`largefile_clamonacc_stream_deadline`. An initial targeted retry could not
write to the new executable scratch directory because it was root-owned. After
fixing ownership of that verified-empty directory, the same four tests passed
4/4 with `TMPDIR` on the executable build mount. This reconciles all 32 test
names across the original and targeted runs, but no single clean full 32-test
rerun was performed. The build, initial CTest, and both retry logs are retained
with checksums in [the Sonic1 log bundle](sonic1-r6-asan-logs/README.md).

The CTest command excluded the exact-size scanner test
`largefile_library_exact_32g` and the pager test
`largefile_pcre_pager_unit`. No scanner qualification workload, production
CVD, canary, or fanotify case was started in this build. This is build and
bounded unit-test evidence, not release or memory qualification.

## Post-run Sonic1 state check

A read-only MCP-SSH check on 2026-10-09 found the named R6 container exited
with status 8 and no live workload. Its Docker command is a one-shot shell
script that re-extracts the Rust/Cargo caches, reconfigures the R6 ASan/UBSan
build, rebuilds it, and reruns the selected CTest set. `docker start` would
replay that whole script, so the container was not restarted. Provenance still
shows `/source` read-only, `/build` writable, and `/deps` read-only.

A bounded read-only CVD inventory of the R6 source workspace found only the
small bundled FreshClam unit-test CVD fixtures and `bytecode.cvd`; the
separately checked `/qualification` path does not exist on this host. This is
not a global filesystem search and does not establish that no database exists
elsewhere, but none of these test fixtures is an authorized production CVD.
No source, container lifecycle, or filesystem state was changed by these
checks. The outstanding canary therefore still needs an explicitly authorized
production database and a fresh, isolated scan workspace.

## Current updater and host preflight — 2026-10-09 18:34 UTC

The host has no `freshclam`, `cvdupdate`, or `cvd` executable on `PATH`. The
R6 build's updater is from the candidate's `1.5.3-largefile-devel` source,
while the official Cisco-Talos release page currently lists the signed
ClamAV 1.5.4 release as latest. The official FreshClam FAQ says HTTP 403 may mean an explicit
block, an end-of-life version, or an incorrect download method; it names only
FreshClam and cvdupdate as supported database-download methods and explicitly
disallows scripted direct downloads with curl/wget. An open October 7 user
report says both supported methods also returned 403 on 1.5.4 from two
networks; that report has no maintainer resolution shown and is not proof of
the CDN's cause. Do not bypass this with direct database downloads or another
state-file workaround. See the [official FAQ](https://docs.clamav.net/faq/faq-freshclam.html),
[official releases](https://github.com/Cisco-Talos/clamav/releases), and
[open report #1851](https://github.com/Cisco-Talos/clamav/issues/1851).

At the same read-only host check, Sonic1 reported 66,800,082,944 bytes total
RAM, 57,464,668,160 bytes available, and no swap. `/` and `/tmp` share the
same LVM filesystem with 123,967,373,312 bytes available. This snapshot is
above the roadmap's numerical 48-GiB memory and 68-GiB temporary-space
preflight thresholds, but with limited memory headroom on the physical host;
recheck immediately before any authorized workload and run only one at a time.
No updater, container, scanner, or fanotify workload was started by this
reconnaissance.

## Blocker disposition

1. The strict whole-workload limit is satisfied for the exact-size synthetic
   PCRE detection/continuation pair in the R5 evidence. Broader capability,
   resource, and concurrency coverage remains open.
2. R6 source guards pass and readiness remains blocked pending case evidence.
   The R6 C/C++ ASan+UBSan build succeeded; the selected CTest outcome and
   environment-corrected targeted rerun are documented above. R5's frozen
   source Rust-ASan run passed 161/161 using Cargo command-line configuration
   with `CARGO_CMD` empty, bypassing the incompatible generated launcher.
   Direct manifest comparison confirms the Rust/CMake/unit-test code and test
   paths are identical in R5 and R6, so that result is source-equivalent
   carry-forward only—not an R6 rerun. The separate candidate-r2 integration
   result is not the basis for this carry-forward.
3. The fuzzy-image evidence-contract mismatch is resolved in this new
   candidate. Full parser/matcher/ingress coverage and actual per-case
   lifecycle/resource captures remain open; no R04 qualification rows are
   claimed here.
4. No authorized production CVD or private canary is present.
5. Real fanotify permission/denial/cleanup, resource/concurrency evidence,
   final release-default review, and a passing release gate remain open. A
   preliminary read-only defaults review found that the clamd.conf sample
   still reports several legacy values while the large-file profile changes
   them; it also flags concurrent database reload as a memory-concurrency
   case. See
   [the preliminary static review](r6-defaults-static-review-2026-10-09.md).
