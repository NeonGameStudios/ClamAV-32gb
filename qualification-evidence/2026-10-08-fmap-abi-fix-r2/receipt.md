# R2 focused pager build and test receipt — 2026-10-08

## Outcome

The R2 source correction built successfully as a Release C/Rust tree on Sonic1,
and the focused `largefile_pcre_pager_unit` test passed **1/1** in the
custom-seccomp container. A subsequent sequential exact-size PCRE detection /
continuation pair also completed on the same frozen R2 source manifest and
build. The frozen v5 evidence verifier passed over the exact 32-GiB fixture,
object-bound process traces, phase events, scan reports, resource rows, and
source/build identities. The unchanged strict whole-workload RSS ceiling, the
separate PCRE-phase ceiling, and the strict post-PCRE ceiling all passed for
this reproducer. This resolves the R13 whole-workload overage for the R2
exact-size PCRE detection/continuation case; it does **not** qualify the full
application or broader parser/matcher/ingress matrix. No roadmap limit was
changed.

Earlier exact-size pairs on manifests
`c9268d0b58fbc2c1f073ae7a37862aa3a8e9737813a87ed7497066807e5e03ff` and
`336706b3771a60ee448fdb373fa8efefaa2c69ba2786163f8f0d92d334e560b6` remain
adjacent-source evidence only. The c926 pair passed its three RSS limits and
v5.4 proof but used a 40-GiB memory/swap limit, below the roadmap's 48-GiB
admission minimum; the 336706 pair omitted the package archive hash and also
used a 40-GiB limit. The older R1 pair (maximum 31,737,428 KiB) is stale-source
for R2. None of these older results is used to establish the current R2 pass.

## Candidate and provenance

- Candidate package: `r2-source-package-identity-reconciled.tar.gz`, 18,261,650
  bytes, SHA-256
  `ef54f789649bea7d4c0a1ee57c555495e33ceccf0ca1d1f8b94a819f4ff5d5fe`.
- Source manifest: `r2-source-manifest-identity-reconciled.txt`, 181,140 bytes,
  SHA-256
  `d67cc5a65efc10093e5521e79891463e62b955677fb7e6911d0809de7511c938`.
- The manifest and package hashes independently match the Sonic1
  `source-clean` candidate. `libclamav/fmap.c` is
  `f5265f59f58d96b7f23bb5377ab2e5e3a9eb58951dc5ede23ad62049767ded3f`.
- The first remote R2 package/manifest are retained but not used: they included
  a patch-generated `libclamav/fmap.c.orig` sidecar. A fresh source copy without
  that sidecar produced the exact local manifest and package hashes above. No
  old artifact was deleted or overwritten.
- The R2 change keeps a completely cold hash chunk `UNSEEN`; only a chunk with
  resident fmap pages can transition to `PARTIAL`. This lets the pager establish
  a baseline on its first bounded source read and avoids eagerly reading the
  full subject. It addresses the R1 `Stale file handle` failure path.

## Build and focused test

- CMake Release configuration and full C/Rust build completed successfully in
  370 seconds with two workers, offline Cargo, and the preinstalled stable Rust
  1.97.1 toolchain. Build output is retained in
  `sonic1-r2-release-build.log` (SHA-256
  `66eca7d859e8c0472c4496c5a7c077e801f39104201571ff27350f5e71fff9c2`).
- CMake cache: `sonic1-r2-CMakeCache.txt`, SHA-256
  `eefff7052ec008e86d0de9ebedc5de485dd64ad8ebe9d1a865292dd10a913355`.
  It identifies the R2 source directory, Release mode, tests enabled, large-file
  defaults and qualification test enabled, shared/static libraries enabled,
  and UnRAR enabled. CMake found PCRE2 and libcheck; systemd and Valgrind were
  unavailable and were not installed.
- Built `clamscan` SHA-256:
  `ac7891ebf5349a1c74f0bc964312dce81fd5496ac29e89d834377f4d3a9679db`.
  Built `check_clamav` SHA-256:
  `a1c18d53d10fa48e8c7ac21baf22942847a7f1acdb3c5773cc68d8ce231e5bfa`.
- `largefile_pcre_pager_unit`: **passed 1/1** in 0.54 seconds. Raw CTest log:
  `sonic1-r2-pager-ctest.log`, SHA-256
  `f657dae157ff4613e15fc30daec5ddb6b35fa18cbcd9afeb175ba420418d4c36`.
  CTest's verbose listing confirmed this was not skipped: it set
  `CLAMAV_TEST_USERFAULTFD_PAGER=1`, `CK_RUN_SUITE=cl_suite`, and
  `CK_RUN_CASE=fmap_pcre_pager`. The test used a temp directory on the evidence
  volume, not `/tmp`.
- The container's seccomp profile was not unconfined: default action is
  `SCMP_ACT_ERRNO` with errno 1. The only pager-specific exception is
  `userfaultfd` with argument 0 equal to 526337. Profile SHA-256
  `71559f2121aed82810856bd23014389f6eb8fae40596407f71997868614533b7`; the
  exact JSON is retained as `sonic1-r2-seccomp-profile.json`.
- Before/during the build, Sonic1 reported 66,800,082,944 bytes RAM and no
  swap; host available memory stayed above 61 GB. The isolated container was
  capped at 48 GiB and reached about 25.48 GiB during compilation. The
  following exact-size PCRE pair met the separate 48-GiB admission threshold.

## Exact-size R2 PCRE qualification

- Source manifest `d67cc5a65efc10093e5521e79891463e62b955677fb7e6911d0809de7511c938`;
  package SHA-256 `ef54f789649bea7d4c0a1ee57c555495e33ceccf0ca1d1f8b94a819f4ff5d5fe`;
  CMake cache SHA-256
  `eefff7052ec008e86d0de9ebedc5de485dd64ad8ebe9d1a865292dd10a913355`;
  `clamscan` SHA-256
  `ac7891ebf5349a1c74f0bc964312dce81fd5496ac29e89d834377f4d3a9679db`.
- The read-only, fully allocated fixture was exactly 34,359,738,368 bytes
  (SHA-256
  `450fa6814ec1c650461db9ae0fad6288aaa6d220642a00c2421d381eca99d85a`).
  Both configs bind this fixture, scanner, build, and source. Detection and
  continuation used distinct synthetic databases.
- Runs were sequential: detection job
  `job_3f7765f3f54f416c935b1fca25867d1a` (root PID 152880; expected signature
  `PcreZipTail32G.UNOFFICIAL` at byte 34,359,738,091; scanner exit 1), then
  continuation job `job_9cee7a37c267456889711fab4ff71441` (root PID 158133;
  complete scan, exit 0). Both reused the same existing container
  `16fbcf7bb885516e711aa59b475d62b4f7460e9045b6de131de5e8daf17f7c5d`; it was
  not recreated or restarted. Networking was disabled, rootfs and source mount
  were read-only, all capabilities were dropped, and seccomp was not
  unconfined.

| Run | Whole-workload RSS peak | Margin under strict 32-GiB cap | PCRE-phase peak | Exact-root post-PCRE peak |
|---|---:|---:|---:|---:|
| Detection | 31,731,936 KiB | 1,822,496 KiB | 31,731,936 KiB | 55,076 KiB |
| Continuation | 31,686,276 KiB | 1,868,156 KiB | 31,686,276 KiB | 54,660 KiB |

The v5 proof binds both whole-workload/PCRE peaks to exact-size root object 0,
recursion 0, subject size 34,359,738,368 bytes. A sequence- and object-bound
reconciliation of the raw RSS rows distinguishes the post-PCRE measurements:
detection root object 0's final PCRE sample is sequence 2600, followed by its
55,076-KiB post-PCRE sample at 2601; continuation root object 0's final PCRE
sample is sequence 12228, followed by its 54,660-KiB post-PCRE sample at
12229. The continuation's 135,072-KiB post-PCRE sample belongs to nested
object 2 and follows that object's own final PCRE sample at sequence 10105;
it is not the root's post-PCRE value. The nested-object sample is also far
below the 12-GiB ceiling. Both runs satisfy the unchanged 33,554,432-KiB
whole-workload limit, 41,943,040-KiB PCRE limit, and strict `<12,582,912`-KiB
post-PCRE limit. Resource rows report zero OOM and OOM-kill.

The continuation completed with no skipped operations, but its staging
headroom is nearly exhausted: temporary usage peaked at 68,719,410,414 bytes,
only 66,322 bytes below the 68,719,476,736-byte limit; logical bytes were
68,719,476,384, only 352 bytes below the 64-GiB ceiling. This is a passing,
bounded reproducer, not evidence of general staging margin or concurrency.

The container's 48-GiB cgroup limit was 51,539,607,552 bytes with no swap. A
live cgroup snapshot during the scan reached 51,537,735,680 bytes; after the
scan and offline verifier, `memory.current` was 25,860,632,576 bytes. Final
`oom` and `oom_kill` counters were both zero. The cumulative `memory.events
max` counter had no preflight baseline and is not attributed to this pair.
This cgroup accounting is distinct from the process-tree RSS limits above.

The frozen v5 verifier printed `large-file PCRE phase evidence passed` after
rechecking the exact 32-GiB fixture and all retained hashes, source/build
identity, object-bound samples, distinct job/root-PID identities, and phase
ordering. Raw outputs, configs, context records, and proof are under
`pcre-exact-root-r2-20261008/`. One report quirk remains explicit: detection
has `status_name=No viruses detected` alongside `verdict=2` and
`last_alert=PcreZipTail32G.UNOFFICIAL`; the frozen verifier expects this
combination. It is a report-schema follow-up, not a clean-scan claim.

On 2026-10-08, the same frozen verifier was independently rerun in the still-
running R2 container against the complete retained artifact tree and the
original fixture on the read-only `/qualification` mount. It exited 0 with
`large-file PCRE phase evidence passed` in 26.155 seconds. The local evidence
copy intentionally omits the 32-GiB fixture, so running the verifier against
that local copy alone stops at fixture validation; this is not a contradictory
failed proof. The remote read-back details are retained in
`pcre-exact-root-r2-20261008/provenance/v5-verifier-rerun-20261008.json`.
No ClamAV scan or container lifecycle change occurred during this read-back.

The first verifier invocation stopped before checking evidence because its
Python import path omitted the candidate `tools` directory. The corrected
invocation added that directory and passed; it did not start or restart a scan.

## Remaining failures, gaps, and safety boundary

- The earlier R1 full CTest attempt had two unresolved failures: the `libclamav`
  Check test and three assertions in `largefile_pcre_pager_unit`. The focused
  pager target now passes on R2, but the ordinary R2 `libclamav` CTest was
  attempted and **failed** (CTest exit 8; `check_clamav` exit 2). Its original
  CTest log has no assertion-failure records; stderr confirms LZW decoded the
  fixture but Check recorded no case result and emitted `Error in call to
  get_result`. A later direct diagnostic run contains six failures because
  `CVD_CERTS_DIR` was absent; those are not CTest results, since the generated
  CTest test properties contain the intended certificate path. A GDB trace
  entered Check's result unpacker, but did not establish why the original CTest
  result message was incomplete or whether a test-process fault occurred.
  No scanner crash or detection regression is confirmed. Raw log hashes and
  Sonic1 paths are in
  [the CTest failure record](libclamav-ctest-failure-20261008.md).
- The roadmap sanitizer gate was **not run**. It requires nightly Rust with
  `-Zsanitizer=address`; the container has only `stable-x86_64-unknown-linux-gnu`
  installed. No toolchain or other software was installed.
- The R2 pair passes the three RSS checks for this exact reproducer, not all
  supported inputs. The historical R13 continuation peak at sample 7965
  (`33,779,368 KiB`, global label `deep-parse`) remains unbound to a precise
  object because that old trace has no object identity. The new R2 trace does
  not retroactively identify that historical sample.
- Capability-wide parser/matcher/ingress coverage, an authorized production
  CVD/private canary, real fanotify permission/denial/cleanup, resource and
  concurrency evidence, actual-release-default review, and the release gate
  remain open.
- Work was confined to R2 source/build/evidence paths in the existing
  isolated container and local evidence folder. No host configuration or
  services were changed, no unrelated files were deleted or replaced, no
  storage/LVM changes were made, no container was stopped/restarted, no Git
  push was made, and the goal state was not changed. No usage-reset mechanism
  was used.
