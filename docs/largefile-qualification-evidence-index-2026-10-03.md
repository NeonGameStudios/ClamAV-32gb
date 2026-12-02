# ClamAV-32gb qualification evidence index — 2026-10-03/04

This is a review index, not a release qualification. It reconciles R13 PCRE
evidence and identifies the next qualification work. Current-tree source
guard and readiness checks ran on 2026-10-04; no ClamAV scan, build, or
sanitizer was run.

## Frozen evidence source

- Scan source commit recorded with the R13 run: `5798545bcb8bd1cc0cf6777abadb7bfdfac05f2d`, branch `largefile-roadmap-qualification`.
- Qualification content manifest: `9d84ffae72cb5d8351c81d40da78936fcb6d1c8a067b67b5778abeff67a5e20d`.
- Preserved candidate archive: `/Volumes/512gbNVME/github-external/ClamAV/qualification-handoff-2026-10-03/clamav-32gb-candidate-2026-10-03.tar.gz`; package SHA-256 `24ff2a0d5fff558528be632e1c366a5b13db9b4b15318a39e7a0d1532c2803e7`.
- Full working-tree manifest at freeze: `70a9b321e1ffda2c8ee63cccdb0a694a3a3b40de6122d08f8378610f24683fd8`.
- The archive captured the then-dirty/untracked work. These IDs describe the old scan candidate; the verifier edits in this worktree are post-scan and are not qualified by that evidence.
- [Corrected R13 receipt](largefile-task-receipts/R13-sonic1-current-source-pcre-reconciliation-2026-10-03.md).

## Current-tree checks — 2026-10-04

- `sh tools/largefile_source_guards.sh` passed its source assertions through the generated-inventory check, then exited 1 because current generator output differs from the checked-in `docs/largefile-inventory.tsv`. The large generated baseline was left untouched rather than rewritten to match this dirty source tree.
- `sh tools/largefile_capability_manifest.sh` passed with 604 entries. `sh tools/largefile_release_readiness_test.sh` passed its synthetic verifier tests.
- The authoritative `sh tools/largefile_release_readiness.sh --status` exited 1 and reported `release_readiness=blocked`: 0 qualified, 147 bounded, 443 pending, 14 unsupported, 590 blocked capabilities, and 80 blocked parser entries. This is an honest release-gate blocker, not a scan/build result.
- A bounded runtime probe found `userfaultfd(UFFD_USER_MODE_ONLY)` returns `EPERM` in the idle R13 Docker container but succeeds on the Sonic1 host; the container uses the built-in seccomp profile with no override. This confirms a container feasibility barrier and shows the host syscall path is available, not that the scanner or memory remedy is qualified. See the R13 object-bound follow-up.
- A fresh read-only Sonic1 check found Docker Engine 29.1.3 on kernel 5.15 with 66,800,082,944 bytes of host RAM and `seccomp,profile=builtin`. Five running ClamAV containers were all `sleep infinity`, non-privileged, and without per-container seccomp/capability overrides; no qualification workload was active. Docker's [default seccomp policy](https://docs.docker.com/engine/security/seccomp/) blocks `userfaultfd`. A host-native UFFD call had succeeded in the earlier bounded probe, but no host C/Rust toolchain was found in the supplied SSH profile's PATH. Do not run the pager in the existing default-profile containers.
- The existing frozen archive `qualification-handoff-2026-10-03/clamav-32gb-candidate-2026-10-03.tar.gz` is stale for the current dirty source. Its SHA-256 is `24ff2a0d5fff558528be632e1c366a5b13db9b4b15318a39e7a0d1532c2803e7`; its manifest hashes for `fmap.c`, `matcher.c`, and the resource-capture tool differ from the current tree. Preserve it as the historical candidate; a fresh deterministic package and manifest are required before testing the current pager.
- No C/Rust build, sanitizer, or ClamAV scan was started. These checks do not bind the dirty source tree to the earlier R13 manifest.

## Passed observations — not release qualification

- **R13 exact-root detection:** the 34,359,738,368-byte root fixture produced `PcreZipTail32G.UNOFFICIAL` at offset `34,359,738,091`; report SHA-256 `6ce26af4a1ea45943e36a0a5330fa085f9f7d465f61931a20110d734e22bd974`.
- **R13 clean continuation:** the independent run completed with no alert, exit 0; report SHA-256 `5c7bf6ed864049c90b072a43a6172737429a52f1344d0518445d232596b9b9d5`.
- **Evidence preservation:** the raw proof folder and exact-size fixture have copy-only durable counterparts on Sonic1 under `/var/lib/clamav-qualification-evidence/r13-pcre-2026-10-03/`. The original temporary sources were not deleted. See the receipt for sizes and hashes.
- **Capability manifest:** direct SHA-256 of `docs/largefile-capabilities.tsv` is `5062a0331793dab328413ef7d3f78c2d55903afa1fbb9dce2bdb54ee5a344571`, matching the dashboard. The prior `baadd8f9…` comparison was a false alarm from hashing success-message stdout rather than the file.
- **Offline synthetic tooling tests — passed:** resource-capture (24), resource-sidecar (9), and PCRE proof-verifier (40) suites passed again on 2026-10-04 against the current dirty worktree (73 total). Capture and proof suites include regressions preserving and validating root `object_id=0`. These are tooling-only tests and do not build or qualify ClamAV; see the object-bound v4 follow-up for the exact command and trace read-back.

## Failed or unqualified

- **Strict 32-GiB whole-workload RSS cap — failed:** detection peaked at `33,641,012 KiB` (86,580 KiB over `33,554,432`); read-back of the raw trace and its sole full-subject log sequence attributes this peak to exact-size root object 0 during PCRE. Its next post-PCRE sample is `86,580 KiB`, so the peak is exactly the `33,554,432-KiB` root plus that baseline. Continuation peaked at `33,779,368 KiB` (224,936 KiB over). The maximum falls in the second of three high-residency intervals; trace timing and process-log order make nested object 2 the likely source, with a separate later high interval consistent with exact-size root object 0. Because those continuation artifacts lack identity-bound timestamps, neither assignment is proven.
- **Offline memory diagnosis:** [R13 whole-workload memory follow-up](largefile-task-receipts/R13-whole-workload-memory-diagnosis-2026-10-03.md) traces the full-subject residency mechanism. The subsequent [object-bound v4 follow-up](largefile-task-receipts/R13-object-bound-whole-workload-v4-followup-2026-10-03.md) reconciles the raw Sonic1 trace read-back: detection peak is root-attributed; continuation timing narrows the maximum to the second of three high-residency intervals, likely nested object 2, but the stale global phase label and lack of object-bound timestamps leave attribution unproven. Neither note establishes a memory fix.
- **Remedy constraint — still unqualified:** the measured continuation used 68,719,410,414 bytes of the 68,719,476,736-byte temporary allowance. A separate 34,359,738,368-byte snapshot charged by logical file size would put that workload 34,359,672,046 bytes over budget. A Linux userfaultfd subject-pager implementation is drafted in the dirty tree, with a 30-GiB normal-path private-page target, partial ioctl-result accounting, and fail-incomplete paths; oversized maps without pager support now fail incomplete rather than use full-subject residency. Source work separates shared zero-page recovery mappings from private resident pages and resolves source-read failures with zero-page ranges. A subsequent source-only edit adds terminal worker-error handling: it records the first error, unregisters the UFFD range (or closes the descriptor as fallback) to wake pending faults, stops the worker, and makes the matcher return incomplete; reservation release is recorded only after pager teardown joins. This edit is uncompiled and unrun, so actual fault recovery, successful-path memory bounds, runtime mutation/truncation safety, and whole-process RSS behavior remain unproven.
- **Unqualified source/tooling follow-up:** [R13 object-bound whole-workload v4 follow-up](largefile-task-receipts/R13-object-bound-whole-workload-v4-followup-2026-10-03.md) adds per-object scan/PCRE sampling, validates interleaved phase sequences independently per object, and enforces the unchanged 32-GiB overall, 40-GiB PCRE-phase, and strict-under-12-GiB post-PCRE limits. An overage diagnostic identifies its sample sequence, phase, object ID, recursion level, and subject size. These verifier changes are not a memory result; the new pager is an experimental implementation only.
- **Exact-root PCRE and post-release RSS — run-specific evidence:** in detection, the raw process log contains only one full-subject sequence and identifies exact-size root object 0; the corresponding RSS trace peaks at `33,641,012 KiB` in `pcre`, then falls to `86,580 KiB` before deep parsing. Those measurements are below the separate 40-GiB and strict-under-12-GiB phase limits, but the detection run still fails the strict whole-workload cap. In continuation, the first PCRE phase belongs to nested object 1; three high-residency intervals are visible, but the root and nested object 2 lack identity-bound RSS phase samples, so timing only narrows the peak attribution. The old v2 validator `PASS` is not a current-source or v4 qualification.
- **Continuation wrapper — timed out:** MCP-SSH returned exit 124 at its 1,200-second wrapper limit; the already-running scan later finished cleanly. No duplicate scan was started.
- **Exact-size object distinction:** the nested `prefix.bin` was `34,359,705,207` bytes, 33,161 bytes short of 32 GiB. It must not be substituted for the exact 34,359,738,368-byte root.
- **Continuation object attribution:** read-only read-back of the 41-byte `continuation-phase.events` file yielded only global phase names (`pcre-start`, `post-pcre`, `deep-parse`, `complete`). The process log shows full-subject nested objects 1 and 2 followed later by exact-size root object 0, but no timestamps. The sequence-7965 peak remains likely nested object 2, not proven.

## Untested / blocked

- The 2026-10-04 current-tree source guard/readiness recheck is recorded above. The generated-inventory mismatch prevents a wholly green source-guard run; C/Rust build, sanitizer, and scanner workload evidence remain unrun.
- The working tree now contains object-bound scan/PCRE capture, a proof-format-v4 verifier corrected to accept the observed root `object_id=0`, and an unverified Linux userfaultfd pager slice with gated C cases for page refault/budget, whole-map duplicate and nested-slice consumers, pre-/during-PCRE mutation, and truncation. The shared-root extension was added after source review found that HandlerType duplicates and nested parser maps share the root VMA/bitmap; its new regression is not compiled or run. The new root-ID-zero regression and these post-scan source changes are not bound to the old candidate manifest. All 73 current offline tooling tests passed, but the pager tests, C/Rust build, sanitizer, source guard/readiness run, PCRE differential, and memory workload were not run. A new package must bind the current dirty source, and the UFFD pager must be run outside the existing default-seccomp containers or under an explicitly reviewed narrow profile.
- A fresh two-run qualification must be planned against a newly frozen deterministic package, with commit, dirty status, source manifest, package SHA-256, transfer ID, and qualification-run ID bound before transfer.
- Whole-workload 32-GiB RSS, current C/Rust sanitizer coverage, full parser/matcher/ingress matrix, fanotify permission/denial/cleanup, concurrency/resource limits, production-CVD canary, and final release/default qualification remain outstanding.
- Requirements R00–R15 are not collectively complete.

## Stale or historical evidence

- The R13 proof JSON (SHA-256 `2dca16f29341f5d325863053b1a0cfb90d3803daf4cae12fca28509433b66b55`) is retained, but its v2 phase-memory qualification claim is superseded by this correction.
- The R06 OneNote v4 receipt is bound to source manifest `62bfd9df…`, not the R13 source manifest `9d84…e20d`; do not count it as current-source R06 qualification.
- The R14 production-CVD prerequisite is bound to older v15 manifest `e5b0d36e…`; its network blocker is historical, not current-source qualification.
- Older PCRE diagnostics and proof-contract examples remain historical unless their source/build identity is independently rebound.
- The historical Git-less source-guard/dashboard mismatch is separate from the false capability-hash alarm. Its earlier fix is documented, but no full current guard run was done here.

## Durable R13 raw evidence

- Proof directory: `/var/lib/clamav-qualification-evidence/r13-pcre-2026-10-03/pcre-r13-current-20261003/`.
- Fixture: `/var/lib/clamav-qualification-evidence/r13-pcre-2026-10-03/fixture-exact-32g.zip`.
- Fixture: exactly 34,359,738,368 bytes; SHA-256 `450fa6814ec1c650461db9ae0fad6288aaa6d220642a00c2421d381eca99d85a`.
- Proof manifest and per-file digests are preserved with the raw artifacts and summarized in the R13 receipt.
- A copy-only local mirror of 20 small raw artifact/provenance files (about 1.2 MiB; no fixture) is preserved under `/Volumes/512gbNVME/github-external/MCP-SSH/audit/transfers/` with the prefix `clamav-r13-raw-20261004-`. Every local file's SHA-256 was checked against its expected source/proof digest. The Sonic1 durable proof and fixture remain untouched.

No commit, push, cleanup, capability promotion, or goal-state change was made.

## Later offline attribution hardening — 2026-10-04

Periodic RSS capture now brackets metric collection with the phase protocol's
device/inode/size/mtime/ctime token. If an object or phase event is appended
during collection, it retries the snapshot (three attempts) and fails closed
if the protocol keeps changing. A synthetic regression confirms that a
transition during sampling cannot relabel the earlier sample; the capture
tool suite passed 25 tests and `git diff --check` passed. This is tooling-only
evidence, not ClamAV or pager qualification. The historical Sonic1 continuation
peak remains unassigned to an exact object; a fresh object-bound run is still
required. The CTest pager wiring and this capture fix postdate the preserved
v2 archive, whose hash remains unchanged; that archive is not the current
candidate. No build, scanner, C pager test, sanitizer, source guard/readiness,
canary, or fanotify workload was run for this follow-up.

The Linux 5.15 source accounting cross-check confirms UFFD shared zero-page
PTEs are omitted from the `smaps_rollup` RSS used by capture, while private
copied pages are counted. A static sensitivity calculation (30-GiB pager
budget plus the historical, conditionally inferred ~224,968-KiB residual)
lands 1,872,184 KiB below the 32-GiB cap. This is only a model: concurrent
pagers, current PCRE/other-map overhead, and the actual dirty-candidate peak
are unmeasured. Retain the 30-GiB value as an experiment setting; do not call
it a successful remedy until a fresh, source-bound whole-workload run proves
the unchanged 32-GiB, 40-GiB PCRE, and strict-under-12-GiB post-PCRE limits.

## 2026-10-07 follow-up — scoped-seccomp exact-size PCRE proof v5.4

This addendum supersedes earlier statements in this index that the r2 fixture
was not rehashed or that the full PCRE proof remained unverified. The two
already-completed Sonic1 r2 runs have now passed the namespace-aware v5.4 full
proof validator, including a complete SHA-256 pass over the 32-GiB fixture.
No ClamAV scan was started during this reconciliation.

- Frozen source manifest:
  `c9268d0b58fbc2c1f073ae7a37862aa3a8e9737813a87ed7497066807e5e03ff`.
- Whole-workload / PCRE peaks: `31,839,252 / 32,023,452 KiB`, both below the
  unchanged `33,554,432-KiB` whole-workload and `41,943,040-KiB` PCRE limits.
- Exact-root post-PCRE peaks: `51,236 / 52,112 KiB`; continuation all-object
  post-PCRE peak: `129,876 KiB`, all strictly below `12,582,912 KiB`.
- User-approved seccomp profile: Moby v0.1.0 default plus only
  `userfaultfd` when argument 0 equals `526337`; not unconfined. No host or
  Docker daemon policy changed.
- Verifier tests passed `49/49`. The original context was preserved; a
  separate reconciled context is bound to the original hash, both SFTP ID
  sidecars, and read-only MCP-SSH Docker inspection. Both scan containers are
  stopped.
- Proof, verifier, reconciled-context hashes and the full local raw-evidence
  mirror are recorded in [the v5.4 receipt](largefile-task-receipts/R13-seccomp-userfaultfd-r2-proof-v5-4-2026-10-07.md)
  and [the checked evidence bundle](../qualification-evidence/).

This is a pass for the exact-size PCRE pair only. The historical
`33,779,368-KiB` continuation overage is still unattributed; the pager mutation
group remains `3/5`; blocker 1 is not fully closed, and blockers 2–5 remain
open. Verifier/tests/docs and the copied evidence bundle remain uncommitted;
there was no push, deletion, or goal-state change.

## 2026-10-07 follow-up — current-source guard, build, CTest, sanitizer

This addendum records a distinct dirty-source candidate and does not promote
the earlier v5.4 PCRE pass to current-source evidence.

- Current candidate source-manifest SHA-256:
  `336706b3771a60ee448fdb373fa8efefaa2c69ba2786163f8f0d92d334e560b6`.
  Package `/qualification/source-r13-336706b3.tar.gz` is 18,251,889 bytes;
  SHA-256 `02eaaa2174771aca599b5b0e583ad2f8bf35ad8df55047d2eee8d0d7f5a8d08f`.
- The current-source guard script passed after generated inventory line
  references and two stale guard expectations were reconciled. Its 604-entry
  capability manifest and release-readiness/source-guard test suites passed.
- The full Release C/Rust build passed. Release CTest did not: six failures
  are recorded (`libclamav`, `largefile_pcre_pager_unit`, `libclamav_rust`,
  `clamscan`, `clamd`, `sigtool`). The Rust failure is tied to Cargo writing
  under `/src/build/git` without the candidate Cargo cache; the CTest record
  also contains segmentation faults and pager `CL_EOPEN` errors. See the
  [current-source receipt](largefile-task-receipts/R13-current-source-build-ctest-asan-2026-10-07.md).
- A separate C/C++ ASan/UBSan Release build passed with `ENABLE_WERROR=ON`
  and only `format-overflow` non-fatal for this build. GCC emitted the
  warnings; Rust was built with stable 1.97 and was not Rust-sanitized. No
  sanitizer executable or test was run.
- One approved isolated pager invocation used the Docker built-in seccomp
  profile plus only a `userfaultfd` allow rule, with no host policy changes.
  The test harness could not redirect logs into its intentionally read-only
  build directory and exited 2. This is inconclusive, not a pass; no retry
  was started.

The earlier v5.4 exact-size PCRE pair remains a pass only for manifest
`c9268d0b58fbc2c1f073ae7a37862aa3a8e9737813a87ed7497066807e5e03ff`; it does
not bind this `336706…` candidate. No current-candidate exact-size root scan
or memory-limit measurement was made. Keep the exact 34,359,738,368-byte root
distinct from the 34,359,705,207-byte nested prefix documented above. Thus
blocker 1 remains open; blocker 2 is partial and not release-qualified; the
capability/parser matrix, production-CVD private canary, fanotify/resource/
concurrency evidence, actual-release defaults, and final release gate remain
open. No commit, push, deletion, or goal-state change was made.

## 2026-10-07 follow-up — current-source exact-size PCRE pair

The preceding statement that no current-candidate exact-size memory
measurement was made is superseded by one user-authorized isolated pair on
the same `336706…` manifest. Both expected scanner outcomes passed, and both
exact-root PCRE process-tree RSS peaks were below the unchanged 32-GiB cap.
The continuation maximum (sample 9710) explicitly identifies object 0,
recursion level 0, subject size 34,359,738,368 bytes; the nested object was
34,359,705,207 bytes. Continuation used 68,719,410,414 temporary bytes,
passing the 64-GiB limit by only 66,322 bytes. See the detailed
[current-source PCRE receipt](largefile-task-receipts/R13-current-source-exact-root-pcre-memory-2026-10-07.md)
and preserved raw [qualification archive](../qualification-evidence/r13-current-source-pcre-evidence-20261007-r1.tar.gz).

This is a scoped pass and a meaningful resolution of the previously observed
root-PCRE overage for this pair, not whole-roadmap closure of blocker 1. The
broader workload matrix, production-CVD canary, real fanotify/concurrency
evidence, and final release gate remain open. The run contract leaves
`package_archive_sha256` null, the fixture hash was inherited rather than
recomputed, and the positive-detection JSON has a non-self-explanatory
`status_name`; these caveats are detailed in the receipt. No additional
workload, cleanup, commit, push, or goal-state change was made.

## 2026-10-07 follow-up — current readiness and Rust build reproduction

The current workspace source-guard script exited 0, including the 604-row
capability manifest, readiness/source-guard suites, case map, and record
schema. The authoritative status gate remains blocked: 0 qualified, 147
bounded, 443 pending, 14 unsupported, and 590 blocked. A fresh isolated Rust
target build stopped before compilation because the pinned `clam-sigutil`
Git dependency was not cached and Cargo was forced offline; no software was
downloaded or installed. The earlier successful Release C/Rust and C/C++
ASan/UBSan builds remain valid evidence, but CTest still has six recorded
failures and Rust sanitizer/runtime evidence is absent.

Static review also found the checked-in Rust `cl_fmap` binding omits pager and
Linux source-stat fields present in the C header. The earlier CMake build used
`MAINTAINER_MODE=OFF`, so it did not regenerate the binding. This is an
unresolved ABI risk and plausible contributor—not a proven explanation for
all CTest failures. Regeneration and ABI verification remain open. Details
and the bounded actions taken are in the [current-source build receipt](largefile-task-receipts/R13-current-source-build-ctest-asan-2026-10-07.md).

### 2026-10-07 follow-up — offline Rust target build

The earlier missing-cache result is superseded for compilation only: after
filtering AppleDouble sidecars from the existing offline cache, the pinned
`clam-sigutil` dependency resolved and both direct locked Cargo release build
and the CMake `clamav_rust_target` exited 0 in an isolated, network-disabled
container. The source guard also passed. No CTest, sanitizer runtime, or
scanner workload ran. `bindgen` remained unavailable, so the checked-in Rust
`cl_fmap` ABI mismatch is still open; readiness remains blocked at 590
capabilities. See the [current-source build receipt](largefile-task-receipts/R13-current-source-build-ctest-asan-2026-10-07.md).

### 2026-10-07 follow-up — offline cbindgen stage isolated

In the preserved build-only container, a private-tmpfs diagnostic showed
cbindgen 0.25 succeeds offline for the Linux target when its top-level
`only_target_dependencies` option is enabled; the Rust Release build exited 0
and generated the C header. The temporary config was restored and hash-checked
against the read-only source mount. This does not establish cross-target
header equivalence and does not regenerate `sys.rs`: bindgen/libclang remains
unavailable, so the C/Rust `cl_fmap` ABI mismatch is unresolved. No project
source/config change, dependency download, test, scanner workload, cleanup,
commit, or push was made. Full details and exact hashes are in the
[current-source build receipt](largefile-task-receipts/R13-current-source-build-ctest-asan-2026-10-07.md).

### Static PCRE pager ingress boundary — 2026-10-07

Source review found that `fmap_pcre_subject_pager_eligible()` currently
requires a stable fd-backed map with valid source-stat metadata
(`libclamav/fmap.c`), while `matcher_run()` marks an oversized subject
incomplete when that bounded path is unavailable (`libclamav/matcher.c`).
This is fail-closed, but the exact-root regular-file result does not establish
that all required library/fmap/fd, CLI/stdin, daemon, client, and on-access
ingresses supply an eligible backing. The full matrix must prove that each
contracted 32-GiB ingress either uses a safe eligible backing or has a
semantics-preserving bounded path; no scan was started for this source review.

The bounded PCRE pair's container had a 40-GiB memory/swap cgroup ceiling,
below the roadmap's separate `>=48-GiB` effective-memory admission
precondition. Its measured memory limits passed, but it remains development
evidence rather than fully admitted qualification; see the [PCRE receipt](largefile-task-receipts/R13-current-source-exact-root-pcre-memory-2026-10-07.md).

### Existing Sonic1 runner state — 2026-10-07

Read-only inspection of two preserved Linux build containers found no
`libclang.so*` under `/usr/lib`, `/usr/local/lib`, or `/opt`; neither was
modified. The existing fanotify container was up but had only `sleep
infinity`, so it has no running permission/denial/cleanup case to reconcile.
No containers were stopped, restarted, or repurposed, and no new workload was
started. See the [current-source build receipt](largefile-task-receipts/R13-current-source-build-ctest-asan-2026-10-07.md).

## 2026-10-07 follow-up — current-source ASan/UBSan build failure

The isolated C/C++ sanitizer build failed on `matcher.c:1076` because GCC
reported `-Werror=format-overflow` for the hash-string `sprintf`. The build
used CMake source manifest `e1513158…`, despite the source-mount name saying
`301cc97`; it does not qualify the current manifest. Guards passed for the
current `301cc97…` checkout, but readiness remains blocked and no Rust
sanitizer suite ran. No scanner workload or source edit occurred. The first
MCP job timed out while child compilation continued; it was left to finish
and no duplicate was started. See the [detailed failure receipt](largefile-task-receipts/R13-current-source-asan-ubsan-build-failure-2026-10-08.md).

## 2026-10-08 follow-up — experimental R3 exact-root PCRE memory probe

One user-authorized, isolated synthetic detection leg completed on the
experimental pager source `d67cc5a65efc10093e5521e79891463e62b955677fb7e6911d0809de7511c938`.
Its build identity is `eefff7052ec008e86d0de9ebedc5de485dd64ad8ebe9d1a865292dd10a913355`.
The original R3 receipt recorded dirty-tree manifest
`989565ff05efa0c4de0595dddad7750697006cdce3d6d5abaf376951ec0a9141` at HEAD
`641ad1744fe02b4e79dcdaf501a4f1717f57bcb3`; that hash predates subsequent
evidence/index additions and is historical, not the current working-tree
manifest. The frozen candidate is `c9268d0b…`. Consequently this R3 pass is
not source-bound to either tree, and no current guard/readiness, build, or
sanitizer result is claimed for the `d67cc5…` run source.

- **Passed, narrowly:** case `matcher:pcre:full-subject-tail`, exact root
  object 0 of 34,359,738,368 bytes; 2,889 resource samples. Whole-workload
  RSS was 31,709,260 KiB (≤33,554,432), PCRE RSS 31,709,260 KiB
  (≤41,943,040), post-PCRE RSS 51,600 KiB (<12,582,912), temporary peak 0,
  and OOM/OOM-kill counts 0. The custom seccomp profile allowed only the
  `userfaultfd` call whose argument 0 equals 526337 on top of the default
  deny-by-default profile; it was not unconfined. No host policy changed.
- **Incomplete orchestration:** MCP job
  `job_41659f3cc6934717a6595b3b300026d1` timed out at its 300-second wrapper
  limit with exit 124. The nested scanner completed naturally after 446.388
  seconds and wrote the complete sidecars. The scanner/capture processes later
  exited; the container was left running and was not stopped or restarted.
- **Report caveat:** JSON reports `status=0` / “No viruses detected” alongside
  `verdict=2`, `DETECTION_TERMINATED`, and the expected
  `PcreZipTail32G.UNOFFICIAL` alert. The raw process log says `FOUND` and one
  infected file. The receipt preserves this inconsistency and bases the
  synthetic-hit interpretation on the raw scanner log, not the JSON status
  name.
- **Untested:** no continuation leg, broad capability/parser/matcher/ingress
  matrix, production CVD/private canary, fanotify permission/concurrency
  workload, or final release gate was run. This adds no C/Rust build or
  sanitizer evidence and no source-guard evidence for `d67cc5…`.
- **Blocker disposition:** blocker 1 advances only for this experimental
  exact-root detection case; its source mismatch, single-leg scope, and the
  historical unattributed overage keep it open. Blockers 2–5 remain open
  under their prior current-source/evidence-index statuses.

The checksum-verified 145,288-byte raw archive is preserved in
[`qualification-evidence/2026-10-08-userfaultfd-pcre-r3/`](../qualification-evidence/2026-10-08-userfaultfd-pcre-r3/),
SHA-256 `5312f3e9b936b6269c6df9c58978e96721b43798ccce50a0d416d706186d1f4b`.
The detailed [R3 receipt](largefile-task-receipts/R13-userfaultfd-pcre-r3-2026-10-08.md)
records the MCP transfer ID, per-artifact hashes, exact-size fixture identity,
phase attribution, timeout, and report caveat.

## 2026-10-08 follow-up — current-source PCRE pager unit-test diagnosis

The focused `largefile_pcre_pager_unit` test first failed before running any
cases because the preserved container had a read-only root filesystem and no
writable `/tmp`; Check uses `/tmp` for test IPC, and the pager fixtures also
create files there. The raw CTest and Check logs are preserved in
[`qualification-evidence/2026-10-08-current-source-pager-unit-failure/`](../qualification-evidence/2026-10-08-current-source-pager-unit-failure/).

The same five cases were then run in a disposable, network-disabled container
with a 64-MiB `/tmp` tmpfs and the exact custom seccomp profile. Three cases
passed; the two source-mutation cases failed. Diagnosis showed the test helper
unlinks its fixture before writing it. On Sonic1 tmpfs, `pwrite` changed the
byte but did not change the unlinked inode's mtime/ctime, so those tests did
not present a metadata change for the source guard to detect. The test helper
has now been adjusted to explicitly advance mtime relative to the captured
source stat; that correction is not yet rebuilt or tested. See the
[pager-test receipt](largefile-task-receipts/R13-current-source-pager-unit-test-2026-10-08.md).

After regenerating the tracked integer-width inventory, current local source
guards passed, the status snapshot check passed, and readiness remained
blocked at 0/604 qualified, 590 blocked, and 80 parser rows blocked. No
large-file workload, sanitizer, canary, or fanotify test was started in this
follow-up.

The corrected source tree was then frozen into a fresh 93,378,980-byte
package (manifest SHA-256
`34b603c73566fb0483184d36d4c46d63792a6ac32716c5e3c1138f2222f11392`, package
SHA-256 `39a1cb4f30cfe5f0177cd55318ed0850eaf7776708d3d44e55b0812cfcd893d9`).
Its Sonic1 MCP-SSH upload reached the full offset and the remote partial's
read-only SHA-256 matched, but the durable record remained `cancelling` after
an explicit cancellation request and never reached `ready_to_commit`.
Nothing was committed, extracted, built, or tested from that package; the
partial was preserved. Treat this as an incomplete handoff, not evidence for
the corrected source. See the [detailed pager-test receipt](largefile-task-receipts/R13-current-source-pager-unit-test-2026-10-08.md).

The 2026-10-07 R1 memory run also does not validate the pager implementation
now in the working tree: its bound source manifest is `336706…`, and its
file-level manifest hashes differ from the frozen pager-fix package for
`libclamav/fmap.c` (`936df3c5…` vs `13a26f21…`), `libclamav/matcher.c`
(`8f46121e…` vs `c5025519…`), and `libclamav/scanners.c`
(`57f0b495…` vs `7135606c…`). `libclamav/fmap.h` is identical in that
comparison. The local source-guard suite and snapshot check were rerun after
the transfer annotation and passed, but release readiness remains blocked;
the current pager code still needs a source-bound build and memory run.
