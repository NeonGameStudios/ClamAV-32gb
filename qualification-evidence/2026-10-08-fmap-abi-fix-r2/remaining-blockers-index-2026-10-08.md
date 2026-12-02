# ClamAV-32gb remaining blockers and evidence index — 2026-10-08

Additive status for the still-open qualification goal. This index distinguishes
the frozen repair candidate from the tested current-source derivative. It
does not promote synthetic tests or historical artifacts into qualification.

## Source identities

- Frozen repair candidate remains unchanged: manifest
  `c9268d0b58fbc2c1f073ae7a37862aa3a8e9737813a87ed7497066807e5e03ff`,
  package SHA-256
  `9d9564ad6eddba2803a674244bbc32609429a5eea432767d01b862a79f055922`.
- Current-source build/test derivative: manifest
  `317db5934a28dd36f07febd6687573327b14e8350e20747b40d9d8298894eaaa`,
  package SHA-256
  `817ed70f3924b0b9d1f6d1acc7ee35e96b97b26a7ecaace145db930b27cad7bf`.
  Results for this derivative are not frozen-candidate qualification.
- Fixed hashguard build/test derivative: manifest
  `55b2269e31868009b0b6db291cefcf9058645490c0e4c40731600ddfcc52e39d`,
  deterministic package SHA-256
  `58c844fb846e0e043d472f0776d724a858f32e29507612434c9e65bd30911d9c`
  (`17,979,018` bytes). Package:
  `/qualification/clamav-current-c9268d0b-20261006/hashguard-source-20261007-r3.tar.gz`.
  This derivative contains a C hash-API success-return correction and is not
  frozen-candidate qualification.
- Latest isolated PCRE/build source snapshot: manifest
  `ee26b49051d9b52add5ec00019516c2d1147e724c2c3abeed419bcbee1062007`,
  package SHA-256
  `094b4206c3c178cb0612493513df4ed2367cec374112cdfc0cae1dfad3efaf58`.
  This Git-less package was built and used for the 2026-10-08 exact-size
  diagnostic; it is not the frozen `c9268d0b…` source or the `301cc97…`
  checkout identity.
- Detailed rerun receipt: [2026-10-07 current-source PCRE receipt](qualification-handoff-2026-10-07-317db593-pcre-rerun-receipt.md).
- Latest incomplete run and unvalidated offline hashguard experiment:
  [2026-10-08 pager integrity follow-up](qualification-handoff-2026-10-08-pager-integrity-followup.md).
- Frozen-source scoped-profile receipt: [Sonic1 r2 PCRE proof v5.4](qualification-handoff-2026-10-07-seccomp-userfaultfd-r2-receipt.md).
- Prior offline diagnosis: [R13 whole-workload memory follow-up](qualification-handoff-2026-10-03/R13-whole-workload-memory-diagnosis-followup.md).
- Prior broader status: [2026-10-07 current-tracks receipt](qualification-handoff-2026-10-07-current-tracks-receipt.md).

## Remaining blockers

| # | Requirement | Status | Evidence / next gate |
|---|---|---|---|
| 1 | Resolve strict 32-GiB whole-workload memory overage without changing the roadmap's 32-GiB, 40-GiB PCRE, or <12-GiB post-PCRE limits | **Partial: the 2026-10-08 exact-size detection and continuation both complete below all three RSS thresholds on manifest ee26b490…; not yet qualified on frozen source, with near-zero temporary headroom and no accepted v5 detection job identity** | Raw root-object peaks were 31,990,656 / 31,830,980 KiB whole-workload and PCRE; exact-root post-PCRE 54,436 / 54,548 KiB; continuation all-object post-PCRE 132,292 KiB on nested object 2. Continuation temporary use was 68,719,410,414 bytes, only 66,322 bytes under the separate 64-GiB limit. Historical 33,779,368-KiB trace remains unattributed. The source-integrity mutation failures recorded against other manifests remain unresolved; see [the new r1 receipt](qualification-handoff-2026-10-08-pcre-memory-r1-receipt.md), [the incomplete e1513158 receipt](qualification-handoff-2026-10-08-e1513158-pcre-incomplete-receipt.md), and the r2/mutation-guard receipts. |
| 2 | Current-source guard/readiness plus required C/Rust build and sanitizer evidence | **Mixed / failed: the exact-package source guard passes when run from its root; readiness is blocked (0/604 qualified); Release and C ASan/UBSan builds succeeded, but the scan-API tests reproducibly segfault in both builds. Rust sanitizer runtime remains untested.** | See the [EE26 C API crash receipt](qualification-handoff-2026-10-08-ee26-c-api-crash-receipt.md) for the exact-source guard/readiness outputs, CTest and ASan evidence, false-green zero-check attempt, and debugger caveat. Do not treat the earlier 301cc97 readiness or other-manifest guard records as EE26 evidence. |
| 3 | Capability-specific cases and full parser/matcher/ingress matrix on the frozen source | **Mapped; execution evidence absent** | The exact frozen-source map validates all 604 capabilities and 1,814 required case IDs. The separate acceptance-results ledger is header-only (0 records); the 30/30 CTest pass validates tooling and controls, not the full matrix. No complete matrix was run on `c9268d0b…`. |
| 4 | Authorized production CVD and private canary | **Blocked / not run** | Official FreshClam returned HTTP 403 and recorded a cooldown through `2026-10-07 20:09:02 UTC`; no retry was made during cooldown. No production CVD or private-canary evidence is available. After cooldown, obtain the approved production definitions and run the private canary with provenance and scan evidence. |
| 5 | Real fanotify permission/denial/cleanup and resource/concurrency evidence; actual-release defaults review and release gate | **Partial / incomplete** | Existing frozen-source artifacts (manifest `c9268d0b…`) record basic allow, detection-deny, resource-failure-deny, health checks, and cleanup; 182 regular files are inventoried. Still missing process/tree RSS peaks, concurrency/queueing, complete permission-failure matrix, actual-release defaults review, and final release gate. |

This index contains successive source-bound updates. Historical 301cc97
readiness figures remain stale for ee26b490; the exact-package status and the
later C sanitizer runtime failure are recorded in the 2026-10-08 follow-up
near the end of this index.

## Evidence classification

### Passed, narrowly scoped

- Isolated Release C and Rust component builds for derivative manifest
  `317db593…` completed. This proves those build steps only.
- Thirteen synthetic/control tests passed; their names and the single failure
  are in the detailed receipt. The current CTest `LastTest.log` and failed-test
  list are in the durable Sonic1 evidence archive.
- Sonic1 reported no cgroup OOM/OOM-kill events and substantial available
  host RAM around the completed pair. These are environment observations, not
  qualification-limit evidence.
- The earlier unconfined PCRE run is historical. The 2026-10-07 r2 pair now
  passes the unchanged whole-workload, PCRE, and post-PCRE limits under the
  custom Moby-default profile plus only the constrained userfaultfd rule. Its
  v5.4 proof passed; this remains narrow evidence, not overall qualification.
- Rust-ASan library compile for frozen manifest `c9268d0b…` completed; see the
  later follow-up below for runtime test evidence and its launcher caveat.
- Frozen-source fanotify basic allow/deny/resource-denial and cleanup cases
  completed; the missing resource/concurrency and release-gate evidence is
  listed under blocker 5.

### Failed or incomplete

- Focused pager unit: four of five checks failed because pager initialization
  returned 12 (`Operation not permitted`) under default Docker seccomp.
- The earlier exact-size detection (`RESOURCE_FAILURE`) and continuation
  (`UNSUPPORTED`) belong to derivative manifest 317db593…; they are not the
  frozen-source r2 result. The r2 pair has raw resource/RSS/phase evidence
  and passes the v5.4 proof.
- `largefile_source_guards`: failed with `committed inventory is stale`.
- The raw focused-pager CTest transcript was overwritten from CTest's
  `LastTest.log` by the subsequent synthetic run; the summary is recorded but
  the raw pager transcript is missing from the archived bundle.

### Untested

- Full readiness and execution evidence for all 1,814 mapped
  capability-specific parser/matcher/ingress cases on the frozen candidate.
- Canonical generated Rust CTest sanitizer launcher/rerun and current
  readiness.
- Authorized production-CVD private canary.
- Fanotify resource/concurrency and complete permission-failure matrix;
  actual-release defaults review; final release gate.

### Stale-source evidence

- Historical R13/R14 and prior exact-size PCRE receipts are useful context but
  are not evidence for the current-source derivative unless their manifest
  matches `317db593…`; they do not. Results from derivative `317db593…` also
  do not qualify frozen candidate `c9268d0b…`.
- The pre-existing diagnosis that full-subject residency can exceed the
  strict whole-workload cap remains a valid source/trace diagnosis, but the
  current rerun was blocked before the PCRE measurement needed to validate a
  remedy.
- The derivative `317db593…` default-seccomp PCRE failure and stale-inventory
  guard failure do not override the frozen-candidate PCRE/fanotify evidence;
  conversely, the frozen candidate's unconfined PCRE run cannot qualify the
  later derivative or satisfy the current security-policy gate.

## Durable evidence location

The current-source pair, configs, reports, raw samples, phase events, scanner,
manifest, CMake cache, and synthetic CTest logs are archived on Sonic1 at:

`/qualification/clamav-current-317db593-pcre-exact-20261007-r1/pcre-exact-317db593-scan-evidence-20261007-r1.tar.gz`

Archive SHA-256:
`65a24ca9000c9c9c10cc74bedc2c4cc9c7630d334ccb053b0177f62ef2f39b62`.
The MCP-SSH durable download completed as
`transfer_370d2d3c97db40c4bc4451c728b6a64f` into
`/var/log/mcp-ssh/transfers/`, but that transfer root is not mounted into the
local workspace. The local documentation therefore records the exact remote
and MCP paths and hashes; it does not claim the archive itself is locally
present.

No push, deletion, source modification, candidate change, or goal restart was
performed. The qualification goal remains open.

## 2026-10-07 follow-up — frozen-source gates

- Frozen candidate `c9268d0b…`: `largefile_source_guards` passed 1/1. A
  frozen-source C/C++ ASan/UBSan build plus `check_clamav` target succeeded;
  the narrow `libclamav` CTest passed 1/1. That test did not enable UFFD
  pager-specific cases and did not scan the exact-size fixture.
- Frozen-source readiness remains blocked: 604 capabilities total, 147
  bounded, 443 pending, 14 unsupported, 590 blocked, 80 parser entries
  blocked, and zero qualified.
- The Rust-ASan `libclamav_rust` CTest was retried with network disabled and
  failed before test execution because locked Git dependency `clam-sigutil`
  (`7cfeb7f6`, tag `1.2.4`) is absent from the offline cache. No install or
  network fetch occurred. Existing Rust-ASan compile evidence remains
  compile-only.
- Blocker 1 remains open despite the numerical exact-size peaks being below
  their limits: the successful proof used `seccomp=unconfined`, while the
  stock profile denies `userfaultfd`. No security-profile change was
  authorized. The source fails closed when the UFFD pager cannot start; a
  compliant bounded alternative or explicit narrow-profile approval is
  needed before a policy-compliant rerun.
- The approved FreshClam track remains unrun because the recorded cooldown
  lasts through `2026-10-07 20:09:02 UTC`. No new scanner, PCRE, fanotify, or
  CVD workload was started in this follow-up.

Detailed command outcomes and the distinction between numerical and
policy-compliant evidence are in the additive section of
[the current-tracks receipt](qualification-handoff-2026-10-07-current-tracks-receipt.md).

## 2026-10-07 follow-up — Rust sanitizer runtime

- The generated `libclamav_rust` CTest wrapper compiled the test binary but
  failed on startup with `Your application is linked against incompatible
  ASan runtimes.` Its environment preloads GCC `libasan`/`libubsan` while Rust
  nightly's `-Zsanitizer=address` runtime is also linked.
- The full frozen-source Rust test suite then passed (exit 0, 29.0 seconds)
  with nightly ASan, the preserved offline Cargo cache, the CTest C-library
  paths, and the GCC `LD_PRELOAD` removed; GCC UBSan remained linked for the
  instrumented C archives. This controlled Cargo invocation is sanitizer
  runtime evidence, but does not make the generated CTest wrapper pass.
- The generated wrapper still needs a compatible runtime configuration and a
  canonical rerun. Current readiness remains blocked with zero qualified
  capabilities. Other blockers and source/security caveats are unchanged.

## 2026-10-07 follow-up — full build and case inventory

- The configured frozen-source CMake build completed successfully with all
  targets at 100%. Thirty CTest entries excluding the separate C and Rust
  unit-test entries passed 30/30 in 184.91 seconds; `libclamav` separately
  passed 1/1 under C ASan/UBSan, and the Rust suite passed under the isolated
  nightly-ASan invocation above. The generated Rust CTest launcher remains
  incompatible with both runtimes in one process.
- The capability-to-case map validates all 604 capabilities and 1,814
  required case IDs. The results ledger contains 0 records, so this verifies
  coverage definition only, not capability execution.
- Refreshed readiness remains blocked: 604 total, 0 qualified, 590 blocked,
  and 80 parser entries blocked. The remaining blockers are unchanged.

## 2026-10-07 follow-up — object attribution and pager fix status

- The retained frozen-source object-bound PCRE run ties its highest observed
  RSS to exact-size root `object_id=0`: 31,980,800 KiB during PCRE, below the
  33,554,432-KiB cap. Root post-PCRE RSS was 54,320 KiB; all-object
  post-PCRE RSS peaked at 132,124 KiB. The run used
  `seccomp=unconfined`, so it is numerical evidence only.
- The historical 33,779,368-KiB continuation overage remains unbound between
  the `prefix.bin` scan contexts (object 1 and its `cli_scanscript()` rescan
  context object 2) and root object 0. The frozen pager's two
  same-tick-mutation tests still fail; expected `CL_EREAD` became
  `CL_SUCCESS`.
- A separate source-hash derivative passes its focused pager suite 6/6 and
  has a below-cap exact-size PCRE run, but it is not the frozen source, its
  source package contains backup files, and its stock PCRE verifier rejects
  unbound startup RSS rows. The compatibility verifier's pass is not
  qualification. Reapply the fix to a clean candidate and rerun under a
  narrowly approved profile or a semantics-preserving fallback.
- Under the current filtered container, two derivative tests passed,
  including source-changed-before-begin; four pager-start cases returned
  `CL_EREAD` because `userfaultfd` is denied. This verifies only the
  pre-start mismatch guard, not active-pager integrity under the current
  policy.

## 2026-10-07 follow-up — hashguard derivative C API fix

- Isolated derivative manifest `55b2269e…`, package
  `58c844fb846e0e043d472f0776d724a858f32e29507612434c9e65bd30911d9c`, fixes
  `cl_update_hash_ex` returning `CL_ERROR` after a successful digest update.
  The regression was discovered by the C sanitizer suite; post-fix Release and
  C ASan/UBSan `libclamav` suites both passed 1/1.
- The derivative's Rust CTest passed 1/1 offline with its existing cached
  Cargo home; source guards passed. Readiness remains 0/604 qualified, 590
  blocked, and 80 parser-blocked. These are derivative-only checks.
- Frozen candidate `c9268d0b…` still has the bug: its `libclamav/crypto.c`
  SHA-256 is `d59e4c2365eecd2f8766bd5c61e800088bf7213853fc2fd6b8a185531aa3a8ee`,
  matching the derivative's pre-fix baseline. The frozen candidate was not
  edited; the `r3` test pass does not validate it. Promotion requires a new
  reviewed candidate identity and candidate-bound reruns.
- The exact 32-GiB workload, 40-GiB PCRE-phase, and `<12-GiB` post-PCRE limits
  were not retested. Default seccomp still denies the pager's `userfaultfd`;
  the narrow-profile approval is still pending. FreshClam remains within its
  recorded cooldown at the time of this receipt.
- Durable test receipt:
  `/qualification/clamav-current-c9268d0b-20261006/clamav32gb-v4-hashguard-20261007-r1/provenance/hashguard-fixed-build-tests-20261007.txt`
  (SHA-256 `f3aa859576ea2d5d316839e4ab87e75d5f2d492406636fe8a7a32082ffc5610e`).

### Rust ASan follow-up — derivative runtime mismatch and corrected run

- A direct execution of the Rust nightly-ASan harness on derivative `r3`
  reported `Your application is linked against incompatible ASan runtimes.`
  The harness combined Rust ASan with C archives from the separate C
  ASan/UBSan build. This is a test-environment mismatch, not a scanner
  regression; the C sanitizer suite remains independently passed.
- The prior async attempts exited 1 (one exactly at the 120-second default
  limit); their job logs were empty. Read-only checks found no container OOM,
  no orphan Rust compiler, and 285 GiB free on `/qualification`.
- The corrected offline attempt `job_248f933d068d4309ad9f1d0ef1a21d61` also
  failed with the same incompatible-runtime diagnostic, even using a fresh
  target and Release C archives. `readelf -d` shows the test executable
  directly needs `libasan.so.8`, while the Release CMake cache has no global
  ASan flags; the remaining issue is Rust/linker runtime selection. No OOM,
  orphan compiler, or disk exhaustion was observed. Rust ASan remains
  unresolved; all attempts here are derivative-only and do not qualify frozen
  candidate `c9268d0b…`.

### On-access defaults review — source/sample only

- Frozen candidate `etc/clamd.conf.sample` documents safe-off defaults:
  no paths or mounts are watched; prevention, deny-on-error, and extra
  scanning are off; `OnAccessMaxFileSize=5M`, `OnAccessMaxThreads=5`,
  `OnAccessCurlTimeout=5000`, and retry count 0. UID/name/root exclusions are
  also disabled. The corresponding source reads include
  `clamonacc/fanotif/fanotif.c` and
  `clamd/largefile_admission.c:1011`.
- This source review does not verify a packaged binary's effective
  configuration and does not close blocker 5. Real fanotify permissions,
  denial, cleanup, resource/concurrency tests, and the release gate remain
  incomplete.

### Frozen-source Rust nightly-ASan rerun — 2026-10-07 17:28 UTC

- The frozen candidate's Rust suite passed **161/161** (0 failed; 0.24 s) with
  the preinstalled nightly compiler, exact locked Git dependency revision
  `7cfeb7f`, preserved offline Cargo cache, and CMake's native ClamAV library
  paths. The isolated invocation used Rust `-Zsanitizer=address` plus explicit
  `-lubsan`, left `CARGO_CMD` unset, and omitted the GCC ASan preload/runtime.
  No install or network access occurred.
- Test executable SHA-256:
  `cb46d0b4991306ca75fec9b6191f224c86588338ce1c70c609e40009290ac34f`.
  `readelf -d` confirms `libubsan.so.1` and no dynamic `libasan.so.8`.
- This qualifies Rust-ASan unit-suite execution under the isolated invocation,
  but the canonical generated CTest wrapper still fails due the GCC ASan/Rust
  nightly-ASan runtime mix. It remains an integration blocker, not evidence of
  a scanner assertion failure. Current-source readiness remains 0/604
  qualified; this does not close blockers 1, 3, 4, or 5.

### Frozen-source C sanitizer and guard/readiness refresh — 2026-10-07 17:39 UTC

- Existing frozen-source C ASan/UBSan `libclamav` CTest passed **1/1** in
  160.35 s.
- The frozen-source `largefile_source_guards.sh` passed when run from the
  candidate root; its capability manifest, readiness validator tests,
  acceptance-record schema, case map, and empty-record schema checks passed.
  The first invocation used the container's default cwd and produced a
  misleading relative-path error; the correct root-cwd rerun passed.
- The authoritative readiness status remains blocked: 604 capabilities,
  0 qualified, 147 bounded, 443 pending, 14 unsupported, 590 blocked, and
  80 parser-blocked. The case map is structurally complete, but the execution
  ledger remains empty; blocker 3's runtime matrix is still untested.

## 2026-10-07 follow-up — policy-compliant exact-size PCRE r2

- The user-approved frozen-candidate pair ran in separate containers with a
  custom seccomp profile derived from Moby v0.1.0. Its only delta was an
  allow for userfaultfd when argument 0 equals 526337; it was not
  seccomp=unconfined. Host sysctls, Docker daemon policy, source, and the
  original build container were left unchanged.
- Both exact-size runs stayed under the unchanged whole-workload 32-GiB,
  PCRE 40-GiB, and strict post-PCRE <12-GiB RSS limits. Continuation
  temporary use was 68,719,410,414 bytes, only 66,322 bytes under its cap.
- Raw samples, phase events, reports, configs, source/build identities, and
  both seccomp JSON files are preserved locally in
  qualification-evidence/2026-10-07-seccomp-userfaultfd-r2/ and on Sonic1 at
  /qualification/clamav-current-c9268d0b-20261006/seccomp-userfaultfd-v010-20261007-r2/.
  The fixture is not copied, but the v5.4 verifier rehashed all 34,359,738,368
  bytes and confirmed the expected SHA-256.
- The original v4 proof CLI was not run because its cross-run check compares
  numeric root_pid values without PID-namespace identity; both isolated
  containers use root PID 7. A namespace-aware v5.4 verifier passed the full
  proof, including the fixture hash, source/build binding, all RSS limits,
  resource rows, phase events, report semantics, and execution context. Its
  source hash is `1bf187143f8403f289c9dc25d0b26076b3a68b14e7aba58c84ef72f773513601`,
  and its focused suite passed 49/49. The original execution context was
  preserved unchanged; a separate record binds the corrected continuation
  container ID to the original context hash, SFTP sidecar, and read-only
  Docker inspection.
- The historical 33,779,368-KiB peak remains unattributed; the frozen pager
  mutation group remains 3/5. Thus this exact-size PCRE evidence passes, but
  blocker 1 remains open for historical attribution and broader pager-memory
  behavior.
- The r1 harness argument failure (exit 2, scanner never launched) is recorded
  in the additive receipt. No additional scanner workload was started after
  the r2 pair. Blockers 2–5 remain unchanged.

See [the r2 receipt](qualification-handoff-2026-10-07-seccomp-userfaultfd-r2-receipt.md)
for container IDs, phase measurements, profile hashes, report caveats, and
per-file checksums.

The verified 1.2-MiB evidence bundle, excluding the fixture and scanner
binary, is also copied into the canonical Git working tree at
`ClamAV-32gb/qualification-evidence/`; its `SHA256SUMS.txt` checks successfully.
This copy and the verifier/documentation updates remain uncommitted and
unpushed. The qualification goal remains active; blockers 2–5 are unchanged.

## 2026-10-07 local / 2026-10-08 UTC follow-up — current-source pager integrity

- A focused unit run on current-source manifest
  `336706b3771a60ee448fdb373fa8efefaa2c69ba2786163f8f0d92d334e560b6`
  completed under a narrow seccomp profile that permits the pager's
  `userfaultfd` call. Three cases passed and two same-size mutation cases
  failed; the raw 1,105-byte test log is now preserved locally alongside the
  [receipt](qualification-handoff-2026-10-07-pager-integrity-receipt.md).
- The run confirms the existing `fstat`-metadata guard can miss a same-size
  write when the filesystem leaves `mtime`/`ctime` unchanged within the
  observed timestamp tick. The failure was reproduced both before pager
  begin and during an active pager. No sleeps or relaxed assertions were
  added; no source code was changed.
- This does not change the PCRE RSS numbers or prove that the large scanner
  workload mutated its input. It does prevent treating the current pager as
  integrity-qualified until a stable-source mechanism is reviewed and tested.
  The 32-GiB whole-workload, 40-GiB PCRE-phase, `<12-GiB` post-PCRE, and
  64-GiB temporary limits remain unchanged.
- The earlier a1 harness setup exited before reliable log capture; a2 never
  started. Only a3 produced the 3/5 result. Its container is stopped and
  retained on Sonic1; no host configuration, existing container, or source
  checkout was changed. No further scanner workload, cleanup, commit, push,
  or goal-state change occurred.

## 2026-10-08 e1513158 exact-size PCRE diagnostic — incomplete

- A fresh derivative package with source manifest `e1513158…` passed the
  current-source guards and a full Release build. Readiness remains blocked
  (604 total capabilities; 0 qualified; 590 blocked). The focused pager suite
  again failed the two same-size source-mutation assertions (3/5 passed), so
  the candidate is not integrity-qualified.
- The exact-size detection leg completed on the 34,359,738,368-byte fixture
  (`450fa681…d85a`): root-object PCRE/process-tree RSS was 32,013,972 KiB,
  post-PCRE RSS 53,936 KiB, expected detection exit 1. These are below the
  unchanged 32-GiB whole-workload, 40-GiB PCRE-phase, and `<12-GiB` post-PCRE
  RSS limits.
- Continuation reached PCRE for nested `prefix.bin`, object 1, recursion 1,
  size 34,359,705,207 bytes. Partial samples recorded whole RSS 113,352 KiB,
  PCRE 94,728 KiB, post-PCRE 94,844 KiB, and 68,719,410,414 temporary bytes
  (66,322 bytes below the 64-GiB limit). It is **not a pass**: cgroup usage
  reached its configured 48-GiB `memory.max`, and the run was stopped for
  hardware safety. `run-results.json` is `incomplete`; continuation scanner
  exit was `-15`, capture helper exit `143`, and no normal scan report exists.
  Cgroup `max` events were 33,243; OOM/OOM-kill events remained zero. Host RAM
  stayed available, and only the new isolated container was stopped (not
  removed).
- Keep the strict roadmap RSS thresholds unchanged. The partial metrics are
  encouraging for the measured nested object but do not resolve blocker 1:
  the continuation did not finish, the pager integrity tests fail, and temp
  use was within 66,322 bytes of its ceiling. Cgroup file-cache pressure is a
  separate safety/resource observation, not a reinterpretation of the RSS
  contract.
- An offline source trace accounts for one full-size temp as the extracted ZIP
  member. The ZIP output path hands an open descriptor to the scanner, whose
  nested-fmap logic avoids a redundant temp copy for descriptor-backed maps;
  the PCRE pager uses an anonymous VMA and bounded memory scratch. The second
  equal-size temp remains unattributed. No duplicate-copy cause is established.
- Durable partial evidence archive (logs, samples, manifests, config, runner;
  excludes the two 34-GB scratch files): MCP-SSH transfer
  `transfer_0f3baa216c0c4c4aa66a6eaa5165130c`, destination
  `/var/log/mcp-ssh/transfers/clamav-r13-e1513158-partial-evidence-20261008.tar.gz`,
  222,696 bytes, SHA-256
  `7b4fb1d3b4c41ec00d456cbcef41c46f24250f919cd79fc0ea9505102f058542`.
  Both scratch files remain preserved on Sonic1. See the [additive diagnostic
  receipt](qualification-handoff-2026-10-08-e1513158-pcre-incomplete-receipt.md)
  for exact package/build hashes and resource details.
- Blocker 2 is only partly advanced: guards and Release build passed, but
  sanitizer evidence remains unrun. Blockers 3–5 (full coverage matrix,
  authorized production CVD/private canary, real fanotify/resource/concurrency
  evidence and final release gate) remain open. No new scanner workload,
  source edit, deletion, commit, push, or goal-state change was made.

## 2026-10-07 local / 2026-10-08 UTC follow-up — frozen-source gates and safety reconciliation

- Read-only checks on the canonical dirty checkout
  `/Volumes/512gbNVME/github-external/ClamAV-32gb` found HEAD
  `641ad1744fe02b4e79dcdaf501a4f1717f57bcb3`, 48 status entries, and current
  source-manifest SHA-256
  `301cc97c867f31fdc59138af37e3c88c4023dffd0265e9d35b619048bef2be2c`.
  The dirty checkout was not edited.
- `sh tools/largefile_source_guards.sh` passed on that source tree, including
  the capability manifest and 604-entry case-map checks. This is source/tool
  validation, not capability qualification or scanner test evidence.
- `sh tools/largefile_release_readiness.sh --status` remains blocked:
  604 total, 0 qualified, 147 bounded, 443 pending, 14 unsupported, 590
  blocked, and 80 parser-blocked.
- The existing Sonic1 container named
  `clamav-r13-current-301cc97-build-20261008` is not bound to that current
  manifest: its mounted source manifest hashes to `c9268d0b…` (the frozen
  candidate). I did not build in that container or treat its prior build as
  evidence for `301cc97…`.
- Raw `run-results.json` and Docker inspection were reconciled for the
  e1513158 diagnostic: continuation scanner exit `-15`, helper exit `143`,
  cgroup OOM/OOM-kill counts zero, and later container exit `137`. The
  container exit code is not evidence that cgroup OOM killed the scanner.
  The evidence archive checksum was verified both at the Sonic1 source and
  against the completed MCP-SSH transfer; both report
  `7b4fb1d3b4c41ec00d456cbcef41c46f24250f919cd79fc0ea9505102f058542`.
- A local, Git-less derivative contains an experimental chunk-fingerprint
  source-integrity fix and a feature-disabled stub. Its freshly generated
  source-manifest SHA-256 is `c7c9b4b6b57787efff770e1953e9807664a641ba0021726b5018c0ec1348bb8e`;
 no package hash has been issued. It has not been compiled or tested and is
  not copied into the canonical dirty checkout. It is exploratory
  pager-integrity work, not a validated memory remedy. The e1513158 scan
  results do not apply to this c7c9b4b6… source derivative.
- No additional scan was started, no host/container configuration was
  changed, and no remote file/container was deleted. Blocker 1 remains open;
  blocker 2 now has fresh guards but still lacks required build/sanitizer
 evidence on this exact source manifest. Blockers 3–5 remain open.

## 2026-10-07 local / 2026-10-08 UTC follow-up — sanitizer build diagnostic

- The current dirty checkout's source guards passed and its readiness status
  remains blocked: 604 total, 0 qualified, 147 bounded, 443 pending, 14
  unsupported, 590 blocked, and 80 parser-blocked.
- An isolated C/C++ ASan+UBSan Release configuration was created in the
  existing Sonic1 build volume with `ENABLE_WERROR=ON`; no scanner test ran.
  Although the source mount path is named `source-r13-301cc97`, its
  `CMakeCache.txt` binds to manifest `e15131580aa2e7903e476580730fbbf9142c582df2efef4149769ff66ff48a3f`,
  not the current checkout manifest `301cc97c867f31fdc59138af37e3c88c4023dffd0265e9d35b619048bef2be2c`.
- The build failed with exit 2 at `libclamav/matcher.c:1076`: GCC diagnosed
  `sprintf(hash_string + i * 2, "%02x", hash[i])` as a possible null
  destination (`-Werror=format-overflow`). The error was captured by a direct
  bounded invocation. `-Werror` was not relaxed, and the dirty source was not
  edited. No Rust sanitizer suite was run; the normal Rust build target alone
  is not sanitizer evidence.
- One MCP job wrapper timed out after 60 seconds while its container-side
  CMake/Cargo descendants remained active. They were observed read-only and
  left to finish; no duplicate was started and no process was killed. After
  they exited, incremental attempts confirmed the compile error. The source
  mount remained read-only, the existing container stayed running, and the
  only remote write was under its dedicated build-volume subdirectory.
- A tarball labeled with 301cc metadata but regenerating as e151 is preserved,
  not used for the build, and not deleted: SHA-256
  `9634d916a3fd722c5c4662b90caa0fbff8f4bbe0a47831c09df507006ea1c971`,
  transfer `transfer_34d81aee9acc4c61a70eab632f965a4f`, remote path
  `/tmp/clamav-r13-source-301cc97-9634d916.tar.gz`.
- Blocker 2 remains open: current-source build/sanitizer evidence is incomplete
  and the attempted build is bound to stale source identity. Blocker 1 remains
  open; no PCRE workload was started. Blockers 3–5 remain open. See the
  [detailed ASan/UBSan build-failure receipt](qualification-handoff-2026-10-08-asan-ubsan-build-failure.md).

## 2026-10-08 05:02 UTC follow-up — ee26b490 exact-size PCRE and build reconciliation

This section supersedes the earlier blocker 1–2 snapshot above for the latest
source package only. It does not replace historical receipts or qualify the
frozen c9268d0b candidate.

### Passed, narrowly scoped

- Exact-size detection and continuation both completed against the same
  34,359,738,368-byte ZIP root, whose SHA-256 is
  450fa6814ec1c650461db9ae0fad6288aaa6d220642a00c2421d381eca99d85a.
  Detection found the expected synthetic PCRE signature at offset
  34,359,738,091; continuation completed with three files and no skipped
  operations.
- Raw object-bound samples put whole-workload and PCRE peaks at 31,990,656
  and 31,830,980 KiB, both on exact-size root object 0. Exact-root post-PCRE
  was 54,436 and 54,548 KiB. The continuation all-object post-PCRE maximum
  was 132,292 KiB on object 2 at recursion 2; this is a scan context, not a
  claim of a second distinct full-size archive member. These satisfy the separate
  32-GiB, 40-GiB, and strict <12-GiB RSS gates without changing thresholds.
- Continuation temporary use was 68,719,410,414 bytes, under 68,719,476,736
  by only 66,322 bytes. Record this as a fragile pass, not operational
  headroom.
- Release build job job_359653eca0f54ef4ad72a8e8d83dabd2 and C ASan/UBSan
  build job job_4951e379a576490ebd6a56592a38e9c4 both exited 0 for the
  ee26b490 package. No C sanitizer test suite ran. Rust used stable 1.97.1
  and was not Rust-sanitized.
- Raw evidence is now local in
  [the expanded r1 folder](qualification-evidence/2026-10-08-pcre-memory-r1/)
  and its compressed bundle
  [qualification-handoff-2026-10-08-pcre-memory-evidence-r1.tar.gz](qualification-handoff-2026-10-08-pcre-memory-evidence-r1.tar.gz).
  MCP-SSH transfer transfer_4149aec799914e35bc39377e07ca09ca verified the
  expected 18,586,779 bytes and SHA-256
  cfbf439893240a078c67639a1773a968869a34b80354ff43df5919b05dce9596.
- The 32-GiB fixture itself was not duplicated locally. It remains at its
  source-bound Sonic1 path with exact size/hash recorded in the receipt; the
  local volume had 51 GiB free, so copying it would leave about 19 GiB.

### Failed or incomplete

- Detection used synchronous ssh.docker.exec and returned request ID
  req_e7d45faab9d646cbbebb4623221a51a7, not a tracked MCP-SSH job ID.
  The local v5 PCRE proof validator requires job_<32 hex> for both runs.
  The continuation has job_77ac1081ba7c45b08559e7d2adf729d7, but the
  failed pre-scan setup job_8df02796a0bf4e499b7de37f28248b98 is not a
  valid substitute for detection. No stock v5 qualification proof is claimed.
- The prior same-size pager mutation tests remain failures on the manifests
  recorded in their own receipts. They were not rerun on ee26b490, so the
  integrity behavior of this exact source package is untested.
- The exact-size continuation's temporary margin is only 66,322 bytes. This
  is not an RSS overage, but it is a separate staging-capacity risk.

### Untested or still blocked

- No exact-ee26b490 source-guard/readiness result is bound into this handoff.
  The latest tracked Sonic1 source-guard job
  job_6bf9feac2f0e46af81ae501e80497351 used the c9268d0b source path. The
  documented checkout guard/readiness refresh used manifest 301cc97….
  Neither may be presented as a guard pass for ee26b490. The 604 total, zero
  qualified, 590 blocked, and 80 parser-blocked readiness figures belong to
  the 301cc97 refresh, not an ee26b490 readiness run.
- Rust sanitizer execution, the full capability-specific parser/matcher/
  ingress matrix, authorized production CVD/private canary, full fanotify
  permission/denial/cleanup and resource/concurrency evidence, actual-release
  defaults review, and the final release gate remain open.
- The v5 proof validator's run-ID contract needs a supported capture path for
  synchronous detection or an honest schema adjustment. Do not synthesize a
  job ID from a request ID.

### Stale-source evidence and scope

- The frozen candidate c9268d0b, earlier current checkout 301cc97, and test
  package ee26b490 are distinct source identities. Build/scan results here
  apply only to the package hash 094b4206… and manifest ee26b490….
- Historical R13's 33,779,368-KiB peak still has no object identity in its
  original trace. This run proves which object peaked in the new continuation
  but does not retroactively bind the historical peak.
- The 34,359,738,368-byte root and extracted 34,359,705,207-byte nested
  subjects are distinct. The new root PCRE peak is not evidence that nested
  post-PCRE measurements belonged to the root.

Only the newly created test container was stopped after confirming that its
only process was sleep infinity; it and its bind-mounted evidence remain on
Sonic1. No container or evidence was removed, no ClamAV scanner source or
frozen checkout was edited, and no commit, push, workflow dispatch, or
goal-state change occurred. This local index/receipt and evidence bundle were
added or updated.

## 2026-10-08 follow-up — exact EE26 guard/readiness and C sanitizer runtime

- The EE26 source package remained unchanged: package SHA-256
  `094b4206c3c178cb0612493513df4ed2367cec374112cdfc0cae1dfad3efaf58`,
  regenerated source-manifest SHA-256
  `ee26b49051d9b52add5ec00019516c2d1147e724c2c3abeed419bcbee1062007`.
  Regenerating the manifest from the source tree produced the same hash.
- The exact-package source guard passes when invoked with the package root as
  the working directory. An earlier invocation from a different cwd produced
  a false `on-access fd-passing connect is not nonblocking` report because one
  guard check reads `clamonacc/client/socket.c` relative to the caller cwd.
  This is a guard-script cwd-sensitivity issue; no source or guard script was
  changed, preserving the tested manifest.
- Exact-package readiness is still blocked: 604 capabilities, 0 qualified,
  147 bounded, 443 pending, 14 unsupported (0 required-unsupported), 590
  blocked, and 80 parser-blocked; `release_readiness=blocked`, exit 1.
- Release build job `job_359653eca0f54ef4ad72a8e8d83dabd2` and C ASan/UBSan
  build job `job_4951e379a576490ebd6a56592a38e9c4` exited 0. A full
  `libclamav` CTest (`job_3a15a000b87141d1ad7d56e7703518ee`) then failed
  after 55.35 seconds. Its Check stderr log shows an ASan read-SEGV at
  `0x00006ac71405` while scanning
  `clam.exe.2010.one` (SHA-256
  `1139a72ab95778e4dcc473603bdcb126cf1d7d796eb9d6fc59d64a3d5468a2c4`),
  after OneNote recognition and a negative clean-cache lookup. Four earlier
  `test_cl_scandesc` iterations passed. The preceding `traverse_to: Failed
  open payload` line is expected negative-path logging and is not the crash.
- A correctly selected `cl_scan_api` group reproduced the ASan fault
  (`req_4744986f2b7043cc8e69d53512e6e935`, exit 8). The matching EE26
  Release build also failed the same group (`req_1e9683c2f93247ec94f401e66e24f6eb`,
  exit 139 / segmentation fault). Thus the crash is not limited to sanitizer
  instrumentation. No core file was found in the three expected unit-test
  directories; the qualification filesystem reported 203 GiB available.
- One earlier narrowed invocation returned green CTest but its Check log said
  `Checks: 0`; it is explicitly a false green and is not counted. A later GDB
  attempt did not yield a stack: the first detached from Check's forked
  children, and the non-forking direct attempt lacked CTest's injected test
  environment and failed all 837 setup checks while loading `clamav.hdb`.
  Neither GDB attempt is test evidence. GDB was preinstalled; no software was
  installed and no host settings were changed.
- The source guard/readiness results and the repeatable C crash are preserved
  in the [EE26 C API crash receipt](qualification-handoff-2026-10-08-ee26-c-api-crash-receipt.md).
  Rust was built with stable 1.97.1 in this source track, but Rust sanitizer
  execution remains untested. No source file was edited, no container was
  removed, and no remote cleanup, push, workflow dispatch, or goal-state
  change occurred.

## 2026-10-08 follow-up — exact-size PCRE result on source manifest 62f4dd75

This follow-up records a separate, user-authorized isolated run; it must not be
conflated with the complete R2 pair on manifest `d67cc5a…` or with the frozen
candidate `c9268d0b…`. The tested package is 18,502,394 bytes with SHA-256
`93b54eda2d1ac74f1324eb11d9c7e0678bfd5017d7662c320c4d19cb798876bd`; its
exact source manifest identity is
`62f4dd75c1fbe535b4da5d6769d2f27b156462e4fe62348bee3d515d972e52d9`.

- **Blocker 1 — partial/open.** The detection leg completed on the exact
  34,359,738,368-byte fixture. Raw RSS sequence 1531 binds the maximum
  31,970,388-KiB process-tree RSS to PCRE on root object 0, recursion 0, with
  the exact root subject length. Root post-PCRE RSS was 54,768 KiB. This leg
  passes the strict 32-GiB whole-workload, separate 40-GiB PCRE, and `<12-GiB`
  post-PCRE limits. The continuation was stopped on physical Sonic1 after its
  cgroup neared the 48-GiB container ceiling, primarily from file-cache
  charges. Its process-tree peak was 125,472 KiB, but the scan was terminated,
  has no final report, and its phase sidecar's `complete` marker is
  inconsistent with the raw process record. It therefore does not pass.
  Temporary staging peaked only 66,322 bytes below its separate 64-GiB cap.
  The historical R13 33,779,368-KiB peak remains object-unbound.
- **Blocker 2 — mixed/untested for this identity.** A Release build completed
  (job `job_9cfe116a0b61406ea1d83156de61dcfc`); current-source guard/readiness,
  sanitizer, and other required test results were not run in this follow-up.
- **Blockers 3–5 — open.** Capability-specific parser/matcher/ingress cases,
  an authorized production CVD/private canary, real fanotify
  permission/denial/cleanup and resource/concurrency evidence, actual-release
  defaults, and the final release gate remain outstanding.

Detailed source/build identity, exact-root attribution, stop rationale,
cgroup-vs-RSS distinction, report caveat, and per-file hashes are in the
[current-source receipt](qualification-evidence/2026-10-08-fmap-abi-fix-r2/current-source-62f4dd75/pcre-exact-root-20261008/receipt.md).
The continuation's temporary extracted file and existing idle container were
left on Sonic1; nothing was deleted, no further workload was started, and no
commit, push, or goal-state change occurred. This receipt and evidence copy
are preserved in the local ClamAV workspace; the `ClamAV-32gb` Git worktree is
separately dirty and outside this workspace's writable boundary, so no files
there were overwritten or staged.

## 2026-10-08 follow-up — e320 current-package R3 continuation

This later, user-authorized isolated run is bound to a separate current-source
package; it does not replace frozen candidate `c9268d0b…`, nor can it be paired
with detection evidence from another manifest.

- **Blocker 1 — partial/open.** One continuation-style exact-size root scan
  completed under the unchanged 32-GiB whole-workload, separate 40-GiB PCRE,
  and strict `<12-GiB` post-PCRE limits. The object-bound peak was
  `31,751,428 KiB` on exact-size root object 0. The post-PCRE maximum was
  `132,628 KiB` on object 2, the `cli_scanscript()` PCRE rescan context for
  the same extracted `prefix.bin` bytes as object 1; the root's own post-PCRE
  peak was `54,764 KiB`. The historical `33,779,368-KiB` overage remains
  unattributed.
  Temporary-data headroom was only 66,322 bytes, and the run has no matching
  detection leg on this exact package. See the [R3 receipt](../../docs/largefile-task-receipts/R13-current-package-pcre-memory-receipt-2026-10-08-r3.md).
- **Blocker 2 — partial.** Release C/Rust targets and `clamscan` built;
  five focused pager cases and current-package source guards passed. The
  separate C/C++ ASan/UBSan build passed, but no sanitizer runtime or Rust
  sanitizer instrumentation was run. Readiness remains blocked at 590 of
  604 capabilities.
- **Blocker 3 — open.** The 604-capability map and schema checks pass, but the
  acceptance ledger has 0 records; full capability/parser/matcher/ingress
  execution remains absent.
- **Blocker 4 — open.** No authorized production CVD or private-canary result
  is included in this run.
- **Blocker 5 — open.** No new fanotify permission/denial/cleanup or
  resource/concurrency workload was started. Actual-release defaults and the
  final release gate remain unreviewed.

Package SHA-256 is `e320529b4575545a77744c7eb3f097f83a8ae49654a8c8ee4b617644b9c169cd`;
package-content manifest is `30e5bcd11585438b1138daabb2b994b7ea65d4892a37399ea0d26e89b94ac4b1`;
CMake source manifest is `426577752f3b08c06fd4000caf210d442c7f6049cad07b4928acc73e24983e97`.
The package is preserved in the sibling ClamAV handoff folder, outside this
Git checkout. Raw proof files are durable in the MCP-SSH host bind mount at
`/Volumes/512gbNVME/github-external/MCP-SSH/audit/transfers/`; all 13
receipt-listed hashes were reverified locally. Sonic1 originals were retained.

No additional workload, cleanup, source mutation, commit, push, or goal-state
change was made after the single continuation run.
