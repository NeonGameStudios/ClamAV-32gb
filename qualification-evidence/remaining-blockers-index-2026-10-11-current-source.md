# ClamAV-32gb current-source blocker and evidence index

**As of:** 2026-10-11 UTC  
**Disposition:** active work; not release-qualified. The corrected R5
exact-manifest, exact-size PCRE continuation completed with exit 0 and zero
skipped operations, and its object-bound memory samples pass all three
specified limits. An approved R6 continuation reached PCRE only for nested
object 1, then the safety watcher stopped it at the 40-GiB disk floor before
exact-size root object 0 entered PCRE; R6 is incomplete and is not a pass. A
separate exact-manifest development service capture passed 36 synthetic
records across 12 capability pairs; the full capability matrix remains open.
These are bounded reproducer/development results, not full release
qualification. After an unapproved agent deletion of the two terminal R6
scratch files (the user's prior cleanup approval covered the distinct R5
files), the latest observed root `/` free space is 93,345,968,128 bytes
(86.93 GiB), above the roadmap's 68-GiB disk admission minimum. However,
preserving the 40-GiB safety floor leaves 50,396,295,168 bytes for run growth;
the two R6 scratch files had reached 50,829,950,583 bytes combined, exceeding
that headroom by 433,655,415 bytes. So the same continuation still needs a
larger scratch filesystem or additional root capacity before rerun. The
separate qualification volume has 24,523,890,688 bytes free. Source, build,
fixture, database, and unrelated user work remain unchanged. The two R6
scratch files were deleted in error without authorization; no filesystem
recovery has been attempted and their contents were not backed up locally.
The local R6 logs/traces and checksums are preserved, but do not contain the
scratch-file contents. See the R6 incident record before any further action.

## Candidate identity

- Checkout: `largefile-roadmap-qualification`, HEAD
  `e9bc433d76f5f78ac4fa4c1925a98b2abd1773b2`, with user-owned dirty and
  untracked work preserved.
- Source-content manifest:
  `706cee31cedbb130da45b8571880e5bdab7b9057049c818f15c148023a839914`
  (1,898 entries; 207,179 bytes). The Sonic1 build mount was copied from this
  candidate and mounted read-only.
- **Source-guard/provenance mismatch:** the frozen tree also carries the
  manifest-listed file `qualification-evidence/provenance/source-manifest.txt`
  with SHA-256 `c9268d0b58fbc2c1f073ae7a37862aa3a8e9737813a87ed7497066807e5e03ff`.
  That is the hash of the stale embedded file, not the candidate manifest hash.
  Runs used the separately preserved `source-content.sha256` whose own SHA-256
  is `706cee…`, and exact Release cache/scanner identities. The guard rerun
  exited 0, but this embedded provenance mismatch still needs reconciliation;
  the frozen tree was not edited.
- Older R5/R6 indexes remain historical; their exact-size PCRE results
  are not current-manifest qualification. See
  [the R5/R6 index](remaining-blockers-index-2026-10-08.md).

## Blockers, in required order

**Current candidate update (2026-10-11):** The 2828 package results in this
index are historical for the earlier source identity. A separate R1 candidate
was frozen after adding five missing CUnit registrations:
source-content manifest SHA-256
`05353b9b749b589929cbf69868d1c41be655eb20579bbf4711b0d3465af90ab4`, package
SHA-256 `662846e59e56becb8441133ad3bececa3edddd3ba5f6f5e88b1cc53e8295f891`.
Its map check passed (604 capabilities), and the empty acceptance-record
schema check passed with zero records. The roadmap's snapshot/provenance suite
passed 15/15 and its synthetic service-evidence verifier regression exited 0;
these are local tooling controls only. No source guards, builds, CTest runs,
or scanner workloads have run on R1; prior 2828 build/sanitizer results do not
transfer. The five newly registered tests remain unexecuted. See the
[R1 receipt](2026-10-11-test-registration-fix-r1/receipt.md) and
[R1 case-route hints](2026-10-11-test-registration-fix-r1/case-route-hints.tsv).

| # | State | Evidence and remaining work |
| --- | --- | --- |
| 1. Strict 32-GiB whole-workload memory | **Passed for bounded exact-size current-source detection and continuation reproducers; broader qualification and historical attribution remain open** | Corrected R5 continuation captured 10,271 object-bound samples: whole-workload/PCRE peak 31,791,672 KiB on exact-size root object 0; post-PCRE 131,032 KiB across contexts and 53,012 KiB for root. The new detection counterpart captured 1,547 samples: whole-workload/PCRE peak 31,934,720 KiB on exact-size root object 0; post-PCRE 53,908 KiB. Both pass whole-workload `<=33,554,432 KiB`, PCRE `<=41,943,040 KiB`, and strict post-PCRE `<12,582,912 KiB` on manifest `706cee…`, with zero swap/OOM and zero skipped scan operations. The report's `status_name="No viruses detected"` conflicts with `verdict=2`, `last_alert`, and the process log's infected-file count. A source audit of [v6 `validate_reports`](2026-10-09-r5-exact-root-pair-02/provenance/largefile_pcre_phase_evidence_v6.py#L735) shows the detection predicate requires `status=0`, `verdict=2`, and the exact `last_alert`; it does not use `status_name` as the detection result. This remains a schema caveat, not proof of a clean scan. The separate R5 detection-first and R6 continuation attempts were both incomplete: each stopped before exact-size root object 0 entered PCRE. R5 was conservatively stopped on cgroup file-cache accounting; R6 stopped when root free space fell below the 40-GiB floor while nested object 1 was in deep-parse. R6 raw hashes were reverified; its later scratch-file deletion incident is documented in the [R6 receipt](2026-10-11-current-source-pcre-launch-attempts/r6-approved-continuation-20261011/receipt.md). Neither attempt supersedes or falsifies the bounded exact-size passes, and neither supplies the missing chronological root-PCRE continuation result. Thus the combined v5 proof remains unavailable. The historical R13 continuation overage remains unbound to an object; fresh results do not retroactively attribute it. R4 remains a separate historical failed/incomplete scan and its numeric measurements are not qualification. See the [R5 receipt](2026-10-11-current-source-pcre-launch-attempts/r5-corrected-706cee31/receipt.md), [detection receipt](2026-10-11-current-source-pcre-detection-706cee31-r1/receipt.md), [stopped attempt receipt](2026-10-11-current-source-pcre-launch-attempts/r5-detection-first-stopped-20261011/receipt.md), and [R4 receipt](clamav32gb-r4-pcre-continuation-receipt-2026-10-11.md). |
| 2. Current-source guards, builds, sanitizers | **R4-fixed live-checkout package passed guards, full builds, and sanitizer tests; readiness remains blocked** | On frozen manifest `706cee31cedbb130da45b8571880e5bdab7b9057049c818f15c148023a839914`, prior current-source guards/builds remain recorded, and a fresh guard rerun exited 0. The R4-fixed live-checkout package has source manifest `2828d93fcc8f1b9cc721d9af34759df4aec86e91067ca515d99d0c5a6e5729e5` and generated CMake build-input manifest `3019b342c94e9217e83555b0c01d9385d2554c8c3b1999cb819eb02e21b0e056`. It passed source guards, ordinary Release and C/C++ ASan+UBSan all-target builds, the full registered C/C++ ASan+UBSan suite (32/32), and focused Rust-native ASan CTest (1/1). This resolves build/sanitizer execution for that exact derivative package, but does not promote it into or retroactively qualify the distinct frozen `706cee…` tree, and does not qualify the 32-GiB scan or release. Readiness remains 0/604 qualified, 147 bounded, 443 pending, 14 unsupported (0 required unsupported), 590 blocked, 80 parser-blocked. The derivative's earlier 17/17 acceptance-case unit module and the R4-specific Rust sanitizer receipts remain historical derivative evidence. See the [current live-checkout build/sanitizer receipt](2026-10-11-live-checkout-2828-build-sanitizers/receipt.md), [package receipt](2026-10-11-live-checkout-after-r4-fix/receipt.md), [frozen-source build/sanitizer receipt](2026-10-11-current-source-build-sanitizers/receipt.md), [Release CTest receipt](2026-10-11-current-source-release-ctest-receipt.md), and the historical R2/R3 receipts linked above. |
| 3. Capability-specific cases and parser/matcher/ingress matrix | **Partial: prior focused tests pass; the 1,814-case matrix remains unexecuted and unqualified** | Readiness remains 0/604 qualified; the frozen map requires 1,814 capability-bound cases. The exact-manifest development capture passed the record validator for 36 synthetic cases across 12 service capability pairs (18 clamd and 18 clamdscan cases; clean/detection/size-limit outcomes). Fresh focused R09 required-unsupported tests passed 61 checks in both exact-manifest Release and C/C++ ASan+UBSan builds; current-source `onenote`, `rust_onenote`, and `rust_map` groups passed 10 checks per build mode. A non-qualifying route-hints crosswalk was generated from the separately identified R4-fixed package manifest `2828d93f…`: 1,814 rows, 985 rows with inventory-prose `test_*` hints, 30 service-producer rows, and 6 runtime-producer rows. Those producer rows cover only 10 distinct capability pairs, with two pairs recognized by both producers; suffix/case execution is not established. The acceptance-record table remains empty, so the crosswalk adds no qualification. See the [route-hints audit](2026-10-11-capability-case-route-hints.md), [crosswalk TSV](2026-10-11-case-route-hints-2828-v3.tsv), [capture reconciliation receipt](2026-10-11-devservice-manifest-reconciliation-r1-r5/receipt.md), and current-source build/sanitizer receipt. |
| 4. Authorized production CVD/private canary | **Blocked: two official FreshClam attempts received HTTP 403; no CVD or private canary** | The 2026-10-11 attempt reported cooldown through `2026-10-12 13:37:24 UTC`. A second R2-candidate-bound attempt at `2026-10-12 02:12:31 UTC` was a premature retry while that cooldown was still active; it also received HTTP 403 (Cloudflare ray `a492948a28bab88d-MIA`, job exit 17) and extended the cooldown to `2026-10-13 02:12:33 UTC`. No CVD was downloaded. Its stopped container and exact stdout/config/state evidence are preserved; no further CDN request, alternate host, downloader, or route change has been attempted. See the [R2 acquisition receipt](2026-10-12-production-cvd-r2/receipt.md). Have authorized network/CDN access reviewed or provide an authorized production CVD through an approved channel, then provide the authorized private-canary input. Do not retry before the new cooldown expires or bypass it. Official ClamAV guidance uses FreshClam (or CVDUpdate for a mirror) and discourages manual direct downloads; see [signature database updating](https://docs.clamav.net/manual/Usage/SignatureManagement.html) and [CVD FAQ](https://docs.clamav.net/faq/faq-cvd.html). |
| 5. Fanotify, resource/concurrency, defaults, release gate | **Open; no current-candidate runtime qualification; partial stale-source evidence exists** | A historical Sonic1 run (`fn20261007T1750Z`, source manifest `e5aed2a179bf651c5b8950d0484abe160fc6fd7ba72cbb33c17e187aef6c5147`) recorded real fanotify `FAN_ALLOW` for a clean-private-labeled case and `FAN_DENY` for detection and limit cases; selected health/cleanup records show processes exited and PID/socket paths absent. Its standard clean case failed before observer readiness, and the retained JSON lacks mount-namespace evidence, so private isolation is unproven. This source is not the current `706cee…` / R4 `3019…` candidate and is not promoted. Current-source fanotify permission/denial/cleanup, resource/concurrency evidence, generated capability-report verification, and a passing release gate remain outstanding. The R4-bound static defaults review confirms `ENABLE_LARGE_FILE_DEFAULTS=OFF`, as required before R11–R14, and resolves the apparent `MaxThreads`/`MaxQueue` string-vs-numeric concern; no defaults or samples were changed. See the [historical fanotify receipt](rust-asan-linkfix-frozen-derived-r4-706cee-20261011/qualification-evidence/2026-10-08-fmap-abi-fix-r2/historical-fanotify-fn20261007T1750Z/receipt.md) and the [current-source release-defaults review](2026-10-11-current-source-release-defaults-review.md). |

### Frozen 706cee current-source guard/readiness rerun — 2026-10-11

On Sonic1, the frozen source mount was read-only in container
`9ebb1f479c9abc2787c8fb6f3ce5601c9e2e276f99cd31d62fd288436923ac3d`.
`tools/largefile_source_guards.sh` exited 0; its output confirms the 604-row
capability manifest, 604-capability case map, embedded guard tests, and final
source guards passed. `tools/largefile_release_readiness.sh --status` exited 1
with `release_readiness=blocked`: 0/604 qualified, 147 bounded, 443 pending,
14 unsupported (0 required unsupported), 590 blocked, and 80 parser-blocked.
This is a fresh source-only check, not a build or scan; the acceptance-record
table remains empty. See the [guard/readiness receipt](2026-10-11-current-source-build-sanitizers/frozen-706cee-guard-readiness-rerun-2026-10-11.md).

### Production CVD updater preflight — read-only (before acquisition attempt)

The existing Sonic1 frozen-source build container is
`9ebb1f479c9abc2787c8fb6f3ce5601c9e2e276f99cd31d62fd288436923ac3d`.
Its `/workspace/source` mount is read-only; `/workspace/build-release`,
`/workspace/build-asan-ubsan`, and `/cargo-home` are writable build/cache
mounts and must not be used as a database destination. The existing
`/workspace/build-release/freshclam/freshclam` reports version
`1.5.3-largefile-devel` when invoked with `--config-file=/dev/null`; its
normal default config `/usr/local/etc/freshclam.conf` is absent. Read-only
`--help` confirms `--datadir` requires an already-existing absolute writable
directory and `--cvdcertsdir` can point to the root-certificate directory;
the frozen source mount has `certs/clamav.crt`. At the time of this
preflight, no database update had been run. The later bounded attempt and its
HTTP 403 result are recorded in the [acquisition receipt](2026-10-11-official-cvd-acquisition/receipt.md).
This narrows the safe implementation to a separate, pre-created writable
staging mount plus the source certificate mount, with explicit CVD signature
verification. Do not place databases in the mutable build/cache mounts.

### Official CVD acquisition attempt — 2026-10-11

FreshClam ran once in isolated container
`2c3b352a6edbca4604400e1b03a3bf30ee0c6316f514c64ca0457ec36e7f9e55`
from image `sha256:c0c10e2d6e6675c201dc657276543462de64896e53ae44cb9ba725a3a12d86df`.
The command used a 1-GiB memory/no-swap limit, one CPU, dropped capabilities,
read-only source/build mounts, and one writable output directory on the
qualification volume. FreshClam exited 17 after the official CDN returned
HTTP 403 for `daily.cvd`; TLS verification had succeeded. The CDN reported
cooldown through `2026-10-12 13:37:24 UTC`, ray
`a48e425ddd807476-MIA`. The output directory contains only the config and
90-byte `freshclam.dat`; no CVD is present. The stopped container was not
restarted or removed, and no alternate endpoint or network route was tried.
See the [full acquisition receipt](2026-10-11-official-cvd-acquisition/receipt.md).

### Read-only capability-matrix inventory audit

The matrix artifacts are byte-identical in the frozen `706cee…` checkout and
the R4 derived package (`3019b342…`): `largefile-capabilities.tsv` SHA-256
`5062a0331793dab328413ef7d3f78c2d55903afa1fbb9dce2bdb54ee5a344571`,
`largefile-capability-case-map.tsv` SHA-256
`ead341ca8edcf14ec217debfba0ac3e1479645cc42befdf3eb095fcf2081d743`, and
`largefile-acceptance-cases.tsv` SHA-256
`25ce9d0ff451fe22fcaea57f84a52004106c31d0f72dd569702d84a6ae306b4c`.
The map has 604 capability rows and 1,814 required case IDs. Status counts
remain 0 qualified, 147 bounded, 443 pending, and 14 explicitly unsupported.
Pending work splits into 318 library, 80 parser, 34 feature, and 11 matcher
capabilities. The acceptance-record table is header-only (zero records).
These counts confirm that the 36 synthetic service-capture records and
focused unit tests are not R04 capability evidence; no case was promoted by
this audit. No source or matrix file was changed.

### Current-source memory-remedy evidence

The frozen `706cee…` source contains the full-subject PCRE `userfaultfd`
pager with a 30-GiB resident-subject budget for eligible maps over 30 GiB;
the matcher fails closed when an oversized subject has no bounded paging
path. The exact-manifest pager unit test passed 5 checks under the narrow
`userfaultfd` seccomp profile, covering bounded refault/eviction, root and
nested map views, mutation detection, and truncation handling. Corrected R5
continuation and the new detection counterpart both completed the exact-size
reproducer under the unchanged 32-GiB whole-workload, 40-GiB PCRE, and
`<12-GiB` post-PCRE limits. Their object-bound peaks are recorded in the
receipts linked above. R5's temporary and logical-byte margins were very
small; the detection leg uses a synthetic LDB, and these two runs do not
establish memory behavior for other signatures, concurrency, or the complete
release workload. The old R13 continuation overage remains historically
unattributed. The R4 result remains failed and non-qualifying for its separate
invocation/provenance defects.

An independent read-only recomputation of the retained `706cee…` R5 RSS TSVs
confirmed the detection maximum at sequence 1534 (`pcre`, object 0, recursion
0, 34,359,738,368-byte subject, 31,934,720 KiB) and the continuation maximum
at sequence 10257 with the same object/subject identity (31,791,672 KiB).
These are current-source exact-root reproducer peaks, not retrospective
attribution of the historical 33,779,368-KiB continuation overage. The
original R13 detection overage is independently attributed to exact-size root
object 0; the original continuation remains object-unbound.

### Historical peak-object attribution

The retained R13 detection-run overage is attributed to exact-size root
`object_id=0` at 33,641,012 KiB, 86,580 KiB above the strict whole-workload
limit. The historical continuation overage peaks at 33,779,368 KiB, but its
trace lacks object IDs and its process log lacks timestamps; the maximum is
consistent with nested `object_id=2`, not proven. R4's object-bound current
run peaked on exact-size root object 0 at 31,852,816 KiB, but the scan was
incomplete and its build cache manifest differs from the mounted source
manifest. Corrected R5 continuation peaked on exact-size root object 0 at
31,791,672 KiB. The new current-source detection run also peaked on exact-size
root object 0, at 31,934,720 KiB. These fresh results identify the peak
object in each current-source reproducer and pass the strict limit; they do
not retroactively identify the old R13 continuation peak or qualify other
workload modes.
See the frozen-source [R13 object-bound follow-up](</Volumes/512gbNVME/github-external/ClamAV-32gb/docs/largefile-task-receipts/R13-object-bound-whole-workload-v4-followup-2026-10-03.md>) and the [R4 receipt](clamav32gb-r4-pcre-continuation-receipt-2026-10-11.md).

### Direct revalidation of the original R13 continuation trace — 2026-10-11

Read-only MCP-SSH checks on Sonic1 confirmed the original raw artifacts remain
at `/var/lib/clamav-qualification-evidence/r13-pcre-2026-10-03/pcre-r13-current-20261003/`.
The remote `continuation-rss.tsv` is 590,988 bytes with SHA-256
`6fe4ab008db132e7bfcf81c2c679f7acdafea00e5d5aa9a97ec9876b0cfa476d`; the
remote `continuation-process.log` is 19,601 bytes with SHA-256
`e77bff1038f6aacec84042d1ce941e3eb08018c642872febc9547cf0ffaa7d99`.
Both match the existing local copies under the MCP-SSH audit transfer folder;
the local 41-byte continuation phase-events file also matches its recorded
SHA-256 `2346da2d0dab2183202bb4deebf910d7799f1099909a84cf5a37037525e5c5d1`.

The live original trace confirms sequence 7965 at 33,779,368 KiB, between
sequence 7964 at 33,377,688 KiB and sequence 7966 at 159,432 KiB. Its TSV has
only eight columns (sequence, timestamp, global phase, RSS, tree RSS, process
count, root PID, sampled PIDs); it has no object ID, recursion level, or
subject size. The process count is one (PID 61869), so the peak is not a
child-process aggregation. This revalidates the known historical maximum but
does not resolve whether nested object 2 or root object 0 owned it. Later
object-bound R1/R2 reproducer archives are distinct runs and must not be used
to retroactively assign this original peak. No remote file or workload was
changed or started.

### Corrected R5 run identity

The first prepared R5 plan still referenced the R4 executable/cache whose
CMake source-manifest identity was `e9cbe…`. I corrected the plan to the
already-built exact-manifest Release artifacts: cache SHA-256
`35f0abaad360f7cc64106687b26e7ec2bd7eb5879576c8cf0565215364a79556`, scanner
SHA-256 `017cc480cf16dd42e58b2bf9402d17fe2c3ba0c1f0fb541fcad3790026cbe307`,
and both CMake source identity fields equal `706cee…`. The plan spells out
read-only source/build/fixture/database mounts and a new evidence directory.
The 32-GiB fixture was rehashed for the R5 run. The full
`build-release` tree is mounted read-only at its configured path, and the
command targets the nested exact Release binary (not the older top-level
binary). The full tree preserves the build's configured source path; the
narrow seccomp profile path and SHA-256 are verified. That exact binary
accepted `--max-scriptnormalize=32G --help` (exit 0), a parser-only check with
no scan. The completed R5 run config SHA-256 is
`8ccff816706e532510f3b3f154413632e432c4c9d130f55733d774453c913c2b`; it
contains the required `--max-scriptnormalize=32G` option. See the
[R5 receipt](2026-10-11-current-source-pcre-launch-attempts/r5-corrected-706cee31/receipt.md)
for run results and raw artifact digests.

## Evidence classification

- **Passed on manifest 706cee:** current-source guards; Release and C/C++
  ASan+UBSan all-target builds; selected Release CTest (32/32) and C/C++
  ASan+UBSan CTest (32/32); Rust compiler-ASan target build; isolated Rust
  unit suite (161/161) under the documented environment-only workaround.
- **Passed, narrow current-source Rust build scope:** the locked offline Cargo
  library build exited 0 on Sonic1 and produced the verified static archive.
  This adds build evidence only, not sanitizer, C/Rust-link, test, scanner, or
  release qualification; see the [standalone build receipt](2026-10-11-current-source-build-sanitizers/rust-library-offline-build-sonic1-2026-10-11.md).
- **Passed, focused R09 test scope on manifest 706cee:** the required-
  unsupported Check suite passed 61/61 in both the exact Release and C/C++
  ASan+UBSan test binaries. This adds behavior/failure coverage, not the
  separate R04 acceptance records; no capability status was promoted.
- **Passed, bounded scope:** R5 continuation and its current-source detection
  counterpart have object-bound exact-size root samples and pass the distinct
  whole-workload, PCRE, and post-PCRE limits. Detection found only the
  synthetic signature; its scan report has the documented status-text
  inconsistency. The combined v5 proof CLI was not run because the two traces
  are in reverse chronological order. See the [R5 receipt](2026-10-11-current-source-pcre-launch-attempts/r5-corrected-706cee31/receipt.md)
  and [detection receipt](2026-10-11-current-source-pcre-detection-706cee31-r1/receipt.md).
  This is not full release qualification; R5 also had extremely narrow
  temporary and logical-byte headroom.
- **Failed/non-qualifying historical run:** R4's RSS metrics were numerically
  within the limits, with its global peak tied to the exact-size root, but the
  scan exited 2 with `CL_EPARSE` / `UNSUPPORTED` and two skipped operations
  because `MaxScriptNormalize` was exceeded; its cache identity also differed
  from the mounted source manifest. Do not report R4 as a pass.
- **Passed on isolated R4 derivative of the frozen package, not promoted into
  the frozen checkout:** source guards and acceptance tests passed; full normal
  Release and C/C++ ASan+UBSan builds passed; Rust-native ASan CTest passed
  1/1 in 245.40 seconds; C-instrumented Rust CTest passed 1/1 in 190.70
  seconds. Its package-script manifest is `3019b342…`, and the matching Sonic1
  manifest plus all logs are linked from the
  [R4 receipt](2026-10-11-rust-asan-linkfix-frozen-derived-r4/receipt-r4-frozen-derived-builds-2026-10-11.md).
- **Passed on earlier isolated R3 derivative, not frozen candidate:** R3's
  separate clean package (manifest `96f1d38…`) also passed source guards, full
  builds, and both Rust sanitizer tests. It remains historical derivative
  evidence; the R4 package is closer to the frozen source.
- **Historical R2 failure, superseded by R3:** R2's C-instrumented Rust CTest
  failed at link time with unresolved sanitizer references; the test
  assertions did not run. R3's mode-aware runtime selection resolves this
  failure on the derivative. The R2 receipt remains unchanged as historical
  evidence.
- **Failed R3 configuration diagnostic, not a source failure:** the first
  C/C++ ASan+UBSan R3 build had `ENABLE_STATIC_LIB=OFF`, and `check_clamav`
  failed to link private scanner symbols. Matching R2's static-library
  setting made the full all-target build pass. The complete diagnostic log is
  preserved in the local MCP-SSH audit transfer directory and referenced by
  the R3 receipt.
- **Failed diagnostic, not a current fix failure:** an earlier build applied
  Rust ASan flags to the ordinary Rust library build, then attempted to link
  downstream C executables without C sanitizer flags; it failed on unresolved
  `__asan_*` symbols. The corrected sequencing keeps the normal build
  unsanitized and applies Rust ASan only to the CTest command.
- **Untested/open:** promotion/reconciliation of the narrow fix into an
  authorized candidate checkout and candidate-bound rerun. No scanner or
  memory qualification result is inferred from these Rust unit tests.
- **Untested/open:** broader memory qualification beyond exact-size detection
  and continuation (other signatures, inputs, ingress modes, and
  concurrency); all capability cases and parser/matcher/ingress matrix (the development capture failed before
  readiness due to the existing 16-GiB container cap);
  production-CVD canary; real fanotify/resource/concurrency evidence;
  final release-default decision and release gate.
- **Stale-source:** historical pre-current R5/R6/R2 exact-root PCRE and memory
  results. They remain useful diagnostic history, not proof for manifest
  `706cee…`; the fresh R5 run is separately documented above and below.
- **Source review only:** the current-source defaults review is bound to
  manifest `706cee…`; it confirms the large-file profile is still opt-in and
  records R15 follow-up items. It does not prove a runtime default surface or
  pass any release gate.

No banked usage reset was used. No host software was installed; no existing
container was stopped or restarted; no source, fixture, historical evidence,
or user work was deleted; no push was made. Host-side ownership adjustments
were limited to newly created build directories: the earlier Rust-ASan scratch
directory and, for R4, the new top-level R4 directory under the dedicated
build mount. The R4 change was not recursive; extracted source files and
pre-existing R3 paths kept their prior ownership.

## Corrected R5 continuation — completed

The run specification at
[`2026-10-11-current-source-pcre-launch-attempts/r5-corrected-current-source-continuation-run-plan.json`](2026-10-11-current-source-pcre-launch-attempts/r5-corrected-current-source-continuation-run-plan.json)
was used after adding the omitted `--max-scriptnormalize=32G`. It kept the
existing source/build/fixture/database identities, 48-GiB container admission
limit, narrow seccomp profile, and all 32-GiB / 40-GiB / `<12-GiB` memory
gates. Fresh RAM and disk preflight passed; the run-specific container and
evidence directory were new, and all previous artifacts were preserved. The
scan completed with exit 0 and no skipped operations. Results and artifact
hashes are in the [R5 receipt](2026-10-11-current-source-pcre-launch-attempts/r5-corrected-706cee31/receipt.md).

## Current-source exact-size detection counterpart — completed

The detection-only synthetic LDB scan ran on the exact `706cee…` Release
build and 34,359,738,368-byte fixture with source/build/input mounts read-only,
no network, a 48-GiB no-swap cgroup cap, and the same narrow seccomp profile.
The signature was found at offset 34,359,738,091 with no skipped operations.
The object-bound whole-workload/PCRE peak was 31,934,720 KiB on exact-size
root object 0; post-PCRE was 53,908 KiB. Per-run object-bound, marker,
phase-event, resource-row, report, and match-offset checks passed alongside
the R5 continuation component checks. The MCP command supervisor timed out at
30 seconds, but the identified Docker container continued and exited normally
for the expected detection result after 180.553 seconds; the complete raw
artifacts were durably transferred and hashed. See the [detection receipt](2026-10-11-current-source-pcre-detection-706cee31-r1/receipt.md).

The full combined v5 proof was not run because the R5 continuation happened
before this detection run and the proof requires detection-first trace
chronology. The historical R13 continuation overage remains unattributed.

## R3 no-workload reconciliation — 2026-10-11

After Docker Desktop recovered, a read-only container inventory showed the
current Rust-ASan build container running, the preserved R3 and R2 PCRE
continuation containers exited with code 1, and no PCRE scan active. R3's
container ID is
`315555787e0a030647af730d48ca8a844968e1938a68a6d32e06d953048e1f63`.
Its source, build, fixture, and LDB mounts were read-only; only its
R3-specific `/run` bind was writable. The preserved log confirms that
resource capture exited before scanner launch on
`Permission denied: /run/provenance/continuation.phase`.
R3's recorded limits were 48 GiB memory with swap capped at the same amount,
2 CPUs, 128 PIDs, network disabled, all Linux capabilities dropped, and
`no-new-privileges`; it was not an unconfined container. No scanner ran.

The five existing run directories are `root:root` mode 0755, while the
container's configured user is `clamdev` (UID/GID 1000 in the same image).
The directory tree contains existing root-owned provenance files, which have
not been changed. No chmod/chown was performed. After explicit approval for
one isolated narrow-seccomp qualification, the retry used a fresh R4-specific
run tree owned by UID/GID 1000. R3 was neither reused nor modified; its
completed successor is documented below.

## Rust external-runtime probe reconciliation — 2026-10-11

The preserved `rust-asan-external-runtime-20261011-r1/link-diagnostic.log`
was re-read after Docker Desktop/MCP-SSH recovered. This corrects the earlier
description of that probe: the failure is explained by an incomplete direct
Cargo link context, not evidence for or against sanitizer-runtime
compatibility.

- Container:
  `45db846190f46488f6eee8c78813e627bb9639db8b4ea5d80688cfc84fbc082f`;
  source remained read-only at manifest
  `706cee31cedbb130da45b8571880e5bdab7b9057049c818f15c148023a839914`.
- The attempted locked/offline Rust library test used nightly
  `-Zsanitizer=address -Zexternal-clangrt` in scratch target
  `/workspace/build/rust-asan-external-runtime-20261011-r1`. Cargo reached
  test-binary linking, but `rust-lld` reported undefined ClamAV C symbols,
  including `cli_versig2`, `cli_getdsig`, `cli_warnmsg`, and
  `cli_mark_scan_incomplete`; the final log says the Rust library test could
  not compile. The link line also contains `-lasan`.
- This direct invocation lacked the CMake test link environment and C archive
  inputs (`LIBCLAMAV` and related libraries). Therefore the attempt did not
  test whether `-Zexternal-clangrt` resolves the mixed-runtime issue. It is an
  incomplete diagnostic, not a sanitizer-runtime failure, a pass, or a fix;
  no Rust tests ran in that attempt.
- The separate bounded current-source Rust-only ASan run remains **161/161**
  with `CARGO_CMD` empty. It does not use the external-runtime mode, does not
  instrument the linked C archives, and does not replace the failing
  canonical CTest integration. The canonical runtime-integration issue
  remains open.
- Read-only reconciliation found no active process in the Rust-ASan
  container; only its idle `sleep infinity` process remained. No scanner or
  PCRE workload was started, and no container was stopped or restarted.

No project source, workflow, or host software was changed, and no files were
deleted or pushed.

## Current readiness and case-map recheck — 2026-10-11

Read-only `sh tools/largefile_release_readiness.sh --status` on the frozen
checkout again returned exit 1 / blocked: 0 qualified, 147 bounded, 443
pending, 14 unsupported (0 required unsupported), 590 blocked, and 80
parser-blocked. The case-map count is 604 capabilities and 1,814 required
case IDs. The acceptance-results TSV remains header-only, so there are no
current-source case results to promote. No source or workflow was edited.

## R4 exact-size PCRE continuation — 2026-10-11

One isolated workload ran on Sonic1 from immutable source/build/fixture/LDB
mounts. The source manifest was
`706cee31cedbb130da45b8571880e5bdab7b9057049c818f15c148023a839914`; the
fixture root was exactly 34,359,738,368 bytes. The 5,734-sample raw trace
ties the global maximum (sequence 5720) to root object 0, recursion 0, subject
34,359,738,368 bytes: 31,852,816 KiB in `pcre`. Exact-root `before-pcre` RSS
was 61,272 KiB and exact-root `post-pcre-before-deep-parse` RSS was 53,204
KiB. The run-wide post-PCRE peak was 95,200 KiB. These measurements are
within the separate whole-run, PCRE, and post-PCRE RSS thresholds.

The scan itself is incomplete and therefore non-passing. It exited 2; the
report has status 27 (`Can't parse data`), verdict 0, completion
`UNSUPPORTED`, and two skipped operations. Its stated cause is script
normalization skipped because the input exceeds `MaxScriptNormalize`. This
run provides exact-object memory evidence, not a clean scanner qualification.
The invocation omitted `--max-scriptnormalize=32G`, although `PLAN.md`
requires all script gates to be 32 GiB; the default remained 20 MiB. The
existing direct ClamScan option is in `common/optparser.c`, and the daemon
qualification profile already sets the corresponding limit. This points to a
test-invocation mismatch, not a need to raise the roadmap contract. No memory
or scan limit was relaxed. The [R4 receipt](clamav32gb-r4-pcre-continuation-receipt-2026-10-11.md)
records runtime identity, phase peaks, report details, and artifact hashes.

The nine raw evidence artifacts were downloaded through MCP-SSH's durable
API with expected sizes and SHA-256 digests; each transfer was atomically
finalized only after verification. They are preserved in the configured
transfer store at `/Volumes/512gbNVME/github-external/MCP-SSH/audit/transfers`
(container path `/var/log/mcp-ssh/transfers`); the receipt lists each exact
artifact digest. No source was changed, no prior container was stopped or
restarted, and no cleanup or push was performed. The five-blocker goal remains
active.

## MCP-SSH recovery and Sonic1 preflight recheck — 2026-10-11

After Docker Desktop returned, MCP-SSH host discovery and the supplied
`sonic1` / `sonic1-camera-key` profile succeeded. Read-only host checks report
62 GiB RAM total, 53 GiB available, and no swap. The last R4 container
(`de25115ed1ba`, `clamav32gb-current-706cee31-pcre-continuation-20261011-r4`)
is exited with code 2; its failed/incomplete result remains unchanged. All 17
running containers whose names contain `clamav` report only `sleep infinity`
as their command. `ps -C clamd` found no running daemon. The only `clamdscan`
entry is a defunct zombie, and the listed `check_clamd` entries are also
defunct zombies; they are not active scans. No process was signaled and no
container was stopped, restarted, or removed. This confirms no ClamAV
qualification workload was running at the time of inspection.

At this historical checkpoint, the corrected R5 continuation remained
prepared but not launched pending the specific approval requested for that
new scan. No workload was started during this recheck; the later R5 execution
is recorded in the completed-run section below.

## Docker Desktop recovery recheck

The supplied `sonic1` / `sonic1-camera-key` connection is available again.
Read-only checks report 62 GiB total RAM, 53 GiB available, and no swap. The
current-source Release/build and Rust-ASan containers remain running; the R4
PCRE container is exited with code 2. No live `clamd`, `clamscan`, or
`clamdscan` process was found (one defunct `clamdscan` zombie remains). No
container was changed. Host free RAM did not remove the development capture's
16-GiB container limit; at this historical checkpoint, a new high-memory
container and corrected R5 scan remained unstarted. The later R5 execution is
recorded below.

## Sonic1 read-only preflight recheck — 2026-10-11 06:02 UTC

Using `sonic1` / `sonic1-camera-key`, read-only checks report 66,800,082,944
bytes total RAM, 57,167,249,408 bytes available (about 53.2 GiB), no swap, and
104,690,868 KiB free on `/` (about 99.8 GiB). The exact-source build container
is still running; the planned R5 container does not exist. No active `clamd`,
`clamscan`, or `clamdscan` was found; one defunct `clamdscan` zombie remains.
The fixture, database, source manifest, CMake cache, exact scanner, and seccomp
profile paths all existed at the sizes recorded in the corrected plan. The
scan remained unlaunched at this historical checkpoint; the later R5 execution
is recorded below.

## Corrected R5 asset integrity recheck — 2026-10-11 06:06 UTC

After Docker Desktop recovery, the exact Release CMake cache, nested Release
`clamscan`, narrow seccomp profile, and synthetic continuation LDB were
rehashed on Sonic1. Their SHA-256 values match the corrected plan exactly:
`35f0abaad360f7cc64106687b26e7ec2bd7eb5879576c8cf0565215364a79556`,
`017cc480cf16dd42e58b2bf9402d17fe2c3ba0c1f0fb541fcad3790026cbe307`,
`d32813942626321b8d0dec02484d3748003fe75b8a9267cdea91157b3b38835b`, and
`8f77f5744a5e40bd0884b65aed246834347988c96b73fd356618bc8d56574480`,
respectively. The exact-size fixture's metadata still reports 34,359,738,368
bytes; it was not read or rehashed. The plan's fresh R5 evidence directory is
absent, so there is no prior R5 result to overwrite. These were read-only
checks; no container or workload was started. The corrected scan remains
pending the specific user go-ahead requested for that additional full-size
run at this checkpoint. The later R5 execution is recorded below.

## R3 mode-aware sanitizer-link reconciliation — 2026-10-11

The clean R3 derivative has source manifest
`96f1d38d78ea54e9590c845d8127516bec719fd54c491524b7f23203753abd44` and package
SHA-256 `e2d232a314ef58234a49cd13a6384cd381a13fabe6008455e60dd556bc54e3c6`
(113,658,789 bytes). On the isolated Sonic1 container, the full normal
Release build and full C/C++ ASan+UBSan build passed. The Rust-native ASan
CTest passed 1/1 in 245.02 seconds, and the C-instrumented Rust CTest passed
1/1 in 190.70 seconds. The fix adds GNU sanitizer libraries only when those
sanitizers are not supplied by Rust's own `-Zsanitizer` mode. A first R3
C-sanitizer build with static libraries disabled failed to link
`check_clamav`; after matching the prior configuration (`ENABLE_STATIC_LIB=ON`),
the complete build passed. This is a corrected derivative result, not frozen
candidate evidence. See the [R3 receipt](2026-10-11-rust-asan-linkfix-probe/receipt-r3-mode-aware-2026-10-11.md).

The exact logs (including the failed configuration diagnostic) were
transferred with expected sizes and SHA-256 checks into
`/Volumes/512gbNVME/github-external/MCP-SSH/audit/transfers/`. No ClamAV scan,
32-GiB workload, production-CVD canary, or fanotify workload was started; no
source was promoted, and the frozen checkout remains unchanged.

## R4 frozen-package-derived build and sanitizer evidence — 2026-10-11

To narrow the R3 provenance gap, R4 was freshly extracted from the preserved
`706cee…` source package. The only source edits are the mode-aware
`libclamav_rust/build.rs` fix and regenerated inventory line references. The
derived archive is 113,658,764 bytes, SHA-256
`1a1b923cfde8aea48ab6ebd92fe4297c84845418a52b0bdbab400cf74304b7ac`. Its own
packaged manifest script emits 1,891 rows / 206,029 bytes with hash
`3019b342c94e9217e83555b0c01d9385d2554c8c3b1999cb819eb02e21b0e056`; Sonic1
regenerated the same hash exactly.

The R4 full normal Release build and full C/C++ ASan+UBSan build passed all
targets. Rust-native ASan CTest passed 1/1 in 245.40 seconds; C-instrumented
Rust CTest passed 1/1 in 190.70 seconds. Source guards passed and the
acceptance-case module passed 17/17. Actual release readiness remains blocked
at 0/604 qualified, 147 bounded, 443 pending, 14 unsupported (0 required
unsupported), 590 blocked, 80 parser-blocked. Full detail and durable logs are
in the [R4 receipt](2026-10-11-rust-asan-linkfix-frozen-derived-r4/receipt-r4-frozen-derived-builds-2026-10-11.md).

This is evidence for a derivative of the exact frozen package; it is not
promoted into the read-only frozen checkout. Blocker 2 still needs candidate
promotion/reconciliation and a candidate-bound rerun. No scan, PCRE/memory
qualification, CVD, canary, or fanotify workload was started.

### Exact promotion delta — read-only comparison

The current frozen checkout still has `libclamav_rust/build.rs` SHA-256
`548015c40bade4cd8bfd3a5b66a39d257fa71440617574641216cc878582ae91`; the R4
derived package has `ba5bf93cb9f21e54de3fbeaed7ebe392e7e471c3c1d5631721add2517c335a9a`.
The R4 change suppresses GNU `-lasan`/`-lubsan` when Rust's own
`-Zsanitizer=address` / `undefined` already supplies that runtime, while still
linking GNU runtimes for C-instrumented archives. A read-only comparison of
the two source archives found only two inventory line-reference changes in
addition to `build.rs`: `docs/largefile-inventory.tsv` entries for that file
move from lines 167/171 in the frozen source to 175/179 in the R4 derivative
because the sanitizer-selection block adds eight lines. The current inventory
is user-dirty, so a future promotion must preserve all other content and
update only those two records (or regenerate and review a full diff). No
source or inventory file was changed during this comparison. The exact R4
archive, hashes, and candidate-bound build/test evidence are linked in its
receipt above; no
workload was started for this follow-up.

## R5 exact-manifest continuation run — 2026-10-11

After a fresh preflight on Sonic1 (`sonic1-camera-key`), one corrected R5
continuation scan ran from the frozen `706cee…` source manifest with read-only
source/build/fixture/database mounts and the narrow seccomp profile allowing
only the pager's required `userfaultfd` rule (default deny; not unconfined).
The exact 34,359,738,368-byte root fixture and exact nested Release scanner
were hash-verified. The invocation includes
`--max-scriptnormalize=32G`, fixing the R4 invocation omission without
changing any roadmap threshold. The tracked job exited 0; the report is
COMPLETE with zero skipped operations. This was a synthetic continuation LDB,
not a production CVD or detection canary.

The 10,271 object-bound samples show: whole-workload peak 31,791,672 KiB
(sequence 10,257, PCRE phase, exact-size root object 0); PCRE peak
31,791,672 KiB; overall post-PCRE peak 131,032 KiB (nested rescan object 2);
exact-root post-PCRE peak 53,012 KiB. These pass the separate `<=32 GiB`,
`<=40 GiB`, and strict `<12 GiB` limits. Swap, OOM, and OOM-kill were zero.
Temporary-byte and logical-byte limits also passed, but with only 66,322 bytes
and 352 bytes of headroom. Periodic Docker memory snapshots are not a
continuous cgroup high-water record. Do not generalize this single result to
other scan modes, signatures, concurrency, or full release qualification.

Nine raw evidence artifacts were downloaded via durable MCP-SSH transfers and
their local SHA-256 values verified against expected hashes. They are
preserved in the
[R5 evidence directory](2026-10-11-current-source-pcre-launch-attempts/r5-corrected-706cee31/);
the [R5 receipt](2026-10-11-current-source-pcre-launch-attempts/r5-corrected-706cee31/receipt.md)
lists each artifact's bytes and digest. No existing container was stopped,
restarted, or removed, and no cleanup, source edit, or push was performed.

## R5 detection-first continuation attempt — stopped incomplete, 2026-10-11

A fresh chronological run was launched in a new network-disabled container
against the same frozen `706cee…` Release build, exact-size fixture, synthetic
continuation database, and narrow `userfaultfd` seccomp profile. The source,
build, fixture, and database mounts were read-only. The run began with 57.4 GB
available RAM and 95.9 GB free on `/`; it used a 48-GiB no-swap cgroup cap,
two CPUs, and a separate evidence directory. It did not modify the frozen
source or any pre-existing container.

The phase trace recorded exact-size root object 0 (`34,359,738,368` bytes)
starting, then nested object 1 (`34,359,705,207` bytes; recursion 1). Object 1
entered `subject-map-start`, `pcre`, `post-pcre` (subject released), and
`deep-parse`. The run stopped during object 1 deep parsing, before the root
object's PCRE phase. There were 4,863 tree-RSS samples. Their maxima were
107,672 KiB overall, 93,596 KiB in the PCRE phase, and 102,132 KiB in deep
parse, all attributed to object 1. Those are partial nested-object results;
the exact-size root result is untested in this run.

Immediately before stopping, one cgroup snapshot showed
`memory.current=41,050,689,536` bytes, including `40,264,105,984` bytes of
file cache and `106,590,208` bytes anonymous; Docker's cache-adjusted snapshot
reported 21.12 GiB. The existing qualification receipts define their three
gates as **process-tree RSS**, not raw `memory.current`. The scan was
conservatively stopped on the cgroup snapshot, even though the sampled tree
RSS had not approached the RSS thresholds. Therefore this is neither an RSS
limit failure nor a pass. The tracked `docker run` job ended 137 after the
explicit stop; this is not evidence of a ClamAV crash. The runner did not
produce its final resource sidecar or scan report, so there is no complete
verdict or combined v5 proof.

The 3 raw files (`continuation.phase`, `continuation-rss-samples.tsv`, and
`continuation-process.log`) were durably downloaded and hash-verified in the
[stopped-attempt evidence directory](2026-10-11-current-source-pcre-launch-attempts/r5-detection-first-stopped-20261011/).
The same source manifest, CMake cache, run config, and seccomp profile are
preserved with the preceding [R5 evidence](2026-10-11-current-source-pcre-launch-attempts/r5-corrected-706cee31/).
No cleanup was performed. The stopped container's two scan temporary files
remain on Sonic1 (34,359,705,207 and 12,586,713,088 bytes); `/` had
48,926,859,264 bytes free after the stop. They are retained pending an
explicit cleanup decision.

## Development service-capture reconciliation — 2026-10-11

The Git-aware source manifest was independently reconciled on Sonic1. The
canonical local manifest is `706cee31…` (1,898 rows / 207,179 bytes). An
earlier root-run recomputation over the unpacked source produced `e9cbe34d…`
(1,891 rows / 206,029 bytes) because Git rejected the existing repository as
“dubious ownership”; the script then used its Git-less fallback, which omits
`*.tar.gz`. A sorted line comparison showed the only seven differences were
retained qualification-evidence archive files, not scanner source files. A
process-scoped `safe.directory` environment override made the Git-aware
recomputation byte-identical to the packaged `provenance/source-content.sha256`
(`cmp` exit 0); no global Git configuration was changed. The command
`git init` had reinitialized the existing repository metadata during this
investigation; no source-content files were edited.

The exact Release build cache still names manifest `706cee…`, source directory
`/workspace/build-release/source-706cee-20261011-rebound`, and cache SHA-256
`35f0abaad360f7cc64106687b26e7ec2bd7eb5879576c8cf0565215364a79556`. The
current `clamd` and `clamdscan` SHA-256 values were respectively
`150fb87407036a9a6146d9949f78dfb6551605c0bcd7d0a62a4df4e1a6fc10b4` and
`2c64126ca3d7c0dac709810c4c76f7b70503f6e91722135d902a4bfb13775836`.

Several development-capture attempts are deliberately not conflated:

- r1 stopped before scanning because the daemon rejected its tmpfs temporary
  directory.
- r2 stopped before scanning because available memory was 24 MiB below its
  exact 48-GiB admission minimum.
- r3 wrote 36 records using the wrong generic source/build paths. Its manifest
  identity was `e9cbe…`; the acceptance validator rejected it against
  `706cee…`. These records are stale-source evidence and are not counted.
- The first path-corrected launch used host paths inside the container and
  exited before Python started; its log is retained, with no scan cases run.
- The subsequent exact-path capture completed on Sonic1 with container exit 0
  (`44fdeadd79a3…`). Source/build were read-only; network was disabled; the
  container had a 49-GiB no-swap ceiling, two CPUs, 128 PIDs, no added
  capabilities, and a read-only root. `GIT_CONFIG_*` set a process-only safe
  directory so the capture emitted the exact `706cee…` manifest. The result
  contains 36 records: 18 clamd and 18 clamdscan, spanning 12 capability pairs.
  Both the acceptance-map check (604 capabilities) and record check passed;
  the full evidence-aware local check also passed after making a separate
  verification copy with only the service-fixture paths localized. The raw
  capture was not rewritten.

The 36 records exercise small synthetic clean, detection, and size-limit
inputs under the development envelope. They are not a production-CVD canary,
not large-file parser/matcher coverage, and not resource/concurrency or
fanotify evidence. They cover only 36 of the 1,814 mapped required case IDs;
readiness remains 0/604 qualified and the complete matrix is still blocking.

Raw r1–r5 attempts were preserved in the local evidence directory and archive
`2026-10-11-devservice-manifest-reconciliation-r1-r5/raw/`; the transferred
bundle is 464,577 bytes with SHA-256
`9128445b9ac9bbccebe33701f329fe142e6e8f942fe0b6d0b46c011ba6f01e3b`.
The receipt there records host conditions (66,800,082,944 bytes total RAM,
57,401,487,360 bytes available, no swap, and 95,830,990,848 bytes free on `/`)
and the failed pre-existing R3-derived C-ASan build job. That job failed at
link time on undefined internal ClamAV symbols and is covered by the earlier
mode-aware R3 receipt; its container remains running and was not stopped.

## Current-source guard and readiness rerun — 2026-10-11

After the exact-size detection counterpart was preserved, the frozen checkout
was rechecked without changing source: `TMPDIR=/private/tmp sh
tools/largefile_source_guards.sh` exited 0 and reported the 604-capability map,
acceptance-record schema, and source guards passing. The separate
`TMPDIR=/private/tmp sh tools/largefile_release_readiness.sh --status` exited
1 as designed: 604 total, 0 qualified, 147 bounded, 443 pending, 14
unsupported (0 required unsupported), 590 blocked, and 80 parser-blocked.
This confirms the guard result but does not promote cases or pass readiness.

The guard and readiness were rerun again against the same read-only source
mount at 2026-10-11 13:58–14:00 UTC. The guard exited 0; readiness exited 1
with unchanged counts. A read-only preflight reported 93,345,964,032 bytes
free on `/`, 57,423,859,712 bytes available RAM, and no swap. SHA-256 checks
of the existing Release `clamscan`, ASan/UBSan CMake cache, and ASan/UBSan
`check_clamav` match the hashes in the current-source build receipt; no build
was repeated. Details are in the [same-source recheck](2026-10-11-current-source-build-sanitizers/frozen-706cee-guard-readiness-rerun-2026-10-11.md).

## Current-source OneNote parser-focused groups — 2026-10-11

Using the same read-only `706cee…` source mount and exact-manifest build
container, the Check groups `onenote`, `rust_onenote`, and `rust_map` were
run from the exact Release and exact C/C++ ASan+UBSan builds. Each mode passed
10 checks total: `onenote` 2/2, `rust_onenote` 6/6, and `rust_map` 2/2. The
Rust OneNote group includes the reader-over-former-cap and streamed corpus
attachment cases; the map group covers parser admission boundaries. These
focused groups do not constitute a fully materialized 32-GiB OneNote case,
the malformed/limit/fault matrix, or R04 acceptance records. Request IDs and
binary/cache hashes are in the [current-source build/sanitizer receipt](2026-10-11-current-source-build-sanitizers/receipt.md).

## Sonic1 MCP reconnect and capacity recheck — 2026-10-11

After Docker Desktop was restored, MCP-SSH host discovery and the supplied
`sonic1` / `sonic1-camera-key` connection description succeeded. Read-only
Docker provenance reconfirmed exact-manifest build container
`9ebb1f479c9abc2787c8fb6f3ce5601c9e2e276f99cd31d62fd288436923ac3d` on image
`sha256:c0c10e2d6e6675c201dc657276543462de64896e53ae44cb9ba725a3a12d86df`;
its `/workspace/source` mount is read-only and points to the frozen
`706cee…` package. Test enumeration listed 32 registered CTest tests; no
additional test was run in this preflight.

The host snapshot reported 66,800,082,944 total RAM bytes, 57,440,739,328
available, and no swap. Filesystem free space was 95,883,296,768 bytes on `/`
and 24,523,902,976 bytes on the dedicated qualification LV. The LV cannot
hold a new fully materialized 34,359,738,368-byte fixture. A one-shot Docker
stats sample showed 0.00% CPU for the listed existing containers, but they
remain running and were not stopped, restarted, or otherwise altered. No new
build, scan, cleanup, or mount operation was started.

## Offline current-source Rust library build — 2026-10-11

After Docker Desktop/MCP-SSH recovered, a fresh isolated Sonic1 container
completed `cargo build --locked --manifest-path
/workspace/source/libclamav_rust/Cargo.toml --lib` with network disabled, the
frozen source and existing Cargo cache read-only, and output directed to a new
build directory. It exited 0 and produced a 417,522,536-byte
`libclamav_rust.a`, SHA-256
`57b2d3a6280a24517278f3373dff6740a15a06031e7e6bd677e10ce6dfb434ee`.
This confirms a standalone Rust library compile only. It does not replace the
separate C/Rust integration or sanitizer evidence and does not change the
readiness counts. Full constraints and container provenance are in the
[build receipt](2026-10-11-current-source-build-sanitizers/rust-library-offline-build-sonic1-2026-10-11.md).

## Sonic1 exact scratch cleanup and disk admission — 2026-10-11

The stopped detection-first continuation container and MCP job were
reconfirmed terminal. After the user approved deletion of exactly its two
abandoned scanner temporary outputs (34,359,705,207 and 12,586,713,088 bytes),
each regular file was deleted individually and its exact path then returned
`No such file`. The partial RSS trace, phase events, and process log remain
locally preserved and hash-verified. No source, fixture, database, container,
directory, or other file was deleted. The temporary files are not recoverable
from Sonic1 but can be regenerated from the retained fixture. A fresh read-only
`df -B1 /` check reports 93,356,457,984 bytes free, above the 68,719,476,736-
byte admission minimum. No new scan was started; the previous attempt remains
incomplete and the combined v5 proof remains unavailable. See its [receipt](2026-10-11-current-source-pcre-launch-attempts/r5-detection-first-stopped-20261011/receipt.md)
and [disk snapshot/action record](2026-10-11-current-source-pcre-launch-attempts/r5-detection-first-stopped-20261011/disk-admission-recheck-2026-10-11.txt).

## R6 approved current-source continuation — stopped incomplete, 2026-10-11

The single user-approved R6 continuation used exact source manifest
`706cee31cedbb130da45b8571880e5bdab7b9057049c818f15c148023a839914`, the
read-only exact-size 34,359,738,368-byte ZIP fixture, synthetic continuation
LDB, and narrow `userfaultfd` seccomp profile. Source/build/fixture/database
mounts were read-only; network was disabled. The container had a 48-GiB
no-swap cap, and the 32-GiB whole-workload, 40-GiB PCRE, and strict
`<12-GiB` post-PCRE RSS limits were unchanged.

The object-bound trace again distinguishes the ZIP root from its nested
subject. Root object 0 entered only `scan-start` at 34,359,738,368 bytes.
Nested object 1 at 34,359,705,207 bytes entered PCRE and post-PCRE, then
deep-parse. Across 5,382 samples, whole-run peak RSS was 106,892 KiB;
object 1 PCRE peak was 92,828 KiB, post-PCRE peak 92,948 KiB, and deep-parse
peak 101,440 KiB. Root object 0's sampled maximum was 66,144 KiB but it has no
PCRE measurement. These nested-object numbers pass their numeric RSS bounds
but do not qualify the exact-size root behavior.

The run ended with scan-job exit 137 after the safety watcher observed
42,898,591,744 bytes free on `/`, below its 42,949,672,960-byte 40-GiB floor.
The watcher stopped only the R6 container and exited 0. Docker reports
`OOMKilled=false`; no RSS gate breach was observed. A cgroup snapshot showed
large file-cache accounting (44,955,054,080 bytes file versus 109,588,480
bytes anonymous); host available RAM was 57,200,963,584 bytes at the stop
decision, and the last successful OOM-event/PSI checks showed no OOM or
pressure event. Do not interpret cgroup file cache as process RSS.

The stopped run initially left two run-specific scratch files on Sonic1,
34,359,705,207 and 16,470,245,376 bytes. The root PCRE phase, final scan
report, and resource sidecar are absent. The compact raw RSS trace, process
log, phase trace, exact source manifest, build cache, run config, and security
profiles were durably transferred and SHA-256 verified locally. The two R6
scratch files were subsequently deleted in error: the earlier user approval
covered the two distinct R5 files, not these R6 paths. Both R6 paths are now
absent; no filesystem recovery has been attempted, and the large file
contents were not copied locally. No new workload was started after the
safety stop. See the
[R6 receipt](2026-10-11-current-source-pcre-launch-attempts/r6-approved-continuation-20261011/receipt.md)
and its [raw evidence/checksums](2026-10-11-current-source-pcre-launch-attempts/r6-approved-continuation-20261011/raw/).

### R6 scratch-file and host-capacity follow-up — read-only

The raw phase and RSS traces were reverified against their recorded SHA-256
manifest in this reconciliation. They show that exact-size root object 0
(`34,359,738,368` bytes) had only a `scan-start` event and no PCRE samples;
nested object 1 (`34,359,705,207` bytes) alone reached PCRE and then
deep-parse. The run's last sample was object 1 at 101,428 KiB tree RSS. R6
therefore is not an exact-root PCRE measurement and does not provide the
missing chronological root-PCRE continuation. The watchdog's terminal reason
was root free space falling below the 40-GiB floor, not a whole-workload,
PCRE, post-PCRE, or OOM event. The separate bounded exact-root R5 results
remain distinct; R6 neither replaces nor invalidates them.

The matching frozen `libclamav/scanners.c` source shows that `cli_scanscript()`
streams normalized output into a file-backed temporary, maps and scans it,
then unlinks it during normal cleanup when leave-temps is disabled. R6's process
log ends inside this function for nested object 1. The 16,470,245,376-byte
scratch file begins with 256 `p` bytes and is consistent with an interrupted
normalization output for the all-`p` subject; this is a strong inference, not
definitive provenance because the temporary path was not logged and only the
first 256 bytes were inspected. The 34,359,705,207-byte file matches the
nested subject length. At the initial read-only follow-up, neither file had
been modified or removed. They were subsequently deleted in error without
authorization; see the incident record in the R6 receipt. No recovery attempt
has been made.

At the post-R6, pre-deletion snapshot, `/` had 42,516,393,984 bytes free and
the qualification filesystem had 24,523,902,976 bytes free. R6 prestart root
headroom above the 40-GiB floor was 50,406,043,648 bytes; the two scratch
files had reached 50,829,950,583 bytes combined, 423,906,935 bytes more than
that headroom, while the 16.47-GB normalized-output candidate was still
partial. After the unapproved deletion, root free space was observed at
93,345,968,128 bytes (86.93 GiB); the latest qualification-volume figure is
24,523,890,688 bytes. With the 40-GiB watcher floor preserved, root now has
50,396,295,168 bytes for run growth—433,655,415 bytes less than the observed
R6 scratch total. The exact R6 continuation therefore still should not be
restarted on root.

At the prior read-only check, the `ubuntu-vg` group had 198,445,105,152 bytes
(about 184.8 GiB) unallocated. A dedicated 128-GiB scratch LV from that
space would provide an isolated filesystem for a scan's temporary tree.
The two R6 scratch files have been deleted without user authorization. No
filesystem recovery has been attempted; whether it is possible is unknown.
The proposed mountpoint `/tmp/clamav-pcre-scratch-v2` was absent at that prior
check and must be verified again before use.
The evidence drive had only 27 GiB free at that earlier check, so it could not
hold both R6 scratch files (47.34 GiB). The earlier estimate that a 128-GiB LV
would leave 80.7 GiB free after holding such a pair used raw LV size as if all
of it were filesystem-available. The created ext4 filesystem reports
127,256,629,248 bytes available; if an equivalent pair existed concurrently,
that would leave about 71.2 GiB, only about 7.2 GiB above a 64-GiB temporary
ceiling. The old scratch files were deleted, not moved or recovered, and this
hypothetical is not run-headroom evidence. The prior LVM check showed one PV,
`/dev/nvme0n1p3`, with 47,313 free 4-MiB extents; creating the LV used 32,768
and left 14,545.

### Approved scratch LV — created and verified, no scan started

After MCP-SSH recovered, live checks on Sonic1 confirmed the exact LV and
mountpoint were absent and `ubuntu-vg` had 47,313 free 4-MiB extents. The
user-approved new LV `ubuntu-vg/clamav_pcre_scratch_v2` was created at exactly
128 GiB, formatted ext4, and mounted at `/tmp/clamav-pcre-scratch-v2`. Its UUID
is `e66fba6d-0bdd-478d-af39-154ff4881fe7`; `df` reports 127,256,629,248 bytes
available and the mount is `rw,relatime`. The VG has 14,545 free extents
remaining. No `/etc/fstab` entry was added, so the mount is temporary across
reboots. Post-checks confirmed the existing root and qualification volumes
remain mounted at their prior paths; final available-space snapshots were
92,629,200,896 bytes on root and 24,523,890,688 bytes on the qualification
volume. No files were moved or deleted and no workload was started. This
storage approval does not authorize a qualification scan.
See the [scratch-LV receipt](2026-10-11-approved-scratch-lv-receipt.md).
The R6 container is terminal-exited (137); a read-only process check of ten
long-running scan/memory/fanotify-labelled containers found only `sleep
infinity`, with no scanner process in those checked containers. Other
build/development containers remain untouched. See the R6 receipt for details.

### Frozen-source mount reconciliation — 2026-10-11

The current Sonic1 build container was revalidated: its `/workspace/source`
mount is read-only and its source-content manifest hash is exactly
`706cee31cedbb130da45b8571880e5bdab7b9057049c818f15c148023a839914`. The
top-level local directory at `/Volumes/512gbNVME/github-external/ClamAV` is a
different source tree: selected guard/build files have different hashes, and
the local tree lacks acceptance-case tools that exist in the frozen mount.
The R4 derivative has those frozen tools but its `build.rs` includes the
separately tested sanitizer-link patch, so it is not the unmodified frozen
candidate either. The local full-manifest walk was interrupted before a
complete manifest was produced. No build or workload was started. Use only the
verified frozen mount (or an independently hash-verified extraction) for
candidate-bound commands. See the [source-mount reconciliation receipt](2026-10-11-frozen-source-mount-reconciliation.md).

The same read-only recheck found `MemAvailable=57,401,102,336` bytes with no
swap, but root free space is `42,516,287,488` bytes—433,385,472 bytes below
the 40-GiB safety floor. All 24 matched ClamAV/test process entries were
defunct zombies, not live workloads. No cleanup, storage operation, or new
test was performed. The current full-size-workload admission blocker is root
disk headroom, not RAM. Details are in the [source-mount and admission receipt](2026-10-11-frozen-source-mount-reconciliation.md).
The build receipt also contains a pre-existing `2026-10-12` section, future
relative to the verified current clock (`2026-10-11 13:26 UTC`); that entry was
not relied upon in this recheck and remains to be reconciled.

### Capability-matrix runner gap audit — 2026-10-11

The frozen and R4-derived capability/matrix files were SHA-256 matched. The
case map requires 1,814 cases across 604 capabilities; the frozen acceptance
record table contains only its header. Existing R04 producers cover a narrow
clamscan/runtime and service-ingress subset, not the bulk of library, parser,
matcher, feature, on-access, milter, and unsupported-policy rows. This shows
that case-specific execution adapters and runs remain necessary; unit CTest
results cannot be relabeled as matrix records. The source already includes
`largefile_case_bundle.py` for safe aggregation/validation, and its focused
case-root suite passed 12/12 both locally on hash-verified R4-package files
and inside the candidate-bound Sonic1 C/C++ ASan+UBSan CTest (32/32). It does
not execute ClamAV qualification cases. See the [matrix runner-gap audit](2026-10-11-capability-matrix-runner-gap-audit.md)
and [static test-reference audit](2026-10-11-capability-matrix-static-test-reference-audit.md).
The conventional Sonic1 paths `main.cvd`, `daily.cvd`, `main.cld`, and
`daily.cld` are absent, and the frozen build container has no database mount;
this does not rule out an authorized CVD at another path. No update/download
was attempted.

### R4-fixed live-checkout build and sanitizer reconciliation — 2026-10-11

MCP-SSH recovered and the already-running successful Release build was
reconciled before two fresh isolated sanitizer jobs. The exact R4-fixed
package (archive SHA-256
`0777cba99b2f53ee4168419a067ea9a6c1bee0028b808410748c0842b5c6fabb`) passed
the ordinary Release all-target build, the C/C++ ASan+UBSan all-target build,
all 32 registered C/C++-instrumented CTests, and the focused Rust-native ASan
test (1/1). Package source manifest `2828d93f…` and generated CMake
build-input manifest `3019b342…` are different by design: the latter omits
seven historical `.tar.gz` evidence payloads. All 12 log/cache artifacts were
transferred, checksum-verified, and preserved locally. No source was
modified, and no scan or other qualification workload was launched.

This closes build/sanitizer execution for that R4-fixed package only. It does
not promote the package into the separate frozen `706cee…` checkout, qualify
the strict-memory scan, or change readiness from 0/604. Full job IDs, flags,
artifact digests, and warnings are in the [build/sanitizer receipt](2026-10-11-live-checkout-2828-build-sanitizers/receipt.md).

### Static matrix test-reference audit — 2026-10-11

The capability and case-map files in the current checkout still match the
frozen audit hashes; the acceptance-record table remains header-only. A
read-only text scan found an explicit `test_*` reference in 298/429 library,
13/80 parser, and 16/17 matcher inventory rows, but in none of the feature or
ingress rows. These are routing hints, not proof of test existence or
qualification. The exact counts and case-suffix distribution are in the
[static matrix audit](2026-10-11-capability-matrix-static-test-reference-audit.md).
The next implementation slice is an exact case-to-runner/fixture/oracle/evidence
route table, then execution and binding of observed results only. Required
outcomes and resource budgets stay unchanged; the 1,814-case matrix remains
open.

### Production CVD acquisition attempt R2 — 2026-10-12 UTC

The second official FreshClam request is documented in the
[R2 acquisition receipt](2026-10-12-production-cvd-r2/receipt.md). It was
started before the prior attempt's cooldown had expired; that was an error.
The response was HTTP 403 and imposed a new cooldown through
`2026-10-13 02:12:33 UTC`. No more CDN requests or alternate download paths
are authorized or planned before expiry. No production CVD or canary evidence
exists, so blocker 4 remains incomplete.

### R2 focused Rust compiler-ASan test — 2026-10-12

The exact-source R2 test
`fmap::tests::reader_copies_bounded_windows_and_releases_each_window`
already completed once and passed (1 passed, 0 failed, 160 filtered). It used
`RUSTFLAGS=-Zsanitizer=address`, Cargo offline, and the preinstalled nightly
toolchain. This fulfills only that single-test approval; it is not the full
Rust suite and does not execute the pending C pager/PDF CUnit test. The
[focused Rust ASan receipt](2026-10-12-r2-focused-rust-asan/receipt.md)
contains the exact R2 source/package identity and retained test output.

### Live dirty-checkout guard/readiness rerun — 2026-10-12

On Git HEAD `e9bc433d76f5f78ac4fa4c1925a98b2abd1773b2`, the live working
tree passed `sh tools/largefile_source_guards.sh` (604-capability manifest and
source guards passed). The current readiness command still exits 1 as
expected: 0/604 qualified, 147 bounded, 443 pending, 14 unsupported, 590
blocked, and 80 parser-blocked. The exact dirty-tree content manifest and
command outcomes are in the [live-checkout guard/readiness receipt](../docs/largefile-task-receipts/R13-current-checkout-guard-readiness-2026-10-12.md).
This is current-tree guard/readiness evidence only; no new build, CTest,
scanner, canary, or fanotify workload was run.
