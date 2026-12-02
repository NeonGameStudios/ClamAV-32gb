# Remaining-blocker evidence index — R2 candidate

**As of:** 2026-10-08  
**Candidate:** `fmap-abi-fix-r2`  
**Overall status:** Not release-qualified. The R2 Release build, focused pager
unit, and exact-size PCRE v5 proof pass. The ordinary `libclamav` CTest failed
in Check result unpacking after LZW decoder activity, with no LZW case result.
A later direct diagnostic had six failures under an absent certificate
environment and is not equivalent to the CTest run. The matrix, sanitizer,
production-canary, and fanotify/release blockers remain open.

## Blocker status

| Blocker | State | Evidence / remaining work |
|---|---|---|
| Strict 32-GiB whole-workload memory; preserve 40-GiB PCRE phase and `<12-GiB` post-PCRE limits | **R2 remedy validated for the exact-size PCRE pair; historical continuation peak attribution and broader coverage remain open** | Sequential R2 detection/continuation used the d67 source manifest and fully allocated 34,359,738,368-byte fixture. Object-bound root `object_id=0` whole-workload/PCRE peaks were 31,731,936 and 31,686,276 KiB (strict cap 33,554,432). Sequence-correlating each object separately shows root post-PCRE peaks of 55,076 KiB (detection, after root PCRE sequence 2600) and 54,660 KiB (continuation, after root PCRE sequence 12228). The 135,072-KiB continuation post-PCRE sample is nested object 2 and follows that object's own final PCRE sample at sequence 10105; it is not the root's post-PCRE value. Nested object 1 post-PCRE-before-deep-parse peak was 97,632 KiB; its later deep-parse peak was 141,320 KiB. All are below the unchanged 12,582,912-KiB post-PCRE ceiling. The frozen v5 verifier was independently rerun on Sonic1 against the retained read-only fixture and passed; the updated raw-row reconciliation now explicitly binds post-PCRE samples to each object's final PCRE sequence. No OOM/OOM-kill. Continuation staging headroom was only 66,322 bytes (temporary) and 352 bytes (logical), so do not generalize to other inputs or concurrency. The historical 33,779,368-KiB R13 continuation trace remains object-unbound. See [R2 receipt](receipt.md), [v5 proof](pcre-exact-root-r2-20261008/provenance/pcre-rss-phase-evidence-v5.json), [independent raw RSS reconciliation](r2-raw-rss-peak-reconciliation-20261008.json), [verifier read-back record](pcre-exact-root-r2-20261008/provenance/v5-verifier-rerun-20261008.json), and [historical trace diagnosis](../../qualification-handoff-2026-10-03/R13-whole-workload-memory-diagnosis-followup.md). |
| Current-source guards/readiness and C/Rust build/sanitizer evidence | **Partial pass; ordinary `libclamav` CTest failed; sanitizer incomplete** | Fresh 2026-10-08 checks from the frozen candidate root passed the source guard and readiness/acceptance test suites. The readiness status remains blocked: 604 capabilities, 147 bounded, 443 pending, 14 unsupported, 590 blocked, 80 parser-blocked; its status command exits 1 for this expected blocked state. Recomputed source manifest still matches `d67cc5a65efc10093e5521e79891463e62b955677fb7e6911d0809de7511c938`. The retained Sonic1 Release build log and CMake cache hashes still match; the log shows `clamav_rust_target` compiled and the build reached 100%, while the cache binds Release, tests, large-file defaults, and qualification-test options to the d67 source manifest with stable Rust. This confirms C/Rust compilation only: `largefile_pcre_pager_unit` passed 1/1, but ordinary `libclamav` CTest failed (CTest exit 8 / `check_clamav` exit 2). Its original CTest output has no explicit assertion failures; LZW decoding ran but no Check result was recorded, followed by Check 0.15.2 `punpack()` reporting a result message shorter than its decoded length. A later direct diagnostic log has six failures because `CVD_CERTS_DIR` was absent; the generated CTest property includes the expected cert path, so those six are not counted as CTest results. The CTest result-message cause remains unresolved. See [failure record](libclamav-ctest-failure-20261008.md). Sanitizer gate is untested because it requires nightly Rust with `-Zsanitizer=address`; the existing container has only stable, and the host has no Rust toolchain. The latest read-only refresh shows 24,867,876 KiB effective headroom against the fixed 50,331,648-KiB minimum; therefore the existing container is not eligible for another certified workload. See [latest admission refresh](sonic1-r2-read-only-admission-refresh-20261008.json). No software was installed. |
| Capability-specific cases and full parser/matcher/ingress matrix | **Untested / open** | No R2-wide matrix was run. The capability map specifies 1,814 required case IDs for 604 capabilities, but the acceptance-record TSV is header-only (0 evidence records). The focused pager test covers the cold-source, refault, shared/nested-map and incomplete-source path, not every parser, matcher, or ingress capability. |
| Authorized production CVD and private canary | **Blocked** | No authorized production CVD was available or used. R14's official-feed attempt with the candidate's 1.5.3-largefile-devel FreshClam received HTTP 403 and set a cooldown through 2026-10-08 23:18:05 UTC; the current clock check was 10:50:06 UTC, so no retry was made. The standard `/var/lib/clamav` path is absent. Official FreshClam guidance says 403 can indicate explicit blocking, an EOL version, or incorrect acquisition; it calls for a current ClamAV version and supported FreshClam/cvdupdate methods. The official release page shows 1.5.4, whose notes list fixes for several security issues affecting 1.5.3. This raises a source-security review before exposing the frozen candidate to production signatures; no CVD was copied or used. See [FreshClam FAQ](https://docs.clamav.net/faq/faq-freshclam.html) and [Cisco-Talos releases](https://github.com/Cisco-Talos/clamav/releases). |
| Real fanotify permission/denial/cleanup, resource/concurrency, release defaults, release gate | **Partial historical evidence; current-R2 gates open** | A retained 2026-10-07 Sonic1 fanotify run has detection-deny, clean-allow, and size-limit-deny cases with cleanup records; a separate clean case failed before observer readiness. Every case names source manifest `e5aed2a1…`, not frozen R2 `d67cc5a6…`. The `clean-private` label is not backed by explicit mount-namespace/propagation evidence in the preserved JSON. No R2 fanotify or concurrency evidence exists. Static defaults review is recorded below; no production package/default activation or final release gate has been approved. See [preserved historical fanotify receipt](historical-fanotify-fn20261007T1750Z/receipt.md). |

## R2 source and test artifacts

Source-only case inventory recheck against the frozen R2 source manifest:
`docs/largefile-capabilities.tsv` SHA-256
`5062a0331793dab328413ef7d3f78c2d55903afa1fbb9dce2bdb54ee5a344571`,
`docs/largefile-capability-case-map.tsv` SHA-256
`ead341ca8edcf14ec217debfba0ac3e1479645cc42befdf3eb095fcf2081d743`, and
`docs/largefile-acceptance-cases.tsv` SHA-256
`25ce9d0ff451fe22fcaea57f84a52004106c31d0f72dd569702d84a6ae306b4c` match
the retained source manifest. The map has 604 capability rows and 1,814
unique required case IDs; the acceptance-record TSV has zero data rows. This
is an inventory check, not case-execution or qualification evidence.

| Artifact | Path | SHA-256 / result |
|---|---|---|
| Deterministic source package | `r2-source-package-identity-reconciled.tar.gz` | `ef54f789649bea7d4c0a1ee57c555495e33ceccf0ca1d1f8b94a819f4ff5d5fe` |
| Source manifest | `r2-source-manifest-identity-reconciled.txt` | `d67cc5a65efc10093e5521e79891463e62b955677fb7e6911d0809de7511c938` |
| Release build log | `sonic1-r2-release-build.log` | `66eca7d859e8c0472c4496c5a7c077e801f39104201571ff27350f5e71fff9c2` — build exit 0 |
| CMake cache | `sonic1-r2-CMakeCache.txt` | `eefff7052ec008e86d0de9ebedc5de485dd64ad8ebe9d1a865292dd10a913355` |
| Current-source guards/readiness rerun | `current-source-static-gates-rerun-20261008.json` | `915d902e5031a7be29475a10026c8ce16b745533dd1b68fc33255951295ad0eb` — latest local source guards passed; readiness remains blocked; manifest unchanged |
| Production-CVD read-only inventory | `production-cvd-readonly-inventory-20261008.json` | `6516e1c2c3e0e0e3c0848c11928a080e24ad7318577c93e6cd794e9a843bb857` — standard DB paths absent; local preserved snapshots likewise contain only unit-test CVDs |
| Sonic1/R2 read-only admission snapshot | `sonic1-r2-read-only-admission-snapshot-20261008.json` | `727b435e1511c1d4e86ffedf172bdf0e9ce3ca7bb797ccc48f55332994317a55` — current R2 container has 24,867,916 KiB effective headroom vs 50,331,648 KiB required; read-only, not qualification evidence |
| Sonic1/R2 refreshed read-only admission snapshot | `sonic1-r2-read-only-admission-refresh-20261008.json` | `3cb523c6a4be5bb208a5c926515fd5adcc6bad12f7ebc46232dce5b39c0bd6b8` — 12:47:29–12:47:43 UTC; 24,867,876 KiB effective headroom vs 50,331,648 KiB required; read-only, not qualification evidence |
| Sonic1/R2 fixture-cache diagnostic | `sonic1-r2-fixture-cache-diagnostic-20261008.json` | `add5083107f072447d66969e742706b99f223c8c72851ec4a268aae5dd24af1c` — 12:51:42–12:52:03 UTC; exact-size fixture reported fully resident; cgroup predominantly file-backed; read-only, not qualification evidence |
| Focused CTest log | `sonic1-r2-pager-ctest.log` | `f657dae157ff4613e15fc30daec5ddb6b35fa18cbcd9afeb175ba420418d4c36` — 1/1 pass |
| Ordinary `libclamav` CTest failure record | `libclamav-ctest-failure-20261008.md` | `25c03b90ee3eb0cdf1563f87129c7e02535c6a241ebbdc3513ed1992c31843e8` — failed/incomplete; original CTest's LZW result unpacking unresolved; Check's tmpfile-backed no-fork protocol is narrowed but root cause remains unknown; later six failures are separated as direct-run environment diagnostics; raw Sonic1 hashes and paths recorded; no pass claimed |
| Custom seccomp profile | `sonic1-r2-seccomp-profile.json` | `71559f2121aed82810856bd23014389f6eb8fae40596407f71997868614533b7` — default deny plus constrained `userfaultfd` |
| Exact-size PCRE v5 proof | `pcre-exact-root-r2-20261008/provenance/pcre-rss-phase-evidence-v5.json` | `7aa90ad5e4cd0ec89b34d07d7b284985bdb81c78b67217f878cd0ba30d1d7e91` — verifier passed |
| Independent raw RSS peak and object-phase reconciliation | `r2-raw-rss-peak-reconciliation-20261008.json` | `4c7078786be3c0ba18f044efe699cbce14910fc64fb33890e9d4d91f7d113a82` — recomputes both raw TSVs and correlates each object's post-PCRE rows to its own final PCRE sequence; exact-root post-PCRE values are recorded separately; historical R13 continuation attribution remains unresolved |
| Read-only v5 verifier rerun | `pcre-exact-root-r2-20261008/provenance/v5-verifier-rerun-20261008.json` | `bf39d8db1a0018a1279b924f2b3c3eb61acf19b79323ae2b314338355d35b73f` — local copy lacks fixture; frozen verifier passed in existing R2 container against original read-only fixture |
| Exact-size preflight | `pcre-exact-root-r2-20261008/preflight.json` | `92c54972cf22655061eb681a7606449f09442db061c5be865f770c999efd3ca1` — 48-GiB cgroup, source identity, fixture, seccomp, host headroom |
| Fixture postflight identity check | `pcre-exact-root-r2-20261008/provenance/fixture-identity-postflight-20261008.json` | `de397fb3dd0818bc9e7785ff48bd226e177d58ef4a9da8898d985954100df411` — current read-only SHA matches preflight; not an acceptance row |
| Raw detection/continuation evidence | `pcre-exact-root-r2-20261008/{artifacts,provenance}/` | Reports, configs, process logs, 2,604/12,232 object-bound samples, phase files, resource rows, databases, context records, and container IDs; hashes are all bound by the v5 proof |

## Failed, stale, and misleading evidence

For the matching exact-size ZIP fixture, process logs show object 1 scanning
the extracted `prefix.bin`, then `cli_scanscript()` scanning the same
34,359,705,207-byte map in object 2 at recursion level 2. Object 2 is a
rescan context, not a second full-size archive member. The R2 continuation
post-PCRE maximum on object 2 is therefore distinct from the exact-size root
measurement, but not evidence of a second distinct 32-GiB subject.

- R1's exact-size memory pass remains valid only for R1. It is not evidence of
  R2's whole-workload memory behavior.
- The frozen R2 source tree itself contains a `qualification-evidence/` folder
  whose internal `provenance/source-manifest.txt` identifies the older c926
  source (`c9268d0b…e03ff`), not final R2 (`d67cc5a6…1c938`). Its execution
  plan also uses the earlier 40-GiB cgroup and says the stock proof verifier
  did not run, while its README title says “Sonic1 r2.” The older directory is
  included in the final R2 source manifest, so this is a bound but stale
  in-tree evidence bundle—not R2 qualification evidence. The authoritative
  final-R2 proof is the separate bundle linked above. The frozen source was
  left unchanged; any relabel/removal belongs in a later candidate and would
  require a new source identity.
- The first R2 Sonic1 package is preserved as `sonic1-source-package.tar.gz`
  with manifest `sonic1-source-manifest.txt`; those artifacts included an
  extra `libclamav/fmap.c.orig` sidecar and therefore did not match the clean
  local source package. They were not used for the R2 build. The corrected
  `source-clean` package now matches the local package and manifest exactly.
- The prior R1 `libclamav` Check failure is not resolved by the R2 focused
  pager pass. The R2 ordinary `libclamav` CTest failed (CTest exit 8;
  `check_clamav` exit 2). Its original CTest log has no assertion-failure
  records, but stderr confirms the LZW decoder ran and then Check emitted
  `Error in call to get_result`; no LZW case result was captured. Check 0.15.2
  source says its unpacker emits this when the decoded result-message length
  exceeds the available bytes. A later direct diagnostic contains six
  failures, but it ran without `CVD_CERTS_DIR`; the generated CTest properties
  include the expected certificate path, so those failures are diagnostic-only
  and do not characterize the CTest run. The reason for the CTest result
  message being short/inconsistent remains unknown. This is not evidence of a
  confirmed scanner crash or detection regression.
  See [R2 CTest failure record](libclamav-ctest-failure-20261008.md), which
  includes hashes and the durable Sonic1 log paths.
- The current-R2 exact-size PCRE memory pair is a focused pass only. Its
  continuation consumed nearly the full logical and temporary budgets, and
  the detection report's status/verdict text mismatch remains a schema-review
  item; neither caveat is hidden by the v5 memory-proof pass.
- The historical R13 continuation overage remains object-unbound after a
  fresh read-only rehash of its raw mirror. The matching RSS row at sequence
  7965 is 33,779,368 KiB at timestamp 1791064225402786430; sequence 7966,
  166.7 ms later, is 159,432 KiB. Both rows carry only the global `deep-parse`
  label. The process log shows object 1 scanning extracted `prefix.bin`,
  `cli_scanscript()` rescanning the same bytes as object 2, and later the
  exact-size root object 0, but has no timestamps; the phase-event file has
  only four global labels. The artifacts therefore cannot join the peak to
  either child scan context or object 0. The new R2 v5 proof attributes
  its own below-limit peak to root object 0; it does not retroactively identify
  the historical R13 peak. Raw mirror hashes match the retained receipt
  (`RSS 6fe4ab00…`, process log `e77bff10…`, phase events `2346da2d…`).
- A fresh read-only query of the local MCP-SSH audit database found the
  historical continuation command job as `timed_out`, with a recorded start
  at `2026-10-03T21:29:59.689991834Z`, update at
  `2026-10-03T21:53:15.653282586Z`, remote PID `577328`, and the recorded
  Sonic1 container ID. Its schema retains job-level start/update/status and
  command metadata, not timestamped output chunks or per-line scanner events.
  The RSS peak timestamp converts to `2026-10-03T21:50:25.402786430Z`, about
  1,225.7 seconds after job start—roughly 25.7 seconds beyond the 1,200-second
  command limit. The scan report separately records 1,399,618 ms elapsed.
  These clocks establish timing context around the timeout, but still cannot
  associate the peak with the `prefix.bin` scan contexts (objects 1/2) versus
  root object 0; the historical object-attribution question remains unresolved.
- A missing nightly Rust sanitizer toolchain is a dependency blocker, not a
  sanitizer pass. No install was attempted.
- A fresh read-only search of retained Sonic1 build directories found older
  sanitizer/build manifests, but none matches the frozen R2 source manifest
  `d67cc5a65efc10093e5521e79891463e62b955677fb7e6911d0809de7511c938`:
  `/qualification/clamav32gb-v4-fmapabi-rust-asan-20261006/source-manifest.txt`
  and the 2026-10-06 `build-fmapabi-asan-ubsan/source-manifest.txt` both hash
  to `c9268d0b58fbc2c1f073ae7a37862aa3a8e9737813a87ed7497066807e5e03ff`;
  that tree's `build-release/source-manifest.txt` hashes to
  `e5aed2a179bf651c5b8950d0484abe160fc6fd7ba72cbb33c17e187aef6c5147`; and
  the older `...pager-integrity-v1/build/source-manifest.txt` hashes to
  `76a3cf52df1f4f8281d5a541f35b4b04f568a5d3fb633016e41def8c29209b21`.
  These artifacts cannot satisfy current-R2 sanitizer or build evidence.

No Git push or destructive cleanup was performed. The current candidate,
package, logs, cache, and seccomp JSON are preserved locally for review.

## 2026-10-08 current-source/readiness refresh

- Recomputed the candidate source manifest to
  `/private/tmp/codex-r2-manifest-verification-20261008.txt`; its SHA-256 is
  unchanged at `d67cc5a65efc10093e5521e79891463e62b955677fb7e6911d0809de7511c938`.
- `sh tools/largefile_source_guards.sh` passed when invoked from the candidate
  root. An earlier invocation from the parent workspace produced a misleading
  failure because the script's final `awk` opens `clamonacc/client/socket.c`
  relative to the caller's working directory. No candidate source was changed.
- `sh tools/largefile_release_readiness.sh --status` passed its guard,
  capability-map, record-schema, and readiness test suites. The reported
  release state is still `blocked` (0 qualified, 147 bounded, 443 pending,
  14 unsupported, 590 blocked, 80 parser-blocked); this is not a release pass.
- Read-only Sonic1 inspection found the existing qualification container's
  only process is `sleep infinity`. Four stale MCP job records still claimed
  that work might be running, but their recorded host PIDs were absent and the
  named old container was not present. No job was canceled or signaled.
- The existing container reports 198 GiB free on `/evidence`, but only 65 MiB
  on `/tmp`. It has GCC 12.2, CMake 3.25.1, and Rust/Cargo 1.97.1, but only
  the stable Rust toolchain. The host has no `rustup`, `clang`, or `gcc`. The
  required sanitizer gate therefore still needs an uninstalled nightly Rust
  toolchain; no install or sanitizer build was attempted.
- A follow-up read-only search as the container's build user found only the
  stable Rust 1.97.1 binaries under `/home/clamdev` and `/usr/local/rustup`;
  `/root` was not readable to that identity. No alternate nightly was found
  in the searched build-user/common toolchain paths, and no privilege change
  was attempted.
- Sonic1's seven-image Docker inventory contains `clamav-32gb:dev-current`
  and `rust:1.97-bookworm`, but no nightly-tagged or sanitizer-specific image.
  The inventory was read-only; no image was pulled, created, or started.

## Capability-matrix gap inventory

Static inspection of the frozen candidate's checked-in case map found 604
capabilities and 1,814 required, unique case IDs. The acceptance-record file
`docs/largefile-acceptance-cases.tsv` contains only its 35-column header, so
none of those IDs has an evidence record on this candidate. The readiness
tests verify map/schema integrity; they do not prove that the mapped cases ran.

| Capability kind | Capabilities | Required case IDs |
|---|---:|---:|
| library | 429 | 1,287 |
| parser | 80 | 310 |
| feature | 41 | 82 |
| matcher | 17 | 49 |
| unsupported policy | 14 | 14 |
| clamd | 11 | 33 |
| clamdscan | 8 | 24 |
| clamscan | 2 | 6 |
| on-access | 1 | 6 |
| milter | 1 | 3 |

This makes blocker 3 a genuine execution-and-evidence gap, not a missing-map
problem. It remains untested; no parser, matcher, ingress, canary, or fanotify
workload was launched during this audit.

The existing exact-size PCRE proof must not be treated as completing the
capability row: `matcher:pcre` requires `exact-tail`, `limit`, and `fault`
records. The proof gives strong exact-tail memory evidence, but there is no
capability-bound acceptance record for it, and the limit/fault records are
also absent. Its sanitizer status is separately unqualified.

The R2 PCRE proof cannot simply be relabeled into that acceptance TSV. Static
inspection found that the checked-in acceptance-record producer maps clamscan,
clamd, and clamdscan workloads, but has no `matcher:pcre` workload mapping.
The record validator also requires the source/build/config/oracle/database
artifacts and either retained fixture bytes or before/after input-identity
evidence that binds the fixture hash. The R2 bundle retains the fixture hash
and raw proof, but not the 32-GiB fixture bytes or those service-input files.
Thus the v5 verifier remains valid as a separate PCRE-phase proof, while a
valid capability record still needs a purpose-built source-bound producer and
the required retained fixture/input identity; no record was fabricated.

The v5 proof does contain the expected and observed exact-tail signature
`PcreZipTail32G.UNOFFICIAL` at offset `34359738091`. However, the raw detection
report says `status=0`, `status_name="No viruses detected"`,
`verdict=2`, and `completion="DETECTION_TERMINATED"`; it records
`last_alert` but omits `last_alert_offset`. The frozen acceptance validator
requires a root-input structured report with matching `completion`,
`last_alert`, and exact `last_alert_offset`. Consequently neither the raw
report nor a simple TSV relabel can create a valid `matcher:pcre:exact-tail`
record. This is a report/schema reconciliation gap, not evidence of a confirmed
detection regression. `matcher:pcre` still lacks its capability-bound
`exact-tail`, `limit`, and `fault` records, and no producer was relabeled or
modified in the frozen R2 candidate.

On 2026-10-08, after the R2 run, a read-only SHA-256 pass over the exact
32-GiB fixture path took 148,228 ms and matched the preflight hash
`450fa6814ec1c650461db9ae0fad6288aaa6d220642a00c2421d381eca99d85a`.
The same recorded container/image was verified, `/qualification` remained a
read-only `rprivate` bind, and the file stat showed the recorded 32-GiB size,
inode 25, and unchanged mtime `2026-10-03T06:48:47Z`. This is useful
post-run identity corroboration and is preserved in
`pcre-exact-root-r2-20261008/provenance/fixture-identity-postflight-20261008.json`;
it is not a retroactive scan trace and does not create an acceptance row.
`matcher:pcre` still lacks the capability-bound `exact-tail`, `limit`, and
`fault` records, and no producer was relabeled or modified in the frozen R2
candidate.

The frozen candidate also contains stale status prose: `README.md` says 601
capabilities, while `docs/largefile-capabilities.tsv` and the current status
report have 604; the roadmap still describes the R04 case-map/record files as
not yet existing even though the map and header-only record file are present.
These documents were left unchanged to preserve the candidate manifest and
must be reconciled in a later candidate before the final release review.

## 2026-10-08 follow-up — separate current-source attempt, manifest 62f4dd75

This is not the earlier complete R2 pair on manifest `d67cc5a…`; it is a
separate package/source identity. The Release build succeeded. One
user-authorized detection leg on the exact 34,359,738,368-byte root completed:
raw RSS sample 1531 binds the 31,970,388-KiB whole-workload and PCRE peak to
root object 0, recursion 0, and the exact root subject length. Root
post-PCRE RSS was 54,768 KiB. These figures satisfy the three unchanged RSS
limits for that detection leg only.

The continuation leg was safety-stopped on physical Sonic1 while the existing
container cgroup was near its 48-GiB memory cap, mostly from charged file cache.
Its trace measured a 125,472-KiB whole-workload peak, but the scan has no final
report and the scanner was explicitly terminated. The resource row's 7,909
samples cover nested object 1 (`prefix.bin`, 34,359,705,207 bytes), not the
exact-size root; its phase sidecar's `complete` marker is contradicted by the
missing report and truncated process log. Staging peaked 66,322 bytes below
the distinct 64-GiB temporary ceiling. This continuation is incomplete, not a
pass. The local package and raw records are preserved with checksums in
[`current-source-62f4dd75`](current-source-62f4dd75/pcre-exact-root-20261008/receipt.md).

Accordingly, the earlier d67 exact-pair pass remains narrowly valid only for
that manifest. It does not qualify this 62f4dd75 source package or frozen
candidate `c9268d0b…`; blocker 1 remains partial/open at roadmap scope. No new
workloads were started after the stop.

## 2026-10-08 live safety check after PCRE-test approval

- The user approved one isolated memory/PCRE qualification using the constrained
  `userfaultfd` seccomp exception and emphasized that Sonic1 is physical
  hardware. The exact-size R2 detection/continuation pair and proof already
  existed, so no duplicate scan, container creation, restart, stop, host setting
  change, cache reclaim, software install, or cleanup was performed. The raw
  RSS was instead re-read and correlated by object ID and sequence; the
  corrected root/nested post-PCRE distinctions are recorded in the R2 receipt
  and [raw RSS reconciliation](r2-raw-rss-peak-reconciliation-20261008.json).
- At 2026-10-08 13:16 UTC, Sonic1 reported 66,800,082,944 bytes total RAM,
  61,474,365,440 bytes available, and no swap. The existing qualification
  container `16fbcf7bb885516e711aa59b475d62b4f7460e9045b6de131de5e8daf17f7c5d`
  was running only `sleep infinity`. Its read-only source mount, isolated
  network, read-only root filesystem, custom seccomp setting, and bounded
  memory cgroup were left unchanged. Exact cgroup values were
  `memory.current=26,075,062,272` and `memory.max=51,539,607,552` bytes, leaving
  24,867,720 KiB—below the fixed 50,331,648-KiB admission minimum. Despite
  ample host-level available RAM, that container is not eligible for another
  certified workload; no attempt was made to reclaim file cache or bypass the
  guard.

## 2026-10-08 static release-defaults audit

- After this audit's evidence-index edits, rerunning the frozen candidate's
  source-manifest generator produced a byte-for-byte match with
  `r2-source-manifest-identity-reconciled.txt` and the unchanged digest
  `d67cc5a65efc10093e5521e79891463e62b955677fb7e6911d0809de7511c938`.
  The R2 candidate itself remains frozen.

- `CMakeOptions.cmake` defaults `ENABLE_LARGE_FILE_DEFAULTS` to `OFF`;
  `CMakeLists.txt` permits enabling it only on Linux x86-64. This is an
  intentional qualification gate, not evidence that ordinary builds use the
  large-file defaults.
- With that option enabled, `libclamav/default.h` selects the roadmap values:
  32-GiB file/stream/on-access and contiguous/PCRE limits, 64-GiB logical
  scan and temporary limits, 4-hour scan time, one clamd/on-access worker,
  queue size 2, and `AlertExceedsMax=yes`. Matcher work remains capped at
  256 GiB. The R2 qualification build cache confirms Release mode,
  `ENABLE_LARGE_FILE_DEFAULTS=ON`, tests ON, and the qualification test ON;
  this identifies the tested build configuration, not a shipped release.
- A fresh read-only `rustup toolchain list` in the same Sonic1 container still
  reports only `stable-x86_64-unknown-linux-gnu`. The frozen
  `tools/largefile_runtime_gate.sh` requires the sanitizer toolchain name to be
  `nightly` and Rust flags to include `-Zsanitizer=address`; the corresponding
  workflow installs nightly. No stable-toolchain workaround is equivalent,
  no toolchain was installed, and the Rust sanitizer gate remains untested.
- Several checked-in sample-config annotations are not conditional on the
  build option and therefore describe upstream values even for a build with
  large-file defaults enabled. Examples include `clamd.conf.sample`'s
  MaxThreads 10 vs 1, MaxQueue 100 vs 2, MaxScanSize 400M vs 64G, MaxFileSize
  100M vs 32G, AlertExceedsMax no vs yes, OnAccessMaxFileSize 5M vs 32G, and
  OnAccessMaxThreads 5 vs 1. Its PCREMaxFileSize comment is already
  conditional, but other comments remain static. These are documentation
  mismatches to fix in a later candidate; no frozen-candidate file was changed.
- Static review of `tools/largefile_fanotify_capture.py` confirms the real
  permission-event capture must run as root against an already-mounted private
  test filesystem. The runtime runner controls clamd, clamonacc, an observer,
  and a non-root actor, then checks daemon health and socket/PID cleanup. No
  private host mount was established or created for this audit; do not treat
  the host fanotify requirement as covered by container-only tests.
- A read-only Sonic1 `findmnt` check identifies
  `/tmp/clamav-qualification-disk-lv-v1` as ext4 on
  `/dev/mapper/ubuntu--vg-clamav_qualification_v1`, currently `shared`
  propagation. It is not the private mount required by the capture helper.
  No `unshare`, remount, or fanotify command was run; an isolated private-mount
  setup needs a separately approved, root-scoped test procedure.
- No actual release package was inspected, and no final release gate was run.
  The gate remains premature while capability records, sanitizer evidence,
  production CVD/canary, fanotify, and resource/concurrency evidence are open.
- A read-only `--help` invocation of the existing R2 Release `clamscan`
  returned exit 0 and identified version `1.5.3-largefile-devel`, but prints
  only generic option descriptions, not resolved numeric defaults. It did not
  scan input, so the values above remain source/build-configuration evidence,
  not a runtime-default assertion from a shipped binary.
- The approved custom-seccomp pager setup is already represented by the
  hash-verified R2 receipt/profile and the exact-size PCRE proof. No duplicate
  workload was started on Sonic1 for this approval. The existing profile has
  `SCMP_ACT_ERRNO` as its default action, retains the standard OCI syscall
  allow rules, and adds the pager-specific `userfaultfd` rule constrained to
  argument 0 equal to 526337; it is not `seccomp=unconfined`.
- Inspection of the frozen `tools/largefile_runtime_gate.sh` shows that the
  sanitizer is integrated into the full release workload, not exposed as a
  C-only sanitizer mode: the gate runs release POC/file and stdin cases, the
  32-GiB `32g-edge.bin` concurrency case at 1/2/4 workers, and (when a
  sanitizer scanner is supplied) the sanitizer POC corpus plus sparse
  BigTIFF scan. It requires at least 48 GiB effective memory headroom and
  fixes the temporary-space budget at 64 GiB. Therefore no partial invocation
  was used to imply sanitizer qualification; no new workload was started.
- A fresh read-only `ps -eo pid,ppid,args` in the identified container found
  PID 1 as `sleep infinity`, with no active build or scan. It also showed two
  defunct `sleep` children and one defunct `check_clamd` child; these were left
  untouched. Container provenance still identifies the same running container
  and read-only `/qualification` mount.

## 2026-10-08 physical-host safety recheck

- After the operator emphasized that Sonic1 is real hardware, no qualification
  workload, build, cleanup, mount change, or container lifecycle operation was
  started. The already-authorized custom-seccomp exact-size PCRE pair is the
  R2 pair recorded above; it was not repeated.
- A fresh read-only MCP-SSH connection check passed all phases for `sonic1` /
  `sonic1-camera-key`. Docker provenance matched the R2 preflight exactly:
  container ID `16fbcf7bb885516e711aa59b475d62b4f7460e9045b6de131de5e8daf17f7c5d`
  and image ID `sha256:c0c10e2d6e6675c201dc657276543462de64896e53ae44cb9ba725a3a12d86df`.
  `/qualification` is a read-only, private-propagation bind of
  `/tmp/clamav-qualification-disk-lv-v1`; `/evidence` is read-write and backed
  by `/tmp/clamav-qualification-disk-lv-v1/clamav-fmap-abi-fix-r1-pcre-20261008`.
  This parent directory naming does not change the R2 source identity; the
  retained R2 proof records the same container ID and its R2 evidence paths.
- A typed, read-only `ps` inside that container found PID 1 `sleep infinity`,
  no active build or scanner, two defunct `sleep` children, and one defunct
  `check_clamd` child. No processes or host files were altered.

## 2026-10-08 frozen-candidate revalidation

- From the frozen R2 candidate root, `sh tools/largefile_source_guards.sh`
  completed with exit 0, including the 604-entry capability manifest check,
  release-readiness tests, acceptance/schema tests, PCRE evidence verifier
  tests, and the final `large-file source guards passed` result.
- `sh tools/largefile_release_readiness.sh --status` returned exit 1 and
  `release_readiness=blocked`, as expected: 604 total, 0 qualified, 147
  bounded, 443 pending, 14 unsupported, 590 blocked, and 80 parser-blocked.
  This is a current blocked-status report, not a gate pass.
- Regenerated the Git-less source manifest in `/private/tmp` and byte-compared
  it with the retained R2 manifest. They match exactly at
  `d67cc5a65efc10093e5521e79891463e62b955677fb7e6911d0809de7511c938`; the
  preserved deterministic source package remains
  `ef54f789649bea7d4c0a1ee57c555495e33ceccf0ca1d1f8b94a819f4ff5d5fe`.
  No frozen-candidate source file changed during these checks.
- A fresh read-only `rustup toolchain list` in the same, provenance-verified
  Sonic1 container reports only `stable-x86_64-unknown-linux-gnu`; no nightly
  sanitizer toolchain is already available. No install or toolchain change
  was attempted.
- A fresh read-only host/container snapshot found `MemAvailable=61,472,346,112`
  bytes and no swap on Sonic1, but the existing R2 container's cgroup v2
  `memory.current=26,074,861,568` and `memory.max=51,539,607,552` leave only
  `24,867,916 KiB` effective headroom under the frozen host-preflight formula,
  below its fixed `50,331,648 KiB` requirement. `memory.stat` reports about
  26.0 GB file-backed and 0.2 MB anonymous memory; this is an observation, not
  proof of what populated those pages or that they can be safely reclaimed.
  The 12:47 refresh reverified the same container/image and mounts but did not
  re-enumerate processes. `/qualification` remains read-only and `/evidence`
  read-write. No cache drop, container update,
  restart, new container, install, or workload was performed. A new run must
  first pass a fresh admission check in an environment satisfying the unchanged
  48-GiB effective-headroom contract. See
  [read-only admission snapshot](sonic1-r2-read-only-admission-snapshot-20261008.json).
- In a 12:47:29–12:47:43 UTC read-only refresh, Sonic1 reported 61,477,036,032
  bytes `MemAvailable` and no swap. The provenance-verified R2 container's
  cgroup reported `memory.current=26,074,902,528` and
  `memory.max=51,539,607,552`, leaving 24,867,876 KiB effective headroom under
  the unchanged host-preflight formula—25,463,772 KiB short of admission.
  Docker reported 23.95 GiB / 48 GiB. Cgroup `oom` and `oom_kill` were zero;
  the cumulative `max` event counter is recorded without attribution because
  no baseline was captured. This is an admission failure, not qualification
  evidence; no workload or host/container state change occurred.
- A source-only recheck of the frozen runtime gate confirms it requires exactly
  50,331,648 KiB and the host preflight computes effective availability as
  `min(MemAvailable, memory.max - memory.current)`. The existing container's
  `memory.max` is exactly 51,539,607,552 bytes (48 GiB), while `memory.current`
  is nonzero. Therefore cache reclaim in this container cannot produce the
  required 48 GiB of headroom; the earlier proposed reclaim is withdrawn. A
  separately isolated container with a memory ceiling above 48 GiB and low
  initial usage is required, and must pass fresh admission before any workload.
  No container was created or changed.
- A grouped 12:51:42–12:52:03 UTC read-only diagnostic found the exact 32-GiB
  fixture reports all 8,388,608 pages / 32G resident via `fincore`. At the
  same time cgroup `memory.current` was 26,075,201,536 bytes, of which
  `memory.stat:file` was 26,023,219,200 bytes (`active_file` 25,198,747,648;
  `anon` 192,512). Against `memory.max=51,539,607,552`, cgroup-only headroom
  was 24,867,584 KiB—at least 25,464,064 KiB below the fixed 48-GiB gate,
  regardless of host-side availability. The process inventory showed PID 1
  idle in `sleep infinity` plus two defunct `sleep` children and one defunct
  `check_clamd`, each at 0
  RSS; no live scanner was present. This supports retained file-cache
  pressure—not live scanner RSS—as the current cgroup headroom issue, but
  `fincore` is host page-residency evidence and does not prove those exact
  pages are exclusively charged to this cgroup. It does not resolve the
  historical R13 peak attribution. No cache control, container mutation, or
  workload was attempted. See
  [fixture-cache diagnostic](sonic1-r2-fixture-cache-diagnostic-20261008.json).
- Rehashed the retained Sonic1 Release build log, CMake cache, and focused
  pager CTest log; all match the recorded digests. The build log reaches 100%
  with the scanner and remaining targets built, and CTest reports the focused
  pager test passed 1/1. Static inspection of `largefile_runtime_gate.sh`
  confirms the sanitizer gate additionally requires a nightly Rust suite,
  an ASan-instrumented Rust archive and native compile graph, and runs the
  sanitizer corpus plus the sparse BigTIFF case. The old Release/test logs
  do not satisfy those sanitizer requirements; none was relabeled as a pass.
- Rehashed the retained R13 continuation trace, process log, and phase-event
  mirror in the sibling MCP-SSH audit directory. Their digests still match the
  original receipt (`6fe4ab00…476d`, `e77bff10…7d99`, and `2346da2d…5c5d1`).
  The 7965 peak row remains global `deep-parse`; the process log places the
  `prefix.bin` script-scan context (object 2) and later root object 0 in that
  global phase, and the event
  file still contains only four global labels. This confirms the archived
  R13 continuation peak cannot be assigned to either object from retained
  evidence; the exact peak timestamp appears only in the RSS row and narrative
  receipts, not in another per-object event record in the retained plain-text
  mirror. The separate R2 proof attributes only the new R2 run's peak.

## 2026-10-08 historical fanotify source comparison

- Compared the preserved `fn20261007T1750Z` source manifest
  (`e5aed2a179bf651c5b8950d0484abe160fc6fd7ba72cbb33c17e187aef6c5147`)
  against frozen R2 (`d67cc5a65efc10093e5521e79891463e62b955677fb7e6911d0809de7511c938`),
  matching complete manifest paths rather than whitespace-delimited fields.
  The manifests have the same path set; ten existing paths have different
  content hashes.
- Changed paths are `docs/largefile-inventory.tsv`,
  `docs/largefile-qualification-evidence-index-2026-10-03.md`,
  `libclamav/fmap.c`, `libclamav/fmap.h`, `libclamav_rust/src/lib.rs`,
  `libclamav_rust/src/sys.rs`, `tools/largefile_pcre_phase_evidence.py`,
  `tools/largefile_pcre_phase_evidence_test.py`,
  `tools/largefile_source_guards.sh`, and `unit_tests/check_clamav.c`.
- No paths whose names identify fanotify, on-access, or clamonacc changed.
  The shared fmap layer did change: `libclamav/fmap.c` changed from
  `936df3c54ffe2380f359a15a4cfe64062a14e63f6213ad0340f985a2a70f01b4` to
  `f5265f59f58d96b7f23bb5377ab2e5e3a9eb58951dc5ede23ad62049767ded3f`, and
  `libclamav/fmap.h` changed from
  `d73e3a101939814a1dbb0b04a926c09e5b838b2251d90ebdd7a6d6b20c84b94f` to
  `9989d1ad010fda783143d6a962cbd30382cc80c8b81fcc10bf4025f348615ef1`.
  This narrows the source delta but does not establish behavioral
  equivalence: fmap is used beneath file scanning, and the
  qualification record is bound to the complete source manifest. Therefore
  the October 7 cases remain historical evidence only and must not be counted
  as R2 fanotify qualification. No source or remote host was changed and no
  workload was run for this comparison.
