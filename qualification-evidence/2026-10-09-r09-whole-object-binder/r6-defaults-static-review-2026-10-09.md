# R6 actual-release defaults — preliminary static review

**Disposition:** Static source review only. Not release approval, not a runtime
default test, and not a change to the frozen R6 candidate.

## Build switch and effective large-file profile

`CMakeOptions.cmake` keeps `ENABLE_LARGE_FILE_DEFAULTS` **OFF by default**;
`CMakeLists.txt` permits it only for Linux x86-64. The R6 Sonic1 ASan/UBSan
build explicitly enabled both `ENABLE_LARGE_FILE_DEFAULTS=ON` and
`ENABLE_LARGE_FILE_QUALIFICATION_TEST=ON`, so its binaries exercised the
large-file compile-time profile. That does not make the repository's default
build or a production release build use this profile.

In `libclamav/default.h`, the enabled profile sets:

| Setting | Large-file default | Review note |
| --- | ---: | --- |
| `MaxFileSize`, `PCREMaxFileSize` | 32 GiB | Exact-size PCRE pair is measured, but the full parser/ingress matrix is open. |
| `MaxScanSize` | 64 GiB | Shared logical-content budget; keep separate from file and matcher limits. |
| `MaxMatcherWork` | 256 GiB | Cumulative matcher-work budget, not an RSS allowance. |
| `MaxTemporarySize` | 64 GiB | R5 continuation passed by only 66,322 bytes; little staging headroom is demonstrated. |
| `MaxScanTime` | 4 hours | Long timeout is deliberate for large inputs but increases resource-retention exposure; deadline/cancellation evidence remains open. |
| `MaxThreads`, `MaxQueue` | 1, 2 | Matches the roadmap's single-worker/two-item scheduling target; runtime queue proof is still required. |
| `OnAccessMaxFileSize`, `OnAccessMaxThreads` | 32 GiB, 1 | Real permission/denial/cleanup behavior remains untested. |
| `OnAccessPrevention`, `OnAccessDenyOnError` | disabled, disabled | No permission blocking is enabled implicitly; when prevention is explicitly selected, source logic forces fail-closed handling for incomplete/resource/parser/transport errors. Real kernel behavior is still untested. |
| `AlertExceedsMax` | enabled | Must not turn incomplete scans into clean outcomes; ingress matrix remains open. |

`ConcurrentDatabaseReload` remains enabled by its independent default in
`common/optparser.c`; its documentation says a second scanning engine is
temporarily resident and costs more RAM. This is a concrete concurrency/memory
interaction to include in the later resource test. Existing exact-root RSS
proof does not establish the combined peak during a database reload.

## Configuration-sample discrepancy

`etc/clamd.conf.sample` still documents non-large-file values for
`MaxScanTime` (120,000 ms), `MaxScanSize` (400 MiB), `MaxFileSize` and
`StreamMaxLength` (100 MiB), `MaxEmbeddedPE` and `MaxHTMLNormalize` (40 MiB),
`MaxHTMLNoTags` (8 MiB), `MaxScriptNormalize` (20 MiB), `MaxZipTypeRcg` (1 MiB),
`MaxThreads` (10), `MaxQueue` (100), `OnAccessMaxFileSize` (5 MiB), and
`OnAccessMaxThreads` (5). It says `AlertExceedsMax` defaults to no while the
large-file profile enables it. The sample's PCRE comment is conditional, but
most other comments are not. `MaxMatcherWork`, `MaxTemporarySize`, and
`MaxContiguousSize` also have no dedicated entries in the sample. If a release
enables the large-file compile-time profile by default, these comments and
omissions must be reconciled with the actual build profile and generated
startup capability report before release. This note does not edit the frozen
candidate or claim that the sample is the only consumer-facing surface needing
review.

## Remaining review gates

- Keep `ENABLE_LARGE_FILE_DEFAULTS` off in repository defaults until R11–R14
  requirements are satisfied, as the roadmap specifies.
- Reconcile the sample/config/manual/API defaults against the exact candidate
  and verify the generated capability manifest from the eventual release
  build.
- Measure database reload overlap, one-worker queue behavior, temporary-disk
  headroom, cancellation/deadline cleanup, and real fanotify permission
  outcomes before deciding whether the 32-GiB profile is safe as a release
  default.
- Rerun the complete release gate only against the final immutable candidate;
  this static review does not satisfy that gate.
