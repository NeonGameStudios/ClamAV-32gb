# Historical Sonic1 fanotify evidence — not current-R2 qualification

**Run:** `fn20261007T1750Z`  
**Original location:** `/tmp/clamav-qualification-disk-lv-v1/fn20261007T1750Z`  
**Status:** Selected original records preserved locally; stale-source evidence only.

The per-case provenance records identify source manifest
`e5aed2a179bf651c5b8950d0484abe160fc6fd7ba72cbb33c17e187aef6c5147` and
source root
`/tmp/clamav-qualification-disk-lv-v1/clamav32gb-v4-fmapabi-repair-20261006`.
This is not the frozen R2 source manifest
`d67cc5a65efc10093e5521e79891463e62b955677fb7e6911d0809de7511c938`.

| Case | Recorded outcome | Cleanup / qualification note |
|---|---|---|
| `detection` | `DETECTION_TERMINATED`; permission response `FAN_DENY`; non-root actor observed `EACCES` and did not open the fixture | Health checks passed; cleanup complete; clamd, clamonacc, and observer exited 0; PID and socket absent |
| `clean-private` | `COMPLETE`; permission response `FAN_ALLOW`; non-root actor opened the fixture | Health checks passed; cleanup complete; all started processes exited 0; PID and socket absent. The case label says `clean-private`, but the preserved JSON does not include mount-namespace or mount-propagation evidence, so private isolation is not independently established here. |
| `clean` | No scan result; the fanotify observer exited before readiness with status 1 | Cleanup complete; clamd exited 0; PID and socket absent. This case failed. |
| `limit` | `LIMIT_INCOMPLETE`; `MaxFileSize 1K`; permission response `FAN_DENY`; actor did not open the fixture | Health checks passed; cleanup complete; clamd, clamonacc, and observer exited 0; PID and socket absent |

The referenced CMake cache reports Release mode and
`ENABLE_LARGE_FILE_DEFAULTS=ON`; its `CMAKE_HOME_DIRECTORY` matches the
recorded source root. Its path contains a `c9268` label, which is not itself a
source identity. The source manifest remains the authoritative identity for
these case records.

The selected source manifest, CMake cache, and case JSON records were read
from Sonic1 without modifying the host. All 17 local files match their remote
SHA-256 values listed in `SHA256SUMS`.

These results provide partial historical fanotify behavior and cleanup
evidence only. They do not qualify the frozen R2 source, prove private mount
isolation from the retained JSON, cover concurrency/resource limits, or
complete the release gate. No new workload was run for this reconciliation.
