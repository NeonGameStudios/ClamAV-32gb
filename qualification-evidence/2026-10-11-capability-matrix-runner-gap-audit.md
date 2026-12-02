# Capability-matrix runner gap audit — 2026-10-11

## Source identity

The live Sonic1 container was revalidated before reading the frozen matrix.
Its `/workspace/source` mount is read-only and its `provenance/source-content.sha256`
has SHA-256
`706cee31cedbb130da45b8571880e5bdab7b9057049c818f15c148023a839914`.
The matching files in the local R4 derived-source directory were checked by
SHA-256 against the frozen mount, so the inventory below is bound to the
frozen candidate rather than the different top-level local tree.

| Frozen matrix file | SHA-256 |
| --- | --- |
| `docs/largefile-capability-case-map.tsv` | `ead341ca8edcf14ec217debfba0ac3e1479645cc42befdf3eb095fcf2081d743` |
| `docs/largefile-capabilities.tsv` | `5062a0331793dab328413ef7d3f78c2d55903afa1fbb9dce2bdb54ee5a344571` |
| `docs/largefile-acceptance-cases.tsv` | `25ce9d0ff451fe22fcaea57f84a52004106c31d0f72dd569702d84a6ae306b4c` |
| `tools/largefile_acceptance_cases.py` | `2083d355422af6d5f00f64ae26fefc300c0b1cd22f2bc29b02d935eb07bb8ada` |
| `tools/largefile_acceptance_case_producer.py` | `9f4fc1b103ecdd2685fd3c28a29de238d4dc522021e974ee4633e1ce0638185a` |
| `tools/largefile_runtime_acceptance_case_producer.py` | `dae2160f89e913df1f039f10401642942c563f4c8108c09b26d02b10fa1c6b9c` |
| `tools/largefile_development_acceptance_capture.py` | `2dd055c70cb09290fb72e9f4a8b7802d7f3ff726baf5a47cd106d7598090a574` |

## Required coverage and recorded results

The case map contains 604 capability rows and 1,814 required case IDs. Counts
by capability kind are:

| Kind | Capabilities | Required cases |
| --- | ---: | ---: |
| `library` | 429 | 1,287 |
| `parser` | 80 | 310 |
| `matcher` | 17 | 49 |
| `feature` | 41 | 82 |
| `clamd` | 11 | 33 |
| `clamdscan` | 8 | 24 |
| `clamscan` | 2 | 6 |
| `on-access` | 1 | 6 |
| `milter` | 1 | 3 |
| `unsupported` | 14 | 14 |
| **Total** | **604** | **1,814** |

`docs/largefile-acceptance-cases.tsv` has one line: its header, with zero
acceptance records. The 36 development service-capture records recorded
elsewhere are not rows in this frozen R04 file and do not satisfy this matrix.

## Existing producer scope

Static inspection of the producers in the frozen source shows:

- `largefile_runtime_acceptance_case_producer.py` explicitly binds only listed
  `clamscan` file/stdin detection and limit cases.
- `largefile_acceptance_case_producer.py` has ten explicit service-workload
  labels in `WORKLOAD_CAPABILITIES`, covering a narrow set of clamscan, clamd,
  and clamdscan ingress operations. Several are specifically production-CVD
  workloads.
- These producers do not by themselves bind the 429 library, 80 parser, 17
  matcher, 41 feature, on-access, milter, or unsupported-policy case rows.
  Existing unit suites and schema tests are useful component evidence, but
  they are not a substitute for capability-bound R04 records.
- The frozen-derived source already has generic per-case aggregation and
  evidence binding in `tools/largefile_case_bundle.py`, backed by
  `largefile_case_roots_test.py`. In the R4-fixed package
  (`0777cba99b2f53ee4168419a067ea9a6c1bee0028b808410748c0842b5c6fabb`), the
  bundler, its test, and its acceptance/resource validator dependencies were
  hash-checked against the package. Its focused unit suite passed 12/12
  locally and is also present in the successful 32/32 Sonic1 C/C++ ASan+UBSan
  CTest log (`largefile_source_guards` invokes it). It copies only listed
  artifacts, requires one private
  case row per input root and a common source identity, and validates the
  assembled record/resource bundle. This provides aggregation and validation,
  not case execution or outcome generation.

## Consequence and next engineering step

Blocker 3 is not just waiting for a CTest invocation. The source has a large
reviewed case map, an empty result table, and an existing generic evidence
bundler, but lacks case-specific execution adapters for most case kinds. The
next implementation step is to connect each required case to its exact
runner/test, fixture, expected completion/oracle, and measured evidence, then
use the existing bundle validator without changing required outcomes or
resource thresholds. The ingress cases that require production signatures
remain dependent on an authorized CVD.

This was a read-only matrix and producer audit. No source, matrix, or record
file was modified. The focused case-bundle unit suite ran locally with
temporary test fixtures; no ClamAV scan, database update, storage operation,
or container start occurred. The audit does not qualify any capability.

## Production-CVD presence check — 2026-10-11

A read-only Sonic1 `ls` check returned exit 2 because none of
`/var/lib/clamav/main.cvd`, `daily.cvd`, `main.cld`, or `daily.cld` exists.
The verified build-container provenance also shows no database bind mount.
This proves only that the conventional host path and current container mounts
do not provide a CVD; it does not rule out an authorized database elsewhere.
No download, update, or database change was attempted.
