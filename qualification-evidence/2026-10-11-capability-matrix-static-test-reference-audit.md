# Capability-matrix static test-reference audit — 2026-10-11

## Scope and source binding

This was a read-only inspection of the current `ClamAV-32gb` checkout. The
three acceptance-matrix files and four relevant producer/validator files
still have the hashes recorded in the frozen-source matrix audit:

| File | SHA-256 |
| --- | --- |
| `docs/largefile-capabilities.tsv` | `5062a0331793dab328413ef7d3f78c2d55903afa1fbb9dce2bdb54ee5a344571` |
| `docs/largefile-capability-case-map.tsv` | `ead341ca8edcf14ec217debfba0ac3e1479645cc42befdf3eb095fcf2081d743` |
| `docs/largefile-acceptance-cases.tsv` | `25ce9d0ff451fe22fcaea57f84a52004106c31d0f72dd569702d84a6ae306b4c` |
| `tools/largefile_acceptance_cases.py` | `2083d355422af6d5f00f64ae26fefc300c0b1cd22f2bc29b02d935eb07bb8ada` |
| `tools/largefile_acceptance_case_producer.py` | `9f4fc1b103ecdd2685fd3c28a29de238d4dc522021e974ee4633e1ce0638185a` |
| `tools/largefile_runtime_acceptance_case_producer.py` | `dae2160f89e913df1f039f10401642942c563f4c8108c09b26d02b10fa1c6b9c` |
| `tools/largefile_development_acceptance_capture.py` | `2dd055c70cb09290fb72e9f4a8b7802d7f3ff726baf5a47cd106d7598090a574` |

The acceptance-record table remains header-only: **0 records** for 1,814
required cases across 604 capabilities. On the current checkout,
`python3 -B tools/largefile_acceptance_cases.py --check-map` passed for all
604 capabilities, and `--check-records` accepted the schema with 0 records.
These read-only checks confirm map/schema consistency, not capability
execution or qualification. No case status was promoted.

## Existing test-name references in inventory prose

A static text count looked for identifiers matching `test_<name>` in the
capability inventory's evidence/required-work column. It is a navigation
hint, not proof that a test exists, is registered, passed on the frozen
source, or satisfies the corresponding R04 outcome contract.

| Kind | Capabilities | Rows naming at least one `test_*` | Rows with no such reference |
| --- | ---: | ---: | ---: |
| `library` | 429 | 298 | 131 |
| `parser` | 80 | 13 | 67 |
| `matcher` | 17 | 16 | 1 |
| `feature` | 41 | 0 | 41 |
| `clamd` | 11 | 0 | 11 |
| `clamdscan` | 8 | 0 | 8 |
| `clamscan` | 2 | 0 | 2 |
| `on-access` | 1 | 0 | 1 |
| `milter` | 1 | 0 | 1 |
| `unsupported` | 14 | 1 | 13 |

The current case-map suffix distribution is: `complete` 426,
`late-detection` 501, `fault` 441, `valid-complete` 75,
`malformed-confirmed` 75, `limit` 90, `enabled` 41,
`disabled-or-rejection` 41, `exact-tail` 15, ingress `clean-edge` 26,
`detection-edge` 26, `limit-edge` 26, `required-behavior` 7,
`required-failure` 7, `unsupported-policy` 14, and one each of `parser-edge`,
`resource-edge`, and `timeout-edge` (1,814 total).

## Existing case-bundle aggregator

The current R4-fixed package already includes a generic evidence bundler;
the gap is not a missing merger. Its `tools/largefile_case_bundle.py`
(`993ca92ee249af5a5b463559f85f4b073fda2d7f599a1445328954836e5d6341`),
`tools/largefile_case_roots_test.py`
(`169209aa37457f4d7f6af2fc96e35bd9ae41b535a51a2ebaf103317d3f4d35a3`),
`tools/largefile_acceptance_cases.py`
(`2083d355422af6d5f00f64ae26fefc300c0b1cd22f2bc29b02d935eb07bb8ada`), and
`tools/largefile_acceptance_resources.py`
(`d7c446e2d25b097a848149535a46e944a7e77a4801f602224559c6b1cefa3cbd`) were
rehashed from the R4-fixed archive (SHA-256
`0777cba99b2f53ee4168419a067ea9a6c1bee0028b808410748c0842b5c6fabb`). The
case-bundle unit suite passed **12/12** locally against those package-matched
files. That suite verifies one-record-per-case bundling, strict artifact
copy/hash checks, same-source enforcement, evidence-root mapping, and
acceptance/resource validation. It does not execute ClamAV cases or create
qualification results. The raw LastTest log from the full R4-package Sonic1
C/C++ ASan+UBSan CTest run independently shows `largefile_source_guards`
invoking the same case-root suite and all 12 tests passing; that CTest run
passed 32/32. The LastTest log is SHA-256
`a8de74f711b6dc28d3747465e01d87925d26b33eb2a6830566d2496c3e3b7e83`. This
establishes that the aggregator's tests ran in both the local focused check
and the candidate-bound sanitizer test suite, but still creates no actual
R04 capability record.

## Engineering implication

The inventory contains useful pointers for finding existing library and
matcher unit tests, but these names do not provide the matrix's bound
fixture, exact outcome/oracle, source/build/config/database hashes, resource
phase measurements, health/cleanup proof, and retained artifacts. The
service producer binds a fixed list of ten service workload labels; the
runtime producer covers only selected `clamscan` file/stdin cases. Neither
is a general case executor for library, parser, matcher, feature, on-access,
milter, unsupported-policy, and unlisted ingress cases; coverage is limited
to the exact rows their observed workloads can produce.

The next Blocker 3 implementation must provide case-specific execution
adapters that run the exact test/fixture/oracle for each required case and
emit one validated private record plus its retained evidence. The existing
case-bundle tool can then assemble those records and enforce the frozen
manifest and strict resource contracts; do not build a second merger or
manufacture placeholder rows. Cases without an executable test, fixture, or
oracle need case-specific work. Production-CVD ingress and real on-access
permission cases retain their separate external blockers.

No source, inventory, case map, or acceptance-table file was modified. The
executed checks were the local map/record-schema validators and the
case-bundle unit suite using temporary test fixtures; no build or remote host
was exercised.
