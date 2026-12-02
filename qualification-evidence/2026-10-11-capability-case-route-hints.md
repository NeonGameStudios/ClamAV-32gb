# Capability case route-hints audit — 2026-10-11

## Scope and source identity

This is an offline inventory aid for blocker 3, not qualification evidence.
It was generated from the R4-fixed package checkout
`/Volumes/512gbNVME/github-external/ClamAV-32gb` using source-content
manifest SHA-256
`2828d93fcc8f1b9cc721d9af34759df4aec86e91067ca515d99d0c5a6e5729e5`.
All 1,898 entries in that manifest were independently verified against the
checkout. The package archive SHA-256 is
`0777cba99b2f53ee4168419a067ea9a6c1bee0028b808410748c0842b5c6fabb`.

The generator validates the capability/case map with the package's existing
case validator, emits each required case ID and its allowed completion
contract, extracts `test_*` names from inventory prose, and labels current
producer recognition by capability pair. It does not run tests, start
ClamAV, bind a test to a case, or emit acceptance records.

## Results

- 1,814 unique required case IDs are listed; every row is explicitly marked
  `unexecuted`.
- 985 rows inherit one or more `test_*` text references from capability
  prose. These strings are navigation hints only; test existence, registration,
  pass status, and case-to-test binding were not checked here.
- Existing producer code recognizes 10 distinct capability pairs at the
  capability level: 8 service-only pairs and 2 pairs recognized by both the
  service and runtime producer. This produces 30 service-mapped rows and 6
  runtime-mapped rows because the map has three required suffixes per pair.
  No runtime-only pair was identified. Recognition does not establish support
  for any suffix or required outcome.
- The R4-fixed package's acceptance-record table remains empty: zero recorded
  cases. The crosswalk does not alter that status and does not resolve the
  missing case-specific execution, oracle, fixture, resource, and artifact
  evidence.

## Reproduction artifacts and validation

- `2026-10-11-case-route-hints.py` — generator; SHA-256
  `fd8d12adaaf259fac24f3efed31cd50354f12d802eac527dc705ce2fd5858b05`.
- `2026-10-11-case-route-hints-2828-v3.tsv` — generated crosswalk; SHA-256
  `d753a67e5182b16075dfbf72975930bf91f9c89bee4efa7bbd5efaf417d2c1ff`.
- The output contains 1,815 lines (header plus 1,814 case rows), nine columns,
  unique case IDs, the expected source-manifest hash in every row, and no
  execution claims. These structural checks passed.
- No ClamAV workload, build, CVD access, host mutation, or Git operation was
  performed for this audit.

The crosswalk is a route-finding aid only. The complete parser, matcher,
library, feature, and ingress matrix remains untested/unqualified until exact
case-specific runs produce validated records on a frozen candidate.
