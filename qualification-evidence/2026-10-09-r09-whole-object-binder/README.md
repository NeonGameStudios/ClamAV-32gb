# R6 R09 evidence binder (unqualified candidate)

This post-freeze helper is being adapted to turn retained R09 captures into
R04 case records for the separate R6 candidate. It does not run ClamAV, create
scan reports, or supply an oracle. Its unit tests use synthetic data in a
temporary directory and are not qualification evidence. Frozen R5 remains
unchanged; this binder and the R6 acceptance-schema change do not qualify R6.

The current package identity, source-manifest reconciliation, local checks,
and pending Sonic1 sanitizer build are tracked in the
[R6 candidate receipt](r6-candidate-receipt-2026-10-09.md). Use
`r6-candidate-source-manifest.txt` with that package. The older
`r6-source-manifest.txt` is a preserved, superseded draft produced by the
parent workspace's generator and does not match the packaged R6 manifest.

## Required capture bundle

The evidence root must contain these provenance files:

- `source-manifest.txt`, `build-identity.txt`, and `CMakeCache.txt`;
- `execution-platform.txt` containing the actual scanner host platform, in the
  form `Linux-x86_64`;
- `container-provenance.json` with terminal Docker run records, each binding
  a container ID, image ID, and read-only source mount;
- `r09-oracle.tsv`, with byte-identical `r09-oracle-before.tsv` and
  `r09-oracle-after.tsv` copies;
- `r09-inputs-before.tsv` and `r09-inputs-after.tsv`, with rows matching the
  fixture/database hashes and sizes in the oracle;
- `r09-case-runs.tsv`, mapping every case to a container/image and the source,
  build, config, fixture, database, report, and log hashes used for it;
- `r09-process-lifecycle.tsv`, recording start/end timestamps, the oracle hash
  at both boundaries, exit code, empty process tree, and clean temporary
  workspace for each case;
- `acceptance-case-resources.tsv`, using the candidate resource-sidecar
  schema and independently sampled process-tree measurements.

The oracle header is defined by `CAPTURE_HEADER` in the helper. Each row names
one mapped R09 behavior/failure case and retains its fixture, database,
structured report, and text log. The binder recomputes fixture/database and
identity hashes, validates the report and log against the unchanged oracle,
checks the per-case Docker/source/build/input/report bindings and candidate
completion contract, validates resource rows, and then delegates final
record/resource validation to the exact R6 candidate tools supplied on the
command line. An exact expected SHA-256 for `source-manifest.txt` is
mandatory.

For the six scanner-backed R09 capabilities, the post-freeze binder fixes the
12 behavior/failure pairs to capability-specific fixture roles, report file
types, and exact outcomes; it also checks format-identifying bytes (PNG,
malformed ONNX prefix, ID3, Python bytecode magic, RAR, and the pinned
`SFX-STUB-QUALIFICATION\0` prefix plus embedded RAR signature for SFX). This
prevents an oracle from relabeling an AI-model fixture as RAR or
substituting an arbitrary generic failure. Positional detection cases require
the fixed synthetic-database signature label (`logo.png.good`, `AI.Raw`,
`Ignored.Raw`, `Python.Raw`, `RAR.Raw`, or `RARSFX.Raw`) and a numeric
root-input offset. The single `matcher:fuzzy-image:required-behavior`
detection is explicitly non-positional: it must use `offset=-`,
`scope=whole-object`, `source=fuzzy-image-hash`, and a structured report with
the expected PNG detection and no byte offset. Its exact LDB rule must target
the root object and match the expected fuzzy-hash rule; no NDB offset is
invented. The binder verifies that the captured UTF-8 LDB or NDB declares the
exact signature name. The synthetic database is streamed and capped at 16
MiB. Positional offsets come from the capture oracle and are cross-checked
against the structured report. The supplementary text-log check verifies the
outcome line; for structured-report captures it does not independently
validate the alert offset. These checks bind declared roles to bytes and
reports; they are not full independent format parsers and do not establish
that a case has actually run.

The frozen-R5 scanner probes for malformed AI-model, ignored-type,
Python-bytecode, RAR, and RARSFX fixtures returned `UNSUPPORTED` with
fail-closed reasons, not `MALFORMED_CONFIRMED`. The binder requires those
observed outcomes; it does not rewrite scanner results to fit a narrower
label. The valid RAR/SFX synthetic behavior probes use root-target NDB
signatures at offsets 0 and 23. The SFX probe must use `--allmatch` to reach
the embedded RAR parser; the binder therefore requires at least three parser
operations for that case (and at least two for RAR). A first SFX root-match
probe recorded only one parser operation and is retained as a superseded
diagnostic, not behavior evidence.

These RAR/SFX observations remain feasibility evidence, not R04 qualification:
the captures lack the per-case lifecycle ledger, independent resource sampler,
and durable per-case scanner logs, and they used synthetic signatures in the
existing long-lived container. One SFX report says
`status_name: "No viruses detected"` while carrying verdict 2 and a RARSFX alert. Inspection of
the frozen source confirms detections intentionally preserve `CL_SUCCESS` as
the scan-operation status; `verdict` is the detection result, while
`status_name` is derived from `cl_strerror(status)` and is misleading here.
The frozen numeric report validator accepts this status/verdict pair. This is
not a clean result, but the report still is not a qualified pass because the
per-case lifecycle, resource, and log evidence is absent.

The two `rust-fuzzy-image-ffi-admission` cases are deliberately rejected by
this scanner-report binder. The capability concerns direct FFI pointer,
length, typed-error, hashmap, and resource-admission behavior; a successful
PNG scan cannot prove those claims. A production-linked direct FFI harness is
now present as `r09_fuzzy_image_ffi_harness.c`. Both mapped FFI modes now have
production-linked direct-API logs, independently sampled process-tree sidecars,
and hash-bound build/config/fixture identities in
`ffi-r09-capture-20261009-02/`; the local verifier
`r09_ffi_capture_verify.py` validates them against the frozen R5 resource
validator and emits a dedicated `ffi-case-evidence.tsv` ledger. It keeps the
actual library operation status and normalized API exit separate from the
harness process exit.

This does **not** qualify either mapped case or emit R04 acceptance rows. The
R04 schema also requires scanner-oriented verdict, database, file-count, and
parser/detector-operation fields; assigning those values to a direct FFI call
would be misleading. The custom ledger therefore remains supplemental
development evidence, and `--require-r09` still cannot pass. The complete raw
logs, sample traces, resource rows, caches, and failed/superseded sampler
attempts are retained locally. See the
[dated harness receipt](r09-fuzzy-image-ffi-harness-receipt-2026-10-09.md) for
run IDs, resource values, sampler limitations, and the explicit disposition.

The frozen R5 `fuzzy_hash.rs` unit module has 14 focused tests for hashmap
null state/matcher data, null load arguments, exact and distance-bounded
matching, malformed signatures, legacy slice hashing, and reader-status
translation. The current source audit found no direct test invocation of the
exported `fuzzy_hash_calculate_image_fmap` entrypoint in `libclamav_rust/src`
or `unit_tests`; the existing null-scan-context test checks only the status
mapping helper. The dedicated harness exercises the exported entrypoint for
valid reader-backed input, null error/hash/fmap/context pointers, short output,
malformed image and backing-read failures, timeout/resource status mapping,
and reservation release on return. It also checks several hashmap FFI null
guards. The later per-case behavior mode performs a successful
production-linked C-ABI hashmap load and match; Rust panic injection remains
untested. The frozen Rust unit tests separately cover internal hashmap
matching. These runs were not sanitizer-instrumented, and none of this
substitutes for the remaining R09 scanner captures, an R04-compatible FFI
record design, or the release gate.

The focused direct-FFI evidence can be rechecked without starting a scanner:

```text
python3 qualification-evidence/2026-10-09-r5-r09-binder/r09_ffi_capture_verify.py \
  qualification-evidence/2026-10-09-r5-r09-binder/ffi-r09-capture-20261009-02 \
  --source-tools R6_CANDIDATE/tools \
  --fixture unit_tests/input/pe_allmatch/test-exe-src/test.png
```

This writes a new post-freeze FFI ledger only; it intentionally does not alter
the frozen R04 record TSV or release readiness.

## Invocation

Run only after an authorized scanner capture has completed and its artifacts
have been collected. Point `--source-tools`, `--manifest`, and `--map` at the
same exact R6 candidate package used for that capture. The output path is
relative to the evidence root unless absolute, and existing output is never
replaced.

```text
python3 r09_acceptance_case_binder.py EVIDENCE_ROOT \
  --source-tools R6_CANDIDATE/tools \
  --manifest R6_CANDIDATE/docs/largefile-capabilities.tsv \
  --map R6_CANDIDATE/docs/largefile-capability-case-map.tsv \
  --sanitizer release \
  --expected-source-sha256 SOURCE_MANIFEST_FILE_SHA256
```

For a final R09 gate, add `--require-r09`; a partial pilot can produce records
but cannot satisfy that gate. Afterward, run the exact R6 candidate acceptance
checker with `--check-map --check-records --require-r09 --evidence-root` over
the produced ledger, followed by the normal release-readiness gate for that
same package. A passing binder test or successful record assembly does not
establish capability qualification; only actual scanner captures and the full
release gate can do that.
