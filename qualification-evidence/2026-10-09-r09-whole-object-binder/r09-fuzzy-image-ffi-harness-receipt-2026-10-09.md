# R09 fuzzy-image direct FFI harness receipt — 2026-10-09

## Result

The initial post-freeze direct C-to-Rust FFI run on Sonic1 exited 0 with 20
passed assertions and no failed assertions. It used a 246,609-byte checked-in
PNG plus the 11-byte malformed input embedded in the harness. It did not invoke
`clamscan`, load a CVD/CLD, or run the parser/matcher/ingress matrix. That
initial combined-mode run had no independently sampled process-tree sidecar
and did not qualify either frozen R04 FFI case. Later, the harness gained
explicit behavior/failure modes and a sampler-visible hold; their captures and
limitations are recorded below. All of this remains focused development
evidence, not sanitizer or release qualification.

## Identity and execution

- MCP-SSH host/profile: `sonic1` / `sonic1-camera-key`
- Container ID: `f2d4070d8fb8d0663a22314b497673bb54508034e220028bb0bf83e686ea3088`
- Image ID: `sha256:c0c10e2d6e6675c201dc657276543462de64896e53ae44cb9ba725a3a12d86df`
- Frozen source mount: `/source`, read-only
- Frozen R5 source-content manifest SHA-256:
  `3fe5685c9cca8caedad38de4a48e8a33579f52ac1e0cef4f1a2ccc69b4989690`
- Frozen build's generated `source-manifest.txt` SHA-256:
  `94e2e5c37350ac7f9e334851483f65b33d90f31fcc3fddc4ae47fa74dc9f9cf2`
- Frozen build `CMakeCache.txt` SHA-256:
  `e9fccbb415fc575f01b9434195febe57d3f751ec1d697e7da82af0e6195f0396`
- Harness scratch (only build target and its inputs/outputs):
  `/build/r09-fuzzy-ffi-harness-20261009-01`
- Harness C source SHA-256:
  `3278995d328d3fff1157fbe5893ccc226742f9c5cd9730ae4fa8cd4ec30aeb17`
- Harness `CMakeLists.txt` SHA-256:
  `5fd8f2e59ed8819f3c6239b07427a3614664b652fee9471dc8235c7b75785014`
- Harness build `CMakeCache.txt` SHA-256:
  `1cb2432eba47110cc60daba4bc161d21fe69f48f456b6cdbc5ea863f92691866`
- Executable SHA-256:
  `364d63f6c40bcbd11b934949db4f262991f2217c7e7a59e84bf58f76df20cc7d`
- PNG fixture SHA-256:
  `8280229517971eb25d2c96a535c07a0d81f8b0e38e174b89bc6f37d591c86f82`
- MCP-SSH source upload: `req_d6e6a4832488446e932f58a4c86e2f90`
- Remote source checksum: `req_b8c2a088e491421195da4a926bb4d581`
- Final single-target build: `req_e2ba1790ffe547b496ecefbce915a2b4`
- Final harness run: `req_5d4389f07b5e499f8a7b783703471e15` (exit 0,
  1,804 ms)
- Hash capture: `req_edb532e4d16945d9bc261437a502108b`

The single-target build linked against the already-built R5 `libclamav_static.a`
and `libclamav_rust.a`. It was not a clean rebuild of all C/Rust libraries and
was not compiled with ASan/UBSan. The frozen source mount remained read-only.

## Assertions exercised

- Hashmap FFI: null map and null matcher-data rejection; null error-output,
  null signature, and null-map loading rejection (with typed errors where an
  error-output pointer was supplied).
- Image FFI input validation: null error-output, null hash output, short hash
  output, null fmap, and null scan-context cases.
- Reader-backed operation: successful hashing of the checked-in PNG.
- Failure translation: malformed bytes map to `CL_EPARSE`; a 1-MiB engine
  contiguous limit maps to `CL_ERESOURCE`; an expired monotonic deadline maps
  to `CL_ETIMEOUT`; and an injected fmap backing-read failure maps to
  `CL_EREAD`.
- Reservation cleanup: current contiguous reservation returned to zero on
  successful hashing and injected read failure. The observed internal peak was
  1,622,016 bytes for those two cases; resource rejection and pre-expired
  timeout made no reservation.

That initial combined-mode harness did not perform a successful hashmap lookup
through the C ABI; the later required-behavior mode does. Neither harness mode
injects a Rust panic. The frozen Rust unit tests also cover internal hashmap
matching, but do not replace the direct C-ABI evidence. No process RSS,
whole-workload cap, or sanitizer property should be inferred from the internal
reservation counters above.

## Captured output

Standard output from the final MCP-SSH run:

```text
PASS hashmap_check_null_map result=false
PASS hashmap_check_null_matcher_data result=false
PASS hashmap_load_null_error_pointer result=false
PASS hashmap_load_null_signature result=false
PASS hashmap_load_null_map result=false
PASS malformed_reader_input status=Can't parse data
PASS malformed_reader_input contiguous_current=0 contiguous_peak=0
PASS null_error_pointer status=Null argument passed to function
PASS null_hash_output status=Null argument passed to function
PASS short_hash_output status=Invalid argument passed to function
PASS null_fmap status=Null argument passed to function
PASS null_scan_context status=Null argument passed to function
PASS valid_reader_backed_png status=No viruses detected
PASS valid_reader_backed_png contiguous_current=0 contiguous_peak=1622016
PASS resource_admission status=Shared scan resource limit exceeded
PASS resource_admission contiguous_current=0 contiguous_peak=0
PASS expired_scan_deadline status=Exceeded time limit
PASS expired_scan_deadline contiguous_current=0 contiguous_peak=0
PASS backing_read_failure status=Can't read file
PASS backing_read_failure contiguous_current=0 contiguous_peak=1622016
SUMMARY passed=20 failed=0
```

Standard error from the same run (expected diagnostics from deliberate null,
resource, and timeout cases):

```text
LibClamAV Error: err is NULL
LibClamAV Warning: hexsig is NULL
LibClamAV Error: err is NULL
LibClamAV Warning: Scan incomplete: contiguous matcher subject exceeded the configured resource limit
LibClamAV Warning: Scan incomplete: Heuristics.Limits.Exceeded.MaxScanTime
```

## Related local check

The post-freeze R09 binder's synthetic offline contract suite passed 13/13
when `CLAMAV_R5_FROZEN_SOURCE_TOOLS` pointed to the exact extracted R5 tools.
Without that variable, one test intentionally skips because it needs the frozen
tool directory. These synthetic tests produce no scanner evidence and do not
change the frozen source or capability qualification counts.

## Per-case direct-FFI follow-up — 2026-10-09

### Scope and outcomes

The two mapped R09 `rust-fuzzy-image-ffi-admission` case modes were run against
the production-linked C ABI entrypoints using the frozen R5 read-only `/source`
mount. The behavior case calculated the image hash, loaded a matching fuzzy
signature through the C ABI, confirmed one hashmap match, and rejected a null
map. The failure case configured a 1-MiB contiguous limit, observed
`CL_ERESOURCE`, checked that a typed FFI error was returned, and confirmed no
contiguous reservation remained charged.

The per-case log's `status=No viruses detected` text is `cl_strerror(CL_SUCCESS)`
for the library call; it is not a scanner verdict or proof that the PNG was
scanned for malware. Neither case called a scanner or used a signature
database. The harness process exited 0 in both modes because its assertions
passed. The separately recorded normalized API result is 0 for the successful
operation and 2 for `CL_ERESOURCE`; these numbers are not the harness process
exit codes.

| Case | Library result | Normalized API result | Harness exit | Assertions | Procfs samples | RSS / PSS / VAS peak |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `required-behavior` | `CL_SUCCESS`, matching subsignature count 1 | `COMPLETE`, 0 | 0 | 5 | 19 | 13,992 / 11,091 / 62,264 KiB |
| `required-failure` | `CL_ERESOURCE`, typed error, reservation 0 | `RESOURCE_FAILURE`, 2 | 0 | 2 | 18 | 12,396 / 9,592 / 62,264 KiB |

Both process-tree resource rows report zero swap, zero temporary bytes, and zero
OOM/OOM-kill events. They are Linux x86-64 captures using the frozen R5
`largefile_acceptance_resource_capture.py` and `procfs-process-tree` sampler.
The harness's optional 1.5-second hold begins after the assertions and before
cleanup so the actual C process remains observable. The resource peaks are
therefore sampled process-lifetime measurements over the short harness run and
hold; they are not a high-frequency measurement of the instruction-level peak
inside the FFI call. The internal reservation counters are separate evidence:
1,622,016 bytes peak for the successful hash and 0 for the rejected resource
case.

### Provenance and retained evidence

- The frozen R5 source mount remained read-only. Container ID:
  `f2d4070d8fb8d0663a22314b497673bb54508034e220028bb0bf83e686ea3088`; image:
  `sha256:c0c10e2d6e6675c201dc657276543462de64896e53ae44cb9ba725a3a12d86df`.
- The generated source manifest SHA-256 is
  `94e2e5c37350ac7f9e334851483f65b33d90f31fcc3fddc4ae47fa74dc9f9cf2`; the
  frozen package-content manifest remains separately identified by
  `3fe5685c9cca8caedad38de4a48e8a33579f52ac1e0cef4f1a2ccc69b4989690`.
- The sampler-visible harness source SHA-256 is
  `26917a80e981077d6447c18ae5134aec8520fa16918bdf7aa644905d2c62a2b9`; its
  executable is `c86b2d1be8743d9a05cb1f6a5f9023c8ad0ba8f46c174ef8cfe488822caab98d`.
  Its separate CMake cache is
  `f5274c67198dd62f5195d8636b6f42ba46d35e79e07bea010db6d39bd0d61aa0`.
- It links the already-built frozen R5 Release archives:
  `libclamav_static.a` SHA-256
  `9d8a0368300220553e67789aecf371970bad1c2a833cd3bc7826ab08bf67e464` and
  `libclamav_rust.a` SHA-256
  `91549ec66cbdd3cbc3a590f68c84a10b1b22a4a962d8f57f1c4886706781c684`.
  This was a single-target Release harness build, not a clean rebuild of those
  libraries and not an ASan/UBSan build.
- The successful behavior/failure capture requests were
  `req_d1d6f6f68542427e904c03382705bade` and
  `req_2c4320ac7e4c459f82f4a8710e41dd49`. Their process logs, raw sample
  traces, resource TSVs, source manifest, build identity, configuration, and
  both CMake caches are retained under
  [`ffi-r09-capture-20261009-02`](ffi-r09-capture-20261009-02/).
- The post-freeze `r09_ffi_capture_verify.py` rechecked those files against the
  exact frozen R5 resource validator and wrote a separate
  `provenance/ffi-case-evidence.tsv` ledger (SHA-256
  `86309878210c44e556717a2d32794f7daa000728e07ca514232c439a88786fb3`). The
  verifier passed for 2 cases / 37 samples; the ledger intentionally does not
  modify the frozen R04 record TSV.
- `r09-ffi-evidence-SHA256SUMS.txt` covers 27 retained source, cache, log,
  trace, resource, and ledger files; all entries passed `shasum -c`. Manifest
  SHA-256: `2093ef3a6699886dd27d3a35c72221e31c30806f7f4c1e43200718f677fb1936`.

### Failed capture attempts retained

The first direct sampler attempt (`req_f7c1d01a1743473da96dde359215d164`)
failed closed because the C process exited before its first procfs sample; no
resource row was emitted. A Python-wrapper retry (`req_b3b26f1aefd14b0d961b3a3d5f343754`)
captured seven rows but every row named only the wrapper PID (`process_count=1`),
so that trace is retained and rejected as harness resource evidence. The
earlier unsampled direct behavior/failure runs (`req_82ab1182deb94832ab10620fedf62afd`
and `req_da8cec28c87d46379a2637924e23f2c1`) did pass their assertions but also
remain development-only. Their raw output, the failed first attempt, wrapper
log/trace, and rejected resource row are retained under
[`ffi-r09-capture-20261009-01`](ffi-r09-capture-20261009-01/), with the
attempt disposition in `provenance/capture-attempts.tsv`.

### Qualification disposition

These direct FFI captures do not become R04 scanner records. R04 also requires
scanner-oriented verdict/database and scan-operation fields that have no honest
value for a direct API call; inventing them would make the ledger look more
qualified than the evidence supports. The dedicated FFI ledger preserves the
API status, normalized API result, and harness exit separately. Both mapped
R04 cases remain unqualified, the other 12 R09 cases remain outstanding, and
the full parser/matcher/ingress matrix is still unrun.
