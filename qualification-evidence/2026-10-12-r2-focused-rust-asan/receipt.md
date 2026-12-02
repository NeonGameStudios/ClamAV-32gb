# R2 focused Rust compiler-ASan test — 2026-10-12

## Result

**Passed, one focused test only.** The approved Rust ASan test had already
completed on the exact R2 package before the latest approval reply arrived;
it is not being rerun.

- Test:
  `fmap::tests::reader_copies_bounded_windows_and_releases_each_window`
- Result: 1 passed, 0 failed, 160 filtered out.
- Exact candidate source root:
  `/workspace/builds/candidate-pdf-context-1571f317/source`
- Target directory:
  `/workspace/builds/candidate-pdf-context-1571f317/rust-asan-exact-r2`
- Source-content manifest SHA-256:
  `1571f31712e173ecff87719516360f87e88264ee3ee91e3b9b678d8898f5734a`
  (1,914 entries).
- Deterministic source package SHA-256:
  `82958b492e4bc35ce8d52a645f259cd8e5b26a4949da897d5bef055ec7ce66ea`
  (20,284,332 bytes).
- Sanitizer/runtime: `RUSTFLAGS=-Zsanitizer=address`, Cargo offline, and
  preinstalled toolchain
  `nightly-2026-10-03-x86_64-unknown-linux-gnu`.
- Cargo invocation duration: 159.790 seconds; exit code 0.

The retained stdout is [`stdout.txt`](stdout.txt), 874 bytes, SHA-256
`371a227bc368b1e114797c8297003dec9638f2f19ada9d50a74d978f1186c35f`.
The tool reported 58,801 bytes of stderr, but its compiler-warning output was
truncated, so those diagnostics are not claimed as fully reviewed.

## Scope limits

This is not the full Rust suite. It does not count as execution of the C
pager/PDF CUnit test: the candidate-bound C/C++ ASan+UBSan build compiled that
binary but did not run CTest. The PDF C assertion, CTest suites, and full Rust
suite remain outstanding on R2. Readiness remains blocked at 0/604 qualified.
