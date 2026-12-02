# Current-source build and sanitizer receipt — 2026-10-11

## Result

The exact packaged live-checkout source passed a full ordinary Release
all-target build, a full C/C++ ASan+UBSan all-target build, the complete
registered CTest suite under C/C++ ASan+UBSan (32/32), and a focused
Rust-native ASan CTest (1/1). The package passed source guards; release
readiness remains blocked at 0/604 qualified. These results are build and
test evidence only: no 32-GiB scan, production-CVD acquisition, canary, or
fanotify qualification was started.

## Source and isolation identity

- Exact input archive:
  `qualification-evidence/2026-10-11-live-checkout-after-r4-fix/clamav32gb-live-checkout-r4fix-20261011.tar.gz`
- Archive SHA-256:
  `0777cba99b2f53ee4168419a067ea9a6c1bee0028b808410748c0842b5c6fabb`
  (113,319,441 bytes).
- Source-content manifest SHA-256:
  `2828d93fcc8f1b9cc721d9af34759df4aec86e91067ca515d99d0c5a6e5729e5`
  (1,898 rows; 207,179 bytes).
- CMake build-input/source-manifest SHA-256:
  `3019b342c94e9217e83555b0c01d9385d2554c8c3b1999cb819eb02e21b0e056`
  (1,891 entries). This is a distinct generated build-input manifest: the
  Git-less helper omits seven historical `.tar.gz` evidence payloads. It is
  expected not to equal the broader 1,898-row source-content manifest.
- Sonic1 source extraction:
  `/tmp/clamav32gb-live-checkout-2828d93f-20261011/source`, mounted read-only.
- Docker image:
  `sha256:c0c10e2d6e6675c201dc657276543462de64896e53ae44cb9ba725a3a12d86df`.
  Build containers were isolated, network-disabled, limited to 16 GiB and
  four CPUs, and used pre-existing read-only toolchain/cache mounts. No
  software was installed and no existing container was restarted or altered.
- Build outputs and temporary files were written to the approved
  `/tmp/clamav-pcre-scratch-v2` filesystem. The source checkout was not
  modified.

## Build and test results

| Scope | Result | Sonic1 job | Notes |
| --- | --- | --- | --- |
| Ordinary Release, all targets | **PASS**, exit 0 | `job_ec7bed819303450c9354a635bf0bc128` | Container `clamav32gb-live-2828d93f-release-r3` (`1d6b29e8fd0f5725337bb2aa695cd3e8980980b7ade1c6573fe077099a23f977`); completed normally. |
| C/C++ ASan+UBSan, all targets | **PASS**, exit 0 | `job_6631436b31e947639015927adf366472` | Container `clamav32gb-live-2828d93f-casan-r1`; static/shared libraries and tests enabled; `-fsanitize=address,undefined -fno-omit-frame-pointer`; sanitizer link flags enabled. |
| Registered CTest under C/C++ ASan+UBSan | **PASS**, 32/32, 427.08 s | `job_f5b0aed9ea2a4b02afa7d22dda7a3a2a` | Container `clamav32gb-live-2828d93f-casan-ctest-r1`; `TMPDIR=/workspace/builds/tmp` on an executable-enabled bind mount; leak detection and halt-on-error enabled for ASan/UBSan. Includes `largefile_source_guards` and `libclamav_rust`; this is not a 32-GiB scan. |
| Rust-native ASan focused CTest | **PASS**, 1/1, 19.59 s | `job_7718e0c30a3243f788f1c75461062445` | Container `clamav32gb-live-2828d93f-rustnative-asan-r1` (`fec10683ac0478b79eb83cc40dd071f277bf30eb5285155505500c2c98552d65`); preinstalled `nightly-2026-10-03-x86_64-unknown-linux-gnu`; `RUSTFLAGS=-Zsanitizer=address`; static-only sanitizer configuration. |

The ordinary Release and both sanitizer configurations verified the source
package identity and generated CMake manifest before building. For the Rust
run, the pre-existing Cargo cache and Rust toolchain were mounted read-only;
Cargo ran offline/locked and installed nothing. Configuration noted that
systemd was unavailable in the container and emitted a shared `json-c`
symbol-collision warning. Neither prevented configuration, build, or test
success; these environment/build warnings are retained in the raw logs.

Earlier Release setup attempts `r1` and `r2` did not produce qualification
results (one lacked its log directory; the other compared unlike manifest
scopes). Their artifacts remain untouched. The successful `r3` run above
used the corrected directories and separately verified both manifest types.

The source-guard CTest passed, but readiness is still **blocked**: 0/604
qualified, 147 bounded, 443 pending, 14 unsupported (0 required unsupported),
590 blocked, and 80 parser-blocked. A successful build or CTest suite does
not qualify the large-file release workload.

## Preserved raw evidence

All files below were downloaded from completed MCP-SSH transfers, checked
against the remote SHA-256, copied locally, and independently rehashed after
copy. They are under
`qualification-evidence/2026-10-11-live-checkout-2828-build-sanitizers/artifacts/`.

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `clamav32gb-live-2828d93f-release-build-r3.log` | 90,610 | `bf6abae7e25c187493567cc014f93ad0b5c4e9d0520a12c95f408ffed57edbc4` |
| `clamav32gb-live-2828d93f-release-CMakeCache.txt` | 56,436 | `37fb9da4216ab19d9c3e2f0b7c3abcdd87ef52d3f514f9bcb4cfb68ab1ada96c` |
| `clamav32gb-live-2828d93f-casan-configure-r1.log` | 12,443 | `babbb219708c2e2801d61e5e6cc1fbb6f9548d53dc021163032956331a4c459b` |
| `clamav32gb-live-2828d93f-casan-build-r1.log` | 90,900 | `a2b739b9f46dee37c4f4dd20154e307c383ea3a939cf22fd309ba9181e617cd8` |
| `clamav32gb-live-2828d93f-casan-ctest-r1.log` | 4,293 | `366a88fedf4a07a5856ded21c10587a6da71a006658fce41e00444a1d2b585af` |
| `clamav32gb-live-2828d93f-casan-LastTest.log` | 151,966 | `a8de74f711b6dc28d3747465e01d87925d26b33eb2a6830566d2496c3e3b7e83` |
| `clamav32gb-live-2828d93f-casan-CMakeCache.txt` | 56,616 | `e12f88487c918e3dd17991d63adf07162ffcd7ec0d392cc02ec8fe9e1cad3372` |
| `clamav32gb-live-2828d93f-rust-configure-r1.log` | 12,392 | `2a26c1b2774a996deffe73cca67cc90715615d5c98ae5d468e60a0eafdd562c0` |
| `clamav32gb-live-2828d93f-rust-build-r1.log` | 55,145 | `a77f8f2068f31ce671c1a4204136f5ca41e89e6b9689966325fc07fa13f96ec7` |
| `clamav32gb-live-2828d93f-rust-ctest-r1.log` | 303 | `33b1530190947607f1a17f3d0fa2aa43c3caf0c8e6001fcdc32676d7fc0c94e0` |
| `clamav32gb-live-2828d93f-rust-LastTest.log` | 55,502 | `a328332a3c77a7b12d20b8fe89663ded4c37d7194a0aaa4b298574d19ed6300f` |
| `clamav32gb-live-2828d93f-rust-CMakeCache.txt` | 56,519 | `718ae6bb74e0a9f7f473557f943ca3fa6edca2f7026ae021bcfb92839f19e14d` |

No source was committed or pushed. This receipt and its artifacts are local
evidence; the existing receipt and historical run records were not rewritten.
