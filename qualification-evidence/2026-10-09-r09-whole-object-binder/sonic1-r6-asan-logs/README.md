# Sonic1 R6 ASan/UBSan build logs

These are byte-preserved logs from the bounded build of the R6 candidate
package `3b73f69dd521a7abff06f43c2dcb1e224c3f79b4880c2fa83fe8329d4e179d01`.
The build used the existing Docker image
`sha256:c0c10e2d6e6675c201dc657276543462de64896e53ae44cb9ba725a3a12d86df`,
with the source mounted read-only, networking disabled, and a 16-GiB memory / 2
CPU / 128-PID cap. The CMake cache confirms `-fsanitize=address,undefined`
for C, C++, and executable/shared linking. No software was installed.

The original selected CTest run completed 28 of 32 tests successfully. Its four
failures all used temporary helpers under the container's `noexec` `/tmp`:
three executable checks/helpers were rejected there and the clamonacc helper
got `Permission denied`. A first retry reached an executable build mount but
could not write because the new temporary directory was root-owned. After
correcting that empty directory's owner to the unprivileged container UID, the
four affected test targets passed 4/4 with `TMPDIR=/build/tmp`. This is a
targeted environment-corrected rerun, not a clean full 32-test rerun. The
original test log and both retry logs are retained separately below.

The first targeted retry ran in exited container
`20b4a6c305b612e0334f9837cadcae7f70c700a020660d44a1b93d2d07b1f12e`; it could
not write under `/build/tmp` because that directory was root-owned. The
successful retry ran in exited container
`4748efb785a4e5cb7a919cb1ce8bd0ea076c85e84bf86d9a514888b796a0c10b`, with a
4-GiB memory / 2 CPU / 128-PID cap, network disabled, source read-only, and
`TMPDIR=/build/tmp`. Both used the same image ID and existing build output.

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `configure.log` | 12,523 | `0207245ff7572c90854331bbf5c6dd1901c46c58990e0168e36552cd7bda79c2` | `transfer_530187ed54f74f519aa00a23dd291d6c` |
| `build.log` | 92,064 | `bea1e95d072198ed33ac33e1e9b1a1407b4e1e8494f66663fee837122d552131` | `transfer_3a3b1bd9f0b24b64860daf634c4c4728` |
| `ctest-initial.log` | 16,179 | `c4675245e524f277e48a0e58c4d14c784fdca653ff9c06568f116c6fb4d1a6cb` | `transfer_147e73a56b6942b5b050373b2a1a27b1` |
| `ctest-tmpdir-permission-retry.log` | 2,864 | `dea50ac3011dbab8d282896fddebde238b29081da6b290ae6f8b078327ac5a39` | `transfer_dd27789fcdeb4068b1fb2afe90da672e` |
| `ctest-tmpdir-pass.log` | 876 | `163c7a56269e54d5e4b73c40e5e7b221db7c073ae0382cd69b840bb350b3891f` | `transfer_206fa8aad5ee4e6999fea02d88350840` |

The logs were retrieved from Sonic1 with durable MCP-SSH downloads, each
validated against its expected byte count and SHA-256, then independently
hashed on the local transfer mount before being copied here. Sonic1 originals
remain in `/tmp/clamav-r09-whole-object-r6-3b73f69d/build/r6-qualification-asan-20261009/`.
The original five-minute MCP command-job wrapper timed out while the container
continued running; later provenance and log checks confirmed that this same
container finished. No build container was restarted. This command timeout is
separate from the successful durable file-transfer lifecycle. The wrapper job
was `job_1f00ec2b59854e2d94a45243f05bb84d`; the build container identity is in
the candidate receipt.

The initial CTest excludes `largefile_library_exact_32g` and
`largefile_pcre_pager_unit`; it is not memory-limit or pager qualification.
