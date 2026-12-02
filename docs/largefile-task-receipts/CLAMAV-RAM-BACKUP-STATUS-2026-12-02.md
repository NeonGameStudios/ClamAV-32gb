# ClamAV RAM-scanning backup status — 2026-12-02

## Purpose

This backup branch preserves the current local RAM-scanner integration work and its available qualification artifacts before work pauses. It is a development snapshot, not a release branch or a qualification result. The files were not rebuilt or retested as part of this backup.

## Current qualification status

The Codex goal is **blocked, not complete**. The latest recorded fresh Sonic1 preflight is from 2026-11-09 15:59 UTC. It measured 50.495 GiB host nonfree memory, 0.495 GiB above the 50-GiB early-stop threshold; the smallest 640-MiB source-guard margin projected 51.120 GiB. The check recorded zero swap and no active ClamAV/build workload, but did not admit the next run. This December 2 backup did not reconnect to Sonic1, so its present memory and workload state is unknown.

The November 9 local review reported that source v9 and its four pinned next-step packages matched their manifests, and that the engine-first route was statically wired through lease, engine/database observation and load, budget admission, input staging/sealing, scan, and cleanup. The direct-alias C control was still uncompiled, and the integrated Linux systemd/cgroup/namespace/watchdog lifecycle had not run. Those checks were not repeated for this backup.

There is **no qualified exact-32-GiB scan on the current candidate**. Older exact-32-GiB R2 ZIP/PCRE results are from a different source candidate, used a disk-mounted fixture and synthetic database, and do not establish current-source or raw-input qualification. Smaller synthetic and bounded controls remain intermediate evidence.

## Required outcome remains unchanged

Qualify one Linux x86-64 implementation for exact 32-GiB raw inputs and unencrypted ZIP method-0 Stored members (single, multiple, and nested) using a single resident backing and checked views, with no full-member materialization. Acceptance still requires required detection coverage, strictly below 32 GiB whole-workload RSS, PCRE at or below 40 GiB, post-PCRE strictly below 12 GiB, residency through the reader lifetime, cleanup and provenance evidence, plus independent 48-GiB recommended and 40-GiB minimum installed-RAM profiles.

## Resume gates

When the goal is active again, start with a fresh workload-specific Sonic1 preflight under the [operational safety policy](SONIC1-OPERATIONAL-SAFETY-POLICY-2026-11-02.md): one workload at a time, zero swap, initial 8-GiB build and 2-GiB small-test caps, and early stop at 50-GiB host nonfree or below 8-GiB available memory. If admitted, run the pinned source guard and separately admitted build/runtime controls, then validate the integrated small production-database flow. Full-size scans remain gated until the smaller integration and all detector, PCRE, residency, RSS, no-copy, cleanup, and provenance gates pass.

The raw evidence already in this repository is preserved under [`qualification-evidence/`](../../qualification-evidence/README.md). Interpret each artifact by its own receipt and source identity; a file's presence in this backup does not turn a failed, synthetic, sampled, or historical result into a pass.
