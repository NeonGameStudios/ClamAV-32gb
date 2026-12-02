**Sonic1 operational safety policy**

Effective November 2, 2026. The user explicitly selected this policy after being told that workload caps, preflight and an early-stop watchdog cannot guarantee that a brief whole-host spike never crosses 55 GiB.

This replaces the strict, mathematically guaranteed continuous 55-GiB whole-host proof requirement for development and qualification. **55 GiB remains Sonic1's operational safety target.** Sampled peaks must remain labeled sampled; neither a watchdog nor a cgroup limit is a continuous whole-host bound. Do not mark old evidence as satisfying the former requirement.

Ordinary builds and scoped tests do not require a memory-limited boot, physical recovery rehearsal, firmware/device-memory proof or proof of equivalence to a machine with 40/48 GiB installed. Existing authorization for Sonic1 testing remains valid under this policy. Reboots, bootloader edits and memory offlining still require a separate concrete proposal and authorization; none is needed to resume routine development on the current boot.

**Required operating controls**

- Run one development workload at a time: no concurrent scan, build, pressure test or database validation/reload. Resolve exact running process, container and service identities before starting or cleaning up work.
- Use a fresh workload-specific RAM, swap, disk and process preflight immediately before launch. Require zero swap; enough diagnostic space; a bounded input/source/build; and enough available memory for the workload, external helpers and reserve. Check both host resources and the effective cgroup limits.
- Start with an **8-GiB, two-CPU build cap** and a **2-GiB cap for small controls**. These are initial limits, not permission to omit required tests or call a resource refusal a pass. A build/control that needs more must first have its measured requirement reviewed and a revised preflight; do not silently remove the cap.
- Include producer, scanner and ordinary helpers in the workload resource domain from before allocation. Keep the independent host watchdog outside the workload kill domain, with its own small explicit resource allowance. Disable workload swap and use group-wide cleanup for the exact owned workload.
- Monitor host `MemTotal - MemFree`, `MemAvailable`, swap, workload membership and cgroup events during work. Use **50 GiB host nonfree** or **less than 8 GiB host available** as initial early-stop thresholds, leaving margin below the 55-GiB target. Treat lost/stale watchdog observations or failed identity checks as reasons to stop the owned workload and preserve diagnostics. These are operational risk controls, not real-time guarantees.
- Validate watchdog readiness, failure handling and group cleanup with a tiny bounded control before relying on it for larger work. Keep memory sampling independent of slow service-identity queries, and report actual sample gaps. The validation itself needs only a tiny resource cap, finite timeout and direct supervision, not a completed general tracing framework.
- Give every run a finite deadline, complete bounded logs and exact ownership for termination. On an unexpected allocation failure, OOM, swap use, guard stop, lost observation or uncertain cleanup, retain an incomplete/failed result and investigate before increasing scale.
- Preserve diagnostics before cleanup. Do not kill unrelated services, drop all host caches, change global memory settings or delete old evidence to make a preflight pass. Revalidate retained fixtures and budget any new fixture, database snapshot and log storage explicitly.

Full-size scans need their own preflight after the small path works. A proposed initial Release workload cap is **38 GiB**, covering the 32-GiB resident backing plus engine, producer and bounded overhead; it must be checked against the loaded database and actual implementation before launch. This is a development cap on the existing machine, not a 40/48-GiB whole-machine qualification result. Do not stage a full-size backing until the controlled engine-first admission path is ready and the prospective host budget has a positive reserve.

Use conservative baseline-plus-incremental-workload estimates and the available-memory check to decide whether each workload fits below the early-stop region. Record what is already charged so a preloaded engine is not counted twice or omitted. If a fresh preflight does not fit, defer that workload and resolve the actual pressure; this is a concrete resource blocker rather than a missing mathematical peak proof.

**Requirements that remain separate**

The product targets are still 48 GiB recommended installed RAM and 40 GiB minimum to qualify, with the same supported detector coverage. A workload cap on a 64-GiB host supplies development/resource evidence only. Label subsequent reduced-capacity guest, capped-boot or physical-hardware results according to the environment actually tested. Decide the final capacity-validation configuration from measured costs after the implementation works; do not require physical-hardware equivalence before compilation or small functional tests.

The single fully resident input backing, zero-copy Stored views, detector coverage, accurate incomplete results, cleanup and source provenance requirements remain. Existing whole-workload RSS and PCRE/post-PCRE limits are unchanged by this decision. If their interaction prevents a required detector from operating, present that specific measured conflict rather than silently changing another requirement.

Treat the host kernel, firmware, administrator and declared service configuration as trusted operating assumptions. Defend supported entrypoints against concurrent jobs, normal failures and accidental misconfiguration. Do not expand this scanner task into a proof against arbitrary privileged memory-map changes, malicious firmware or an administrator deliberately bypassing the coordinator.

**Resume sequence**

1. Freeze the current integration draft and regenerate its source inventory; the existing provisional-v2 archive predates later edits. Preserve the dirty checkout, source snapshots and prior evidence.
2. On Sonic1, validate the small guard/cgroup controls, run exact-source checks, and build the integrated draft under the bounded build profile. Execute the relevant small legacy/refusal/report controls and fix actual failures. Mark experimental unlinked helpers as such.
3. Implement one complete coordinator/worker flow: exclusive lease, database/engine load, READY, budget admission, input staging and sealing, final handoff, scanning and cleanup. Integrate the lease and READY/COMMIT protocol into real entrypoints; disconnected drafts are not completion.
4. Validate that flow with small raw/Stored clean and positive cases, competing-request refusal/queueing, engine-load failure, cancellation and cleanup. Then load the intended production database and assess PCRE/normalization costs.
5. Proceed to full-size 48-GiB-target development and later 40-GiB qualification using the delivery plan. Do not restart the retired continuous-host-peak investigation as a prerequisite.

This document changes policy and sequencing, not implementation or test results. It does not resume another chat's application goal automatically.
