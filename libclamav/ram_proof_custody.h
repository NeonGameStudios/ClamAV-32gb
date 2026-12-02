/* Private, unwired proof-mapping custody. Not an installed/public ABI. */
#ifndef CLAMAV_RAM_PROOF_CUSTODY_H
#define CLAMAV_RAM_PROOF_CUSTODY_H
#include <stddef.h>
#include <stdint.h>

#define RPC_SLOT_COUNT 64U
#define RPC_OBLIGATION_CAP (UINT64_C(55) * UINT64_C(1073741824))
enum rpc_status {
    RPC_OK = 0, RPC_INVALID, RPC_BUSY, RPC_UNSUPPORTED, RPC_SYSTEM,
    RPC_CAP, RPC_UNCERTAIN, RPC_FORK_REFUSED, RPC_EXHAUSTED,
    RPC_IDENTITY_UNAVAILABLE, RPC_RETAINED, RPC_MODULE_UNAVAILABLE
};
enum rpc_disposition {
    RPC_RELEASED = 1, RPC_RETAINED_UNCERTAIN = 2, RPC_RETAINED_KNOWN_ACTIVE = 3
};
enum rpc_retained_kind {
    RPC_KNOWN_ACTIVE_MAPPING = 1, RPC_UNCERTAIN_UNMAP_OUTCOME = 2
};
enum rpc_ownership_phase {
    RPC_OWNERSHIP_NONE = 0, RPC_OWNERSHIP_ACTIVE,
    RPC_OWNERSHIP_BORROWED, RPC_OWNERSHIP_RETURNED
};
enum rpc_retention_reason {
    RPC_REASON_NONE = 0, RPC_REASON_OWNER_API_REFUSAL,
    RPC_REASON_PROOF_TERMINAL_FAILURE, RPC_REASON_UNMAP_FAILED
};
struct rpc_token {
    uint64_t pid, process_generation, generation; /* generation is slot epoch */
    uint64_t process_nonce[4]; /* probabilistic256-bit process-instance identity */
    unsigned int slot;
};
struct rpc_view {
    struct rpc_token token;
    const void *address;
    size_t bytes;
};
struct rpc_finish_result {
    enum rpc_disposition disposition;
    uint64_t retained_obligation;
    int unmap_errno;
};
struct rpc_retained {
    struct rpc_token token;
    uint64_t device, inode, backing_bytes, allocated_bytes, obligation;
    uintptr_t uncertain_address; /* BOTH kinds: numeric diagnostic ONLY */
    enum rpc_retained_kind kind;
    enum rpc_disposition disposition;
    enum rpc_ownership_phase original_phase;
    enum rpc_retention_reason reason;
    unsigned int unmap_attempted;
    int unmap_errno;
};
/* REQUIRED: GNU libc/ELF Linux x86-64 and libc fork/atfork discipline. Cold
 * admission verifies local registry/callback anchors in one loaded image. Main
 * executable anchors are process-lived; a DSO (including a static archive inside
 * a plugin) needs one identity-checked RTLD_NOLOAD reference retained forever.
 * No dlclose of that reference, including zero live mappings or atfork failure.
 * RPC_MODULE_UNAVAILABLE permanently refuses initialization before atfork/mmap;
 * an acquired but unverifiable reference may remain held without enabling use.
 * The embedding caller must keep its call target loaded through initialization;
 * this cannot repair concurrent unload of executing code or hostile interposition.
 * No loader constructor/destructor/audit, signal-handler, vfork/CLONE_VM/atfork
 * callback API calls, asynchronous cancellation or nonlocal exit through API.
 * Cold initialization disables cancellation until ready publication/gate release;
 * this does not provide a scanner-wide cancellation or teardown adapter.
 * Raw syscall fork unsupported, not detected reliably by PID.
 * Allocation initializes identity using one exact32-byte GRND_NONBLOCK syscall;
 * short/error refuses permanently, no fallback. Idle child flags refresh-needed;
 * first ordinary allocation entry refreshes before mapping. Live/in-flight/held
 * fork child refuses without clearing inherited possible mappings/obligation.
 * Nonce uniqueness is probabilistic; process_generation is only fork depth.
 *
 * Existing-token borrow/return/finish do NOT initialize/refresh or acquire the
 * allocation gate. Correctly sequenced single-owner operations are unaffected
 * by unrelated records' gate use. No unlimited wait-free syscall or malicious
 * concurrent same-token-use guarantee. All output storage must be disjoint from
 * manager/token/view inputs, valid and caller-owned; no concurrent modifications.
 * Retain token, permit only one borrowed view, stop ALL pointer use before its
 * return, and sequence finish after return completes. Token copies grant no
 * extra ownership. Caller must stabilize FD identity/backing extent/allocation.
 * No FD dup/close/flag changes, payload copy, proof of residency/noSwap/final-use.
 * No heap allocation after initialization (loader/atfork calls may allocate then).
 * Loader calls may block and affect dlerror state; only errno is preserved.
 * Source-only/unwired: static/shared/plugin/namespace behavior is untested.
 * errno preserved. Outputs unchanged on refusal except explicit os_error and
 * first failed-unmap RPC_UNCERTAIN result and confirmed terminal-retain output.
 * No ZIP charge integration/activation. Admission RPC_UNCERTAIN is a generic
 * sticky block, NOT a syscall-outcome claim; use typed retained snapshots.
 */
/* Positive logical-size snapshot only: rounding/cap/count/reusable slot under
 * allocation gate; initializes identity if needed, but no reservation/mmap or
 * promise of later admission. Actual map revalidates extent/allocated charge. */
enum rpc_status rpc_check_admission(uint64_t expected_logical_bound);
/* Explicit halt ONLY: sticky atomic store, no init, entropy, gate or ownership
 * claim. Never implicit for stale/invalid token. Other owners still finish. */
enum rpc_status rpc_block_admissions(void);
enum rpc_status rpc_map_readonly(int fd, uint64_t expected_bytes,
                                 struct rpc_token *out, int *os_error);
/* One borrow per map for complete mincore proof; no reborrow after return.
 * Exact nonwrapping epoch/phase CAS prevents old token touching reused fields.
 * Borrow must finish publishing view before caller may return it. */
enum rpc_status rpc_borrow_view(const struct rpc_token *token, struct rpc_view *out);
/* Address/bytes are informational; token is the sole view identity. A stale or
 * duplicate return does not grant another view or read reusable metadata. */
enum rpc_status rpc_return_view(const struct rpc_view *view);
/* ACTIVE (no borrow) or RETURNED only. Borrowed finish refuses BUSY. Call after
 * successful OR failed mincore, not just success. One unmap attempt. Success
 * frees reusable slot; failure HELD permanently retains charge/address metadata
 * and sticky quarantine blocks later admissions. Already committed overlapping
 * admissions may finish mapping after the latch: see receipt linearization.
 * Other active owner cleanups still progress. Repeated retained finish returns
 * UNCERTAIN (failed unmap) or RETAINED (known-active), out unchanged. Use typed
 * snapshot, never retry numeric address or infer successful release.
 * Obligation cap is conservative alias charge, NOT memory/RSS enforcement.
 */
enum rpc_status rpc_finish(const struct rpc_token *token, struct rpc_finish_result *out);
/* Quiescent sole owner only: stop every mincore/view access first. Exact-token
 * ACTIVE/BORROWED/RETURNED -> immutable known-active retention; zero munmap,
 * count/charge unchanged forever, sticky new-admission block. No gate/entropy.
 * Only OWNER_API_REFUSAL or PROOF_TERMINAL_FAILURE reasons accepted. Repeated
 * exact terminal token returns original snapshot/reason unchanged, even if a
 * different valid reason is supplied: RETAINED known-active, UNCERTAIN actual
 * failed-unmap. Both publish out. Other refusals leave out unchanged. Stale or
 * invalid handoff never reads payload or sets sticky block. In-flight cleanup
 * refuses BUSY, not an outcome snapshot; no repair of lost/corrupt tokens. */
enum rpc_status rpc_terminal_retain(const struct rpc_token *token,
                                    enum rpc_retention_reason reason,
                                    struct rpc_retained *out);
/* Acquire-read either terminal kind; RPC_OK publishes immutable fields without
 * allocation gate. Known-active attempted0/errno0; uncertain attempted1/actual
 * syscall errno. Neither numeric address grants further access/retry authority. */
enum rpc_status rpc_retained_snapshot(unsigned int slot, struct rpc_retained *out);
#endif
