/* Private, unwired residency observation with proof-mapping custody.
 * No scanner admission, source-content readback, or public ABI. */
#ifndef CLAMAV_RAM_RESIDENCY_PROOF_H
#define CLAMAV_RAM_RESIDENCY_PROOF_H
#include "ram_proof_custody.h"
#include "ram_observer_context.h"

enum rrp_observation {
    RRP_NOT_OBSERVED = 0, RRP_ALL_RESIDENCY_BITS_SET, RRP_NONRESIDENT_PAGE,
    RRP_MINCORE_FAILED, RRP_INVALID_INPUT, RRP_PLATFORM_UNSUPPORTED,
    RRP_MAPPING_REFUSED, RRP_VIEW_REFUSED, RRP_VIEW_INVALID, RRP_VECTOR_INVALID
};
enum rrp_cleanup {
    RRP_NOT_ACQUIRED = 0, RRP_RELEASED, RRP_RETAINED_KNOWN,
    RRP_RETAINED_UNCERTAIN, RRP_CUSTODY_UNCONFIRMED
};
struct rrp_result {
    enum rrp_observation observation;
    enum rrp_cleanup cleanup;
    enum rpc_status map_status, borrow_status, return_status, finish_status;
    enum rpc_status handoff_status;
    unsigned int map_called, borrow_called, return_called, finish_called, handoff_called;
    unsigned int token_valid, retained_valid;
    uint64_t expected_bytes, inspected_pages, resident_pages;
    int map_errno, mincore_errno;
    struct rpc_token token;
    struct rpc_retained retained; /* Numeric address is diagnostic only. */
};
/* Positive exact-size, stable regular FD only. Caller owns FD/name/backing and
 * must establish tmpfs allocation, no swap, immutability, and all other RAM
 * prerequisites. In particular, establish that Linux's actual inode/thread
 * identity and mount/permission configuration permit truthful mincore results;
 * some ineligible file mappings receive synthetic all-one vectors. An all-one
 * observation alone does not establish eligibility or actual RAM residency.
 * Zero bytes is invalid here; an empty-object admission belongs
 * to its caller and cannot bypass global readiness/quarantine checks.
 *
 * Caller must disable cancellation while it owns surrounding resources and
 * through this call, and obey rpc_* fork/module/ordinary-thread constraints.
 * This helper adds no cancellation point or callback, restores errno, changes
 * no FD flags/offset/ownership, and never reads or writes mapped payload bytes.
 * One fixed 4096-byte mincore vector observes bounded windows, without warming
 * pages. No heap allocation in the observation loop. Cold custody initialization
 * may allocate/block in the loader and atfork registration as documented there.
 *
 * With valid nonoverlapping out storage, publishes a fully initialized result
 * on every ordinary return. Returns 1 ONLY for ALL_RESIDENCY_BITS_SET + RELEASED;
 * returns 0 otherwise (including out==NULL, with no map in that case).
 * Page counts cover only entries actually inspected; a failed mincore batch
 * contributes none, and a nonresident entry ends observation early.
 *
 * The complete borrowed view is quiesced before return/finish or terminal
 * handoff. Every acquired map gets at most one rpc_finish (one unmap attempt).
 * Owner-API refusal instead tries one authenticated terminal handoff; failed
 * authentication blocks admissions but never invents a retained snapshot or
 * unmap outcome. Token copies grant no extra pointer access or retry authority.
 * Unconfirmed custody remains a failure requiring caller abort and preservation.
 *
 * This does NOT release the FD/backing or prove final use, detection coverage,
 * continuous residency, cleanup of other representations, or any RSS limit.
 * ALL_RESIDENCY_BITS_SET with retained/unconfirmed cleanup is NOT success.
 * Even return 1 is only a successful observation and probe cleanup; it cannot
 * admit a scan until the caller establishes the stated RAM prerequisites.
 * UNWIRED/UNCOMPILED/UNTESTED: ZIP accounting, report/legacy API visibility and
 * cancellation/teardown and reliable mincore-eligibility integration must be
 * completed before scanner use. */
int rrp_observe_file(int fd, uint64_t expected_bytes, struct rrp_result *out);

enum rrp_owner_status {
    RRP_OWNER_NOT_CHECKED = 0, RRP_OWNER_ELIGIBLE, RRP_OWNER_INVALID,
    RRP_OWNER_UNSUPPORTED, RRP_OWNER_METADATA_FAILED, RRP_OWNER_NOT_TMPFS,
    RRP_OWNER_NAMESPACE_REFUSED, RRP_OWNER_CONTEXT_UNAVAILABLE,
    RRP_OWNER_MISMATCH, RRP_OWNER_CHANGED
};
struct rrp_owned_result {
    enum rrp_owner_status owner_status;
    unsigned int namespace_checked, file_checked, before_valid, after_valid;
    unsigned int observation_called, metadata_stable, context_stable;
    uint64_t namespace_dev, namespace_ino, device, inode, bytes, allocated_bytes;
    uint64_t page_size, expected_pages;
    uint32_t inode_uid;
    int os_errno;
    struct roc_context before, after;
    struct rrp_result proof;
};
/* Explicit owned-tmpfs backend, still private and not a scanner admission.
 * initial_userns_fd is a BORROWED namespace capability supplied by the trusted
 * qualification/deployment launcher from the host initial user namespace.
 * This function validates nsfs/type/current-thread identity, but cannot infer
 * that an arbitrary caller-supplied namespace is initial. The launcher must
 * establish that provenance OUTSIDE the container. No magic inode value,
 * container /proc/1 comparison, uid_map equality or caller Boolean substitutes
 * for that binding. Descriptor substitutions/concurrent close are forbidden.
 *
 * Initial supported deployment: evidenced native Linux x86-64 GNU libc, initial
 * user namespace and ordinary non-idmapped tmpfs. The trusted startup profile
 * must establish mount semantics. All bytes are producer-written first; exact
 * FD/backing and namespace/credential custody exclude mutation, ownership/UID
 * transitions and ABA throughout the query and pre-read boundary. No swap,
 * MCL_FUTURE/future-map population or concurrent map mutation. Before/after
 * checks detect changes; they do not replace these caller-owned invariants.
 * No valid setfsuid, capability, namespace or host-policy change is performed.
 *
 * Uses the existing exact-logical-extent RRP mapping and typed custody. No EOF
 * sentinel, payload dereference, descriptor close, backend fallback, or invented
 * cache counters. Success requires owner eligibility, complete page coverage,
 * confirmed proof-map release, unchanged backing and actual thread context.
 * On failure inspect out->proof even if owner_status changed: retained or
 * unconfirmed mapping ownership must reach terminal quarantine/accounting,
 * never ordinary backing cleanup or a claimed release. Caller still owns both
 * FDs and must obey the RRP/RPC cancellation/module/fork constraints above.
 * Zero bytes is refused; no empty-object shortcut around global readiness.
 * Preserves errno; initializes valid disjoint output on every ordinary return.
 */
int rrp_observe_owned_file(int fd, uint64_t expected_bytes, int initial_userns_fd,
                           struct rrp_owned_result *out);
#endif
