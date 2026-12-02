/* Private versioned ctypes boundary. Not an installed/public ClamAV ABI. */
#ifndef CLAMAV_RAM_RESIDENCY_BRIDGE_H
#define CLAMAV_RAM_RESIDENCY_BRIDGE_H
#include <stdint.h>

#define RRB_ABI_V1 UINT64_C(1)
#define RRB_V1_WORDS UINT64_C(128)

enum rrb_status {
    RRB_NOT_OBSERVED = 0, RRB_COMPLETE = 1, RRB_INVALID = 2,
    RRB_UNSUPPORTED = 3, RRB_BUSY = 4, RRB_FORK_REFUSED = 5,
    RRB_QUARANTINED = 6, RRB_CANCEL_DISABLE_FAILED = 7,
    RRB_MODULE_REFUSED = 8, RRB_PREFLIGHT_REFUSED = 9,
    RRB_DUP_BACKING_FAILED = 10, RRB_DUP_NAMESPACE_FAILED = 11,
    RRB_NAMESPACE_STAT_FAILED = 12, RRB_NAMESPACE_BINDING_REFUSED = 13,
    RRB_OBSERVATION_REFUSED = 14, RRB_CUSTODY_TERMINAL = 15,
    RRB_FD_CLOSE_FAILED = 16, RRB_CANCEL_RESTORE_FAILED = 17,
    RRB_RESULT_INVALID = 18
};

/* Exactly 128 native uint64_t words; no pointers, addresses, tokens or FD
 * numbers. Bool/called words are 0/1. Uncalled statuses use RPC_INVALID (1).
 * Signed int diagnostics are encoded as (uint64_t)(int64_t)value (two's
 * complement); decode these through int64_t. Reserved words remain zero.
 * Owner/RRP/RPC enums retain the values in the exact reviewed private headers;
 * changing their encodings or this layout requires a new bridge ABI version.
 */
enum rrb_word {
    RRB_W_VERSION = 0, RRB_W_WORDS = 1, RRB_W_STATUS = 2,
    RRB_W_SUCCESS = 3, RRB_W_QUARANTINED = 4,
    RRB_W_OBSERVER_CALLED = 5, RRB_W_OBSERVER_RETURN = 6,
    RRB_W_PREFLIGHT_CALLED = 7, RRB_W_PREFLIGHT_STATUS = 8,
    RRB_W_CANCEL_DISABLE_ERROR = 9, RRB_W_CANCEL_RESTORE_ERROR = 10,
    RRB_W_DUP_BACKING_ERRNO = 11, RRB_W_DUP_NAMESPACE_ERRNO = 12,
    RRB_W_NAMESPACE_STAT_ERRNO = 13, RRB_W_NAMESPACE_BINDING_OK = 14,
    RRB_W_CLOSE_BACKING_CALLED = 15, RRB_W_CLOSE_BACKING_ERRNO = 16,
    RRB_W_CLOSE_NAMESPACE_CALLED = 17, RRB_W_CLOSE_NAMESPACE_ERRNO = 18,
    RRB_W_HELD_FD_COUNT = 19, RRB_W_CLEANUP_COMPLETE = 20,
    RRB_W_EXPECTED_BYTES = 21, RRB_W_EXPECTED_NS_DEV = 22,
    RRB_W_EXPECTED_NS_INO = 23, RRB_W_DUP_NS_DEV = 24, RRB_W_DUP_NS_INO = 25,
    RRB_W_OWNER_STATUS = 26, RRB_W_OWNER_ERRNO = 27,
    RRB_W_NAMESPACE_CHECKED = 28, RRB_W_FILE_CHECKED = 29,
    RRB_W_BEFORE_VALID = 30, RRB_W_AFTER_VALID = 31,
    RRB_W_PROOF_CALLED = 32, RRB_W_METADATA_STABLE = 33, RRB_W_CONTEXT_STABLE = 34,
    RRB_W_OWNER_NS_DEV = 35, RRB_W_OWNER_NS_INO = 36,
    RRB_W_DEVICE = 37, RRB_W_INODE = 38, RRB_W_BYTES = 39,
    RRB_W_ALLOCATED_BYTES = 40, RRB_W_PAGE_SIZE = 41,
    RRB_W_EXPECTED_PAGES = 42, RRB_W_INODE_UID = 43,
    RRB_W_PROOF_OBSERVATION = 44, RRB_W_PROOF_CLEANUP = 45,
    RRB_W_MAP_STATUS = 46, RRB_W_BORROW_STATUS = 47, RRB_W_RETURN_STATUS = 48,
    RRB_W_FINISH_STATUS = 49, RRB_W_HANDOFF_STATUS = 50,
    RRB_W_MAP_CALLED = 51, RRB_W_BORROW_CALLED = 52, RRB_W_RETURN_CALLED = 53,
    RRB_W_FINISH_CALLED = 54, RRB_W_HANDOFF_CALLED = 55,
    RRB_W_TOKEN_VALID = 56, RRB_W_RETAINED_VALID = 57,
    RRB_W_PROOF_EXPECTED_BYTES = 58, RRB_W_INSPECTED_PAGES = 59,
    RRB_W_RESIDENT_PAGES = 60, RRB_W_MAP_ERRNO = 61, RRB_W_MINCORE_ERRNO = 62,
    RRB_W_RETAINED_KIND = 63, RRB_W_RETAINED_DISPOSITION = 64,
    RRB_W_RETAINED_PHASE = 65, RRB_W_RETAINED_REASON = 66,
    RRB_W_UNMAP_ATTEMPTED = 67, RRB_W_UNMAP_ERRNO = 68,
    RRB_W_RETAINED_OBLIGATION = 69, RRB_W_RETAINED_BACKING_BYTES = 70,
    RRB_W_RETAINED_ALLOCATED_BYTES = 71, RRB_W_RETAINED_DEVICE = 72,
    RRB_W_RETAINED_INODE = 73, RRB_W_TERMINAL_STATUS = 74,
    RRB_W_ORIGIN_PID = 75, RRB_W_CURRENT_PID = 76,
    RRB_W_TERMINAL_RECORD_PRESENT = 77, RRB_W_FORK_REFUSED = 78,
    RRB_W_RESERVED_79 = 79,
    RRB_W_BEFORE_CONTEXT = 80, /* 19 words: 80..98 */
    RRB_W_AFTER_CONTEXT = 99  /* 19 words: 99..117; 118..127 reserved */
};

/* Offsets within either context block. Values remain meaningful only when
 * VALID==1; failed blocks preserve partial observations and separate errors. */
enum rrb_context_word {
    RRB_C_UID_REAL = 0, RRB_C_UID_EFFECTIVE = 1, RRB_C_UID_SAVED = 2,
    RRB_C_UID_FILESYSTEM = 3, RRB_C_FSUID = 4,
    RRB_C_CAP_EFFECTIVE = 5, RRB_C_CAP_PERMITTED = 6, RRB_C_CAP_INHERITABLE = 7,
    RRB_C_CAP_BOUNDING = 8, RRB_C_CAP_AMBIENT = 9,
    RRB_C_USERNS_DEV = 10, RRB_C_USERNS_INO = 11,
    RRB_C_NO_NEW_PRIVS = 12, RRB_C_SECCOMP = 13,
    RRB_C_QUERY_RAW = 14, RRB_C_QUERY_ERRNO = 15, RRB_C_IO_ERRNO = 16,
    RRB_C_CLOSE_ERRNO = 17, RRB_C_VALID = 18
};

/* Explicit, synchronous owned-mincore observation. ctypes signature:
 * (c_int, c_uint64, c_int, c_uint64, c_uint64,
 *  POINTER(c_uint64), c_uint64) -> c_int.
 * out_words MUST equal 128 and out must designate writable, nonoverlapping
 * storage for that many words. NULL/wrong-size output returns 0 without writing
 * output or acquiring resources. All other ordinary returns initialize all
 * words, preserve errno and return 1 only for SUCCESS==1/STATUS==COMPLETE.
 *
 * Both FDs are BORROWED and must remain stable through duplication. The bridge
 * makes CLOEXEC duplicates before observation and verifies the namespace
 * duplicate against expected_ns_dev/ino. The launcher supplies a trusted host
 * initial-user-namespace FD and its independently bound identity, plus ordinary
 * non-idmapped tmpfs provenance. Equality alone never establishes that trust.
 * No FD offset/flag mutation of borrowed descriptors, payload read, credential
 * transition, cachestat fallback or invented cache statistics. Zero bytes refuse.
 *
 * Link bridge, owned RRP, RPC and ROC into the SAME reviewed GNU ELF image.
 * RPC preflight pins that image before descriptor ownership/observation. Caller
 * keeps its call target and exact load pathname resolvable during initialization
 * (Python holds both CDLL and its hash-bound library FD for process lifetime).
 * Loader calls/initialization may allocate or block; observer metadata is bounded.
 * No dlclose/reload/reset, loader callback, signal handler, vfork/CLONE_VM use,
 * asynchronous cancellation or nonlocal exit. Constructor records process PID;
 * EVERY post-constructor fork child refuses, even with otherwise idle RPC state.
 * Raw fork remains unsupported. Concurrent/reentrant bridge calls refuse BUSY.
 * Qualification caller restricts itself to one ordinary main thread and forbids
 * fork, credential/backing/namespace mutation and ABA for the complete interval.
 * A runtime gate and PID checks do not establish those deployment invariants.
 *
 * Disables cancellation before owning resources and restores prior state after
 * cleanup/publication; restoration error refuses and permanently quarantines.
 * A pending cancellation at restoration may prevent ordinary return; no temporary
 * ownership or held gate may remain at that point. Caller must not infer success
 * from a record unless the function actually returns 1.
 *
 * Released/not-acquired safe outcomes close each acquired duplicate exactly
 * once, independently. A close error refuses and quarantines; no numeric-FD
 * retry and no assertion of release. Retained/unconfirmed proof custody keeps
 * both duplicate FDs, full owned result/token and typed retention internally
 * for PROCESS LIFETIME. It publishes only scalar diagnostics, never a token or
 * address. Such terminal records have no reset/retry/free API. The caller may
 * close its own FDs but cannot claim backing/mapping cleanup or discard charges.
 * Sticky quarantine rejects later calls before input/zero-length shortcuts.
 * CLEANUP_COMPLETE denotes only checked bridge-owned resource cleanup, not RAM
 * admission, caller FD cleanup, continuous residency or scanner qualification.
 */
int rrb_observe_v1(int fd, uint64_t bytes, int initial_userns_fd,
                   uint64_t expected_ns_dev, uint64_t expected_ns_ino,
                   uint64_t *out, uint64_t out_words);
#endif
