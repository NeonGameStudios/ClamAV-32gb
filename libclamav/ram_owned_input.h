/* Internal experimental consumed-private-input owner. */
#ifndef CLAMAV_RAM_OWNED_INPUT_H
#define CLAMAV_RAM_OWNED_INPUT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum roi_status {
    ROI_OK = 0, ROI_INVALID, ROI_RESOURCE, ROI_BUSY,
    ROI_RETIRED, ROI_INTEGRITY, ROI_IO
};
enum roi_hash_kind {
    ROI_HASH_MD5 = 0, ROI_HASH_SHA1, ROI_HASH_SHA256
};
/* Private scalar evidence only. No FD, pointer, pin or retirement authority.
 * status is ROI_*; observer_status is CLI_RAM_RESIDENCY_*. A completed
 * observation proves an endpoint, never continuity. Failed records are kept. */
struct roi_residency_receipt {
    uint64_t attempted, successful, status, observer_status;
    uint64_t device, inode, bytes, allocated_bytes, epoch;
    uint64_t page_size, expected_pages, resident_pages, cleanup_complete;
    uint64_t started_ns, finished_ns;
    uint64_t kernel_seals_required, kernel_seals;
    uint64_t domain_required, domain_checked;
    uint64_t domain_cgroup_device, domain_cgroup_inode, domain_memory_cap;
    uint64_t domain_producer_start_ticks, domain_admission_time_ns;
    uint64_t domain_record_device, domain_record_inode;
    uint64_t domain_kind; /* 1 = Docker v1, 2 = systemd service v2. */
    char domain_record_sha256[65], domain_nonce[65], domain_ack_sha256[65], domain_container_id[65];
    char domain_service_identity_sha256[65];
    uint64_t native_words[128];
};
struct roi_teardown_receipt {
    uint64_t required, scan_started, scan_returned, observations_started;
    uint64_t verification_attempted, verification_status;
    struct roi_residency_receipt before, after;
};
struct roi_input;
struct roi_pin;
struct roi_stats {
    uint64_t bytes, retired_bytes, released_backing_bytes, epoch;
    uint64_t metadata_bytes, pin_count;
    size_t page_size;
    int poisoned;
    unsigned kernel_seals_required; /* Admission policy, not a fresh health observation. */
    unsigned domain_required; /* Host-approved allocation binding retained by owner. */
};

/* CONTRACT (caller must establish these facts, not merely assert them):
 * - fd is the sole capability for the object: no other descriptors, inherited
 *   descriptors, mappings, writers, or readers. This module cannot prove that.
 * - On successful take, relinquish all access except through this API. On
 *   failure the caller retains fd, its file offset/descriptor flags, and
 *   responsibility for it. EXCEPTION: admission-cleanup mutex destruction
 *   uncertainty returns ROI_IO and retains *out as custody-only metadata,
 *   with its borrowed fd detached; this is NOT successful input admission.
 *   That original caller fd slot stays untouched/caller-owned. No owner API,
 *   close, retry, pin or health call may use a custody-only *out; quiesce and
 *   retain the actual stable parent slot through whole-process containment.
 *   take requires *out == NULL; a non-NULL slot is
 *   rejected without overwriting it. Successful ownership is published only
 *   after setting FD_CLOEXEC (preserving other descriptor flags).
 * - Final-use acknowledgement covers ALL consumers, including scanners,
 *   ancestor hashes, bytecode, callbacks, caches, diagnostics and aliases.
 *   Copying does NOT authorize retirement. Unknown consumers require a pin.
 * - Handles/tokens must not be copied, forged, reused after release, or freed
 *   by the caller. Output buffers/handle slots must not alias owner storage.
 * - read/pin/retire/verify/stats calls serialize internally. The caller must make ALL
 *   API calls quiescent before close; mutexes do not solve handle lifetime.
 *
 * Linux only. Unsupported platforms return ROI_RESOURCE without modifying
 * arguments, including output slots. Scanner/fmap integration must separately
 * prove final-reader, resource and checked-cleanup contracts.
 *
 * Admission: O_RDWR, regular, effective-uid-owned mode 0600, unlinked tmpfs,
 * positive exact size, no swap, no sparse holes, complete allocation, and all
 * pages resident BEFORE hashing. R28 uses a same-FD cachestat observation of
 * already fully written stable tmpfs, with no proof mapping or payload touch.
 * Swap observation requires the complete expected header, confirmed EOF and
 * one successful stream close; unknown state or close failure refuses.
 * Query/header/platform unavailability refuses; no mincore fallback. This is
 * source-only and unqualified on Sonic1. Page size must be a multiple of 512; st_blocks
 * must equal page-count times sectors-per-page, with checked arithmetic. No
 * extra preallocated backing beyond page-rounded logical EOF is admitted.
 * Whole-file SHA256 and immutable per-logical-
 * page SHA256 witnesses are then computed using OpenSSL EVP. Reads use pread;
 * admission never seeks the caller's open-file description (SEEK_HOLE uses an
 * independently reopened verification descriptor). A failed verifier close
 * returns ROI_IO without retry; it is not proof that cleanup completed.
 *
 * metadata_cap bounds explicit allocations: owner, page witnesses/states,
 * one page scratch buffer and each pin token. The cache observer uses fixed
 * stack metadata, not a page-count-sized vector or a subject mapping.
 * Additionally 64 KiB is charged for at most two EVP contexts and associated
 * SHA256 working storage. OpenSSL/provider and pthread allocator internals
 * are opaque: this is an explicit accounting reservation, NOT an allocator-
 * enforced bound on those libraries or their process-global initialization.
 * Qualify that reservation against the pinned runtime; metadata_bytes is the
 * current charge, not measured heap/RSS. No input-sized cache is retained.
 */
enum roi_status roi_take_fd(int *fd, uint64_t expected_bytes,
                           const unsigned char expected_sha256[32],
                           size_t metadata_cap, struct roi_input **out);

/* Linux memfd immutable-content/size policy. Value is the fixed Linux UAPI
 * WRITE|GROW|SHRINK|SEAL set; FUTURE_WRITE alone is insufficient.
 * Admission checks before residency/hash; later snapshot health rechecks.
 * Never adds seals itself. Unsupported/missing seals refuse without taking fd. */
#define ROI_DOMAIN_RECORD_BYTES 320U
#define ROI_SERVICE_DOMAIN_RECORD_BYTES 344U
/* Native fixed record is host-owned, read-only and independently hash/nonce
 * bound by the producer. On success both descriptor slots transfer together;
 * on failure neither transfers (custody-only out follows the existing rule).
 * Caller must not alias descriptor slots or values. Domain FD contains only
 * admission metadata, never payload. Its retention does not protect against
 * trusted host/runtime reconfiguration; that assumption stays explicit. */
enum roi_status roi_check_domain_fd(int fd, uint64_t bytes,
    const unsigned char source_hash[32], const unsigned char record_hash[32],
    const unsigned char nonce[32]);
enum roi_status roi_take_fd_domain(int *fd, int *domain_fd, uint64_t bytes,
    const unsigned char source_hash[32], const unsigned char record_hash[32],
    const unsigned char nonce[32], size_t cap, struct roi_input **out);
enum roi_status roi_check_domain_health(struct roi_input *input);
#define ROI_REQUIRED_KERNEL_SEALS 15U
enum roi_status roi_fd_check_kernel_seals(int fd);
enum roi_status roi_take_fd_sealed(int *fd, uint64_t expected_bytes,
    const unsigned char expected_sha256[32], size_t metadata_cap,
    struct roi_input **out);

/* Private diagnostic copy of verified original admission identity. No FD,
 * owner pointer, seal, byte read, pin/epoch change or retirement authority.
 * Caller serializes lifetime. Epoch0/whole pin/current stat/noSwap required.
 * Trylock: busy is a refusal. Failure leaves out AND owner state unchanged;
 * unlike health guards this observer does not poison. errno is preserved.
 * Admission cache/SHA history is not a new residency/current-content proof.
 */
struct roi_admission_observation {
    uint64_t bytes, device, inode, epoch;
    unsigned char admitted_sha256[32];
};
enum roi_status roi_observe_admission(struct roi_input *input,
                                      uint64_t expected_epoch,
                                      struct roi_admission_observation *out);

/* Health only: under mutex checks poison, EXACT expected epoch, current stat
 * snapshot and no-swap. An unexpected epoch permanently poisons (ROI_INTEGRITY).
 * Intentionally GONE pages are allowed. Does not read content, reverify page
 * witnesses, mark COPIED, pin a range, or grant final-use/retirement authority.
 * Not a replacement for range guards or mandatory final verify_remaining.
 */
enum roi_status roi_check_health(struct roi_input *input, uint64_t expected_epoch);

/* Optional explicit whole-original-object seal. Requires epoch zero, no
 * retirement started/counters, every page LIVE/COPIED, and healthy snapshot /
 * no-swap before and after hashing. Revalidates every initial page witness and
 * feeds the SAME verified bytes into MD5, SHA1 and SHA256; binds the resulting
 * SHA256 to the privately retained verified admission digest. Publishes all
 * three immutable digests together, never partial results. Does not mark
 * COPIED, change page states/epochs, or acquire/release pins.
 *
 * Duplicate seal before retirement is a health-checked idempotent success
 * (also checks page states, but does not rehash). Any seal request after
 * retirement begins returns ROI_RETIRED without creating/refreshing a seal,
 * including if already sealed. Existing poison returns ROI_INTEGRITY.
 * Optional context/cap/algorithm failures return ROI_RESOURCE, publish nothing
 * and are retryable unless a health/page verification operation poisoned the
 * owner. Integrity/I/O failures from those operations remain sticky.
 * Admission and ordinary operations still require ONLY SHA256; MD5/SHA1
 * provider/FIPS availability is required only for this optional operation.
 *
 * Cache fields and admission digest are included in sizeof(owner)'s existing
 * admission charge. While sealing, an additional 128 KiB reservation is
 * overflow/cap checked and charged for three transient EVP contexts and seal
 * working storage, then removed after freeing the contexts on every exit.
 * This supplements the existing 64 KiB crypto reservation, is NOT a measured
 * or allocator-enforced bound on opaque provider/pthread/library allocations,
 * and requires runtime qualification. No input-sized extra buffer is allocated.
 */
enum roi_status roi_seal_original_hashes(struct roi_input *input);

/* Immutable VALUE receipt derived from verified ROOT witnesses. This is NOT
 * an independent oracle, a whole-root digest, a handle or range authority.
 * Caller owns storage, treats a successful value as immutable and serializes
 * owner lifetime; out must not alias owner/API storage (ordinary ROI rule).
 */
#define ROI_VERIFIED_RANGE_FORMAT 1U
struct roi_verified_range_digest {
    uint64_t root_bytes, offset, bytes, root_device, root_inode, root_epoch;
    unsigned char root_admission_sha256[32];
    unsigned char md5[16], sha1[20], sha256[32];
    uint32_t crc32;
    uint32_t format;
};

/* Optional READ-ONLY range seal. expected_epoch MUST be zero; owner must be
 * unretired, healthy, wholly LIVE/COPIED and hold exactly one whole-object pin.
 * No new pin/reference/FD, COPIED state, owner hash cache, epoch or final-use
 * authority is created. The complete unretired backing must pass cache-count
 * observation before ANY content read. Every relevant whole root page is then
 * reverified once; only the clipped range bytes from
 * that SAME verified scratch feed MD5/SHA1/SHA256 and ZIP CRC32. Output is copied
 * once, after final stat/noSwap/epoch checks and successful mutex unlock.
 *
 * Nonzero expected_epoch/null/empty/out-of-range/unrepresentable ranges return
 * ROI_INVALID; trylock contention/no sole whole pin => ROI_BUSY. Retirement =>
 * ROI_RETIRED. Unsupported/optional algorithms/cap/allocation/probe failure =>
 * ROI_RESOURCE. These refusals leave out, pin, epoch and page states unchanged.
 * Existing stat/witness/I/O/health poisoning semantics apply to real integrity
 * failures UNDER the mutex. No probe mapping or unmap is performed here.
 * An unlock failure returns ROI_IO WITHOUT any subsequent owner access/write
 * or output publication: the owner poison bit is NOT guaranteed in this case.
 * ANY ROI_IO from THIS range-seal API is FATAL/quarantine, regardless of poison:
 * caller must make NO subsequent close/unpin/retry/health/read/reuse call on
 * that owner, quiesce all other users and contain the whole owning process.
 * Do not probe the reason/poison bit or relock an unknown mutex to recover.
 * This unactivated helper grants no scanner error-routing/cleanup authority.
 *
 * Charge the existing optional128KiB seal crypto reservation, in addition
 * to admission's64KiB; cache observation uses fixed stack metadata;
 * reuse the owner's one-page scratch. No subject-sized copy/new backing FD.
 * Provider/pthread/allocator internals remain opaque, not a hard RSS bound.
 * Existing ROI API has NO per-call deadline/cancel callback: this synchronous
 * operation retries EINTR like roi_load_page; external watchdog/serialized
 * lifetime required. No callback under the mutex. Repeated success recomputes
 * the receipt; no owner-private range cache or idempotent authority is stored.
 * Output unchanged on EVERY failure, including unsupported-platform stubs.
 */
enum roi_status roi_seal_verified_range(struct roi_input *input,
                                        uint64_t expected_epoch,
                                        uint64_t offset, uint64_t bytes,
                                        struct roi_verified_range_digest *out);

/* Copy a SEALED whole-original-object digest only (not a slice hash). Requires
 * non-NULL destination and exact length: MD5=16, SHA1=20, SHA256=32. Under mutex
 * performs roi_check_health semantics at expected_epoch, then copies cache;
 * intentional retirement is permitted. No content read or missing-cache hash
 * fallback, even before retirement. Missing seal / invalid kind or size returns
 * ROI_INVALID; valid-shaped requests with unexpected epoch poison as above.
 * Destination is unchanged on failure. Ordinary nonaliasing/lifetime contract
 * applies. A digest proves original identity, not current range readability,
 * final use or successful remaining-witness verification. Unsupported-platform
 * stubs for all three APIs return ROI_RESOURCE without changing arguments.
 */
enum roi_status roi_get_original_hash(struct roi_input *input,
                                       uint64_t expected_epoch,
                                       enum roi_hash_kind kind,
                                       void *destination, size_t length);

/* Copies only from whole logical pages verified against initial witnesses.
 * A call marks COPIED only pages whose ENTIRE logical extent it requested;
 * multiple partial calls do not accumulate into a complete-copy receipt.
 * On any error discard the entire destination (earlier verified portions may
 * have been copied). No raw pointer or descriptor is ever returned. Empty
 * reads are allowed at offsets <= size, but still validate the live snapshot.
 * Any read intersecting GONE/RETIRING returns ROI_RETIRED and poisons forever.
 */
enum roi_status roi_read_copy(struct roi_input *input, uint64_t offset,
                             void *destination, size_t length);

/* Validate cached-range access without copying or granting final-use/copy
 * authority. Checks range, all covered page states, poison, no-swap and source
 * snapshot under the owner mutex. Retired access poisons. Callers must hold a
 * lifetime pin across guard-to-pointer-use; this check alone is not a pin and
 * does not rehash cached bytes. Final remaining-page verification is mandatory.
 */
enum roi_status roi_check_live_range(struct roi_input *input, uint64_t offset,
                                    size_t length);

/* Whole-object pins: no acquisition after any retirement has begun. A late
 * request returns ROI_RETIRED and poisons. Token metadata is cap-accounted;
 * allocation/cap failure poisons. Release remains possible after poisoning.
 * Acquisition requires out != NULL and *out == NULL. An occupied output slot
 * returns ROI_INVALID without overwriting its token or changing accounting.
 */
enum roi_status roi_pin_acquire(struct roi_input *input, struct roi_pin **out);
enum roi_status roi_pin_release(struct roi_pin **pin);

/* Explicit caller FINAL-USE ACK, not a discovery mechanism. Requires current
 * epoch (initially zero), no pins, positive page-aligned offset/length, only
 * complete physical pages within size, and every page live and fully COPIED.
 * A partial last page is NEVER eligible. Rehashes and checks source stat before
 * mutation. Invalid arguments/alignment/stale epoch/not-COPIED do not mutate;
 * pins return ROI_BUSY. Already retired ranges return ROI_RETIRED, no retry.
 *
 * Marks RETIRING before ONE fallocate(PUNCH_HOLE|KEEP_SIZE) call. Any syscall
 * error (including EINTR), unknown stat change, or uncertain verification
 * permanently poisons. Never retries/restores or claims physical release on
 * uncertainty. Success requires unchanged identity/size/ownership/mode and an
 * exact allocated-block reduction; only then publishes GONE, counters and a
 * new epoch/stat baseline. Never weaken ordinary fmap source-integrity checks.
 */
enum roi_status roi_retire_after_final_use(struct roi_input *input,
                                          uint64_t offset, size_t length,
                                          uint64_t expected_epoch);

/* Final health verification before an integration claims success. Under the
 * mutex, validates the current stat baseline and no-swap state, verifies each
 * remaining LIVE/COPIED logical page against its original SHA256 witness,
 * skips GONE pages, and rechecks no-swap/stat afterward. Unexpected RETIRING
 * or invalid state and any witness/stat mismatch poison permanently. Existing
 * poison rejects verification. Works with some or all pages already GONE.
 * Does NOT mark COPIED, advance epoch, authorize final use, or certify bytes
 * already retired. This is a final pass, NOT called after each punch (which
 * would turn progressive retirement into quadratic verification work).
 * Later integration MUST call this before claiming success; close is cleanup
 * only and deliberately does not substitute for this health proof.
 */
enum roi_status roi_verify_remaining(struct roi_input *input);

/* Create or return the single read-only MAP_PRIVATE alias of the sealed input.
 * It remains file-backed by the same sealed memfd pages; callers must not
 * write through or make the private alias writable. Every page witness is
 * verified before the pointer is published. The alias remains ROI-owned and
 * is unmapped only by successful roi_close();
 * callers must acquire a whole-input pin before exposing or using the pointer,
 * hold it for the full lifetime, and quiesce every reader before close. This
 * exposes no fd and does not authorize mutation, retirement, or partial
 * residency. */
enum roi_status roi_get_readonly_mapping(struct roi_input *input,
                                        uint64_t expected_epoch,
                                        const void **mapping);

/* Serialized whole, stable epoch0 backing with one pin and no retirement.
 * Observe through the configured owned-native facade, before any content read.
 * Output is initialized on every supported-platform return and retains failed
 * observer diagnostics. No callback, descriptor export or payload access.
 * Caller must quiesce aliases/pagers and keep owner/output lifetime exclusive.
 * ROI_IO means uncertain required cleanup; ordinary ownership quarantine applies. */
enum roi_status roi_observe_residency(struct roi_input *input,
    uint64_t expected_epoch, struct roi_residency_receipt *out);

/* Query remains available when poisoned; it does not certify source health.
 * Poisoned operations otherwise return ROI_INTEGRITY (except token release,
 * close, or an explicitly detected retired read/late-pin request).
 */
enum roi_status roi_get_stats(struct roi_input *input, struct roi_stats *out);

/* PRIVATE UNACTIVATED exclusive-owner transform. Linux x86_64 LP64 only.
 * NOT a scanner reader certificate. Caller must actually own all future use,
 * prove quiescence/no aliases/pagers/readers, and relinquish ORIGINAL access.
 * No bool/callback can assert reader completion; no FD getter/dup/export.
 * Scanner activation remains forbidden until actual metadata-only ancestor,
 * FP/cache/publication/checked cleanup integration exists independently.
 *
 * prepare publishes parent custody BEFORE begin can consume exact input/pin
 * slots. Stable parent slot address is identity; copying handles is forbidden.
 * begin recomputes genuine range seal, verifies EVERY original page witness,
 * checks epoch0/no retired/exact sole pin->owner, rejects O_APPEND/all unknown
 * F_GETFL flags without changing them, then atomically consumes input+pin+FD.
 * Original slots clear together under old mutex. Parent token retains any
 * uncertain old metadata; no original owner access follows failed unlock.
 * begin ROI_IO may precede OR follow consumption: inspect token/slot presence
 * only, NEVER query/release/close an original owner after this fatal result.
 * All original readers and users must already be quiescent before begin; the
 * single logical pin does not discover external readers or copied pointers.
 *
 * compact does bounded128KiB read-WHOLE-window then complete short-write
 * loops forward (safe overlap), ftruncate to exact member length, sampled
 * complete member cache-count observation BEFORE CRC/MD5/SHA1/SHA256 readback. Old witnesses
 * are NEVER used after first write. admit again proves full residency before
 * fresh SHA/page witnesses and publishes a new epoch0 ROI only at final commit.
 * Same inode remains same inode; no observer generation/role is invented.
 *
 * All methods are synchronous/caller-serialized, external watchdog only;
 * no deadline/cancel/user callback under mutex. All read/write EINTR retries
 * preserve actual short progress. No success fallback after destructive error.
 * A failed token may only be inspected/closed, never compacted/admitted again.
 * FATAL (unlock/destroy/close uncertainty, or range-seal ROI_IO) requires
 * whole owning-process quarantine: no owner/unpin/retry/close recovery. Token
 * inspect is metadata-only and close refuses without retrying an uncertain fd.
 * Other FAILED tokens retain known sole fd until one checked close. Caller
 * must report incomplete even if close succeeds. close clears numeric fd out
 * of slot BEFORE sole attempt, including EINTR; uncertainty stays fatal.
 *
 * Explicit transform charge: sizeof token +128KiB buffer+
 * 192KiB crypto reservation, <=caller cap<=1MiB. Provider internals opaque,
 * not a hard RSS bound. Separate fresh ROI cap charges actual owner/pages/page
 * scratch/64KiB crypto; cache observation needs no heap vector reservation.
 * Caller must account old+transform+new peak allocations; no55GiB authority.
 * All outputs unchanged on refused/failed operations except actual documented
 * begin ownership transfer and token state/counters. Unsupported stubs leave
 * ALL arguments unchanged and return ROI_RESOURCE.
 */
struct roi_transform;
enum roi_transform_phase {
    ROI_TRANSFORM_PREPARED = 0, ROI_TRANSFORM_DETACHED,
    ROI_TRANSFORM_COMPACTED, ROI_TRANSFORM_ADMITTED,
    ROI_TRANSFORM_FAILED, ROI_TRANSFORM_FATAL
};
enum roi_transform_fd_state {
    ROI_TRANSFORM_FD_NONE = 0, ROI_TRANSFORM_FD_TOKEN,
    ROI_TRANSFORM_FD_NEW_OWNER, ROI_TRANSFORM_FD_CLOSE_UNCERTAIN
};
struct roi_transform_stats {
    enum roi_transform_phase phase;
    enum roi_transform_fd_state descriptor_state;
    uint64_t original_bytes, member_bytes, source_offset, copied_bytes;
    uint64_t original_verified_pages, resident_pages, root_device, root_inode;
    size_t metadata_bytes;
    int input_consumed, pin_consumed, post_hash_verified;
    int close_attempted, close_completed, close_uncertain;
    struct roi_verified_range_digest member;
    unsigned char original_md5[16], original_sha1[20], original_sha256[32];
};
/* prepare binds the ACTUAL parent input/pin slot ADDRESSES, never copied
 * handle variables. All slots remain live/stable through token close.
 * The distinct new_input_slot must be empty and is bound before any transfer;
 * begin/admit consume/publish ONLY these recorded slots, never substitutes. */
enum roi_status roi_transform_prepare(struct roi_transform **parent_slot,
    struct roi_input **input_slot, struct roi_pin **sole_pin_slot,
    struct roi_input **new_input_slot, size_t metadata_cap);
enum roi_status roi_transform_begin(struct roi_transform **parent_slot,
    const struct roi_verified_range_digest *expected_member);
enum roi_status roi_transform_compact(struct roi_transform **parent_slot);
enum roi_status roi_transform_admit(struct roi_transform **parent_slot,
    size_t new_owner_metadata_cap);
enum roi_status roi_transform_inspect(struct roi_transform **parent_slot,
    struct roi_transform_stats *out);
enum roi_status roi_transform_close(struct roi_transform **parent_slot);

/* Caller quiescence and the ACTUAL stable owning slot are required.
 * Pins return ROI_BUSY only after a checked successful unlock, retaining the
 * usable owner. Mutex-lock failure returns ROI_RESOURCE without closing fd.
 * Terminal close moves fd out of owner BEFORE its SOLE close, including EINTR.
 * ROI_OK means close+unlock+destroy all succeeded; only then slot clears and
 * metadata is freed. ANY ROI_IO retains the non-NULL actual slot as FATAL
 * quarantine custody, NOT a live reusable owner, regardless of poison bit.
 * No read/write of owner follows an uncertain unlock/destroy in this call.
 * The caller MUST NOT close/unpin/retry/health/query/reuse that owner; quiesce
 * all users and retain its actual parent slot until whole-process containment.
 * Never retry a possibly reused numeric fd. An IO may occur before fd close
 * (e.g. pinned-owner unlock), so slot presence says NOTHING
 * about descriptor closure. Do not inspect owner to reconstruct that state.
 * No failure is converted to success because retention is reachable to LSan.
 * This is cleanup, not source health; verify_remaining is still required
 * BEFORE beginning healthy terminal cleanup. Unsupported stubs unchanged.
 */
enum roi_status roi_close(struct roi_input **input);

#ifdef __cplusplus
}
#endif
#endif
