/*
 *  Copyright (C) 2013-2025 Cisco Systems, Inc. and/or its affiliates. All rights reserved.
 *  Copyright (C) 2009-2013 Sourcefire, Inc.
 *
 *  Authors: aCaB <acab@clamav.net>
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License version 2 as
 *  published by the Free Software Foundation.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program; if not, write to the Free Software
 *  Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston,
 *  MA 02110-1301, USA.
 */

#ifndef __FMAP_H
#define __FMAP_H

#if HAVE_CONFIG_H
#include "clamav-config.h"
#endif

#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#include <limits.h>
#include <time.h>
#include <string.h>
#include <stdbool.h>

#include "clamav.h"

#include "matcher-hash-types.h"
#include "ram_owned_input.h"

struct cl_fmap;
typedef cl_fmap_t fmap_t;
struct cli_ctx_tag;
struct fmap_private_ram_lease;
struct fmap_private_ram_cleanup;
struct roi_input;
struct roi_admission_observation;

struct cl_fmap {
    /* handle interface */
    void *handle;
    clcb_pread pread_cb;

    /* memory interface */
    const void *data;

    /* internal */
    uint64_t mtime;
    uint64_t pages;
    uint64_t pgsz;
    uint64_t paged;
    uint64_t pcre_pager_peak_pages; /** Peak private subject pages in the most recent full-subject PCRE pass; excludes shared zero-page fallbacks. */
    uint64_t aging_cursor;        /** Page at which the next bounded aging pass begins. */
    uint64_t aging_scanned_last;  /** Bitmap entries inspected by the most recent aging pass. Test-visible diagnostic. */
    uint64_t aging_released_last; /** Pages released by the most recent aging pass. Test-visible diagnostic. */
    struct cl_fmap *aging_owner;  /** Root fmap that owns shared bitmap aging state. */
    void *pcre_pager;             /** Active Linux userfaultfd pager for a full-subject PCRE call, if any. */
    bool aging;                   /** Indicates if we should age off memory mapped pages */
    bool dont_cache_flag;         /** Indicates if we should not cache scan results for this fmap. Used if limits exceeded */
    bool handle_is_fd;            /** Non-zero if `map->handle` is an fd. This is needed so that `fmap_fd()` knows if it can
                                      return a file descriptor. If it's some other kind of handle, then `fmap_fd()` has to return -1. */
#ifdef C_LINUX
    uint64_t source_dev;
    uint64_t source_ino;
    uint64_t source_size;
    int64_t source_mtime_sec;
    int64_t source_mtime_nsec;
    int64_t source_ctime_sec;
    int64_t source_ctime_nsec;
    /** Initial fd identity/change snapshot for strict Linux source consistency checks. */
    bool source_stat_valid;
#endif
    size_t offset;                /** File offset representing start of original fmap, if the fmap created reading from a file starting at offset other than 0.
                                      `offset` & `len` are critical information for anyone using the file descriptor/handle */
    size_t nested_offset;         /** Offset from start of original fmap (data) for nested scan. 0 for orig fmap. */
    size_t real_len;              /** Length from start of original fmap (data) to end of current (possibly nested) map.
                                      `real_len == nested_offset + len`.
                                      `real_len` is needed for nested maps because we only reference the original mapping data.
                                      We convert caller's fmap offsets & lengths to real data offsets using `nested_offset` & `real_len`. */

    /* external */
    size_t len; /** Length of data from nested_offset, accessible via current fmap */

    /* real_len = nested_offset + len
     * file_offset = offset + nested_offset + need_offset
     * maximum offset, length accessible via fmap API: len
     * offset in cached buffer: nested_offset + need_offset
     *
     * This allows scanning a portion of an already mapped file without dumping
     * to disk and remapping (for uncompressed archives for example) */

    /* vtable for implementation */
    void (*unmap)(fmap_t *);
    const void *(*need)(fmap_t *, size_t at, size_t len, int lock);
    const void *(*need_offstr)(fmap_t *, size_t at, size_t len_hint);
    const void *(*gets)(fmap_t *, char *dst, size_t *at, size_t max_len);
    void (*unneed_off)(fmap_t *, size_t at, size_t len);
    void *windows_file_handle;
    void *windows_map_handle;

    /* flags to indicate if we should calculate a hash next time we calculate any hashes */
    bool will_need_hash[CLI_HASH_AVAIL_TYPES];

    /* flags to indicate if we have calculated a hash */
    bool have_hash[CLI_HASH_AVAIL_TYPES];

    /* hash values */
    uint8_t hash[CLI_HASH_AVAIL_TYPES][CLI_HASHLEN_MAX];

    /* Per-page state uses the 30-bit lock count plus two flags in fmap.c. */
    uint32_t *bitmap;
    char *name; /* name of the file, e.g. as recorded in a zip file entry record */
    char *path; /* path to the file/tempfile, if fmap was created from a file descriptor */
#ifdef C_LINUX
    /** Internal whole-object fd lease; never authorizes backing-page release. */
    struct fmap_private_ram_lease *private_ram_lease;
#endif
};

/**
 * @brief Create a new fmap given a file descriptor.
 *
 * @param fd        File descriptor of file to be mapped.
 * @param offset    Offset into file for start of map.
 * @param len       Length from offset for size of map.
 * @param name      (optional) Original name of the file (to set fmap name metadata)
 * @param path      (optional) Original path of the file (to set fmap path metadata)
 * @return fmap_t*  The newly created fmap.  Free it with `fmap_free()`
 */
fmap_t *fmap_new(int fd, off_t offset, size_t len, const char *name, const char *path);

/**
 * Explicit Linux private-RAM admission, unused by ordinary descriptor callers.
 * Requires an unlinked owner-only regular tmpfs object, no swap, complete
 * allocation and residency. Takes its own read-only fd; caller retains fd.
 * Swap-state stream and temporary identity descriptor are closed successfully
 * before publishing a map. Any failed close refuses; no numeric-FD retry.
 * A failure result is not proof all rejected-admission cleanup completed.
 * Aliases retain the fd lease but still require their root map to outlive them.
 * No mutation/reclamation API exists. This admission is not an exclusivity or
 * full-hash proof; the cooperating private-input caller must provide those.
 */
fmap_t *fmap_new_private_ram_fd(int fd, size_t len, const char *name,
                                const char *path, cl_error_t *status);
unsigned int fmap_private_ram_lease_refs(const fmap_t *map);

/** Explicit experimental ROI-backed root (Linux + anonymous-map aging support
 * required; unsupported configurations leave *input untouched).
 * No raw fd, duplicate-fd lease, or
 * source fmap is created/exposed; fmap_fd() returns -1. Requires an unpoisoned,
 * unretired ROI with no outstanding pins and matching native page geometry.
 * The root points at the ROI's single read-only MAP_PRIVATE alias of its
 * sealed input. It remains backed by the same file pages while no private COW
 * occurs. Aging uses MADV_DONTNEED to discard this process's PTEs while
 * leaving the sealed file backing intact; it never replaces the mapping with
 * an input-sized anonymous FMap copy. ROI close owns the sole munmap.
 * input, *input, and status must be non-NULL. Consumes *input ONLY on success;
 * failure retains caller ownership (ROI may
 * itself be poisoned by a failed health/pin operation). Owns one whole-input
 * pin through pager quiescence and final verification unless explicitly promoted
 * No automatic retirement or pin release while scanning is provided. This
 * direct sealed-backing path retains the pin through verified cleanup and
 * rejects final-use retirement. Cached accesses check ROI liveness; pointers
 * already lent require caller quiescence.
 *
 * fmap_duplicate() supports bounded borrowed slices (including nested slices)
 * sharing the root ROI, pin, backing and cache. No slice exposes an fd. Alias
 * offsets and guard/hash checks use root coordinates; slice hashes remain
 * slice-specific. FD-dependent consumers still require explicit integration.
 * Header creation/close and pager begin/end MUST be serialized by the caller;
 * all pointer users must be quiescent before pager begin/end or header close.
 * Only one pager may use a shared root/cache at a time, as for ordinary maps.
 * Bounded PCRE on this direct alias requires shmem minor-fault userfaultfd
 * support and resolves faults with UFFDIO_CONTINUE into the same file-backed
 * pages after checking a bounded scratch read against ROI page witnesses.
 * It fails closed if the kernel lacks that support; no anonymous full-subject
 * copy or fd identity is fabricated.
 * Map/cache/pager metadata is separate from ROI's metadata_cap accounting.
 * Neither this bridge nor its pin registry discovers future scan readers.
 */
/* PRIVATE dedicated-process boundary, NOT generic embedding support.
 * Only the compiled dedicated RAM CLI caller may opt its OWN scanner process
 * into fatal containment. Must precede ROI admission/payload matching. Actual
 * stable parent slots/profile/context are bound; no input capability copied.
 * Linux nonroot single-threaded direct PID1 child only. External parent MUST
 * own exact worker identity/deadline/streams and treat exit125 as failure.
 * No scanner/normalizer/compaction/reader-closure authority is granted.
 * This overrides older retained-owner retry comments below: ANY ROI_IO in an
 * armed worker is immediate fatal containment, never retry/verify/unpin/close
 * of uncertain ROI storage. BUSY still means known quiescence refusal only.
 * These declarations are private and intentionally require new caller scope;
 * a callback-profile Boolean alone never arms termination of an embedding host.
 * Fatal containment intentionally does not run cleanup/atexit/LSan or publish
 * successful report/session closure. Absence of diagnostics is NOT san success.
 */
struct fmap_consumed_worker;
enum fmap_consumed_quarantine_reason {
    FMAP_Q_ADMISSION = 1, FMAP_Q_OWNER_CLOSE, FMAP_Q_PENDING_CLOSE,
    FMAP_Q_RETAINED_CUSTODY, FMAP_Q_SCOPE_BREACH
};
cl_error_t fmap_consumed_worker_begin(struct fmap_consumed_worker **slot,
    const void *profile, void *context, struct roi_input **input,
    struct roi_input **raw_cleanup, fmap_t **pending, cl_scan_report_t **report, int *caller_fd);
bool fmap_consumed_worker_matches(const void *profile, void *context,
    struct roi_input **input, fmap_t **pending, cl_scan_report_t **report);
/* Exact-slot end refuses to unwind live map/context/report custody: fatal
 * exit125 in an armed dedicated worker, never kill/abort an unrelated host. */
cl_error_t fmap_consumed_worker_end(struct fmap_consumed_worker **slot);
cl_error_t fmap_consumed_worker_quarantine(enum fmap_consumed_quarantine_reason why);
/* Metadata-only; no ROI/mutex inspection. true also on a broken owning chain. */
bool fmap_consumed_ram_quarantined(const fmap_t *map);

fmap_t *fmap_open_consumed_ram(struct roi_input **input, cl_error_t *status);
/* Private observation only, no public ABI/FD escape. Exact sole canonical
 * consumed root at epoch0; caller serializes lifetime before pager/aliases.
 * No poison/status/cache/pin changes. Output unchanged on refusal. */
bool fmap_observe_consumed_root_admission(fmap_t *map,
                                          struct roi_admission_observation *out);
bool fmap_has_consumed_ram(const fmap_t *map);
/* Private value observation for a stable pinned root or borrowed slice. Caller
 * serializes lifecycle/pager operations; this does not acquire a new lease or
 * prove independent terminal residency. No fd/capability escapes. Refuses
 * final-use, transformations, pending owners, pagers and retired backing. */
struct fmap_consumed_view_observation {
    struct roi_admission_observation backing;
    uint64_t root_offset, length, references;
};
bool fmap_observe_consumed_view(fmap_t *map, size_t offset, size_t length,
                               struct fmap_consumed_view_observation *out);
/* R60 R2 private diagnostic foundation. No public struct layout changes.
 * Immutable admission HISTORY only, never health/residency/current-epoch or
 * retirement authority. Calls require caller-serialized live map/owner life.
 * Only the opt-in wrapper captures; old constructor and ROI cap are unchanged.
 * Fixed process-global arena <=1MiB, no heap or ROI-budget reservation. Charge
 * fmap_consumed_history_arena_bytes() in FULL to future whole32/55 accounting,
 * in addition to actual resources; this does not waive either gate. Arena
 * mutex/flags are included. sizeof is a conservative charge, NOT kernel RSS.
 * Pool/lock/capture/binding failure is diagnostic sticky, never scanner status.
 * Global failure invalidates all later diagnostic acceptance in this DSO;
 * no reset API. Check failed() at final collector completion too.
 * Snapshot failure leaves output/errno unchanged. Unknown stays unknown.
 */
enum fmap_history_role {
    FMAP_HISTORY_UNKNOWN = 0, FMAP_HISTORY_ORIGINAL_ROOT,
    FMAP_HISTORY_ZIP_MEMBER, FMAP_HISTORY_NORMALIZED
};
struct fmap_history_origin {
    uint64_t generation, device, inode, bytes, admitted_epoch;
    uintptr_t root_id, map_id;
    uint64_t view_offset, view_bytes;
    unsigned char sha256[32]; /* WHOLE admitted ROI, never a slice digest. */
    enum fmap_history_role role;
};
struct fmap_history_derivation {
    struct fmap_history_origin source, cleanup_parent;
};
struct fmap_history_record {
    struct fmap_history_origin output;
    struct fmap_history_derivation derivation;
    uint64_t diagnostic_arena_bytes;
    int bound;
};
/* Fixed append-only diagnostic log, NO overwrite/reset. Copies are values;
 * numeric addresses are identifiers, never dereferenceable capabilities.
 * BIND is recorded under the guard after actual role assignment while live.
 * OWNER_CLOSE is recorded only by existing post-free commit hook; result is
 * the unchanged aggregate close result, not proof of each kernel substep.
 * Time is actual CLOCK_MONOTONIC sampled at append; not an observation ACK or
 * a claim of current health/residency/retirement/final-reader completion. */
#define FMAP_HISTORY_EVIDENCE_CAPACITY 64U
enum fmap_history_evidence_kind {
    FMAP_HISTORY_EVIDENCE_BIND = 1,
    FMAP_HISTORY_EVIDENCE_OWNER_CLOSE = 2,
    FMAP_HISTORY_TRANSFORM_PREPARED = 3,
    FMAP_HISTORY_TRANSFORM_DETACHED = 4,
    FMAP_HISTORY_TRANSFORM_COMPACTED = 5,
    FMAP_HISTORY_TRANSFORM_ADMITTED = 6
};
#define FMAP_HISTORY_TRANSFORM_FORMAT 1U
/* Actual token lifecycle facts. Slot/address values are correlation only;
 * original/member generations and digests come from real admission history.
 * No reader-completion, pointer, retirement or observer-ACK authority. */
struct fmap_history_transform {
    uint64_t format;
    uintptr_t parent_slot_id, token_slot_id, input_slot_id, pin_slot_id;
    uintptr_t new_owner_slot_id, token_id;
    struct fmap_history_origin original, member;
    struct roi_verified_range_digest range;
    struct roi_transform_stats facts;
};
struct fmap_history_evidence {
    uint64_t sequence, monotonic_ns;
    enum fmap_history_evidence_kind kind;
    cl_error_t result;
    struct fmap_history_record record;
    struct fmap_history_transform transform; /* zero for BIND/OWNER_CLOSE */
};
/* Explicit process/DSO-lifetime recording activation. Default OFF.
 * Must precede EVERY attempted history constructor: an OFF history request
 * permanently marks MISSED (without error for direct foundation APIs), so a
 * later enable refuses sticky rather than claiming earlier coverage. Enable is
 * checked/errno-preserving, idempotent only for already-ON healthy recording.
 * No disable/reset. Enabled() reports mode, NOT diagnostic success/coverage.
 * Real root scanner enables before its opt-in constructor; callers must still
 * serialize map lifetimes, drain values and check final failed(). */
bool fmap_consumed_history_evidence_enable(void);
bool fmap_consumed_history_evidence_enabled(void);
/* Copy NEXT event after cursor (start0), guarded, no map argument/lifetime.
 * Safe after ordinary map close. True copies exactly one actual record.
 * False with failed()==false at current cursor means end, NOT success evidence.
 * Invalid future cursor/corrupt log, lock/clock/overflow => sticky diagnostics;
 * any failure leaves out and errno unchanged. OFF cursor0 returns no event;
 * OFF nonzero cursor refuses sticky (cannot imply historical coverage).
 * Global failure invalidates older
 * records too. Collector must drain then check final failed(); no reset/read ACK.
 * Unknown/unbound close is explicit bound0/UNKNOWN and cannot satisfy expected
 * semantic identity. No fabricated BIND for an unbound representation. */
bool fmap_consumed_history_evidence_next(uint64_t after_sequence,
                                          struct fmap_history_evidence *out);

fmap_t *fmap_open_consumed_ram_with_history(struct roi_input **input,
                                            cl_error_t *status);
size_t fmap_consumed_history_arena_bytes(void);
bool fmap_consumed_history_failed(void);
/* Identity of an explicit capture attempt, INCLUDING failed/unknown history.
 * Live caller-serialized map only; no content/health/capability operation. */
bool fmap_consumed_history_requested(const fmap_t *map);
/* Diagnostic global sticky refusal only. Preserves errno; never scan status,
 * owner/pin/guard/cleanup. No reset, no final-use/retirement authority. */
void fmap_consumed_history_invalidate(void);
bool fmap_consumed_history_snapshot(fmap_t *map, struct fmap_history_record *out);
/* Prepare while source remains pinned/non-final, before retirement. Copies
 * source + actual intended canonical cleanup-parent identities by VALUE.
 * The ticket is caller-owned bounded storage, not a retained map capability.
 * It is a trusted internal-caller semantic attestation, not authentication. */
bool fmap_consumed_history_prepare(fmap_t *source, fmap_t *cleanup_parent,
                                    struct fmap_history_derivation *ticket);
/* Exactly one attempt, including failed attempts. No semantic inference.
 * Requires pinned canonical output and expected SHA equal constructor identity.
 * Non-root role requires copied ticket and actual tracked cleanup parent.
 * Rebind/refusal never changes scanner guards/ownership, only diagnostics. */
bool fmap_consumed_history_bind(fmap_t *map, enum fmap_history_role role,
                                 const struct fmap_history_derivation *ticket,
                                 const unsigned char expected_sha[32]);


/** Optional private preparation for a future final-use transition. Root only;
 * requires healthy epoch zero, no borrowed headers or active pager, and caller
 * quiescence/serialized lifecycle as above. Retains the whole-input pin and
 * grants NO retirement authority. Seals canonical original MD5/SHA1/SHA256
 * together; does not mark pages COPIED. Optional provider/cap failure returns
 * CL_ERESOURCE without making MD5/SHA1 ordinary admission requirements; no
 * readiness is published and healthy failures may be retried. Integrity/I/O
 * failure is sticky. No automatic scanner activation; the explicit final-use
 * transition below is separate from sealing.
 * After success root hash requests use the ROI seal before caller-set caches;
 * aliases retain slice-specific hashing and full-range liveness checks.
 * Unsupported platforms return CL_ERESOURCE. Final verify_remaining at checked
 * close remains mandatory; cached original identity is not a health proof.
 */
cl_error_t fmap_seal_consumed_ram_original_hashes(fmap_t *map);

/** EXPERIMENTAL explicit ownership transition, never called automatically.
 * Root only, sealed canonical hashes, healthy exact private epoch zero, no
 * aliases/pager or cached page locks. readers_finished MUST be true and attest
 * that all current borrowed pointers and all future arbitrary original-input
 * readers (including callbacks/bytecode/hash/PCRE/source consumers) are finished.
 * Caller must serialize ALL reads/lifecycle/pointer users across transition and
 * each retirement, and thereafter allow only controlled live-range copy reads
 * whose pointers are quiescent before retirement. This is an obligation, NOT a
 * machine-verified reader certificate: absent that certificate, production
 * scanner integration remains blocked. Unknown readers must retain whole pin.
 * Success releases the whole ROI pin exactly through its checked API and enters
 * a distinct irreversible state. No new aliases, pagers, seals or whole-input
 * pins may be acquired through this bridge. No ROI/raw fd is exposed.
 * Rejected arguments/locks/aliases leave the pin held; pin-release failure is
 * sticky and requires checked cleanup. No retirement is performed here.
 */
cl_error_t fmap_consumed_ram_enter_final_use(fmap_t *map, bool readers_finished);

/** Explicit sequential final-use ACK, only after the transition above. offset
 * must equal the end of the last successful retirement (initially zero), length
 * must be positive and both coordinates whole-page aligned within logical EOF.
 * Partial final page is never retired. final_use_ack attests this exact range
 * will never be read again; all outstanding pointers/API users must be quiescent.
 * Rejects locked selected pages. Checked MADV_DONTNEED first drops anonymous
 * copies, accounting only actually PAGED entries; ROI then independently requires
 * fully COPIED pages and verifies witnesses before punching. Cache invalidation
 * failure prevents punch. Any ROI failure after invalidation is bridge-sticky,
 * including no-copy refusal or uncertain punch: never retry via this bridge.
 * Only ROI_OK advances private epoch and prefix, never a stats rebaseline.
 * Returns status, not a claim of released bytes. Original sealed root digests
 * remain accessible; late retired-byte reads fail sticky. Checked close still
 * verifies remaining pages and handles cleanup errors. No scanner activation,
 * source-reader proof, or resource/coverage qualification is supplied.
 * Unsupported configurations return CL_ERESOURCE without mutation.
 */
cl_error_t fmap_consumed_ram_retire_prefix(fmap_t *map, uint64_t offset,
                                           size_t length, bool final_use_ack);


/** Identity-only exact custody query, no health/content reads or pin changes.
 * True only for distinct canonical roots with parent's actual tracked slot
 * naming child and child's private parent link naming that same owner; validates
 * the upward owning chain and rejects cycles. Aliases/unrelated maps are false.
 * Caller holds both lifetimes serialized. False on unsupported platforms.
 */
bool fmap_consumed_ram_is_tracked_child(const fmap_t *parent, const fmap_t *child);

/** Checked active-custody publication barrier. owners is the COMPLETE ordered
 * outermost-to-leaf chain of live canonical consumed roots, count > 0. First
 * owner must have no tracked parent; each actual child slot AND private parent
 * link must match the next/previous entry; leaf must have no pending child.
 * Rejects aliases, duplicate/cyclic/unrelated/omitted owners, pending raw ROI,
 * retained headers, cached locks and active pagers. No guessed-depth bypass or
 * ignored EBUSY. Shape refusals do not poison or release cleanup custody.
 * Under caller-serialized/quiescent lifetimes and pointer users, verifies each
 * owner's private expected-epoch health, all remaining witnesses (skipping only
 * committed GONE), then health again, plus final health of the whole chain.
 * Health/integrity failures are sticky on the affected owner. No cached-hash
 * substitute, source read availability shortcut, pin or retirement operation.
 * Ordinary fmap_verify_consumed_ram_remaining remains conservative/busy with
 * ANY pending child. This API is the explicit exact-active-chain alternative.
 * Success certifies remaining content/identity at this boundary, NOT final use,
 * future callback coverage or permission to retire any additional source.
 * No allocations. Caller supplies a stable bounded array and MUST mark any
 * failure incomplete and preserve detections; unresolved cleanup aborts new
 * work. Unsupported: CL_ERESOURCE; empty/null array: CL_ENULLARG.
 */
cl_error_t fmap_verify_consumed_ram_active_chain(fmap_t *const *owners, size_t count);

/** Construct one normalized consumed child directly in parent custody.
 * Requires canonical healthy consumed parent with both pending slots empty,
 * no retained aliases/pager, caller-serialized lifetimes and quiescent pointer
 * users, and ROI sole-FD-ownership admission contract for
 * fd/bytes/sha256/metadata_cap. status is required. Occupied slots are rejected
 * BEFORE any FD ownership transfer. roi_take_fd writes directly to parent's raw
 * slot: on rejected admission fd remains caller-owned; on accepted admission
 * *fd becomes -1. fmap construction consumes that raw slot only on success.
 * A failed fmap construction leaves raw owner reachable in parent custody and
 * makes parent sticky; no local close or fallible adoption/publication follows.
 * Full success assigns pending_child and returns a BORROWED pointer, never an
 * independently owned map. Before any scan/pager the parent therefore owns the
 * child. Normalizer MUST use close_tracked_child, never directly free/close it.
 * A borrowed current owner may narrowly construct its own descendant through
 * THIS constructor, provided its private tracked-parent/slot chain is valid and
 * its outer owner authorizes/serializes the whole subtree lifetime. Descendant
 * publication installs both owning slot and private parent link with no fallible
 * step. This supports archive -> member -> normalized output without detaching
 * either edge; it does not certify scanner readers or general ZIP retirement.
 * Direct root close of any tracked child returns CL_EBUSY; only its actual
 * parent's close_tracked_child (or recursive parent checked close) destroys it.
 * On ANY failure abort child processing and checked-close parent; caller must
 * also close any FD still caller-owned. No child may be silently detached.
 * Zero-allocation custody slots; ROI/fmap construction retain their existing
 * bounded allocation/admission semantics. No promotion/retirement/activation.
 * Unsupported configurations leave fd unchanged and report CL_ERESOURCE.
 */
fmap_t *fmap_consumed_ram_create_child(fmap_t *parent, int *fd, uint64_t bytes,
                                      const unsigned char sha256[32],
                                      size_t metadata_cap, cl_error_t *status);

/** Failure-path custody for exactly one materialized normalization child.
 * Both maps must be distinct canonical consumed roots; parent slot must be
 * empty (including raw-owner custody) and child must be a leaf (no pending
 * child or raw owner). Rejects self/cycles under
 * the exclusive ownership contract. Does NOT require healthy content/epoch:
 * poisoned or closing roots still need reachable cleanup. No reads, promotion,
 * pin transfer or retirement. Transfers *child ONLY on success, clearing it;
 * on ANY refusal caller MUST retain and checked-close the unchanged *child,
 * never silently drop it. Caller serializes both lifetimes and quiesces their
 * users before checked close. Tracking MUST begin immediately after child
 * construction, BEFORE any child scan/pager/use: adoption failure then leaves
 * a quiescent caller-owned child safe for checked close. After transfer the
 * normalizer may hold a borrowed pointer for scanning but MUST NOT directly
 * free/close it, reparent it or adopt existing children through it; no second
 * lifecycle owner may exist. The ONLY descendant-construction exception is
 * create_child above with outer-owner-controlled subtree serialization. Use
 * close_tracked_child below for normalizer cleanup.
 * Existing borrowed aliases must retain valid lifetimes until checked cleanup.
 * The scanner must separately certify its single normalization child policy;
 * this slot is not a reader/coverage certificate or automatic activation.
 * Parent close preserves root-alias busy precedence, then retries child close
 * FIRST. A retained child retains parent and ROI with non-success; its pointer
 * remains reachable through the private slot. A destroyed child's required
 * verification/cleanup failure makes parent sticky before parent cleanup.
 * Seal/final-use entry/remaining verification and retirement refuse custody
 * with CL_EBUSY. Unsupported platforms return CL_ERESOURCE without transfer.
 */
cl_error_t fmap_consumed_ram_retain_pending_child(fmap_t *parent, fmap_t **child);

/** Zero-allocation custody for a raw normalized ROI owner whose checked close
 * retained its pointer after fmap construction failed. Canonical consumed
 * parent, non-NULL owner and *owner, both pending slots empty, and a distinct
 * owner required. No health/hash/pin operation: failed owners still need custody.
 * Transfers *owner ONLY on success, setting it NULL. On refusal caller MUST keep
 * the unchanged owner reachable and arrange checked cleanup; never swallow the
 * failure or abandon it. Exclusive ownership/lifetime serialization required.
 * Parent checked close (after its unchanged root-alias busy guard and pending
 * child cleanup) retries roi_close on the actual raw slot, without acquiring or
 * releasing any raw-owner pin. A retained owner retains parent/ROI and returns
 * non-success; any required raw-close failure makes parent sticky across retry,
 * including failures which destroy the owner. The scanner must mark the
 * original cleanup failure incomplete and abort further scan work if retained;
 * adoption itself marks parent sticky because this API accepts only already
 * failed required-close custody; CL_SUCCESS means transfer, not scan health.
 * No second normalization may start while
 * either slot is occupied; child and raw custody are mutually exclusive.
 * Seal/final-use/remaining verification/retirement refuse pending raw custody.
 * No promotion, data reads or activation. Unsupported: CL_ERESOURCE unchanged.
 */
cl_error_t fmap_consumed_ram_retain_pending_owner(fmap_t *parent,
                                                 struct roi_input **owner);

/** Checked close of the actual parent-owned child slot. Canonical parent and
 * non-NULL borrowed_child / *borrowed_child required; verifies exact slot
 * identity and private child-to-parent link before changing anything. No parent
 * health requirement. Clears the
 * borrowed pointer IFF the actual child was destroyed; retained cleanup keeps
 * both slot and borrowed pointer reachable. Never detaches a live child.
 * Non-busy required failures make parent sticky, even while child retained;
 * destroyed-child failures always make parent sticky. CL_EBUSY with retained
 * child refuses quiescence without poisoning. Caller must abort further scan
 * work while cleanup remains pending, preserving parent ownership for retry.
 * Serialize both lifetimes and quiesce child users. Parent checked close retries
 * the same slot first; before that final close caller must relinquish borrowed
 * pointers (parent close cannot clear an external borrowed variable).
 * Zero allocation; unsupported platforms return CL_ERESOURCE unchanged.
 */
cl_error_t fmap_consumed_ram_close_tracked_child(fmap_t *parent,
                                                 fmap_t **borrowed_child);


/** Checked remaining-witness barrier, canonical consumed root only. Requires
 * caller-serialized/quiescent reads, pointers and lifecycle; rejects retained
 * aliases or an active pager with CL_EBUSY without poisoning or releasing them.
 * Validates private expected-epoch health, verifies all remaining LIVE/COPIED
 * witnesses (skips committed GONE), then validates health again. Works pinned
 * or in explicit final-use state; never substitutes byte availability, a seal
 * or cached hashes for verification. Verification/health failures are sticky.
 * No pin acquisition/release, retirement, or close. Mandatory checked-close
 * verification remains independent. Unsupported platforms: CL_ERESOURCE.
 */
/* INTERNAL R17 value snapshot, not reader completion or transfer authority.
 * Only actual opaque R13 transaction completion can create the private ledger.
 * Consumers must query again, never accept a caller-copied value as authority. */
enum fmap_original_ancestor_state {
    FMAP_ORIGINAL_PHYSICAL = 0, FMAP_ORIGINAL_MOVING,
    FMAP_ORIGINAL_METADATA, FMAP_ORIGINAL_UNOWNED
};
enum fmap_transition_member_state {
    FMAP_TRANSITION_NONE = 0, FMAP_TRANSITION_MEMBER_LIVE,
    FMAP_TRANSITION_MEMBER_CLOSED_VERIFIED, FMAP_TRANSITION_MEMBER_CLOSED_FAILED
};
struct fmap_original_transition {
    enum fmap_original_ancestor_state state;
    enum fmap_transition_member_state member_state;
    uintptr_t owner_slot_id, root_id, member_id; /* correlation, NOT pointer authority */
    struct roi_transform_stats transaction;
    struct roi_admission_observation admitted_member;
};
enum fmap_original_ancestor_state fmap_original_ancestor_state(const fmap_t *map);
/* PROTOTYPE ONLY. No production scanner caller. Caller must have ACTUAL last
 * byte-reader closure and pointer quiescence, not a bool attestation. Requires
 * existing R10 exact reservation and scoped canonical outer root, sole pin,
 * no child/raw/pager/aliases/locked cache pages. Recomputes real range witness
 * seal and CRC before consumption; genuine R13 compaction/admission, same inode.
 * Full original residency remains original admission's prerequisite; member
 * residency is re-proven BEFORE readback/admission. Return is BORROWED member
 * owned by root's actual slot. All errors after prepare => worker125, no retry
 * or rollback. History-enabled maps retain original identity and append real
 * token/admission lifecycle evidence; diagnostic failure refuses or contains.
 * This creates custody/data evidence, NEVER a scanner final-reader certificate. */
fmap_t *fmap_prototype_consume_prepared_stored(fmap_t *root, const void *owner_slot,
    uint64_t offset, uint64_t bytes, uint32_t expected_crc,
    size_t transform_cap, size_t member_metadata_cap, cl_error_t *status);
/* Query authentic private ledger+remaining PHYSICAL member witnesses (or its
 * actual verified close receipt). No original ROI access, fake epoch or hash
 * of truncated/punched bytes. Pending member children/pager/aliases => BUSY.
 * Value output unchanged on failure. Original digest copy is data, not scan
 * coverage/cache admission/FP trust or future final-use authority. */
cl_error_t fmap_original_transition_snapshot(fmap_t *root, const void *owner_slot,
    struct fmap_original_transition *out);
/* R18 ORIGINAL-hash provider only: authentic metadata ancestor, exact live
 * tracked first-member edge and current member health. May coexist with that
 * member's owned descendant; no payload/readback, remaining-witness or coverage
 * claim. Output is ORIGINAL root admission identity, not member identity.
 * This does not permit mutation, raw reads, cache admission or root publication.
 * Wrong edge/state/health => error with out unchanged; never physical fallback. */
cl_error_t fmap_observe_consumed_metadata_ancestor(fmap_t *root,
    const void *owner_slot, const fmap_t *first_member,
    struct roi_admission_observation *out);


/* PRIVATE experimental parent lifetime reservation. Caller key must be the
 * actual stable parent owner-slot address; not a token granting any read or
 * detach right. Reserve requires canonical epoch0, sole ROI pin, no aliases,
 * pager, child or prior retirement. Release exact key even on poisoned input;
 * never releases a pin or probes content. Serialized lifetime, key not copied.
 * Unsupported returns RESOURCE. Wrong/busy binding leaves reservation intact. */
cl_error_t fmap_consumed_ram_reserve_prepared(fmap_t *map, const void *owner_slot);
cl_error_t fmap_consumed_ram_release_prepared(fmap_t *map, const void *owner_slot);
/* INTERNAL metadata observation for an ACTUAL reserved original root while its
 * exact owned member is active. No context rebasing, no extra pin/FD, no page
 * reads/digest getter, no release or last-reader authority. Requires original
 * epoch0/LIVE/COPIED, original seal, sole whole pin, exact stable reservation
 * and actual tracked member edge. Aliases/pager/root raw custody refuse. Child
 * activity is allowed ONLY on that genuine owning edge. No tracked child and
 * a genuinely ordinary first member returns CL_BREAK as INTERNAL source NONE,
 * not scan abort; no outputs change. Mismatched/untracked owned child refuses.
 * Output unchanged on error. ROI_IO follows R14 worker fatal containment. */
cl_error_t fmap_observe_consumed_prepared_ancestor(fmap_t *root,
    const void *owner_slot, const fmap_t *member,
    struct roi_admission_observation *out);

cl_error_t fmap_verify_consumed_ram_remaining(fmap_t *map);
/* Intermediate witness check with a live source slice; lifecycle serialized. */
cl_error_t fmap_verify_consumed_replay_source(fmap_t *map);

/** Caller must make all pointer/API consumers quiescent first. NULL *map is
 * already closed. Direct close of a tracked child root returns CL_EBUSY;
 * use its actual parent for checked close. Root close with live borrowed headers returns CL_EBUSY,
 * retaining the root, ROI and pin without ending any worker. Slice close joins
 * its pager before dropping exactly one header reference; join failure retains
 * the header/reference for retry. free_duplicate_fmap() uses this path for
 * slices but cannot report errors; use checked close when status is required.
 * The public fmap layout is unchanged; references live in private owner state.
 * After the final root worker successfully joins, verify_remaining is mandatory
 * even on sticky read failure; release the pin and close ROI exactly through
 * its checked API. Required
 * verification/close errors are returned. If ROI cleanup retains its handle,
 * retain the map in closing state; reads then fail. A destroyed map clears
 * *map even when close/verification failed. fmap_free() logs errors but cannot
 * return them: integrations MUST use this checked close before claiming scan
 * success. No production scanner/CLI activation is supplied here.
 */
cl_error_t fmap_close_consumed_ram(fmap_t **map);
/* Experimental internal lease; caller serializes owner lifecycle. */
cl_error_t fmap_consumed_replay_lease_open(fmap_t *source, fmap_t **lease);
cl_error_t fmap_consumed_replay_lease_close(fmap_t **lease);

/* Private dedicated root lifecycle. Binding prohibits destructive final-use.
 * The caller marks actual scan entry/return and receives scalar teardown proof
 * before destruction, without retaining the report or exporting backing FDs. */
cl_error_t fmap_consumed_ram_require_terminal(fmap_t *map);
cl_error_t fmap_consumed_ram_scan_returned(fmap_t *map);
cl_error_t fmap_close_consumed_ram_observed(fmap_t **map, struct roi_teardown_receipt *out);


/** Observe the final private-fd close attempt without retaining its fd.
 * This receipt alone does not prove teardown of every scan resource.
 * Caller holds a live
 * map while acquiring a receipt. Query requires done=true before treating
 * status as final. A retained/pager-pinned map leaves done=false. Receipt
 * lifetime is independent of scan context and of the map header. */
struct fmap_private_ram_cleanup *fmap_private_ram_cleanup_observe(const fmap_t *map);
cl_error_t fmap_private_ram_cleanup_result(const struct fmap_private_ram_cleanup *receipt,
                                          bool *done);
void fmap_private_ram_cleanup_release(struct fmap_private_ram_cleanup **receipt);



/**
 * @brief Create  new fmap given a file descriptor.
 *
 * This variant of fmap_new() provides a boolean output variable to indicate on
 * failure if the failure was because the file is empty (not really a failure).
 *
 * @param fd            File descriptor of file to be mapped.
 * @param offset        Offset into file for start of map.
 * @param len           Length from offset for size of map.
 * @param[out] empty    Boolean will be non-zero if the file couldn't be mapped because it is empty.
 * @param name          (optional) Original name of the file (to set fmap name metadata)
 * @param path          (optional) Original path of the file (to set fmap path metadata)
 * @return fmap_t*      The newly created fmap.  Free it with `fmap_free()`
 */
fmap_t *fmap_check_empty(int fd, off_t offset, size_t len, int *empty, const char *name, const char *path);

/**
 * @brief Create a new fmap given a buffer.
 *
 * @param start     Start of a buffer that the fmap will reference.
 * @param len       Length of the buffer.
 * @param name      (optional) Original name of the file (to set fmap name metadata)
 * @return fmap_t*
 */
fmap_t *fmap_open_memory(const void *start, size_t len, const char *name);

/**
 * @brief Create a new fmap view into another fmap.
 *
 * @param map       The parent fmap.
 * @param offset    Offset for the start of the new fmap into the parent fmap.
 * @param length    Length of the data from the offset for the new fmap.
 *                  Consumed ROI slices reject lengths beyond the parent view.
 * @param name      (optional) Original name of the file (to set fmap name metadata)
 * @return fmap_t*  NULL if failure or a special fmap that the caller must free with free_duplicate_fmap()
 */
fmap_t *fmap_duplicate(cl_fmap_t *map, size_t offset, size_t length, const char *name);

/**
 * @brief Deallocate a _duplicated_ fmap.  Does not unmap the mapped region.
 *
 * This function should be used instead of `free()` to cleanup the optional fmap name.
 *
 * @param m The map to be free'd.
 */
void free_duplicate_fmap(cl_fmap_t *map);

/** Internal Linux owned-derived map. On success the map owns context and a
 * private duplicate-fd/source-map lease; bind_source publishes its exact raw
 * slice to context before any replay. The client callback must fill each
 * requested logical range completely. The bound source slice is borrowed:
 * neither callback may close/free it or its fd; the lease does that after
 * release returns. Context/index must be immutable after
 * publication (apart from nonsemantic diagnostics). On failure context stays
 * caller-owned and release is not called. Duplicating this root-only class is
 * deliberately unsupported. No cl_fmap layout/ABI change is required. */
fmap_t *fmap_open_owned_handle(void *context, size_t length, clcb_pread replay,
                              void (*bind_source)(void *, fmap_t *),
                              cl_error_t (*release)(void *), const fmap_t *source);
/** Experimental guarded variant. Guard is installed before publication and
 * checks logical owned-map ranges even on cache hits. It must return SUCCESS
 * only for live ranges and remain valid until release(context) returns.
 * Guard queries must be thread-safe if a pager/other reader can call them.
 * It does not guard direct raw-source fd/map access or stale borrowed pointers,
 * discover readers, authorize reclamation, or alter source identity checks.
 * NULL guard/context together retain legacy behavior. */
fmap_t *fmap_open_owned_handle_guarded(void *context, size_t length, clcb_pread replay,
                                      void (*bind_source)(void *, fmap_t *),
                                      cl_error_t (*release)(void *),
                                      cl_error_t (*read_guard)(void *, size_t, size_t),
                                      void *guard_context, const fmap_t *source);
/** Close an owned map, clearing *map only if it was actually destroyed.
 * Failed worker join retains the entire lease and leaves *map retryable.
 * Validation/cleanup errors after successful join still destroy the map and
 * return an error. NULL is an already-closed success. */
/* Experimental consumed-source replay: callers must serialize source lifetime
 * and keep all replay callbacks quiescent before checked close. */
fmap_t *fmap_open_owned_consumed_replay(void *context, size_t length, clcb_pread replay,
                                        void (*bind_source)(void *, fmap_t *),
                                        cl_error_t (*release)(void *), fmap_t *source);

cl_error_t fmap_close_owned_handle(fmap_t **map);
/* Transfer only an already-failed retained replay to its consumed root. */
cl_error_t fmap_consumed_ram_retain_pending_replay(fmap_t *parent, fmap_t **replay);
bool fmap_has_owned_source(const fmap_t *map);
/* Sticky for owned/consumed handles, including cached reads. For consumed
 * maps this actively checks snapshot/no-swap/private-epoch health, allowing
 * committed GONE; actual byte accesses separately require live ranges. */
bool fmap_owned_read_guard_failed(const fmap_t *map);

/**
 * @brief Unmap/deallocate an fmap.
 *
 * @param m The map to be free'd.
 */
static inline void fmap_free(fmap_t *m)
{
    if (m == NULL || m->unmap == NULL)
        return;
    m->unmap(m);
}

/**
 * @brief Get a pointer to the file data if the requested offset & len are within the fmap.
 *
 * For fmap's created from file descriptors, this will also page the requested file map pages.
 *
 * This will lock the pages containing the requested data.
 * You must call fmap_unneed_off() / fmap_unneed_ptr() when you're done accessing the data to
 * release the page locks.
 *
 * @param m     The fmap.
 * @param at    The map offset requested.
 * @param len   The data length requested.
 * @return const void* A pointer into to the fmap->data at the requested offset. NULL if offset/len are not contained in the fmap.
 */
static inline const void *fmap_need_off(fmap_t *m, size_t at, size_t len)
{
    if (m == NULL || m->need == NULL)
        return NULL;
    return m->need(m, at, len, 1);
}

/**
 * @brief Get a pointer to the file data if the requested offset & len are within the fmap.
 *
 * For fmap's created from file descriptors, this will also page the requested file map pages.
 *
 * This is just like fmap_need_off() except it will not lock the pages, and you don't need
 * to call fmap_unneed_off() / fmap_unneed_ptr() to release the page locks.
 *
 * @param m     The fmap.
 * @param at    The map offset requested.
 * @param len   The data length requested.
 * @return const void* A pointer into to the fmap->data at the requested offset. NULL if offset/len are not contained in the fmap.
 */
static inline const void *fmap_need_off_once(fmap_t *m, size_t at, size_t len)
{
    if (m == NULL || m->need == NULL)
        return NULL;
    return m->need(m, at, len, 0);
}

/**
 * @brief Return an offset into the current fmap given a pointer into the fmap data.
 *
 * For a nested (duplicate) fmap, the returned offset will be appropriate to the nested map.
 * For example, if the ptr points to the start of the nested file, the returned offset will be 0.
 * So this should be true, even for a nested fmap:
 *   void *ptr = fmap_need_off(m, 0, 10);
 *   size_t off = fmap_need_ptr(m, ptr, 10);
 *   assert(ptr == off);
 *
 * @param m     The fmap
 * @param ptr   A pointer into the fmap->data
 * @return size_t The offset into the fmap
 */
static inline size_t fmap_ptr2off(const fmap_t *m, const void *ptr)
{
    return (size_t)((const char *)ptr - (const char *)m->data) - m->nested_offset;
}

/**
 * @brief Get a pointer to the file data given a pointer into the map->data & len that are within the fmap.
 *
 * For fmap's created from file descriptors, this will also page the requested file map pages.
 *
 * This will lock the pages containing the requested data.
 * You must call fmap_unneed_off() / fmap_unneed_ptr() when you're done accessing the data to
 * release the page locks.
 *
 * @param m     The fmap.
 * @param ptr   A pointer into the fmap->data.
 * @param len   The data length requested.
 * @return const void* A pointer into to the fmap->data at the requested offset. NULL if offset/len are not contained in the fmap.
 */
static inline const void *fmap_need_ptr(fmap_t *m, const void *ptr, size_t len)
{
    if (m == NULL || m->need == NULL || ptr == NULL)
        return NULL;
    return m->need(m, fmap_ptr2off(m, ptr), len, 1);
}

/**
 * @brief Get a pointer to the file data given a pointer into the map->data & len that are within the fmap.
 *
 * For fmap's created from file descriptors, this will also page the requested file map pages.
 *
 * This is just like fmap_need_ptr() except it will not lock the pages, and you don't need
 * to call fmap_unneed_off() / fmap_unneed_ptr() to release the page locks.
 *
 * @param m     The fmap.
 * @param ptr   A pointer into the fmap->data.
 * @param len   The data length requested.
 * @return const void* A pointer into to the fmap->data at the requested offset. NULL if offset/len are not contained in the fmap.
 */
static inline const void *fmap_need_ptr_once(fmap_t *m, const void *ptr, size_t len)
{
    if (m == NULL || m->need == NULL || ptr == NULL)
        return NULL;
    return m->need(m, fmap_ptr2off(m, ptr), len, 0);
}

/**
 * @brief Release page locks for an fmap.
 *
 * You must call this after "needing" memory with fmap_need_ptr() or fmap_need_off() once
 * you're done accessing the data.
 *
 * @param m     The fmap.
 * @param at    The map offset requested.
 * @param len   The data length requested.
 */
static inline void fmap_unneed_off(fmap_t *m, size_t at, size_t len)
{
    if (m == NULL || m->unneed_off == NULL)
        return;
    m->unneed_off(m, at, len);
}

/**
 * @brief Release page locks for an fmap.
 *
 * You must call this after "needing" memory with fmap_need_ptr() or fmap_need_off() once
 * you're done accessing the data.
 *
 * @param m     The fmap.
 * @param ptr   A pointer into the fmap->data.
 * @param len   The data length requested.
 */
static inline void fmap_unneed_ptr(fmap_t *m, const void *ptr, size_t len)
{
    if (m == NULL || m->unneed_off == NULL || ptr == NULL)
        return;
    fmap_unneed_off(m, fmap_ptr2off(m, ptr), len);
}

/**
 * @brief Release all unlocked, resident pages owned by an fmap.
 *
 * This is used after a bounded whole-subject consumer, such as PCRE2, has
 * finished with a large fmap. Locked windows remain resident until their
 * corresponding fmap_unneed call; unlocked pages are immediately eligible
 * for eviction.
 *
 * @param m The fmap whose unlocked resident pages should be released.
 */
void fmap_release_unlocked(fmap_t *m);

/* A large full-subject PCRE scan may use a bounded anonymous subject pager
 * instead of making every subject page resident at once. Eligibility is
 * limited to Linux regular fd-backed maps and owned replay roots; begin may fail
 * if the kernel or runtime security profile denies userfaultfd. The budget
 * argument is internal/test-facing. Ordinary scans retain the 30-GiB budget.
 * Experimental RAM mode uses 16 GiB only for eligible maps: its resident raw
 * input must coexist with anonymous replay pages. This is not a qualification
 * limit or a claim about total/peak memory. */
#define FMAP_PCRE_PAGER_BUDGET_BYTES (UINT64_C(30) * 1024U * 1024U * 1024U)
#define FMAP_RAM_PCRE_PAGER_BUDGET_BYTES (UINT64_C(16) * 1024U * 1024U * 1024U)
bool fmap_pcre_subject_pager_eligible(const fmap_t *m);
static inline uint64_t fmap_pcre_subject_budget(const fmap_t *m, bool ram_mode)
{
    /* Do not lower the contiguous threshold for unowned callbacks: they have
     * no safe pager, and doing so would regress previously supported sizes. */
    return ram_mode && fmap_pcre_subject_pager_eligible(m)
               ? FMAP_RAM_PCRE_PAGER_BUDGET_BYTES
               : FMAP_PCRE_PAGER_BUDGET_BYTES;
}
cl_error_t fmap_pcre_subject_pager_begin(fmap_t *m, uint64_t budget_bytes, const unsigned char **subject);
cl_error_t fmap_pcre_subject_pager_end(fmap_t *m);

/**
 * @brief Read bytes from fmap at offset into destination buffer.
 *
 * @param m         fmap
 * @param dst       destination buffer
 * @param at        offset into fmap
 * @param len       # of bytes to read
 * @return size_t   # of bytes read
 * @return size_t   (size_t)-1 if error
 */
static inline size_t fmap_readn(fmap_t *m, void *dst, size_t at, size_t len)
{
    const void *src;

    if (m == NULL || m->need == NULL)
        return (size_t)-1;
    if (at == m->len || !len)
        return 0;
    if (at > m->len)
        return (size_t)-1;
    if (dst == NULL)
        return (size_t)-1;
    if (len > m->len - at)
        len = m->len - at;
    src = fmap_need_off_once(m, at, len);
    if (!src)
        return (size_t)-1;
    memcpy(dst, src, len);
    /* A successful copy is not an error merely because its length exceeds
     * INT_MAX. Both the map and destination buffer use size_t. */
    return len;
}

/**
 * @brief Read a complete fmap range without truncating at EOF.
 *
 * Unlike fmap_readn(), this helper does not shorten a request that extends
 * beyond the map. A return value of zero means the requested range was not
 * contained in the map; (size_t)-1 still means that an in-range backing read
 * failed.
 */
static inline size_t fmap_readn_full(fmap_t *m, void *dst, size_t at, size_t len)
{
    if (m == NULL || at > m->len || len > m->len - at)
        return 0;
    return fmap_readn(m, dst, at, len);
}

/**
 * @brief Given a pointer into the map data, return that pointer if there is a NULL terminator
 *        between ptr and the len_hint.
 *
 * Like fmap_need_offstr, but takes a pointer into the map data instead of an offset.
 *
 * @param m         The fmap.
 * @param ptr       pointer to the start of string.
 * @param len_hint  max length of string. if 0, will use rest of map as max string length.
 * @return const void* pointer of string, or NULL if no NULL terminator found.
 */
static inline const void *fmap_need_str(fmap_t *m, const void *ptr, size_t len_hint)
{
    if (m == NULL || m->need_offstr == NULL || ptr == NULL)
        return NULL;
    return m->need_offstr(m, fmap_ptr2off(m, ptr), len_hint);
}

/**
 * @brief Return a pointer at the given offset into an fmap iff there is a
 *        null terminator between `at` and `len_hint` or the end of the map.
 *        if `len_hint` is 0.
 *
 * @param m         The fmap.
 * @param at        offset of the start of string.
 * @param len_hint  max length of string. if 0, will use rest of map as max string length.
 * @return const void* pointer of string, or NULL if no NULL terminator found.
 */
static inline const void *fmap_need_offstr(fmap_t *m, size_t at, size_t len_hint)
{
    if (m == NULL || m->need_offstr == NULL)
        return NULL;
    return m->need_offstr(m, at, len_hint);
}

/**
 * @brief Read a string into `dst`, stopping at a newline or at EOF.
 *
 * Kind of like `fgets()`, but for fmaps, and slightly better in that `at` is in/out,
 * giving you the offset in the fmap after the end of the read.
 *
 * Will null-terminate the string read into dst.
 *
 * @param m             The fmap.
 * @param dst           A destination buffer.
 * @param[in,out] at    In: Offset in the map to read from. Out: Offset after the read.
 * @param max_len       Max size to read (aka no bigger than the size of the dst buffer).
 * @return const void*  Returns `dst` on success, else NULL.
 */
static inline const void *fmap_gets(fmap_t *m, char *dst, size_t *at, size_t max_len)
{
    if (m == NULL || m->gets == NULL || dst == NULL || at == NULL || max_len == 0)
        return NULL;
    return m->gets(m, dst, at, max_len);
}

/**
 * @brief Get a pointer to the file data if the requested offset & max-len are within the fmap.
 *
 * Just like `fmap_need_off_once()` except the `len` param is a maximum-len.
 * If successful, the `lenout` param will indicate the _actual_ len of data available.
 *
 * @param m             The fmap.
 * @param at            The map offset requested.
 * @param len           Maximum length of data requested.
 * @param[out] lenout   The actual len of data available.
 * @return const void*  A pointer into to the fmap->data at the requested offset. NULL if offset/len are not contained in the fmap.
 */
static inline const void *fmap_need_off_once_len(fmap_t *m, size_t at, size_t len, size_t *lenout)
{
    const void *p;

    if (lenout == NULL)
        return NULL;
    *lenout = 0;
    if (m == NULL || m->need == NULL)
        return NULL;
    if (at >= m->len) {
        return NULL; /* EOF, not read error */
    }
    if (len > m->len - at)
        len = m->len - at;
    p       = fmap_need_off_once(m, at, len);
    *lenout = p ? len : 0;
    return p;
}

/**
 * @brief Find a NUL-terminated string through bounded, unlocked fmap windows.
 *
 * Unlike fmap_need_offstr(), this helper preserves the distinction between a
 * range that contains no terminator and a backing read that fails. The latter
 * is reported as CL_EREAD through @p status. A successful lookup returns the
 * pointer to the start of the string, not to its terminator.
 *
 * @param m           The fmap.
 * @param at          Offset of the start of the string.
 * @param len_hint    Maximum string range; zero means the remainder of the map.
 * @param[out] status CL_SUCCESS, CL_EPARSE, CL_EREAD, or CL_ENULLARG.
 * @return const void* Pointer to the string, or NULL on failure.
 */
static inline const void *fmap_need_offstr_once_status(fmap_t *m, size_t at, size_t len_hint, cl_error_t *status)
{
    const void *start = NULL;
    size_t remaining;

    if (status == NULL)
        return NULL;
    *status = CL_EPARSE;

    if (m == NULL || m->need == NULL) {
        *status = CL_ENULLARG;
        return NULL;
    }
    if (at > m->len)
        return NULL;

    remaining = m->len - at;
    if (len_hint == 0 || len_hint > remaining)
        len_hint = remaining;
    if (len_hint == 0)
        return NULL;

    while (len_hint != 0) {
        size_t window_length = len_hint;
        const unsigned char *window;

        if (m->pgsz != 0 && m->pgsz < (uint64_t)window_length)
            window_length = (size_t)m->pgsz;

        window = (const unsigned char *)fmap_need_off_once(m, at, window_length);
        if (window == NULL) {
            *status = CL_EREAD;
            return NULL;
        }
        if (start == NULL)
            start = window;
        if (memchr(window, '\0', window_length) != NULL) {
            *status = CL_SUCCESS;
            return start;
        }

        at += window_length;
        len_hint -= window_length;
    }

    return NULL;
}

/**
 * @brief Get a pointer to the file data if the requested offset & max-len are within the fmap.
 *
 * Just like `fmap_need_off_once()` except the `len` param is a maximum-len.
 * If successful, the `lenout` param will indicate the _actual_ len of data available.
 *
 * @param m             The fmap.
 * @param ptr           A pointer into the fmap->data.
 * @param len           Maximum length of data requested.
 * @param[out] lenout   The actual len of data available.
 * @return const void* A pointer into to the fmap->data at the requested offset. NULL if offset/len are not contained in the fmap.
 */
static inline const void *fmap_need_ptr_once_len(fmap_t *m, const void *ptr, size_t len, size_t *lenout)
{
    if (m == NULL || m->need == NULL || ptr == NULL || lenout == NULL)
        return NULL;
    return fmap_need_off_once_len(m, fmap_ptr2off(m, ptr), len, lenout);
}

/**
 * @brief 	Dump a specified range of data from an fmap to a new temp file.
 *
 * @param map           The file map in question
 * @param filepath      (Optional) The full filepath of the file being dumped.
 * @param tmpdir        The directory to drop the file to.
 * @param outname       The filename chosen for the temp file.
 * @param outfd         The file descriptor of the new file, open and seeked to the start of the file.
 * @param start_offset  The start offset of the data that you wish to write to the temp file. Must be less than the length of the fmap and must be less than end_offset.
 * @param end_offset    The end offset of the data you wish to write to the temp file.  May be larger than the size of the fmap.  Use SIZE_MAX to write the entire fmap.
 * @return cl_error_t   CL_SUCCESS on success, else CL_EARG, CL_EWRITE, CL_ECREAT, or CL_EMEM for self-explanatory reasons.
 */
cl_error_t fmap_dump_to_file(fmap_t *map, const char *filepath, const char *tmpdir, char **outname, int *outfd, size_t start_offset, size_t end_offset);

/* deprecated */
/**
 * @brief   Return the open file descriptor for the fmap (if available).
 *
 * This function will only provide the file descriptor if the fmap handle is set,
 * and if the handle is in fact a file descriptor (handle_is_fd == true).
 *
 * @param m     The fmap.
 * @return int  The file descriptor, or -1 if not available.
 */
int fmap_fd(fmap_t *m);

/**
 * @brief Indicate that we will want to calculate this hash later.asm
 *
 * Set a flag to provide advanced notice that the next time we get a hash and
 * it has to calculate the hash, it will also calculate this hash.
 *
 * This is an optimization so that all hashes may be calculated in one pass
 * of the file rather than doing multiple passes of the file for each
 * needed hash.
 *
 * @param map       The map in question.
 * @param type      The type of hash we'll need.
 * @return cl_error_t CL_SUCCESS if was able to set the flag, else some error.
 */
cl_error_t fmap_will_need_hash_later(fmap_t *map, cli_hash_type_t type);

/**
 * @brief Get a pointer to the fmap hash.
 *
 * Will calculate the hash if not already previously calculated.
 *
 * @param map       The map in question.
 * @param[out] hash A pointer to the hash.
 * @param type      The type of hash to calculate.
 * @return cl_error_t CL_SUCCESS if was able to get the hash, else some error.
 */
cl_error_t fmap_get_hash(fmap_t *map, uint8_t **hash, cli_hash_type_t type);

/**
 * @brief Get a fmap hash while honoring an optional scan context deadline.
 *
 * The public cl_fmap_get_hash() API has no scan context and therefore retains
 * its legacy no-deadline behavior. Internal scan paths should use this helper
 * so hashing a large fmap cannot bypass MaxScanTime between read windows.
 *
 * @param map       The map in question.
 * @param[out] hash A pointer to the hash.
 * @param type      The type of hash to calculate.
 * @param ctx       The internal scan context, or NULL for legacy behavior.
 * @return cl_error_t CL_SUCCESS if able to get the hash, else some error.
 */
cl_error_t fmap_get_hash_ctx(fmap_t *map, uint8_t **hash, cli_hash_type_t type, struct cli_ctx_tag *ctx);

/**
 * @brief Set the hash for the fmap that was previously calculated.
 *
 * @param map       The map in question.
 * @param hash      The hash to set.
 * @param type      The type of hash to calculate.
 * @return cl_error_t CL_SUCCESS if was able to set the hash, else some error.
 */
cl_error_t fmap_set_hash(fmap_t *map, const uint8_t *hash, cli_hash_type_t type);

#endif
