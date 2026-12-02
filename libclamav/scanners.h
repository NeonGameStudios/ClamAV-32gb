/*
 *  Copyright (C) 2013-2025 Cisco Systems, Inc. and/or its affiliates. All rights reserved.
 *  Copyright (C) 2007-2013 Sourcefire, Inc.
 *
 *  Authors: Tomasz Kojm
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

#ifndef __SCANNERS_H
#define __SCANNERS_H

#include "clamav.h"
#include "others.h"
#include "filetypes.h"

/**
 * @brief Perform a magic scan of a file given a file descriptor.
 *
 * This API allows you to specify the file type in advance if you know it.
 *
 * @param desc          File descriptor
 * @param filepath      (optional) Full file path.
 * @param ctx           Scanning context structure.
 * @param type          CL_TYPE of data to be scanned.
 * @param name          (optional) Original name of the file (to set fmap name metadata)
 * @param attributes    Layer attributes of the file being scanned (is it normalized, decrypted, etc)
 * @return cl_error_t
 */
cl_error_t cli_magic_scan_desc_type(int desc, const char *filepath, cli_ctx *ctx, cli_file_t type,
                                    const char *name, uint32_t attributes);

/**
 * @brief Scan a descriptor whose temporary-space reservation is owned by the caller.
 *
 * The caller must reserve the complete output size with
 * cli_scan_reserve_temporary() before writing the descriptor and must keep
 * that reservation until this function returns. This is used by streaming
 * decoder adapters that spool output incrementally.
 */
cl_error_t cli_magic_scan_desc_type_reserved(int desc, const char *filepath, cli_ctx *ctx, cli_file_t type,
                                             const char *name, uint32_t attributes);

/**
 * @brief Merge a temporary-output cleanup status with the nested scan status.
 *
 * Cleanup failures replace clean, verified, and application-abort statuses,
 * but never hide a detection or an earlier parser/resource failure.
 */
cl_error_t cli_merge_cleanup_status(cl_error_t status, cl_error_t cleanup_status);

/* PRIVATE SOURCE PROTOTYPE: genuine checked single-Stored catalogue TLS only.
 * Preflights actual limits/reserves temporary bytes BEFORE R17 consumption;
 * uses common descriptor scan/push/verify/pop/checked-close path afterward.
 * Called by the genuine complete single-Stored parser cut. Constructor takes
 * and ends exact checked catalogue TLS BEFORE transform/child matching. The
 * parser owns the actual completed-member counter (increment before child).
 * No observer protocol admission, FD export or public ABI is supplied. */
cl_error_t cli_magic_scan_prepared_stored_member(cli_ctx *ctx, size_t *num_files_unzipped);

struct roi_input;

#define CLI_CONSUMED_RAM_PROFILE_VERSION 5U

enum cli_ram_stored_policy {
    CLI_RAM_STORED_EXISTING = 0,
    CLI_RAM_STORED_REQUIRE_VIEW = 1
};

/** Private attestation by a trusted compiled caller, never automatic inference
 * from engine callback registration or matching function pointers alone.
 * The caller vouches for its callback implementations AND callback_context:
 * neither retains original-input maps, pointers or capabilities, and
 * no_original_postwork attests that no original-input work remains in the
 * caller after the scan. The engine and scan options must remain fixed for
 * the entire call; fixed_engine and callback_context bind this exact call.
 *
 * cb_* are explicit expected callback identities supplied by the compiled
 * caller, not a copy of arbitrary engine slots. Only these callback slots
 * are described by version 1; unknown slots/consumers are unsupported. A
 * profile alone never authorizes source-page release. The profile and its
 * context must outlive all scan users; pending cleanup is not permission to
 * invoke callbacks or retain borrowed original-input data after return.
 */
struct cli_consumed_ram_profile {
    uint32_t version;
    const struct cl_engine *fixed_engine;
    void *callback_context;
    bool no_original_postwork;
    enum cli_ram_stored_policy stored_policy; /* Fixed for the whole call. */
    bool terminal_residency_required; /* Stable root, observed before checked release. */
    bool kernel_seals_required; /* Immutable backing; does not prove residency continuity. */
    bool allocation_domain_required; /* Bound to native owner; qualification remains separate. */
    clcb_virus_found cb_virus_found;
    clcb_meta cb_meta;
    clcb_pre_cache cb_pre_cache;
    clcb_post_scan cb_post_scan;
};

/** Narrow ZIP caller admission: trusted fixed consumed profile, canonical
 * top-level owning ZIP, no keep-temp or sticky/abort state. Does not certify
 * extraction completeness, encryption/retry/diagnostic exclusions or residency;
 * unzip must establish those before using the owned-member helper below. */
bool cli_consumed_zip_member_eligible(const cli_ctx *ctx);
/* Policy is bound by the dedicated compiled caller, never inferred from env. */
bool cli_ram_stored_view_required(const cli_ctx *ctx);
/** Same child limits/stack/type/name handling as descriptor reserved scan.
 * Requires sole caller-owned tmpfs fd with complete CRC/readback-verified bytes,
 * cache observation BEFORE any readback/hash, expected SHA256 computed by separate bounded
 * readback, and no diagnostic/retention aliases. Removes the locator before
 * ROI transfer; updates still_named and fd only as ownership changes. Child is
 * parent-owned before any consumer; checked close uses actual parent slot.
 * cleanup_pending means parent still owns member/raw custody: caller must retain
 * its temporary charge, abort further work and checked-close the parent chain.
 * On rejection fd remains caller-owned unless set -1. No fallback on failure.
 * Normalized child is owned by the member. Compressed archive remains pinned.
 */
cl_error_t cli_magic_scan_zip_owned_member_reserved(int *fd, const char *filepath,
                                                    cli_ctx *ctx, const char *name,
                                                    const unsigned char sha256[32],
                                                    bool *still_named, bool *cleanup_pending);

/** Internal, explicit consumed-RAM scan; not a CLI/default activation.
 * input and *input, verdict_out, last_alert_out, engine, scanoptions, report_out,
 * and pending_cleanup are required. Both *report_out and *pending_cleanup
 * must initially be NULL; occupied slots are never overwritten. scanned_out,
 * display_name and context are optional. display_name is only a label passed
 * to scan_common, not a file to open or a trusted type/hash hint.
 *
 * Uses fmap_open_consumed_ram and the existing scan_common with unchanged
 * scan options/callbacks/order, no trusted hash hint, and no retirement. Size
 * admission is checked before constructing the fmap. *input is consumed ONLY
 * if fmap_open_consumed_ram succeeds; earlier rejection leaves it caller-owned
 * (ROI health/admission failures may poison it). Once consumed it is never
 * returned through input, even when scanning or cleanup fails.
 *
 * Caller owns the returned report, including on failure after report creation.
 * A nonempty report slot is rejected without allocation; allocation failure
 * leaves the slot NULL and input untouched. Required integrity/cleanup failures
 * are non-complete and counted as skipped; detections/alerts are preserved.
 * API status follows the finalized report: a positive allmatch verdict may
 * still have CL_SUCCESS with RESOURCE_FAILURE completion. Always inspect the
 * report AND pending_cleanup, not return status alone. Earlier non-detection
 * failures retain their more specific report outcome.
 *
 * If checked close cannot destroy the map, ownership is returned exclusively
 * in *pending_cleanup, with an incomplete report. After all API/pointer users
 * are quiescent the caller MUST retry fmap_close_consumed_ram(pending_cleanup)
 * until the pointer clears; do not call fmap_free or scan this pending map.
 * The pending map owns the ROI/pin/pager dependencies; do not free the report
 * as a means of closing it. The report has independent storage and may be
 * freed separately. Successful cleanup retry does NOT upgrade this scan's
 * incomplete report or authorize claiming successful qualification.
 *
 * Borrowed ROI slices retain the root until checked cleanup. There is no raw
 * FD or implicit equivalence for FD-dependent callbacks/parsers. Unknown consumers
 * cannot be certified by this entry. Caller must honor ROI exclusive ownership
 * and ensure callbacks do not retain maps/pointers after scan_common returns.
 */
cl_error_t cli_scan_consumed_ram_ex2(
    struct roi_input **input,
    const char *display_name,
    cl_verdict_t *verdict_out,
    const char **last_alert_out,
    uint64_t *scanned_out,
    const struct cl_engine *engine,
    struct cl_scan_options *scanoptions,
    void *context,
    cl_scan_report_t **report_out,
    fmap_t **pending_cleanup);

/** Private caller-profile variant of cli_scan_consumed_ram_ex2. Ownership,
 * report and checked pending-cleanup contracts above are unchanged. The
 * caller supplies the explicit trusted attestation described by profile;
 * this declaration does not activate reclamation or infer caller safety.
 */
cl_error_t cli_scan_consumed_ram_profile_ex2(
    struct roi_input **input,
    const char *display_name,
    cl_verdict_t *verdict_out,
    const char **last_alert_out,
    uint64_t *scanned_out,
    const struct cl_engine *engine,
    struct cl_scan_options *scanoptions,
    void *context,
    const struct cli_consumed_ram_profile *profile,
    cl_scan_report_t **report_out,
    fmap_t **pending_cleanup);

/**
 * @brief Scan a descriptor while accounting for caller-owned staged bytes.
 *
 * The reservation remains charged to the scan's temporary-space budget for
 * the duration of the scan. This is used by clamd after INSTREAM has staged
 * the source on disk, so parser spools and the staged source share the same
 * MaxTemporarySize ceiling.
 */
cl_error_t cli_scandesc_ex2_with_temporary_bytes(
    int desc,
    const char *filename,
    cl_verdict_t *verdict_out,
    const char **last_alert_out,
    uint64_t *scanned_out,
    const struct cl_engine *engine,
    struct cl_scan_options *scanoptions,
    void *context,
    const char *hash_hint,
    char **hash_out,
    const char *hash_alg,
    const char *file_type_hint,
    char **file_type_out,
    uint64_t temporary_bytes_reserved,
    cl_scan_report_t **report_out);

/** Internal opt-in only: caller supplies a cooperatively owned, unlinked,
 * fully resident tmpfs descriptor and retains its own fd. Admission verifies
 * private RAM attributes; required own-fd cleanup failures are report-visible.
 * No backing pages are retired. Ordinary descriptor callers do not use this. */
cl_error_t cli_scandesc_private_ram_ex2(
    int desc,
    const char *filename,
    cl_verdict_t *verdict_out,
    const char **last_alert_out,
    uint64_t *scanned_out,
    const struct cl_engine *engine,
    struct cl_scan_options *scanoptions,
    void *context,
    const char *hash_hint,
    char **hash_out,
    const char *hash_alg,
    const char *file_type_hint,
    char **file_type_out,
    uint64_t temporary_bytes_reserved,
    cl_scan_report_t **report_out);

/**
 * @brief Scan a file while accounting for caller-owned staged bytes.
 *
 * This is the path-based counterpart to
 * cli_scandesc_ex2_with_temporary_bytes(). The caller keeps the staged file
 * alive for the duration of the scan, so its complete size remains charged
 * alongside parser and decoder spools.
 */
cl_error_t cli_scanfile_ex2_with_temporary_bytes(
    const char *filename,
    cl_verdict_t *verdict_out,
    const char **last_alert_out,
    uint64_t *scanned_out,
    const struct cl_engine *engine,
    struct cl_scan_options *scanoptions,
    void *context,
    const char *hash_hint,
    char **hash_out,
    const char *hash_alg,
    const char *file_type_hint,
    char **file_type_out,
    uint64_t temporary_bytes_reserved,
    cl_scan_report_t **report_out);

/**
 * @brief Scan a tempfile / sub-file of _any_ type, passing in the fd, filepath (if available), and the scanning context.
 *
 * @param desc          File descriptor
 * @param filepath      (optional) Full file path.
 * @param ctx           Scanning context structure.
 * @param name          (optional) Original name of the file (to set fmap name metadata)
 * @param attributes    Layer attributes of the file being scanned (is it normalized, decrypted, etc)
 * @return int          CL_SUCCESS, or an error code.
 */
cl_error_t cli_magic_scan_desc(int desc, const char *filepath, cli_ctx *ctx,
                               const char *name, uint32_t attributes);

/**
 * @brief Validate the fixed RAR4 header before admitting an embedded SFX layer.
 *
 * This internal probe confirms enough structure for SFX dispatch but does not
 * perform archive extraction.
 */
cl_error_t cli_rar_sfx_header_check(cli_ctx *ctx, size_t offset);

/**
 * @brief Perform a magic scan on the current ctx.
 *
 * Calls to cli_magic_scan() should be wrapped with a cli_recursion_stack_push/pop, except in scan_common()
 *
 * @param ctx           Scanning context structure.
 * @param type          CL_TYPE of data to be scanned.
 * @return int          CL_SUCCESS, or an error code.
 */
cl_error_t cli_magic_scan(cli_ctx *ctx, cli_file_t type);

/**
 * @brief Scan an EGG archive in the current fmap.
 *
 * This parser entry is exposed through the internal scanner interface so its
 * context, completion, and resource boundaries can be exercised directly.
 */
cl_error_t cli_scanegg(cli_ctx *ctx);

/**
 * @brief Scan an ARJ archive in the current fmap.
 *
 * This parser entry is exposed through the internal scanner interface so its
 * context, completion, and temporary-output boundaries can be exercised
 * directly.
 */
cl_error_t cli_scanarj(cli_ctx *ctx);

/**
 * @brief Scan the current fmap for configured structured-data heuristics.
 *
 * A backing-map read failure is incomplete rather than a clean result.
 */
cl_error_t cli_scan_structured(cli_ctx *ctx);

/**
 * Apply the central scan-result policy. Sticky timeout or incomplete state
 * must remain non-clean, while detections and critical failures retain
 * precedence. A visible AlertExceedsMax indicator represents a configured
 * limit as a detection instead of an error.
 */
bool cli_scan_result_should_halt(cli_ctx *ctx, cl_error_t result_in, cl_error_t *result_out);

/**
 * @brief Identify scan results that must stop later parser or matcher work.
 *
 * Non-critical parser, decoder, and ABI failures remain fail-visible but do
 * not suppress independent later matcher signatures.
 */
bool cli_scan_status_is_critical(cl_error_t status);

/**
 * @brief   Preserve a prior parser result while merging sequential passes.
 */
cl_error_t cli_merge_scan_status(cl_error_t prior, cl_error_t current);

/**
 * @brief   Scan an offset/length into a file map.
 *
 * Useful for scanning files or other type-able data embedded plainly in an existing fmap.
 *
 * Makes use of magic_scan_nested_fmap_type() for map scans when not forced to disk,
 * or if force-to-disk IS enabled, it will write the file to a temp file and then
 * will scan with cli_magic_scan_desc_type().
 *
 * @param map           File map.
 * @param offset        Offset into file map.
 * @param length        Length from offset.
 * @param ctx           Scanning context structure.
 * @param type          CL_TYPE of data to be scanned.
 * @param name          (optional) Original name of the file (to set fmap name metadata)
 * @param attributes    Layer attributes of the file being scanned (is it normalized, decrypted, etc)
 * @return int          CL_SUCCESS, or an error code.
 */
cl_error_t cli_magic_scan_nested_fmap_type(cl_fmap_t *map, size_t offset, size_t length, cli_ctx *ctx,
                                           cli_file_t type, const char *name, uint32_t attributes);

/**
 * @brief   Convenience wrapper for cli_magic_scan_nested_fmap_type().
 *
 * Creates an fmap and calls cli_magic_scan_nested_fmap_type() for you, with type CL_TYPE_ANY.
 *
 * @param buffer        Pointer to the buffer to be scanned.
 * @param length        Size in bytes of the buffer being scanned.
 * @param ctx           Scanning context structure.
 * @param name          (optional) Original name of the file (to set fmap name metadata)
 * @param attributes    Layer attributes of the file being scanned (is it normalized, decrypted, etc)
 * @return int          CL_SUCCESS, or an error code.
 */
cl_error_t cli_magic_scan_buff(const void *buffer, size_t length, cli_ctx *ctx,
                               const char *name, uint32_t attributes);

/**
 * @brief   Internal-use version of cl_scanfile.
 *
 * This function will do a magic scan of an extracted file, given the file path.
 *
 * @param filename      Filepath of the file to be scanned.
 * @param ctx           Scanning context structure.
 * @param original_name (optional) Original name of the file (to set fmap name metadata)
 * @param attributes    Layer attributes of the file being scanned (is it normalized, decrypted, etc)
 * @return cl_error_t
 */
cl_error_t cli_magic_scan_file(const char *filename, cli_ctx *ctx,
                               const char *original_name, uint32_t attributes);

/**
 * @brief   Internal function to recursively scan a directory.
 *
 * This function will do a magic scan of each file in a directory, given the path.
 *
 * @param dirname       Filepath of the directory to be scanned.
 * @param ctx           Scanning context structure.
 * @param attributes    Layer attributes of the file being scanned (is it normalized, decrypted, etc)
 * @return cl_error_t
 */
cl_error_t cli_magic_scan_dir(const char *dirname, cli_ctx *ctx, uint32_t attributes);

/**
 * @brief Mark all scan recursion fmap layers as non-cacheable.
 *
 * This is to prevent libclamav from regurgitating the scan result for something that wasn't fully scanned.
 *
 * @param ctx   The scanning context.
 */
void emax_reached(cli_ctx *ctx);

/**
 * @brief Mark the current scan incomplete and preserve its first failure reason.
 *
 * @param ctx    Scan context.
 * @param reason Static or otherwise context-lifetime-safe reason string.
 */
#ifndef CLI_MARK_SCAN_INCOMPLETE_DECLARED
#define CLI_MARK_SCAN_INCOMPLETE_DECLARED
void cli_mark_scan_incomplete(cli_ctx *ctx, const char *reason);
#endif

/**
 * @brief Record the common VBA metadata fields for an OLE2 layer.
 *
 * This is shared by the modern and legacy OLE2 VBA extraction paths.
 */
cl_error_t cli_ole2_record_vba_metadata(cli_ctx *ctx);

#endif
