/*
 * Internal implementation of the public structured scan report API.
 */

#ifndef __SCAN_REPORT_H_LC
#define __SCAN_REPORT_H_LC

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "clamav.h"
#include "ram_owned_input.h"

struct cl_engine;
struct cli_ctx_tag;
struct cli_deferred_root;

/* Private alert storage. Rust evidence borrows these names. The originating
 * report MUST outlive its scan context/evidence and all last-alert readers,
 * including after merge. Merge copies result strings, not evidence lifetime.
 * No pointer into a deferred stage is ever published to evidence. */
struct cli_deferred_alert_storage {
    struct cli_deferred_alert_storage *next;
    char name[1];
};

struct cl_scan_report {
    uint32_t version;
    cl_error_t status;
    cl_verdict_t verdict;
    cl_scan_completion_t completion;

    char *reason;
    char *last_alert;
    char *target;
    char *file_type;

    uint64_t pending_alert_offset;
    uint64_t last_alert_offset;
    bool pending_alert_offset_valid;
    bool last_alert_offset_valid;

    cl_scan_report_metrics_t metrics;
    cl_scan_report_limits_t limits;

    /* Saturating count of reported required-cleanup failures. Keep this
     * separate from skipped work so an existing size-limit result cannot hide
     * a later cleanup failure. Zero alone is not a cleanup-completion witness. */
    uint64_t required_cleanup_failures;

    /* Private one-process/one-consumed-scan observer receipt. Cumulative
     * counters merge by maximum, never by addition. No native addresses. */
    bool native_residency_owned;
    uint64_t native_residency_counts[5]; /* total, complete, empty, refused, terminal */
    bool native_residency_terminal;
    bool native_residency_debt_known;
    uint64_t native_residency_retained_obligation;
    uint64_t native_residency_bridge[128];

    uint64_t started_usec;
    bool finalized;
    bool has_result;
    bool string_allocation_failed;
    /* Private optional collector binding, not ownership. Must be resolved
     * before generic merge; the report must outlive its active collector. */
    struct cli_deferred_root *deferred_root_binding;
    /* Additional publication storage capped at 1 MiB per report, retained
     * across receipt allocation/merge failures until explicit report free. */
    struct cli_deferred_alert_storage *deferred_publications;
    size_t deferred_publication_bytes;
    bool deferred_binding_owned; /* R6 detached metadata only, never a live ctx/map owner. */
    /* Sticky also when merge could not copy receipts. A failed merge never
     * transfers source ownership; metadata allocation loss remains CL_EMEM. */
    cl_error_t deferred_required_failure;
    cl_verdict_t deferred_verdict;
    char *deferred_alert;
    uint64_t deferred_alert_offset;
    bool deferred_alert_offset_valid;
    /* Owned bounded JSON array text, no shared mutable json-c objects. */
    char *deferred_receipts_json;
    size_t deferred_receipts_bytes;
    struct roi_teardown_receipt ram_teardown; /* Value custody; independent of destroyed fmap. */
};

/* Private report consumer support; no callback/content reads. Fields above
 * retain strong+required failure across finish/merge without doubling work.
 * Callers own serialized report lifetime just as for existing report APIs. */
void cli_scan_report_apply_deferred_failure(cl_scan_report_t *report);
/* Capture before closing the configured borrowed namespace FD, also after
 * finish/cleanup. Terminal changes completion, never erases a detection. */
void cli_scan_report_capture_ram_residency(cl_scan_report_t *report);

/* The library report retains configured-limit failures as incomplete. A
 * command-line/service front end may opt into treating the specific
 * AlertExceedsMax heuristic as a policy detection. Keep the limit reason and
 * skipped-work counters, but normalize the report's terminal classification
 * before that front end serializes it. */
static inline bool cli_scan_report_promote_exceeds_max(
    cl_scan_report_t *report,
    const char *alert_name,
    bool alert_exceeds_max)
{
    static const char limit_alert_prefix[] = "Heuristics.Limits.Exceeded.";

    if (NULL == report)
        return false;
    if (NULL == alert_name)
        alert_name = report->last_alert;

    if (!alert_exceeds_max || (NULL == alert_name) ||
        (report->status == CL_SUCCESS) ||
        (report->completion != CL_SCAN_COMPLETION_LIMIT_INCOMPLETE) ||
        (0 != strncmp(alert_name, limit_alert_prefix,
                      sizeof(limit_alert_prefix) - 1)))
        return false;

    report->status                  = CL_SUCCESS;
    report->verdict                 = CL_VERDICT_POTENTIALLY_UNWANTED;
    report->completion              = CL_SCAN_COMPLETION_DETECTION_TERMINATED;
    report->last_alert_offset_valid = false;
    return true;
}

cl_error_t cli_scan_report_create(
    cl_scan_report_t **report_out,
    const struct cl_engine *engine);

void cli_scan_report_set_root_size(
    cl_scan_report_t *report,
    uint64_t root_size);

void cli_scan_report_set_target(
    cl_scan_report_t *report,
    const char *target);

/* Add the input and policy details for a client-side failure that happened
 * before libclamav received a scan context. */
void cli_scan_report_set_fallback_details(
    cl_scan_report_t *report,
    uint64_t root_size,
    const cl_scan_report_limits_t *limits,
    const char *file_type,
    const char *reason);

void cli_scan_report_note_logical(
    cl_scan_report_t *report,
    uint64_t bytes,
    uint32_t recursion_depth);

void cli_scan_report_note_matcher(
    cl_scan_report_t *report,
    uint64_t bytes);

void cli_scan_report_note_contiguous(
    cl_scan_report_t *report,
    uint64_t bytes);

void cli_scan_report_note_temporary(
    cl_scan_report_t *report,
    uint64_t bytes);

void cli_scan_report_note_parser_operation(
    cl_scan_report_t *report);

void cli_scan_report_note_detector_operation(
    cl_scan_report_t *report);

/* Matchers may provide a native-width coordinate before appending an alert.
 * The offset is committed to the report only when the retained last alert is
 * a root-level native matcher result. */
void cli_scan_report_note_match_offset(
    cl_scan_report_t *report,
    uint64_t offset);

bool cli_scan_report_take_match_offset(
    cl_scan_report_t *report,
    uint64_t *offset_out);

void cli_scan_report_finish(
    cl_scan_report_t *report,
    const struct cli_ctx_tag *ctx,
    cl_error_t status,
    cl_verdict_t verdict,
    const char *last_alert);

/* Record an I/O failure discovered after the scan itself finalized, such as
 * failure closing a descriptor owned by a public convenience API. */
void cli_scan_report_note_post_scan_failure(
    cl_scan_report_t *report,
    cl_error_t status,
    const char *reason);

/* Count a failed required cleanup during an active scan without finalizing or
 * changing its outcome. The caller must also mark the cli_ctx incomplete so
 * ancestor caches and the eventual report retain the skipped-work state. */
void cli_scan_report_count_required_cleanup_failure(cl_scan_report_t *report);

/* After report finalization, expose failure of a required private cleanup even
 * for detected scans. Preserve detections and their status/alert; completion
 * and skipped-work metadata must prevent a qualification pass. Count failures
 * independently even when preserving an earlier incomplete status/reason. */
void cli_scan_report_note_required_cleanup_failure(
    cl_scan_report_t *report,
    cl_error_t status,
    const char *reason);


/* Combine finalized child reports for front ends that walk a directory.  The
 * destination remains mutable and is finalized by the owning front end when
 * the request ends. */
void cli_scan_report_merge(
    cl_scan_report_t *destination,
    const cl_scan_report_t *source);

#endif /* __SCAN_REPORT_H_LC */
