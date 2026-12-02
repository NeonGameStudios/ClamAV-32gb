/*
 * Structured scan reports.
 */

#if HAVE_CONFIG_H
#include "clamav-config.h"
#endif

#include "scan_report.h"

#include "clamav_rust.h"
#include "others.h"
#include "deferred-root.h"

#include <json.h>
#include <sys/time.h>

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

static uint64_t report_now_usec(void)
{
    struct timeval now;

    if (gettimeofday(&now, NULL) != 0)
        return 0;

    return ((uint64_t)now.tv_sec * 1000000ULL) + (uint64_t)now.tv_usec;
}

static char *report_strdup(const char *value)
{
    if (NULL == value)
        return NULL;

    return strdup(value);
}

static void report_replace_string(
    cl_scan_report_t *report,
    char **destination,
    const char *value)
{
    char *copy;

    if (NULL == value) {
        free(*destination);
        *destination = NULL;
        return;
    }

    copy = report_strdup(value);
    if (NULL == copy) {
        if (NULL != report)
            report->string_allocation_failed = true;
        return;
    }

    free(*destination);
    *destination = copy;
}

static void report_get_engine_limit(
    const struct cl_engine *engine,
    enum cl_engine_field field,
    uint64_t *destination)
{
    int status = CL_ERROR;
    long long value;

    if (NULL == destination)
        return;

    *destination = 0;
    if (NULL == engine)
        return;

    value = cl_engine_get_num(engine, field, &status);
    if (CL_SUCCESS == status && value >= 0)
        *destination = (uint64_t)value;
}

static const char *report_completion_name(cl_scan_completion_t completion)
{
    switch (completion) {
        case CL_SCAN_COMPLETION_COMPLETE:
            return "COMPLETE";
        case CL_SCAN_COMPLETION_DETECTION_TERMINATED:
            return "DETECTION_TERMINATED";
        case CL_SCAN_COMPLETION_LIMIT_INCOMPLETE:
            return "LIMIT_INCOMPLETE";
        case CL_SCAN_COMPLETION_UNSUPPORTED:
            return "UNSUPPORTED";
        case CL_SCAN_COMPLETION_MALFORMED_CONFIRMED:
            return "MALFORMED_CONFIRMED";
        case CL_SCAN_COMPLETION_RESOURCE_FAILURE:
            return "RESOURCE_FAILURE";
        case CL_SCAN_COMPLETION_APPLICATION_ABORT:
            return "APPLICATION_ABORT";
        default:
            return "UNKNOWN";
    }
}

static bool report_reason_contains(const char *reason, const char *needle)
{
    return (NULL != reason) && (NULL != needle) && (NULL != strstr(reason, needle));
}

static bool report_reason_is_unsupported(const char *reason)
{
    return report_reason_contains(reason, "unsupported") ||
           report_reason_contains(reason, "not implemented") ||
           report_reason_contains(reason, "requires") ||
           report_reason_contains(reason, "unavailable") ||
           report_reason_contains(reason, "encrypted") ||
           report_reason_contains(reason, "encryption") ||
           report_reason_contains(reason, "legacy ABI") ||
           report_reason_contains(reason, "cannot represent");
}

static bool report_status_is_operational_failure(cl_error_t status)
{
    switch (status) {
        case CL_EOPEN:
        case CL_ECREAT:
        case CL_EUNLINK:
        case CL_ESTAT:
        case CL_EREAD:
        case CL_ESEEK:
        case CL_EWRITE:
        case CL_EDUP:
        case CL_EACCES:
        case CL_ETMPFILE:
        case CL_ETMPDIR:
        case CL_EMAP:
        case CL_EMEM:
        case CL_ELOCK:
        case CL_EBUSY:
        case CL_ESTATE:
        case CL_ERROR:
            return true;
        default:
            return false;
    }
}

static int report_completion_rank(cl_scan_completion_t completion)
{
    switch (completion) {
        case CL_SCAN_COMPLETION_DETECTION_TERMINATED:
            return 7;
        case CL_SCAN_COMPLETION_RESOURCE_FAILURE:
            return 6;
        case CL_SCAN_COMPLETION_LIMIT_INCOMPLETE:
            return 5;
        case CL_SCAN_COMPLETION_MALFORMED_CONFIRMED:
            return 4;
        case CL_SCAN_COMPLETION_UNSUPPORTED:
            return 3;
        case CL_SCAN_COMPLETION_APPLICATION_ABORT:
            return 2;
        case CL_SCAN_COMPLETION_COMPLETE:
            return 0;
        default:
            return 1;
    }
}

static void report_add_u64(uint64_t *destination, uint64_t value)
{
    if (UINT64_MAX - *destination < value)
        *destination = UINT64_MAX;
    else
        *destination += value;
}

static cl_error_t report_json_add_owned(json_object *object, const char *key, json_object *value)
{
    if (json_object_object_add(object, key, value) != 0) {
        if (value)
            json_object_put(value);
        return CL_EMEM;
    }

    return CL_SUCCESS;
}

static cl_error_t report_json_add_u64(
    json_object *object,
    const char *key,
    uint64_t value)
{
    json_object *number;

    if ((NULL == object) || (NULL == key))
        return CL_ENULLARG;

#if JSON_C_MINOR_VERSION >= 14
    number = json_object_new_uint64(value);
#else
    /* Older json-c releases have no unsigned integer JSON type. Do not
     * convert a saturated counter above INT64_MAX into a negative number. */
    if (value > INT64_MAX)
        return CL_EARG;
    number = json_object_new_int64((int64_t)value);
#endif
    if (NULL == number)
        return CL_EMEM;

    return report_json_add_owned(object, key, number);
}

static cl_error_t report_json_add_int(
    json_object *object,
    const char *key,
    int value)
{
    json_object *number;

    if ((NULL == object) || (NULL == key))
        return CL_ENULLARG;

    number = json_object_new_int(value);
    if (NULL == number)
        return CL_EMEM;

    return report_json_add_owned(object, key, number);
}

static cl_error_t report_json_add_string(
    json_object *object,
    const char *key,
    const char *value)
{
    json_object *string;

    if ((NULL == object) || (NULL == key) || (NULL == value))
        return CL_ENULLARG;

    string = json_object_new_string(value);
    if (NULL == string)
        return CL_EMEM;

    return report_json_add_owned(object, key, string);
}

/* Report counters are diagnostic evidence, not scan-control state. Saturate
 * them rather than allowing an adversarially large directory or parser walk
 * to wrap a count back to zero in the serialized report. */
static void report_increment_u64(uint64_t *value)
{
    if ((NULL != value) && (*value != UINT64_MAX))
        (*value)++;
}

static int report_verdict_rank(cl_verdict_t verdict)
{
    switch (verdict) {
        case CL_VERDICT_STRONG_INDICATOR:
            return 4;
        case CL_VERDICT_POTENTIALLY_UNWANTED:
            return 3;
        case CL_VERDICT_TRUSTED:
            return 2;
        case CL_VERDICT_NOTHING_FOUND:
            return 1;
        default:
            return 0;
    }
}

/* Bounded private recovery metadata; default reports have none. */
#define REPORT_DEFERRED_LIMIT ((size_t)8 * 1024 * 1024)
void cli_scan_report_apply_deferred_failure(cl_scan_report_t *report)
{
    cl_error_t required;
    if (!report || (!report->deferred_root_binding &&
                    report->deferred_required_failure == CL_SUCCESS))
        return;
    required = report->deferred_required_failure;
    if (required == CL_SUCCESS || required == CL_VERIFIED || required == CL_VIRUS)
        required = CL_ERESOURCE;
    if (report->status == CL_SUCCESS || report->status == CL_VERIFIED || report->status == CL_VIRUS)
        report->status = required;
    if (report->metrics.skipped_operations == 0)
        report->metrics.skipped_operations = 1;
    if (report->completion == CL_SCAN_COMPLETION_COMPLETE)
        report->completion = CL_SCAN_COMPLETION_RESOURCE_FAILURE;
    if (report_verdict_rank(report->deferred_verdict) > report_verdict_rank(report->verdict) ||
        (report->deferred_verdict == report->verdict && !report->last_alert && report->deferred_alert)) {
        report->verdict = report->deferred_verdict;
        report_replace_string(report, &report->last_alert, report->deferred_alert ?
            report->deferred_alert : cli_deferred_report_pending_alert(report));
        report->last_alert_offset_valid = report->deferred_alert_offset_valid;
        report->last_alert_offset = report->deferred_alert_offset;
    }
    if (!report->reason)
        report_replace_string(report, &report->reason, "required failure with deferred root finding reconciliation");
    if (report->string_allocation_failed) {
        report->status = CL_EMEM;
        report->completion = CL_SCAN_COMPLETION_RESOURCE_FAILURE;
    }
}
/* Required merge failures must survive subsequent ordinary merge/finish.
 * Copy only report-confirmed verdicts, never queued/unvalidated candidates.
 * No source binding/name is borrowed and no source obligation is consumed. */
static void report_latch_deferred_verdict(cl_scan_report_t *destination,
                                           cl_verdict_t verdict, const char *alert,
                                           bool offset_valid, uint64_t offset)
{
    char *copy;
    if (verdict != CL_VERDICT_STRONG_INDICATOR &&
        verdict != CL_VERDICT_POTENTIALLY_UNWANTED)
        return;
    if (report_verdict_rank(verdict) < report_verdict_rank(destination->deferred_verdict) ||
        (verdict == destination->deferred_verdict && destination->deferred_alert))
        return;
    copy = report_strdup(alert);
    if (alert && !copy)
        destination->string_allocation_failed = true;
    free(destination->deferred_alert);
    destination->deferred_alert = copy;
    destination->deferred_verdict = verdict;
    destination->deferred_alert_offset_valid = offset_valid;
    destination->deferred_alert_offset = offset;
}

static void report_latch_deferred_merge_failure(cl_scan_report_t *destination,
                                                 const cl_scan_report_t *source,
                                                 cl_error_t failure)
{
    if (destination->deferred_required_failure == CL_SUCCESS)
        destination->deferred_required_failure = failure;
    report_latch_deferred_verdict(destination, destination->verdict,
                                   destination->last_alert,
                                   destination->last_alert_offset_valid,
                                   destination->last_alert_offset);
    report_latch_deferred_verdict(destination, source->verdict, source->last_alert ?
                                   source->last_alert : cli_deferred_report_pending_alert(source),
                                   source->last_alert_offset_valid, source->last_alert_offset);
    report_latch_deferred_verdict(destination, source->deferred_verdict, source->deferred_alert ?
                                   source->deferred_alert : cli_deferred_report_pending_alert(source),
                                   source->deferred_alert_offset_valid, source->deferred_alert_offset);
    destination->has_result = true;
    cli_scan_report_apply_deferred_failure(destination);
}

static cl_error_t report_merge_deferred(cl_scan_report_t *destination,
                                       const cl_scan_report_t *source)
{
    char *copy, *alert = NULL;
    size_t a, b, length;
    bool promote;
    if (source->deferred_root_binding || destination->deferred_root_binding)
        return CL_EBUSY; /* Caller still owns the unresolved stage/package. */
    if (!source->deferred_receipts_json) {
        /* A failed earlier merge can have a required latch but no receipt
         * copy. Propagate it through another aggregation without pretending
         * that unresolved source ownership was transferred. */
        if (source->deferred_required_failure != CL_SUCCESS)
            report_latch_deferred_merge_failure(destination, source,
                                                  source->deferred_required_failure);
        return CL_SUCCESS;
    }
    b = source->deferred_receipts_bytes;
    if (b < 2 || b > REPORT_DEFERRED_LIMIT || source->deferred_receipts_json[0] != '[' ||
        source->deferred_receipts_json[b-1] != ']')
        return CL_EREAD;
    promote = report_verdict_rank(source->deferred_verdict) >
        report_verdict_rank(destination->deferred_verdict);
    if (promote && source->deferred_alert) {
        alert = report_strdup(source->deferred_alert);
        if (!alert) return CL_EMEM;
    }
    a = destination->deferred_receipts_bytes;
    if (!destination->deferred_receipts_json) {
        copy = report_strdup(source->deferred_receipts_json);
        length = b;
    } else {
        if (a < 2 || a > REPORT_DEFERRED_LIMIT || b > REPORT_DEFERRED_LIMIT - a ||
            destination->deferred_receipts_json[0] != '[' || destination->deferred_receipts_json[a-1] != ']')
        { free(alert); return CL_ERESOURCE; }
        length = a + b - 1;
        copy = malloc(length + 1);
        if (copy) {
            memcpy(copy, destination->deferred_receipts_json, a - 1);
            copy[a-1] = ',';
            memcpy(copy + a, source->deferred_receipts_json + 1, b);
        }
    }
    if (!copy) { free(alert); return CL_EMEM; }
    if (promote) {
        free(destination->deferred_alert); destination->deferred_alert = alert; alert = NULL;
        destination->deferred_verdict = source->deferred_verdict;
        destination->deferred_alert_offset_valid = source->deferred_alert_offset_valid;
        destination->deferred_alert_offset = source->deferred_alert_offset;
    }
    free(alert);
    free(destination->deferred_receipts_json);
    destination->deferred_receipts_json = copy;
    destination->deferred_receipts_bytes = length;
    if (destination->deferred_required_failure == CL_SUCCESS)
        destination->deferred_required_failure = source->deferred_required_failure;
    return CL_SUCCESS;
}

cl_error_t cli_scan_report_create(
    cl_scan_report_t **report_out,
    const struct cl_engine *engine)
{
    cl_scan_report_t *report;

    if (NULL == report_out)
        return CL_ENULLARG;

    *report_out = NULL;

    report = calloc(1, sizeof(*report));
    if (NULL == report)
        return CL_EMEM;

    report->version      = 1;
    report->status       = CL_SUCCESS;
    report->verdict      = CL_VERDICT_NOTHING_FOUND;
    report->completion   = CL_SCAN_COMPLETION_APPLICATION_ABORT;
    report->started_usec = report_now_usec();
    report->has_result   = false;

    report_get_engine_limit(engine, CL_ENGINE_MAX_FILESIZE, &report->limits.max_file_size);
    report_get_engine_limit(engine, CL_ENGINE_MAX_SCANSIZE, &report->limits.max_scan_size);
    report_get_engine_limit(engine, CL_ENGINE_PCRE_MAX_FILESIZE, &report->limits.max_pcre_file_size);
    report_get_engine_limit(engine, CL_ENGINE_MAX_MATCHER_WORK, &report->limits.max_matcher_work);
    report_get_engine_limit(engine, CL_ENGINE_MAX_TEMPORARY_SIZE, &report->limits.max_temporary_size);
    report_get_engine_limit(engine, CL_ENGINE_MAX_CONTIGUOUS_SIZE, &report->limits.max_contiguous_size);
    report_get_engine_limit(engine, CL_ENGINE_MAX_SCANTIME, &report->limits.max_scan_time);

    if (engine != NULL) {
        int status = CL_ERROR;
        long long value;

        value = cl_engine_get_num(engine, CL_ENGINE_MAX_FILES, &status);
        if (CL_SUCCESS == status && value >= 0)
            report->limits.max_files = (uint32_t)value;

        status = CL_ERROR;
        value  = cl_engine_get_num(engine, CL_ENGINE_MAX_RECURSION, &status);
        if (CL_SUCCESS == status && value >= 0)
            report->limits.max_recursion = (uint32_t)value;
    }

    *report_out = report;
    return CL_SUCCESS;
}

void cli_scan_report_set_root_size(
    cl_scan_report_t *report,
    uint64_t root_size)
{
    if (NULL != report)
        report->metrics.root_size = root_size;
}

void cli_scan_report_set_target(
    cl_scan_report_t *report,
    const char *target)
{
    if (NULL != report)
        report_replace_string(report, &report->target, target);
}

void cli_scan_report_set_fallback_details(
    cl_scan_report_t *report,
    uint64_t root_size,
    const cl_scan_report_limits_t *limits,
    const char *file_type,
    const char *reason)
{
    if (NULL == report)
        return;

    report->metrics.root_size            = root_size;
    report->metrics.skipped_operations  = 1;
    if (NULL != limits)
        report->limits = *limits;
    report_replace_string(report, &report->file_type, file_type);
    report_replace_string(report, &report->reason, reason);
}

void cli_scan_report_note_logical(
    cl_scan_report_t *report,
    uint64_t bytes,
    uint32_t recursion_depth)
{
    if (NULL == report)
        return;

    if (UINT64_MAX - report->metrics.logical_bytes < bytes)
        report->metrics.logical_bytes = UINT64_MAX;
    else
        report->metrics.logical_bytes += bytes;

    report_increment_u64(&report->metrics.files_scanned);
    if (recursion_depth > report->metrics.max_recursion_depth)
        report->metrics.max_recursion_depth = recursion_depth;
}

void cli_scan_report_note_matcher(
    cl_scan_report_t *report,
    uint64_t bytes)
{
    if (NULL == report)
        return;

    if (UINT64_MAX - report->metrics.matcher_bytes < bytes)
        report->metrics.matcher_bytes = UINT64_MAX;
    else
        report->metrics.matcher_bytes += bytes;
}

void cli_scan_report_note_contiguous(
    cl_scan_report_t *report,
    uint64_t bytes)
{
    if ((NULL != report) && (bytes > report->metrics.contiguous_bytes))
        report->metrics.contiguous_bytes = bytes;
}

void cli_scan_report_note_temporary(
    cl_scan_report_t *report,
    uint64_t bytes)
{
    if ((NULL != report) && (bytes > report->metrics.temporary_bytes))
        report->metrics.temporary_bytes = bytes;
}

void cli_scan_report_note_parser_operation(
    cl_scan_report_t *report)
{
    if (NULL != report)
        report_increment_u64(&report->metrics.parser_operations);
}

void cli_scan_report_note_detector_operation(
    cl_scan_report_t *report)
{
    if (NULL != report)
        report_increment_u64(&report->metrics.detector_operations);
}

void cli_scan_report_note_match_offset(
    cl_scan_report_t *report,
    uint64_t offset)
{
    if (NULL == report)
        return;

    report->pending_alert_offset       = offset;
    report->pending_alert_offset_valid = true;
}

bool cli_scan_report_take_match_offset(
    cl_scan_report_t *report,
    uint64_t *offset_out)
{
    bool present;

    if ((NULL == report) || (NULL == offset_out))
        return false;

    present = report->pending_alert_offset_valid;
    if (present)
        *offset_out = report->pending_alert_offset;
    report->pending_alert_offset_valid = false;
    return present;
}

static void report_apply_ram_terminal(cl_scan_report_t *report)
{
    bool detected;
    if (!report || !report->native_residency_terminal) return;
    detected = report->verdict == CL_VERDICT_STRONG_INDICATOR ||
               report->verdict == CL_VERDICT_POTENTIALLY_UNWANTED || report->status == CL_VIRUS;
    if (!detected && (report->status == CL_SUCCESS || report->status == CL_VERIFIED || report->status == CL_BREAK))
        report->status = CL_ERESOURCE;
    report->completion = CL_SCAN_COMPLETION_RESOURCE_FAILURE;
    report_replace_string(report, &report->reason, "native residency terminal custody; backing release unconfirmed");
}

void cli_scan_report_capture_ram_residency(cl_scan_report_t *report)
{
    struct cli_ram_residency_summary summary;
    uint64_t counts[5];
    size_t i;
    if (!report) return;
    cli_ram_residency_summary(&summary);
    if (!summary.owned) return; /* Default report schema stays unchanged. */
    report->native_residency_owned = true;
    counts[0] = summary.total; counts[1] = summary.complete; counts[2] = summary.empty;
    counts[3] = summary.refused; counts[4] = summary.terminal;
    for (i = 0; i < 5; ++i)
        if (counts[i] > report->native_residency_counts[i]) report->native_residency_counts[i] = counts[i];
    if (!report->native_residency_terminal && cli_ram_residency_is_terminal()) {
        uint64_t *w = report->native_residency_bridge;
        report->native_residency_terminal = true;
        report_increment_u64(&report->required_cleanup_failures);
        report_increment_u64(&report->metrics.skipped_operations);
        if (cli_ram_residency_terminal_snapshot(w) && w[0] == 1 && w[1] == 128) {
            if (w[57] == 1 && (w[63] == 1 || w[63] == 2)) {
                report->native_residency_debt_known = true;
                report->native_residency_retained_obligation = w[69];
            } else if (w[20] == 1 && w[19] == 0 && w[57] == 0) {
                /* E.g. facade cancellation restoration refused after bridge
                 * cleanup: no bridge mapping debt, still terminal failure. */
                report->native_residency_debt_known = true;
            }
        }
    }
    report_apply_ram_terminal(report);
}

static void report_merge_ram_residency(cl_scan_report_t *dst, const cl_scan_report_t *src)
{
    size_t i;
    if (src->ram_teardown.required) {
        if (dst->ram_teardown.required && memcmp(&dst->ram_teardown, &src->ram_teardown,
                                                sizeof(dst->ram_teardown)) != 0)
            cli_scan_report_note_required_cleanup_failure(dst, CL_ERESOURCE,
                "conflicting root terminal residency receipts");
        else dst->ram_teardown = src->ram_teardown;
    }
    dst->native_residency_owned |= src->native_residency_owned;
    for (i = 0; i < 5; ++i)
        if (src->native_residency_counts[i] > dst->native_residency_counts[i])
            dst->native_residency_counts[i] = src->native_residency_counts[i];
    if (src->native_residency_terminal && !dst->native_residency_terminal) {
        dst->native_residency_terminal = true;
        dst->native_residency_debt_known = src->native_residency_debt_known;
        dst->native_residency_retained_obligation = src->native_residency_retained_obligation;
        memcpy(dst->native_residency_bridge, src->native_residency_bridge, sizeof(dst->native_residency_bridge));
    }
}

void cli_scan_report_finish(
    cl_scan_report_t *report,
    const struct cli_ctx_tag *ctx,
    cl_error_t status,
    cl_verdict_t verdict,
    const char *last_alert)
{
    uint64_t finished_usec;
    const char *reason = NULL;

    if (NULL == report)
        return;
    if (report->finalized) {
        cli_scan_report_capture_ram_residency(report);
        return;
    }

    if (NULL != ctx)
        reason = ctx->scan_incomplete_reason;

    /* A sticky incomplete marker is itself a required-operation failure. Do
     * not serialize a clean/trusted status alongside a non-complete outcome:
     * structured consumers must be able to reject the report without having
     * to infer a status from the human-readable reason. Preserve a more
     * specific caller status, but derive a non-clean status when older paths
     * supplied only the sticky context flag. Detection remains authoritative
     * and intentionally keeps its historical CL_SUCCESS status convention. */
    if ((NULL != ctx) && ctx->scan_incomplete &&
        (status == CL_SUCCESS || status == CL_VERIFIED) &&
        (verdict != CL_VERDICT_STRONG_INDICATOR) &&
        ((verdict != CL_VERDICT_POTENTIALLY_UNWANTED) || ctx->limit_exceeded)) {
        if ((ctx->limit_exceeded_result != CL_SUCCESS) &&
            (ctx->limit_exceeded_result != CL_VERIFIED))
            status = ctx->limit_exceeded_result;
        else if (ctx->abort_scan)
            status = CL_BREAK;
        else if (report_reason_is_unsupported(reason))
            status = CL_EUNPACK;
        else if (report_reason_contains(reason, "malformed") ||
                 report_reason_contains(reason, "truncated") ||
                 report_reason_contains(reason, "invalid") ||
                 report_reason_contains(reason, "broken") ||
                 report_reason_contains(reason, "could not be parsed"))
            status = CL_EPARSE;
        else
            status = CL_ERROR;
    }

    /* Limit heuristics use the potentially-unwanted verdict too. Keep the
     * structured verdict consistent with LIMIT_INCOMPLETE; real PUA
     * signatures retain CL_VIRUS and remain detections. */
    if ((verdict == CL_VERDICT_POTENTIALLY_UNWANTED) &&
        ((status == CL_EMAXSIZE) ||
         (status == CL_EMAXFILES) ||
         (status == CL_EMAXREC) ||
         (status == CL_ETIMEOUT) ||
         ((NULL != ctx) && ctx->scan_incomplete && ctx->limit_exceeded &&
          (status != CL_VIRUS))))
        verdict = CL_VERDICT_NOTHING_FOUND;

    report->status  = status;
    report->verdict = verdict;

    /* Older callers may provide the terminal virus status without updating
     * the separate verdict field. Keep the versioned report self-consistent
     * so aggregation cannot emit a detected completion with a clean verdict. */
    if ((status == CL_VIRUS) &&
        (verdict != CL_VERDICT_STRONG_INDICATOR) &&
        (verdict != CL_VERDICT_POTENTIALLY_UNWANTED))
        report->verdict = CL_VERDICT_STRONG_INDICATOR;

    if (NULL != ctx) {
        report->metrics.skipped_operations = ctx->skipped_operations;
        /* Preserve the old manually-constructed cli_ctx contract for callers
         * that set only the sticky flag. */
        if (ctx->scan_incomplete && (report->metrics.skipped_operations == 0))
            report->metrics.skipped_operations = 1;
        report->metrics.matcher_bytes    = ctx->matcher_work;
        report->metrics.contiguous_bytes = ctx->contiguous_peak;
        report->metrics.temporary_bytes  = ctx->temporary_peak;

        if ((NULL != ctx->recursion_stack) &&
            (ctx->recursion_level < ctx->recursion_stack_size)) {
            const char *file_type = cli_ftname(ctx->recursion_stack[ctx->recursion_level].type);

            /* Match the public *_ex2 file_type_out contract for an unknown root. */
            if ((NULL == file_type) || (strcmp(file_type, "CL_TYPE_ANY") == 0))
                file_type = "CL_TYPE_BINARY_DATA";
            report_replace_string(report, &report->file_type, file_type);
        }
    }

    report_replace_string(report, &report->reason, reason);
    report_replace_string(report, &report->last_alert, last_alert);
    report->last_alert_offset_valid = false;
    if ((NULL != ctx) && (NULL != ctx->this_layer_evidence) &&
        (NULL != last_alert)) {
        uint64_t last_alert_offset;

        if (evidence_get_last_alert_offset(ctx->this_layer_evidence, &last_alert_offset)) {
            report->last_alert_offset       = last_alert_offset;
            report->last_alert_offset_valid = true;
        }
    }

    finished_usec = report_now_usec();
    if (finished_usec >= report->started_usec)
        report->metrics.elapsed_ms = (finished_usec - report->started_usec) / 1000ULL;

    /* A detection is still the authoritative terminal outcome when an
     * earlier optional/deep-parser path left a sticky incomplete marker. The
     * scan was not clean, and the report must not disguise the detection as a
     * parser/resource classification while the caller unwinds the remaining
     * bookkeeping. */
    if ((verdict == CL_VERDICT_STRONG_INDICATOR) ||
        (status == CL_VIRUS)) {
        report->completion = CL_SCAN_COMPLETION_DETECTION_TERMINATED;
    } else if ((status == CL_EMAXSIZE) ||
               (status == CL_EMAXFILES) ||
               (status == CL_EMAXREC) ||
               (status == CL_ETIMEOUT)) {
        report->completion = CL_SCAN_COMPLETION_LIMIT_INCOMPLETE;
    } else if (verdict == CL_VERDICT_POTENTIALLY_UNWANTED) {
        /* Limit heuristics use the potentially-unwanted verdict too, but the
         * legacy API maps those alerts back to their specific limit status.
         * Actual PUA signatures retain CL_VIRUS and are handled by the
         * authoritative status branch above. */
        report->completion = CL_SCAN_COMPLETION_DETECTION_TERMINATED;
    } else if (status == CL_ERESOURCE) {
        report->completion = CL_SCAN_COMPLETION_RESOURCE_FAILURE;
    } else if ((status == CL_BREAK) || ((NULL != ctx) && ctx->abort_scan)) {
        report->completion = CL_SCAN_COMPLETION_APPLICATION_ABORT;
    } else if ((NULL != ctx) && ctx->scan_incomplete) {
        if (ctx->limit_exceeded_result == CL_ERESOURCE) {
            report->completion = CL_SCAN_COMPLETION_RESOURCE_FAILURE;
        } else if ((status == CL_EMAXSIZE) ||
                   (status == CL_EMAXFILES) ||
                   (status == CL_EMAXREC) ||
                   (ctx->limit_exceeded)) {
            report->completion = CL_SCAN_COMPLETION_LIMIT_INCOMPLETE;
        } else if (report_status_is_operational_failure(status) ||
                   report_reason_contains(reason, "hash context could not be initialized") ||
                   report_reason_contains(reason, "hash digest could not be initialized")) {
            report->completion = CL_SCAN_COMPLETION_RESOURCE_FAILURE;
        } else if (report_reason_is_unsupported(reason)) {
            report->completion = CL_SCAN_COMPLETION_UNSUPPORTED;
        } else if (report_reason_contains(reason, "malformed") ||
                   report_reason_contains(reason, "truncated") ||
                   report_reason_contains(reason, "invalid") ||
                   report_reason_contains(reason, "broken") ||
                   report_reason_contains(reason, "could not be parsed")) {
            report->completion = CL_SCAN_COMPLETION_MALFORMED_CONFIRMED;
        } else {
            report->completion = CL_SCAN_COMPLETION_UNSUPPORTED;
        }
    } else if ((status == CL_EPARSE) || (status == CL_EFORMAT)) {
        report->completion = CL_SCAN_COMPLETION_MALFORMED_CONFIRMED;
    } else if ((status == CL_EUNPACK) ||
               (status == CL_EBYTECODE) ||
               (status == CL_EBYTECODE_TESTFAIL)) {
        /* These statuses identify an unsupported decoder/runtime boundary,
         * matching the daemon's bounded fallback report classification. */
        report->completion = CL_SCAN_COMPLETION_UNSUPPORTED;
    } else if (status != CL_SUCCESS) {
        report->completion = CL_SCAN_COMPLETION_RESOURCE_FAILURE;
    } else {
        report->completion = CL_SCAN_COMPLETION_COMPLETE;
    }

    /* Missing report metadata is itself a serialization failure. Preserve a
     * detection as authoritative, but never expose a clean/trusted or other
     * non-detection report whose required explanatory strings were lost. */
    if (report->string_allocation_failed &&
        report->completion != CL_SCAN_COMPLETION_DETECTION_TERMINATED) {
        report->status     = CL_EMEM;
        report->completion = CL_SCAN_COMPLETION_RESOURCE_FAILURE;
        if (report->metrics.skipped_operations != UINT64_MAX)
            report->metrics.skipped_operations++;
    }

    cli_scan_report_apply_deferred_failure(report);
    cli_scan_report_capture_ram_residency(report);
    report->finalized  = true;
    report->has_result = true;
}

void cli_scan_report_note_post_scan_failure(
    cl_scan_report_t *report,
    cl_error_t status,
    const char *reason)
{
    if ((NULL == report) || (CL_SUCCESS == status))
        return;

    /* A detection remains authoritative. The caller still receives the
     * detection, while the public return path can preserve the stronger
     * virus result instead of replacing it with a cleanup error. */
    if ((report->verdict == CL_VERDICT_STRONG_INDICATOR) ||
        (report->verdict == CL_VERDICT_POTENTIALLY_UNWANTED) ||
        (report->status == CL_VIRUS) ||
        (report->completion == CL_SCAN_COMPLETION_DETECTION_TERMINATED))
        return;

    /* Preserve a more specific failure already produced by the scan. */
    if (report->completion != CL_SCAN_COMPLETION_COMPLETE)
        return;

    if (report->metrics.skipped_operations != UINT64_MAX)
        report->metrics.skipped_operations++;
    report->status     = status;
    report_replace_string(report, &report->reason, reason);
    report->completion = (status == CL_BREAK) ? CL_SCAN_COMPLETION_APPLICATION_ABORT
                                              : CL_SCAN_COMPLETION_RESOURCE_FAILURE;
    report->finalized  = true;
    report->has_result = true;
}

void cli_scan_report_count_required_cleanup_failure(cl_scan_report_t *report)
{
    if (report != NULL)
        report_increment_u64(&report->required_cleanup_failures);
}

void cli_scan_report_note_required_cleanup_failure(
    cl_scan_report_t *report,
    cl_error_t status,
    const char *reason)
{
    bool detected;
    if (report == NULL || status == CL_SUCCESS)
        return;
    cli_scan_report_count_required_cleanup_failure(report);
    detected = report->verdict == CL_VERDICT_STRONG_INDICATOR ||
               report->verdict == CL_VERDICT_POTENTIALLY_UNWANTED ||
               report->status == CL_VIRUS ||
               report->completion == CL_SCAN_COMPLETION_DETECTION_TERMINATED;
    if (report->metrics.skipped_operations != UINT64_MAX)
        report->metrics.skipped_operations++;
    /* Do not replace an existing, more specific non-detection failure. */
    if (report->completion != CL_SCAN_COMPLETION_COMPLETE && !detected)
        return;
    if (!detected)
        report->status = status;
    report_replace_string(report, &report->reason, reason);
    report->completion = status == CL_BREAK ? CL_SCAN_COMPLETION_APPLICATION_ABORT
                                           : CL_SCAN_COMPLETION_RESOURCE_FAILURE;
    report->finalized = true;
    report->has_result = true;
}

void cli_scan_report_merge(
    cl_scan_report_t *destination,
    const cl_scan_report_t *source)
{
    int destination_completion_rank;
    int source_completion_rank;
    bool replace_outcome;
    cl_error_t deferred_status;

    if ((NULL == destination) || (NULL == source) || destination->finalized)
        return;

    /* Retain cleanup evidence even when the deferred merge itself fails. */
    report_add_u64(&destination->required_cleanup_failures, source->required_cleanup_failures);
    report_merge_ram_residency(destination, source);
    deferred_status = report_merge_deferred(destination, source);
    if (deferred_status != CL_SUCCESS) {
        destination->status = deferred_status;
        destination->completion = CL_SCAN_COMPLETION_RESOURCE_FAILURE;
        report_increment_u64(&destination->metrics.skipped_operations);
        report_replace_string(destination, &destination->reason, "deferred root receipt merge failed or disposition pending");
        report_latch_deferred_merge_failure(destination, source, deferred_status);
        report_apply_ram_terminal(destination);
        return;
    }
    report_add_u64(&destination->metrics.root_size, source->metrics.root_size);
    report_add_u64(&destination->metrics.logical_bytes, source->metrics.logical_bytes);
    report_add_u64(&destination->metrics.matcher_bytes, source->metrics.matcher_bytes);
    if (source->metrics.contiguous_bytes > destination->metrics.contiguous_bytes)
        destination->metrics.contiguous_bytes = source->metrics.contiguous_bytes;
    if (source->metrics.temporary_bytes > destination->metrics.temporary_bytes)
        destination->metrics.temporary_bytes = source->metrics.temporary_bytes;
    report_add_u64(&destination->metrics.files_scanned, source->metrics.files_scanned);
    if (source->metrics.max_recursion_depth > destination->metrics.max_recursion_depth)
        destination->metrics.max_recursion_depth = source->metrics.max_recursion_depth;
    report_add_u64(&destination->metrics.elapsed_ms, source->metrics.elapsed_ms);
    report_add_u64(&destination->metrics.parser_operations, source->metrics.parser_operations);
    report_add_u64(&destination->metrics.detector_operations, source->metrics.detector_operations);
    report_add_u64(&destination->metrics.skipped_operations, source->metrics.skipped_operations);
    destination->string_allocation_failed |= source->string_allocation_failed;

    if (NULL == destination->target && NULL != source->target)
        report_replace_string(destination, &destination->target, source->target);
    if (NULL == destination->file_type && NULL != source->file_type) {
        report_replace_string(destination, &destination->file_type, source->file_type);
    } else if ((NULL != destination->file_type) && (NULL != source->file_type) &&
               strcmp(destination->file_type, source->file_type) != 0) {
        /* A directory has no single top-level file type. */
        free(destination->file_type);
        destination->file_type = NULL;
    }

    if (!destination->has_result) {
        destination->status     = source->status;
        destination->verdict    = source->verdict;
        destination->completion = source->completion;
        report_replace_string(destination, &destination->reason, source->reason);
        report_replace_string(destination, &destination->last_alert, source->last_alert);
        destination->last_alert_offset       = source->last_alert_offset;
        destination->last_alert_offset_valid = source->last_alert_offset_valid;
        destination->has_result = true;
        cli_scan_report_apply_deferred_failure(destination);
        report_apply_ram_terminal(destination);
        return;
    }

    destination_completion_rank = report_completion_rank(destination->completion);
    source_completion_rank      = report_completion_rank(source->completion);
    replace_outcome             = (source_completion_rank > destination_completion_rank) ||
                      ((source_completion_rank == destination_completion_rank) &&
                       (source->status != CL_SUCCESS) && (destination->status == CL_SUCCESS));

    if (replace_outcome) {
        destination->status     = source->status;
        destination->completion = source->completion;
        report_replace_string(destination, &destination->reason, source->reason);
        /* A stronger error outcome must not erase an existing detection's
         * identity when this source carries a weaker verdict. */
        if (report_verdict_rank(source->verdict) >= report_verdict_rank(destination->verdict)) {
            report_replace_string(destination, &destination->last_alert, source->last_alert);
            destination->last_alert_offset       = source->last_alert_offset;
            destination->last_alert_offset_valid = source->last_alert_offset_valid;
        }
    } else if ((NULL == destination->reason) && (NULL != source->reason)) {
        report_replace_string(destination, &destination->reason, source->reason);
    }

    if (report_verdict_rank(source->verdict) > report_verdict_rank(destination->verdict)) {
        destination->verdict = source->verdict;
        /* Required cleanup may change completion to RESOURCE_FAILURE while
         * preserving a genuine detection verdict and its alert metadata. */
        report_replace_string(destination, &destination->last_alert, source->last_alert);
        destination->last_alert_offset       = source->last_alert_offset;
        destination->last_alert_offset_valid = source->last_alert_offset_valid;
    }
    cli_scan_report_apply_deferred_failure(destination);
    report_apply_ram_terminal(destination);
}


void cl_scan_report_free(cl_scan_report_t *report)
{
    struct cli_deferred_alert_storage *owned, *next;
    if (NULL == report)
        return;

    cli_deferred_report_dispose_pending(report);
    owned = report->deferred_publications;
    while (owned) {
        next = owned->next;
        free(owned);
        owned = next;
    }
    free(report->reason);
    free(report->last_alert);
    free(report->target);
    free(report->file_type);
    free(report->deferred_alert);
    free(report->deferred_receipts_json);
    free(report);
}

cl_error_t cl_scan_report_get_status(
    const cl_scan_report_t *report,
    cl_error_t *status_out)
{
    if ((NULL == report) || (NULL == status_out))
        return CL_ENULLARG;

    *status_out = report->status;
    return CL_SUCCESS;
}

cl_error_t cl_scan_report_get_verdict(
    const cl_scan_report_t *report,
    cl_verdict_t *verdict_out)
{
    if ((NULL == report) || (NULL == verdict_out))
        return CL_ENULLARG;

    *verdict_out = report->verdict;
    return CL_SUCCESS;
}

cl_error_t cl_scan_report_get_completion(
    const cl_scan_report_t *report,
    cl_scan_completion_t *completion_out)
{
    if ((NULL == report) || (NULL == completion_out))
        return CL_ENULLARG;

    *completion_out = report->completion;
    return CL_SUCCESS;
}

cl_error_t cl_scan_report_get_metrics(
    const cl_scan_report_t *report,
    cl_scan_report_metrics_t *metrics_out)
{
    if ((NULL == report) || (NULL == metrics_out))
        return CL_ENULLARG;

    *metrics_out = report->metrics;
    return CL_SUCCESS;
}

cl_error_t cl_scan_report_get_limits(
    const cl_scan_report_t *report,
    cl_scan_report_limits_t *limits_out)
{
    if ((NULL == report) || (NULL == limits_out))
        return CL_ENULLARG;

    *limits_out = report->limits;
    return CL_SUCCESS;
}

cl_error_t cl_scan_report_get_reason(
    const cl_scan_report_t *report,
    const char **reason_out)
{
    if ((NULL == report) || (NULL == reason_out))
        return CL_ENULLARG;

    *reason_out = report->reason;
    return CL_SUCCESS;
}

cl_error_t cl_scan_report_get_last_alert(
    const cl_scan_report_t *report,
    const char **alert_out)
{
    if ((NULL == report) || (NULL == alert_out))
        return CL_ENULLARG;

    *alert_out = report->last_alert ? report->last_alert : cli_deferred_report_pending_alert(report);
    return CL_SUCCESS;
}

cl_error_t cl_scan_report_get_last_alert_offset(
    const cl_scan_report_t *report,
    uint64_t *offset_out,
    bool *present_out)
{
    if ((NULL == report) || (NULL == offset_out) || (NULL == present_out))
        return CL_ENULLARG;

    *offset_out = report->last_alert_offset;
    *present_out = report->last_alert_offset_valid;
    return CL_SUCCESS;
}

cl_error_t cl_scan_report_get_target(
    const cl_scan_report_t *report,
    const char **target_out)
{
    if ((NULL == report) || (NULL == target_out))
        return CL_ENULLARG;

    *target_out = report->target;
    return CL_SUCCESS;
}

cl_error_t cl_scan_report_get_file_type(
    const cl_scan_report_t *report,
    const char **file_type_out)
{
    if ((NULL == report) || (NULL == file_type_out))
        return CL_ENULLARG;

    *file_type_out = report->file_type;
    return CL_SUCCESS;
}

static cl_error_t report_json_ram_residency(json_object *object, const cl_scan_report_t *report)
{
    static const char *keys[5] = {
        "native_residency_observations_total", "native_residency_observations_complete",
        "native_residency_observations_empty", "native_residency_observations_refused",
        "native_residency_observations_terminal"
    };
    json_object *array, *word, *flag;
    cl_error_t status;
    size_t i;
    char number[21]; /* UINT64_MAX plus NUL */
    if (!report->native_residency_owned) return CL_SUCCESS;
    status = report_json_add_string(object, "native_residency_backend", "owned-mincore-v1");
    if (status != CL_SUCCESS) return status;
    for (i = 0; i < 5; ++i) {
        status = report_json_add_u64(object, keys[i], report->native_residency_counts[i]);
        if (status != CL_SUCCESS) return status;
    }
    flag = json_object_new_boolean(report->native_residency_terminal);
    if (!flag) return CL_EMEM;
    status = report_json_add_owned(object, "native_residency_terminal", flag);
    if (status != CL_SUCCESS || !report->native_residency_terminal) return status;
    flag = json_object_new_boolean(report->native_residency_debt_known);
    if (!flag) return CL_EMEM;
    status = report_json_add_owned(object, "native_residency_debt_known", flag);
    if (status != CL_SUCCESS) return status;
    status = report_json_add_u64(object, "native_residency_retained_obligation", report->native_residency_retained_obligation);
    if (status != CL_SUCCESS) return status;
    status = report_json_add_string(object, "native_residency_bridge_encoding", "uint64-decimal");
    if (status != CL_SUCCESS) return status;
    array = json_object_new_array();
    if (!array) return CL_EMEM;
    for (i = 0; i < 128; ++i) {
        /* Strings preserve signed diagnostic bit patterns on every json-c
         * version and in consumers whose JSON number type is IEEE double. */
        (void)snprintf(number, sizeof(number), "%llu", (unsigned long long)report->native_residency_bridge[i]);
        word = json_object_new_string(number);
        if (!word || json_object_array_add(array, word) != 0) {
            if (word) json_object_put(word);
            json_object_put(array);
            return CL_EMEM;
        }
    }
    return report_json_add_owned(object, "native_residency_bridge_words", array);
}

static cl_error_t report_json_teardown_phase(json_object *object,
    const struct roi_residency_receipt *r)
{
    cl_error_t status;
    json_object *array, *word;
    size_t i;
    char number[21];
#define ADD_PHASE(name) do { status = report_json_add_u64(object, #name, r->name); if (status != CL_SUCCESS) return status; } while (0)
    ADD_PHASE(attempted);
    ADD_PHASE(successful);
    ADD_PHASE(status);
    ADD_PHASE(observer_status);
    ADD_PHASE(device);
    ADD_PHASE(inode);
    ADD_PHASE(bytes);
    ADD_PHASE(allocated_bytes);
    ADD_PHASE(epoch);
    ADD_PHASE(page_size);
    ADD_PHASE(expected_pages);
    ADD_PHASE(resident_pages);
    ADD_PHASE(cleanup_complete);
    ADD_PHASE(started_ns);
    ADD_PHASE(finished_ns);
    ADD_PHASE(kernel_seals_required);
    ADD_PHASE(kernel_seals);
    ADD_PHASE(domain_required);
    ADD_PHASE(domain_checked);
    ADD_PHASE(domain_cgroup_device);
    ADD_PHASE(domain_cgroup_inode);
    ADD_PHASE(domain_memory_cap);
    ADD_PHASE(domain_producer_start_ticks);
    ADD_PHASE(domain_admission_time_ns);
    ADD_PHASE(domain_record_device);
    ADD_PHASE(domain_record_inode);
    ADD_PHASE(domain_kind);
#undef ADD_PHASE
#define ADD_DOMAIN_TEXT(name) do { status = report_json_add_owned(object, #name, json_object_new_string(r->name)); if (status != CL_SUCCESS) return status; } while (0)
    ADD_DOMAIN_TEXT(domain_record_sha256);
    ADD_DOMAIN_TEXT(domain_nonce);
    ADD_DOMAIN_TEXT(domain_ack_sha256);
    ADD_DOMAIN_TEXT(domain_container_id);
    ADD_DOMAIN_TEXT(domain_service_identity_sha256);
#undef ADD_DOMAIN_TEXT
    array = json_object_new_array();
    if (!array) return CL_EMEM;
    for (i = 0; i < 128; ++i) {
        (void)snprintf(number, sizeof(number), "%llu", (unsigned long long)r->native_words[i]);
        word = json_object_new_string(number);
        if (!word || json_object_array_add(array, word) != 0) {
            if (word) json_object_put(word);
            json_object_put(array); return CL_EMEM;
        }
    }
    return report_json_add_owned(object, "native_words", array);
}

static cl_error_t report_json_teardown(json_object *object, const cl_scan_report_t *report)
{
    const struct roi_teardown_receipt *r = &report->ram_teardown;
    json_object *value, *phase;
    cl_error_t status;
    if (!r->required) return CL_SUCCESS;
    value = json_object_new_object();
    if (!value) return CL_EMEM;
    status = report_json_add_u64(value, "version", 1);
    if (status != CL_SUCCESS) goto fail;
#define ADD_PAIR(name) do { status = report_json_add_u64(value, #name, r->name); if (status != CL_SUCCESS) goto fail; } while (0)
    ADD_PAIR(required); ADD_PAIR(scan_started); ADD_PAIR(scan_returned); ADD_PAIR(observations_started);
    ADD_PAIR(verification_attempted); ADD_PAIR(verification_status);
#undef ADD_PAIR
    status = report_json_add_u64(value, "continuous_residency_proven", 0);
    if (status != CL_SUCCESS) goto fail;
    phase = json_object_new_object();
    if (!phase) { status = CL_EMEM; goto fail; }
    status = report_json_teardown_phase(phase, &r->before);
    if (status != CL_SUCCESS) { json_object_put(phase); goto fail; }
    status = report_json_add_owned(value, "before_teardown_verification", phase);
    if (status != CL_SUCCESS) goto fail;
    phase = json_object_new_object();
    if (!phase) { status = CL_EMEM; goto fail; }
    status = report_json_teardown_phase(phase, &r->after);
    if (status != CL_SUCCESS) { json_object_put(phase); goto fail; }
    status = report_json_add_owned(value, "after_teardown_verification", phase);
    if (status != CL_SUCCESS) goto fail;
    return report_json_add_owned(object, "ram_terminal_residency", value);
fail:
    json_object_put(value); return status;
}

cl_error_t cl_scan_report_to_json(
    const cl_scan_report_t *report,
    char **json_out)
{
    json_object *object;
    const char *serialized;
    cl_error_t status;

    if ((NULL == report) || (NULL == json_out))
        return CL_ENULLARG;

    *json_out = NULL;
    /* A terminal report is failure evidence, not a cleanup acknowledgement.
     * Preserve the complete native receipt even while deferred custody remains
     * live. The terminal CLI exits without disposing that custody. */
    if (report->deferred_root_binding && !report->native_residency_terminal)
        return CL_EBUSY;
    if (report->string_allocation_failed)
        return CL_EMEM;
    object    = json_object_new_object();
    if (NULL == object)
        return CL_EMEM;

    status = report_json_add_int(object, "version", (int)report->version);
    if (CL_SUCCESS != status)
        goto json_error;
    status = report_json_add_int(object, "status", (int)report->status);
    if (CL_SUCCESS != status)
        goto json_error;
    status = report_json_add_string(object, "status_name", cl_strerror(report->status));
    if (CL_SUCCESS != status)
        goto json_error;
    status = report_json_add_int(object, "verdict", (int)report->verdict);
    if (CL_SUCCESS != status)
        goto json_error;
    status = report_json_add_string(object, "completion", report_completion_name(report->completion));
    if (CL_SUCCESS != status)
        goto json_error;
    if (NULL != report->target) {
        status = report_json_add_string(object, "target", report->target);
        if (CL_SUCCESS != status)
            goto json_error;
    }
    if (NULL != report->file_type) {
        status = report_json_add_string(object, "file_type", report->file_type);
        if (CL_SUCCESS != status)
            goto json_error;
    }
    status = report_json_add_u64(object, "root_size", report->metrics.root_size);
    if (CL_SUCCESS != status)
        goto json_error;
    status = report_json_add_u64(object, "logical_bytes", report->metrics.logical_bytes);
    if (CL_SUCCESS != status)
        goto json_error;
    status = report_json_add_u64(object, "matcher_bytes", report->metrics.matcher_bytes);
    if (CL_SUCCESS != status)
        goto json_error;
    status = report_json_add_u64(object, "contiguous_bytes", report->metrics.contiguous_bytes);
    if (CL_SUCCESS != status)
        goto json_error;
    status = report_json_add_u64(object, "temporary_bytes", report->metrics.temporary_bytes);
    if (CL_SUCCESS != status)
        goto json_error;
    status = report_json_add_u64(object, "files_scanned", report->metrics.files_scanned);
    if (CL_SUCCESS != status)
        goto json_error;
    status = report_json_add_u64(object, "max_recursion_depth", report->metrics.max_recursion_depth);
    if (CL_SUCCESS != status)
        goto json_error;
    status = report_json_add_u64(object, "elapsed_ms", report->metrics.elapsed_ms);
    if (CL_SUCCESS != status)
        goto json_error;
    status = report_json_add_u64(object, "parser_operations", report->metrics.parser_operations);
    if (CL_SUCCESS != status)
        goto json_error;
    status = report_json_add_u64(object, "detector_operations", report->metrics.detector_operations);
    if (CL_SUCCESS != status)
        goto json_error;
    status = report_json_add_u64(object, "skipped_operations", report->metrics.skipped_operations);
    if (CL_SUCCESS != status)
        goto json_error;
    status = report_json_add_u64(object, "required_cleanup_failures", report->required_cleanup_failures);
    if (CL_SUCCESS != status)
        goto json_error;
    status = report_json_ram_residency(object, report);
    if (CL_SUCCESS != status)
        goto json_error;
    status = report_json_teardown(object, report);
    if (CL_SUCCESS != status)
        goto json_error;
    status = report_json_add_u64(object, "max_file_size", report->limits.max_file_size);
    if (CL_SUCCESS != status)
        goto json_error;
    status = report_json_add_u64(object, "max_scan_size", report->limits.max_scan_size);
    if (CL_SUCCESS != status)
        goto json_error;
    status = report_json_add_u64(object, "max_pcre_file_size", report->limits.max_pcre_file_size);
    if (CL_SUCCESS != status)
        goto json_error;
    status = report_json_add_u64(object, "max_matcher_work", report->limits.max_matcher_work);
    if (CL_SUCCESS != status)
        goto json_error;
    status = report_json_add_u64(object, "max_temporary_size", report->limits.max_temporary_size);
    if (CL_SUCCESS != status)
        goto json_error;
    status = report_json_add_u64(object, "max_contiguous_size", report->limits.max_contiguous_size);
    if (CL_SUCCESS != status)
        goto json_error;
    status = report_json_add_u64(object, "max_scan_time", report->limits.max_scan_time);
    if (CL_SUCCESS != status)
        goto json_error;
    status = report_json_add_u64(object, "max_files", report->limits.max_files);
    if (CL_SUCCESS != status)
        goto json_error;
    status = report_json_add_u64(object, "max_recursion", report->limits.max_recursion);
    if (CL_SUCCESS != status)
        goto json_error;

    if (NULL != report->reason) {
        status = report_json_add_string(object, "reason", report->reason);
        if (CL_SUCCESS != status)
            goto json_error;
    }
    if (NULL != report->last_alert) {
        status = report_json_add_string(object, "last_alert", report->last_alert);
        if (CL_SUCCESS != status)
            goto json_error;
    }
    if (report->last_alert_offset_valid) {
        status = report_json_add_u64(object, "last_alert_offset", report->last_alert_offset);
        if (CL_SUCCESS != status)
            goto json_error;
    }

    if (report->deferred_receipts_json) {
        /* JSON text is deliberately a named nested string; no shared mutable
         * json-c object crosses report lifetimes or aggregate threads. */
        status = report_json_add_string(object, "deferred_root_receipts_json", report->deferred_receipts_json);
        if (status != CL_SUCCESS)
            goto json_error;
    }
    serialized = json_object_to_json_string_ext(object, 0);
    if (NULL != serialized)
        *json_out = strdup(serialized);

    json_object_put(object);
    return (NULL != *json_out) ? CL_SUCCESS : CL_EMEM;

json_error:
    json_object_put(object);
    return status;
}
