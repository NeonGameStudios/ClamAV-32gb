/* INTERNAL default-off prototype; R6 has an explicit root-only scheduler. No new public export. */
#ifndef CLI_DEFERRED_ROOT_H
#define CLI_DEFERRED_ROOT_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "others.h"
#include "deferred-zip.h"

struct cli_deferred_root;
struct cli_deferred_pending;
/* Historical whole-original-root digest VALUE, never byte access, health,
 * current epoch, reader certificate or continuation/retirement authority.
 * Caller copies storage under serialized stage/pending lifetimes; output must
 * not alias its source owner. Object0 is valid: this record is root-bound by
 * the actual constructor, not inferred from a nonzero guessed object id.
 * No invocation token is invented here; future custody must bind its own
 * actual same-invocation transition/continuation records independently.
 */
#define CLI_DEFERRED_ORIGINAL_METADATA_FORMAT 1U
struct cli_deferred_original_metadata {
    uint64_t root_bytes, root_device, root_inode, admission_epoch, root_object_id;
    unsigned char admission_sha256[32];
    unsigned char md5[16], sha1[20], sha256[32];
    uint32_t format;
};
/* Only a genuinely returned collector in ENDED/COMMITTED state may expose
 * this historical copy. No callbacks/allocations/content reads/health probes.
 * The pending variant accepts only actual detached PENDING_FAILURE custody.
 * Null => ENULLARG; wrong state/provenance => EARG (busy consume => EBUSY).
 * Failure leaves out unchanged. Success says nothing about scan completeness,
 * FP trust/priority, current source availability or future callback eligibility.
 */
cl_error_t cli_deferred_root_original_metadata_copy(const struct cli_deferred_root *stage,
                                                   struct cli_deferred_original_metadata *out);
cl_error_t cli_deferred_pending_original_metadata_copy(const struct cli_deferred_pending *pending,
                                                      struct cli_deferred_original_metadata *out);

/* Inert capsule owned INLINE by the exact report deferred_root_binding slot.
 * Invocation identity is its actual stage/context/report lifetime, not a numeric
 * guessed session. All calls serialized with scan/parent lifecycle. No escaping
 * capsule pointer. PREPARED holds a close reservation, not a second ROI pin.
 * Only actual checked ZIP dispatch can construct; finish cancels the reservation
 * without releasing the original pin. Historical values survive pending detach.
 * No reader completion, FP, retirement, fd-detach or continuation authority. */
struct cli_prepared_ancestor_value {
    struct cli_deferred_original_metadata original;
    struct cli_prepared_zip_catalogue catalogue;
};
cl_error_t cli_deferred_root_prepare_ancestor(cli_ctx *ctx,
    struct cli_deferred_root **owner_slot);
cl_error_t cli_deferred_root_finish_ancestor(cli_ctx *ctx,
    struct cli_deferred_root **owner_slot);
/* ENDED/COMMITTED or detached pending history, never a live capability. */
cl_error_t cli_deferred_root_ancestor_copy(const struct cli_deferred_root *stage,
    struct cli_prepared_ancestor_value *out);
cl_error_t cli_deferred_pending_ancestor_copy(const struct cli_deferred_pending *pending,
    struct cli_prepared_ancestor_value *out);

/* Private ORIGINAL provider for the existing FP algorithm. Success copies
 * owned sealed R9 metadata ONLY after genuine ENDED collection and the exact
 * live root/context/report/configuration/epoch0 eligibility checks. No pending,
 * committed, alias-as-root, arbitrary copied record or absent map is accepted.
 * cb_hash/cb_stats_add_sample are unsupported (never silently skipped).
 * Error leaves out unchanged; existing binding/deadline failures can mark the
 * stage/ctx required incomplete. Serialized owner/output lifetimes; no overlap.
 * This intentionally still requires intact original ROI health/admission and
 * grants NO final-reader, metadata-only ancestor, FP publication or trust right.
 */
cl_error_t cli_deferred_root_fp_original_snapshot(struct cli_deferred_root *stage,
    cli_ctx *ctx, struct cli_deferred_original_metadata *out);

/* R15 actual root-publication FP integration. Selector normally returns
 * SUCCESS with *out still NULL. Only report-bound COMMITTING collection with
 * a genuine current attempted/not-completed stable publication-name POINTER
 * may select; wrong provenance is a required error, NEVER raw-read fallback.
 * Snapshot repeats unchanged live original epoch0/config/deadline/guard checks
 * before copying R9 whole-root data. ENDED public copy semantics unchanged.
 * Neither API authorizes a metadata-only/transformed root or child ancestor.
 * No TLS publishing scope, callback replay, trust shortcut or Boolean reader
 * certificate. The shared matcher publishing trust/error branches still run.
 */
cl_error_t cli_deferred_root_publication_fp_provider(cli_ctx *ctx,
    const char *name, struct cli_deferred_root **out);
cl_error_t cli_deferred_root_publication_fp_snapshot(struct cli_deferred_root *stage,
    cli_ctx *ctx, const char *name, struct cli_deferred_original_metadata *out);

/* R16 per-layer ORIGINAL data source, no final-reader authority. Default
 * returns SUCCESS with *provider NULL and out unchanged. Only layer0 of a
 * genuine descendant walk under actual ENDED/PREPARED single-Stored custody
 * may supply its R9/R10 original metadata. Current child ctx is never rebased.
 * Selected path requires exact report/slot/config/owning member edge and LIVE
 * epoch0 root admission. No after-transform/metadata-only root is accepted.
 * Out/providing stage publish together only on success; no copied record can
 * request a source. Hash/trust decisions remain in the existing FP algorithm.
 */
cl_error_t cli_deferred_root_ancestor_fp_snapshot(cli_ctx *ctx, uint32_t layer,
    struct cli_deferred_original_metadata *out, struct cli_deferred_root **provider);

/* R17 unactivated PROTOTYPE, only callable in genuine checked catalogue TLS
 * after R10 preparation. Consumes real physical owner through R13, NOT proof
 * of scanner last-use. No normal parser/CLI dispatch invokes it. The current
 * parser will refuse its unchanged materialized-copy branch afterward; cache,
 * FP, integrity/output still fail closed where not semantically converted.
 * Return is a borrowed actual child with original catalogue name already owned.
 * Unknown root readers MUST close before any future activation, not asserted.
 */
fmap_t *cli_deferred_root_prototype_consume_stored(cli_ctx *ctx,
    size_t transform_cap, size_t member_metadata_cap, cl_error_t *status);
/* Actual r6_zip_check metadata/readback adapter: validate live invocation,
 * genuine saved catalogue, real ledger original hashes and physical member
 * verification/known close. No original bytes, no verdict/coverage authority. */
cl_error_t cli_deferred_root_check_metadata_catalogue(cli_ctx *ctx,
    const struct cli_deferred_zip_plan *plan);

enum cli_deferred_entry {
    CLI_DEFERRED_APPEND_VIRUS = 0,
    CLI_DEFERRED_APPEND_PUP = 1
};
enum cli_deferred_state {
    CLI_DEFERRED_COLLECTING = 0, CLI_DEFERRED_ENDED,
    CLI_DEFERRED_COMMITTING, CLI_DEFERRED_COMMITTED, CLI_DEFERRED_FAILED,
    CLI_DEFERRED_PENDING_FAILURE
};
struct cli_deferred_flow {
    cl_error_t matcher_status;
    bool abort_root;
    size_t sequence;
};
struct cli_deferred_stats {
    size_t allocated_bytes, findings, publication_attempts;
    enum cli_deferred_state state;
    cl_error_t failure;
};
/* CALLER owns serialized live engine/profile/context/map/report lifetime until
 * free; no engine/signature/dconf mutation, context recycling, concurrent API
 * calls, or publication reentrancy. Child scans may occur only AFTER end and
 * BEFORE commit; the SAME root context must be restored and all children,
 * aliases/pagers/pending owners closed. Ordinary control flow must actually
 * reach the root continuation before normal commit. On required child/work
 * failure do NOT clear ctx errors or use normal commit: close refuses retained
 * findings, and abort_pending transfers an owned, mandatory failure package.
 * The package has no borrowed capabilities and can outlive this ctx. It is
 * NOT a clean result and cannot be erased by a generic destructor.
 * Metadata cap includes owner/records/copied names, <=1MiB, one allocation;
 * caller must charge the whole cap. out slot must be NULL. No FD/pointer escape
 * or extra ROI pin. Constructor explicitly seals original hashes before
 * collection but does NOT certify future readers or allow retirement.
 */
cl_error_t cli_deferred_root_open(cli_ctx *ctx, size_t metadata_cap,
                                 size_t max_findings,
                                 struct cli_deferred_root **out);
/* Returns API operation status; on success flow.matcher_status is the ACTUAL
 * append-control decision (SUCCESS/VIRUS/VERIFIED), NOT this function's return.
 * Flow.abort_root belongs in a future ISOLATED matcher control state: this
 * prototype does not set shared ctx->abort_scan or hook an existing matcher.
 * Transfer pending match-offset bookkeeping into the owned finding just as
 * legacy append takes it. Successful finding collection publishes no shared
 * candidate evidence/metadata/alert/verdict. Gate REFUSES configured
 * AlertExceedsMax and metadata collection BEFORE clock/seal/hash work; flags
 * are never disabled. Without them existing deadline handling marks required
 * failure/abort/cache-ineligible state but publishes no limit indicator or
 * metadata. Hash cache fills/debug/required errors may still occur. This is
 * NOT a proof that a whole speculative matcher context is isolated.
 * Output unchanged on failure; stage failure sticky. Strong/PUP/weak and
 * heuristic-precedence classification uses the selected actual entrypoint.
 */
cl_error_t cli_deferred_root_evaluate(struct cli_deferred_root *stage,
                                     cli_ctx *ctx, enum cli_deferred_entry entry,
                                     const char *name, struct cli_deferred_flow *flow);
/* Closes candidate collection and checks supplied matcher termination against
 * evaluated flow. This is NOT a proof that root bytes/PCRE were scanned. Future
 * scanner wiring must supply the genuine matcher outcome, maintain local
 * abort propagation, and account actual work/deadline without a second scan.
 */
cl_error_t cli_deferred_root_end(struct cli_deferred_root *stage, cli_ctx *ctx,
                               cl_error_t matcher_status);
/* Revalidate intact epoch0/current root witnesses/config before publication;
 * preflight FP decisions. Call original append entrypoints exactly once in
 * recorded order. Shared failures/detections preserved; partial commit is
 * NEVER retried/rolled back. flow output only on complete API success. No
 * report COMPLETE or cache entry is synthesized. Commit rejects unrelated
 * pending offset, leaves it intact. Root epoch changes/punch always refuse.
 */
cl_error_t cli_deferred_root_commit(struct cli_deferred_root *stage, cli_ctx *ctx,
                                  struct cli_deferred_flow *flow);
/* Actual private journal statistics only. publication_attempts includes an
 * original append that failed partway; not a completed-alert count. No scan
 * coverage/final-use authority. */
cl_error_t cli_deferred_root_inspect(const struct cli_deferred_root *stage,
                                   struct cli_deferred_stats *out);
/* Checked metadata close: EBUSY retains the whole handle if any finding is
 * unresolved (including FP-unvalidated/allowlisted/ambiguous publication).
 * Already completed append effects are never replayed/removed. If all records
 * are settled, free/clear and return the stored operation failure honestly.
 * No root scan success is inferred. Caller remains quiescent.
 */
cl_error_t cli_deferred_root_close(struct cli_deferred_root **stage);

enum cli_deferred_resolution { CLI_DEFERRED_NEEDS_FAILURE_DISPOSITION = 1 };
enum cli_deferred_validation {
    CLI_DEFERRED_FP_UNVALIDATED = 0, CLI_DEFERRED_FP_KEPT, CLI_DEFERRED_FP_ALLOWLISTED
};
enum cli_deferred_strength { CLI_DEFERRED_STRONG = 0, CLI_DEFERRED_PUP, CLI_DEFERRED_WEAK };
enum cli_deferred_publication {
    CLI_DEFERRED_APPEND_UNTRIED = 0, CLI_DEFERRED_APPEND_AMBIGUOUS, CLI_DEFERRED_APPEND_COMPLETED
};
struct cli_deferred_pending_summary {
    enum cli_deferred_resolution resolution;
    cl_error_t stage_failure, integration_failure;
    size_t allocated_bytes, findings, unresolved, append_completed, publication_attempts;
    size_t fp_unvalidated, fp_allowlisted, fp_kept_strong, fp_kept_pup, fp_kept_weak;
    size_t ambiguous_attempts, original_object_id;
    uint64_t original_bytes, original_device, original_inode, original_epoch;
    unsigned char original_sha256[32];
};
struct cli_deferred_pending_finding {
    size_t name_bytes;
    enum cli_deferred_entry entry;
    enum cli_deferred_strength strength;
    enum cli_deferred_validation validation;
    enum cli_deferred_publication publication;
    cl_error_t fp_status;
    bool has_offset, flow_valid;
    uint64_t offset;
    struct cli_deferred_flow flow;
};
/* Zero-allocation ownership transfer: require *out==NULL and an explicit
 * non-clean integration failure/abort status (never SUCCESS/VIRUS/VERIFIED).
 * Operation SUCCESS only means transfer, NOT scan success: stage becomes NULL,
 * package remains owned, resolution is NEEDS_FAILURE_DISPOSITION. Marks the
 * original live ctx incomplete then strips every borrowed capability. Records
 * retain historical FP decisions; unvalidated is NEVER confirmed positive.
 * A drifted context is not restored/retrusted or called back. Existing shared
 * detections remain untouched. The caller must provide genuine failure from
 * actual future scan code; supplied status is labelled, not independently
 * witnessed. No retry of ambiguous original append is authorized.
 */
cl_error_t cli_deferred_root_abort_pending(struct cli_deferred_root **stage,
                                           cl_error_t integration_failure,
                                           struct cli_deferred_pending **out);
/* Read owned metadata only, no FD/map/name pointer getter, no current health
 * or phase/coverage authority. Get copies full name; insufficient capacity
 * leaves both outputs unchanged. The consumer below can resolve an ACTUALLY
 * COLLECTED package into its bound report. Manually queued candidates remain
 * pending; there is no arbitrary destructor or caller bool acknowledgement.
 */
cl_error_t cli_deferred_pending_inspect(const struct cli_deferred_pending *pending,
                                       struct cli_deferred_pending_summary *out);
cl_error_t cli_deferred_pending_get(const struct cli_deferred_pending *pending,
                                   size_t index, struct cli_deferred_pending_finding *out,
                                   char *name, size_t name_capacity);
/* Explicit private invocation only; there is NO environment/public scanner
 * dispatch. Runs the genuine ZIP virus-only matcher under a current-thread
 * routing scope, then restores it. Requires an unfinalized live report. No
 * ctx/Rust layout change. On post-dispatch error *out retains owned findings;
 * caller must consume failure or transfer pending, never discard the handle.
 * No child scan or final-reader certificate is supplied by this function.
 */
cl_error_t cli_deferred_root_collect(cli_ctx *ctx, size_t metadata_cap, size_t max_findings,
                                     cl_error_t *actual_matcher_status,
                                     struct cli_deferred_root **out);
/* R8 required child/work failure disposition: ALWAYS report-only. A live
 * ctx supplies historical binding/first-hit validation, never continuation
 * authorization. No FP reprobe, append, trust/evidence publication or callback
 * is permitted, including after a partially attempted commit. Only normal
 * commit at the actual healthy baseline root continuation may publish.
 * A bound actual collector report is mandatory; manually queued candidates
 * cannot be consumed. Complete bounded receipt/alert copies must be owned by
 * report before stage transfer/free. Metadata failure retains the owner.
 * API SUCCESS means custody only, not scan success: failure/skips/strongest
 * validated historical verdict stay latched. Unvalidated is never promoted.
 */
cl_error_t cli_deferred_root_consume_failure(struct cli_deferred_root **stage,
                                            cli_ctx *live_ctx, cl_error_t actual_failure,
                                            cl_scan_report_t *report);
cl_error_t cli_deferred_pending_consume_report(struct cli_deferred_pending **pending,
                                              cl_scan_report_t *report);
/* R6 scheduling support. A parser-first-hit disposition requires actual
 * healthy non-allmatch parser evidence/abort at the bound root, never a bool.
 * Error fallback transfers detached metadata into the bound report only;
 * serialization remains EBUSY until flush succeeds, required failure sticky.
 * Pending alert getter borrows immutable REPORT-owned name, not source bytes.
 * Explicit final report disposal frees that metadata; no scan success implied. */
cl_error_t cli_deferred_root_parser_halt(struct cli_deferred_root **stage,
                                        cli_ctx *ctx, cl_scan_report_t *report);
cl_error_t cli_deferred_root_retain_report_failure(struct cli_deferred_root **stage,
                                                  cli_ctx *ctx, cl_error_t failure,
                                                  cl_scan_report_t *report);
const char *cli_deferred_report_pending_alert(const cl_scan_report_t *report);
cl_error_t cli_deferred_report_flush_pending(cl_scan_report_t *report);
void cli_deferred_report_dispose_pending(cl_scan_report_t *report);
#endif
