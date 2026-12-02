/* INTERNAL default-off scheduling experiment. No final-reader/page authority. */
#ifndef CLI_DEFERRED_ZIP_R6_H
#define CLI_DEFERRED_ZIP_R6_H
#include "others.h"
#include "ram_owned_input.h"
/* Pointer-free historical catalogue value. No fd, byte access or certificate. */
struct cli_prepared_zip_catalogue {
    size_t data_offset, central_offset, central_bytes, local_bytes;
    uint64_t member_bytes;
    uint32_t expected_crc;
    unsigned char local[114], central[138], tail[114];
    char name[65];
};
/* Only succeeds synchronously INSIDE the genuine checked catalogue dispatch.
 * The output is unchanged on refusal. Not callable later using copied flags. */
cl_error_t cli_deferred_zip_checked_catalogue_copy(cli_ctx *ctx,
    struct cli_prepared_zip_catalogue *out);
/* Actual one-shot parser capability consumption, not a copied Boolean. The
 * genuine indexing/cancellation scope ends BEFORE transformation/child work.
 * Failure leaves out/TLS unchanged; success copies and clears exact TLS. */
cl_error_t cli_deferred_zip_take_checked_catalogue(cli_ctx *ctx,
    struct cli_prepared_zip_catalogue *out);

struct cli_deferred_zip_plan {
    cli_ctx *ctx;
    fmap_t *root;
    size_t object_id, data_offset, central_offset, central_bytes;
    uint64_t member_bytes;
    uint32_t expected_crc;
    struct roi_admission_observation admission;
    unsigned char local[114], central[138], tail[114];
    size_t local_bytes;
    char name[65];
    bool parser_entered, catalogue_checked;
};
/* Pure capability gate before root matcher/callback/limit publishers. No
 * signatures/options are changed. Missing/unsafe profiles fail incomplete. */
cl_error_t cli_deferred_zip_r6_select(cli_ctx *ctx, bool *selected);
/* Exact narrow canonical single Stored ZIP64 metadata copied into caller-owned
 * storage. Snapshot only: root remains pinned epoch0. No alias/raw FD getter. */
cl_error_t cli_deferred_zip_r6_plan(cli_ctx *ctx, struct cli_deferred_zip_plan *plan);
/* Actual cli_unzip path under exact root identity; unrelated/nested parser
 * calls never acquire this root's metadata capability. TLS is NOT matcher TLS. */
cl_error_t cli_deferred_zip_r6_parse(cli_ctx *ctx, struct cli_deferred_zip_plan *plan);
#endif
