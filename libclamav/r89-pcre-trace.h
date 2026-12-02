/* R89 UNBUILT internal diagnostic prototype, no public ABI or layout change.
 * Caller serializes live map and diagnostic FD lifetime. No payload read API.
 * Events are bounded metadata evidence, never scan/retirement authority. */
#ifndef CLAMAV_R89_PCRE_TRACE_H
#define CLAMAV_R89_PCRE_TRACE_H
#include <stdint.h>
#include <stddef.h>
#include "fmap.h"
struct r89_pcre_trace {
    uint64_t token, object, call, events, budget;
    unsigned depth;
    int enabled, failed, source_valid, fd, object_context_valid, closed;
    uint64_t session;
    uint64_t fd_dev, fd_ino;
    uintptr_t map, owner, base;
    size_t bytes;
    struct fmap_history_record history;
};
struct r89_pcre_session {
    struct r89_pcre_trace summary;
    uint64_t tokens_before, records_before, written_before, bytes_before, closed_before, entered_before, returned_before, unsupported_before;
    uint64_t file_size_before;
    int owns_scope;
};
/* R24 metadata-only native history/context streaming. No ACK/wait, payload,
 * FD export, object inference or change to PCRE call/lifecycle protocol. */
void r24_source_history_context(const struct cli_ctx_tag *ctx);
void r89_pcre_session_begin(struct r89_pcre_session *);
void r89_pcre_session_end(struct r89_pcre_session *, cl_error_t, int, int,
    int, cl_error_t, int, struct roi_input **, int, fmap_t **, int);
void r89_pcre_begin(struct r89_pcre_trace *, fmap_t *, uint64_t, unsigned, uint64_t, int);
void r89_pcre_ready(struct r89_pcre_trace *, fmap_t *, const unsigned char *);
void r89_pcre_note(struct r89_pcre_trace *, const char *, int, const char *, ...);
void r89_pcre_match_enter(struct r89_pcre_trace *, unsigned, const uint32_t *, uint32_t, uint32_t,
                          const char *, const char *, const unsigned char *, size_t, size_t, int);
void r89_pcre_match_exit(struct r89_pcre_trace *, int);
cl_error_t fmap_pcre_subject_pager_end_trace(fmap_t *, struct r89_pcre_trace *);
/* R97 internal-only additions; no cli_ctx/fmap/PCRE metadata layout change. */
#if defined(__GNUC__)
__attribute__((visibility("hidden")))
#endif
void r97_pcre_observer_before(struct r89_pcre_trace *,const struct cli_ctx_tag *,
    const unsigned char *,size_t,size_t,int);
#if defined(__GNUC__)
__attribute__((visibility("hidden")))
#endif
void r97_pcre_observer_post(struct r89_pcre_trace *,const struct cli_ctx_tag *,
    const fmap_t *,uint64_t);
#endif
