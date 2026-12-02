/*
 *  Load, and verify ClamAV bytecode.
 *
 *  Copyright (C) 2013-2025 Cisco Systems, Inc. and/or its affiliates. All rights reserved.
 *  Copyright (C) 2009-2013 Sourcefire, Inc.
 *
 *  Authors: Török Edvin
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

#if HAVE_CONFIG_H
#include "clamav-config.h"
#endif

#include <string.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>

#include "json.h"
#include "dconf.h"
#include "clamav.h"
#include "others.h"
#include "pe.h"
#include "bytecode.h"
#include "bytecode_priv.h"
#include "bytecode_detect.h"
#include "readdb.h"
#include "scanners.h"
#include "bytecode_api.h"
#include "bytecode_api_impl.h"
#include "builtin_bytecodes.h"

#ifndef MAX_TRACKED_BC
#define MAX_TRACKED_BC 64
#endif
#define BC_EVENTS_PER_SIG 2
#define MAX_BC_SIGEVENT_ID MAX_TRACKED_BC *BC_EVENTS_PER_SIG
#define NUM_STATIC_TYPES 4

cli_events_t *g_sigevents = NULL;
unsigned int g_sigid;

static void bytecode_note_cleanup_failure(cli_ctx *cctx, cl_error_t *status,
                                          cl_error_t failure, const char *reason)
{
    if (cctx)
        cli_mark_scan_incomplete(cctx, reason);
    if (status)
        *status = cli_merge_cleanup_status(*status, failure);
}

/* dummy values */
static const uint32_t nomatch[64] = {
    0xdeadbeef, 0xdeaddead, 0xbeefdead, 0xdeaddead, 0xdeadbeef, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0};
static const uint32_t nooffsets[64] = {
    CLI_OFF_NONE, CLI_OFF_NONE, CLI_OFF_NONE, CLI_OFF_NONE,
    CLI_OFF_NONE, CLI_OFF_NONE, CLI_OFF_NONE, CLI_OFF_NONE,
    CLI_OFF_NONE, CLI_OFF_NONE, CLI_OFF_NONE, CLI_OFF_NONE,
    CLI_OFF_NONE, CLI_OFF_NONE, CLI_OFF_NONE, CLI_OFF_NONE,
    CLI_OFF_NONE, CLI_OFF_NONE, CLI_OFF_NONE, CLI_OFF_NONE,
    CLI_OFF_NONE, CLI_OFF_NONE, CLI_OFF_NONE, CLI_OFF_NONE,
    CLI_OFF_NONE, CLI_OFF_NONE, CLI_OFF_NONE, CLI_OFF_NONE,
    CLI_OFF_NONE, CLI_OFF_NONE, CLI_OFF_NONE, CLI_OFF_NONE,
    CLI_OFF_NONE, CLI_OFF_NONE, CLI_OFF_NONE, CLI_OFF_NONE,
    CLI_OFF_NONE, CLI_OFF_NONE, CLI_OFF_NONE, CLI_OFF_NONE,
    CLI_OFF_NONE, CLI_OFF_NONE, CLI_OFF_NONE, CLI_OFF_NONE,
    CLI_OFF_NONE, CLI_OFF_NONE, CLI_OFF_NONE, CLI_OFF_NONE,
    CLI_OFF_NONE, CLI_OFF_NONE, CLI_OFF_NONE, CLI_OFF_NONE,
    CLI_OFF_NONE, CLI_OFF_NONE, CLI_OFF_NONE, CLI_OFF_NONE,
    CLI_OFF_NONE, CLI_OFF_NONE, CLI_OFF_NONE, CLI_OFF_NONE,
    CLI_OFF_NONE, CLI_OFF_NONE, CLI_OFF_NONE, CLI_OFF_NONE};
static const uint64_t nooffsets64[64] = {
    CLI_OFF_NONE64, CLI_OFF_NONE64, CLI_OFF_NONE64, CLI_OFF_NONE64,
    CLI_OFF_NONE64, CLI_OFF_NONE64, CLI_OFF_NONE64, CLI_OFF_NONE64,
    CLI_OFF_NONE64, CLI_OFF_NONE64, CLI_OFF_NONE64, CLI_OFF_NONE64,
    CLI_OFF_NONE64, CLI_OFF_NONE64, CLI_OFF_NONE64, CLI_OFF_NONE64,
    CLI_OFF_NONE64, CLI_OFF_NONE64, CLI_OFF_NONE64, CLI_OFF_NONE64,
    CLI_OFF_NONE64, CLI_OFF_NONE64, CLI_OFF_NONE64, CLI_OFF_NONE64,
    CLI_OFF_NONE64, CLI_OFF_NONE64, CLI_OFF_NONE64, CLI_OFF_NONE64,
    CLI_OFF_NONE64, CLI_OFF_NONE64, CLI_OFF_NONE64, CLI_OFF_NONE64,
    CLI_OFF_NONE64, CLI_OFF_NONE64, CLI_OFF_NONE64, CLI_OFF_NONE64,
    CLI_OFF_NONE64, CLI_OFF_NONE64, CLI_OFF_NONE64, CLI_OFF_NONE64,
    CLI_OFF_NONE64, CLI_OFF_NONE64, CLI_OFF_NONE64, CLI_OFF_NONE64,
    CLI_OFF_NONE64, CLI_OFF_NONE64, CLI_OFF_NONE64, CLI_OFF_NONE64,
    CLI_OFF_NONE64, CLI_OFF_NONE64, CLI_OFF_NONE64, CLI_OFF_NONE64,
    CLI_OFF_NONE64, CLI_OFF_NONE64, CLI_OFF_NONE64, CLI_OFF_NONE64,
    CLI_OFF_NONE64, CLI_OFF_NONE64, CLI_OFF_NONE64, CLI_OFF_NONE64,
    CLI_OFF_NONE64, CLI_OFF_NONE64, CLI_OFF_NONE64, CLI_OFF_NONE64};

static const uint16_t nokind;
static const uint32_t nofilesize;
static const uint64_t nofilesize64;
static const struct cli_pe_hook_data nopedata;

static inline bool bytecode_uses_v2(const struct cli_bc *bc)
{
    return bc && bc->metadata.formatlevel == BC_FORMAT_LEVEL_V2;
}

int cli_bytecode_api_allowed_for_format(unsigned formatlevel, unsigned api_id)
{
    if (api_id == 0 || api_id > cli_apicall_maxapi)
        return 0;
    if (formatlevel == BC_FORMAT_LEVEL_V2)
        return 1;
    return (formatlevel == BC_FORMAT_096 || formatlevel == BC_FORMAT_LEVEL) &&
           api_id <= BC_V1_API_COUNT;
}

int cli_bytecode_global_allowed_for_format(unsigned formatlevel, unsigned global_id)
{
    if (global_id < _FIRST_GLOBAL || global_id >= _LAST_GLOBAL)
        return 0;
    if (formatlevel == BC_FORMAT_LEVEL_V2)
        return 1;
    return (formatlevel == BC_FORMAT_096 || formatlevel == BC_FORMAT_LEVEL) &&
           global_id <= BC_V1_MAX_GLOBAL;
}

static bool bytecode_offsets_to_legacy(const uint64_t *offsets, uint32_t *legacy_offsets)
{
    unsigned i;

    if (!offsets || !legacy_offsets)
        return false;
    for (i = 0; i < 64; i++) {
        if (offsets[i] == CLI_OFF_NONE64)
            legacy_offsets[i] = CLI_OFF_NONE;
        else if (offsets[i] >= CLI_OFF_NONE)
            return false;
        else
            legacy_offsets[i] = (uint32_t)offsets[i];
    }
    return true;
}

static void context_safe(struct cli_bc_ctx *ctx)
{
    /* make sure these are never NULL */
    if (!ctx->hooks.kind)
        ctx->hooks.kind = &nokind;
    if (!ctx->hooks.match_counts)
        ctx->hooks.match_counts = nomatch;
    if (!ctx->hooks.match_offsets)
        ctx->hooks.match_offsets = nooffsets;
    if (!ctx->hooks.filesize)
        ctx->hooks.filesize = &nofilesize;
    if (!ctx->hooks.match_offsets64)
        ctx->hooks.match_offsets64 = nooffsets64;
    if (!ctx->hooks.filesize64)
        ctx->hooks.filesize64 = &nofilesize64;
    if (!ctx->hooks.pedata)
        ctx->hooks.pedata = &nopedata;
}

/**
 * @brief Reset bytecode state, so you can run another bytecode with same ctx.
 *
 * IMPORTANT: This function does not clear/reset all fields in the context!
 *
 * @param ctx
 */
static void bytecode_context_reset(struct cli_bc_ctx *ctx)
{
    unsigned i;
#if !USE_MPOOL
    size_t j;
#endif

    free(ctx->opsizes);
    ctx->opsizes = NULL;

    free(ctx->values);
    ctx->values = NULL;

    free(ctx->operands);
    ctx->operands = NULL;

    if (-1 != ctx->outfd) {
        cli_ctx *cctx = ctx->ctx;
        if (close(ctx->outfd) == -1)
            bytecode_note_cleanup_failure(cctx, NULL, CL_EWRITE, "Bytecode temporary output could not be closed");
        ctx->outfd = -1;

        if (ctx->tempfile && (!cctx || !cctx->engine || !cctx->engine->keeptmp)) {
            if (cli_unlink(ctx->tempfile))
                bytecode_note_cleanup_failure(cctx, NULL, CL_EUNLINK, "Bytecode temporary output could not be removed");
        }
        free(ctx->tempfile);
        ctx->tempfile = NULL;
    }

    if (ctx->temporary_reserved && ctx->ctx) {
        cli_scan_release_temporary((cli_ctx *)ctx->ctx, ctx->temporary_reserved);
        ctx->temporary_reserved = 0;
    }

    /* Finalize outstanding normalizers before disposing their output
     * directory. A limit or decoder failure can leave a live normalizer
     * behind until context teardown, and cli_bcapi_jsnorm_done() still needs
     * this path to publish its completed output. */
    for (i = 0; i < ctx->njsnorms; i++)
        cli_bcapi_jsnorm_done(ctx, i);

    if (ctx->jsnormdir) {
        char fullname[1025];
        cli_ctx *cctx = ctx->ctx;
        int fd;
        cl_error_t ret = CL_CLEAN;

        if (!ctx->found) {
            snprintf(fullname, 1024, "%s" PATHSEP "javascript", ctx->jsnormdir);
            fd = open(fullname, O_RDONLY | O_BINARY);
            if (fd >= 0) {
                ret = cli_scan_desc(fd, cctx, CL_TYPE_HTML, false, NULL, AC_SCAN_VIR,
                                    NULL, "javascript-as-html", fullname, LAYER_ATTRIBUTES_NORMALIZED);
                if (ret == CL_CLEAN) {
                    if (lseek(fd, 0, SEEK_SET) == -1) {
                        cli_dbgmsg("cli_bytecode: call to lseek() has failed\n");
                        bytecode_note_cleanup_failure(cctx, &ret, CL_ESEEK,
                                                       "Bytecode normalized JavaScript output could not be rewound");
                    } else {
                        ret = cli_scan_desc(fd, cctx, CL_TYPE_TEXT_ASCII, false, NULL, AC_SCAN_VIR,
                                            NULL, "javascript-as-text-ascii", fullname, LAYER_ATTRIBUTES_NORMALIZED);
                    }
                }
                if (close(fd) == -1)
                    bytecode_note_cleanup_failure(cctx, &ret, CL_EWRITE,
                                                   "Bytecode normalized JavaScript output could not be closed");
            } else {
                bytecode_note_cleanup_failure(cctx, &ret, CL_EOPEN,
                                               "Bytecode normalized JavaScript output could not be opened");
            }
        }

        if (!cctx || !cctx->engine || !cctx->engine->keeptmp) {
            if (cli_rmdirs(ctx->jsnormdir) != 0)
                bytecode_note_cleanup_failure(cctx, &ret, CL_EUNLINK,
                                               "Bytecode normalized JavaScript output could not be removed");
        }

        free(ctx->jsnormdir);

        if (ret != CL_SUCCESS) {
            ctx->found = 1;
        }
    }

    ctx->numParams = 0;
    ctx->funcid    = 0;
    /* don't touch fmap, file_size/file_size64, and hooks, sections, ctx,
     * timeout, pdf* */
    ctx->off           = 0;
    ctx->written       = 0;
    ctx->output_failed = 0;
    ctx->jsnormwritten = 0;
#if USE_MPOOL
    if (ctx->mpool) {
        mpool_destroy(ctx->mpool);
        ctx->mpool = NULL;
    }
#else
    for (j = 0; j < ctx->nmallocs; j++)
        free(ctx->mallocs[j]);
    free(ctx->mallocs);
    ctx->mallocs  = NULL;
    ctx->nmallocs = 0;
#endif
    for (i = 0; i < ctx->ninflates; i++)
        cli_bcapi_inflate_done(ctx, i);
    free(ctx->inflates);
    ctx->inflates  = NULL;
    ctx->ninflates = 0;

    for (i = 0; i < ctx->nlzmas; i++)
        cli_bcapi_lzma_done(ctx, i);
    free(ctx->lzmas);
    ctx->lzmas  = NULL;
    ctx->nlzmas = 0;

    for (i = 0; i < ctx->nbzip2s; i++)
        cli_bcapi_bzip2_done(ctx, i);
    free(ctx->bzip2s);
    ctx->bzip2s  = NULL;
    ctx->nbzip2s = 0;

    for (i = 0; i < ctx->nbuffers; i++)
        cli_bcapi_buffer_pipe_done(ctx, i);
    free(ctx->buffers);
    ctx->buffers  = NULL;
    ctx->nbuffers = 0;

    for (i = 0; i < ctx->nhashsets; i++)
        cli_bcapi_hashset_done(ctx, i);
    free(ctx->hashsets);
    ctx->hashsets  = NULL;
    ctx->nhashsets = 0;

    free(ctx->jsnorms);
    ctx->jsnorms   = NULL;
    ctx->njsnorms  = 0;
    ctx->jsnormdir = NULL;

    for (i = 0; i < ctx->nmaps; i++)
        cli_bcapi_map_done(ctx, i);
    free(ctx->maps);
    ctx->maps  = NULL;
    ctx->nmaps = 0;

    /* Use input_switch() to free the extracted file fmap, if one exists */
    cli_bcapi_input_switch(ctx, 0);

    free((json_object **)(ctx->jsonobjs));
    ctx->jsonobjs  = NULL;
    ctx->njsonobjs = 0;

    ctx->containertype = CL_TYPE_ANY;
}

static inline void bytecode_context_initialize(struct cli_bc_ctx *ctx)
{
    memset(ctx, 0, sizeof(*ctx));

    ctx->bytecode_timeout = 60000;

    // 0 (aka stdin) is not a valid fd for `outfd`.
    // If encountered, we should initialize it to -1 instead.
    ctx->outfd = -1;
}

struct cli_bc_ctx *cli_bytecode_context_alloc(void)
{
    struct cli_bc_ctx *ctx = cli_max_calloc(1, sizeof(*ctx));
    if (!ctx) {
        cli_errmsg("Failed to allocate bytecode context\n");
        return NULL;
    }

    bytecode_context_initialize(ctx);

    return ctx;
}

void cli_bytecode_context_destroy(struct cli_bc_ctx *ctx)
{
    bytecode_context_reset(ctx);
    free(ctx);
}

int cli_bytecode_context_getresult_file(struct cli_bc_ctx *ctx, char **tempfilename,
                                        uint64_t *temporary_reserved)
{
    int fd;

    if (ctx->output_failed) {
        if (ctx->ctx)
            cli_mark_scan_incomplete((cli_ctx *)ctx->ctx, "Bytecode extracted output was incomplete");
        *tempfilename       = NULL;
        *temporary_reserved = 0;
        return -1;
    }

    *tempfilename = ctx->tempfile;
    *temporary_reserved = ctx->temporary_reserved;
    fd            = ctx->outfd;
    ctx->tempfile = NULL;
    ctx->outfd    = -1;
    ctx->temporary_reserved = 0;
    return fd;
}

static bool bytecode_type_index(const struct cli_bc *bc, uint16_t type,
                                unsigned *index)
{
    unsigned normalized = (unsigned)(type & 0x7fff);

    if (!bc || !bc->types || normalized <= 64 ||
        bc->num_types <= NUM_STATIC_TYPES ||
        normalized - 65 >= bc->num_types - 1)
        return false;
    if (index)
        *index = normalized - 65;
    return true;
}

static unsigned typesize(const struct cli_bc *bc, uint16_t type)
{
    unsigned index;
    unsigned normalized = (unsigned)(type & 0x7fff);

    if (!normalized)
        return 0;
    if (normalized <= 8)
        return 1;
    if (normalized <= 16)
        return 2;
    if (normalized <= 32)
        return 4;
    if (normalized <= 64)
        return 8;
    if (!bytecode_type_index(bc, type, &index))
        return 0;
    return bc->types[index].size;
}

static unsigned typealign(const struct cli_bc *bc, uint16_t type)
{
    unsigned index;
    unsigned normalized = (unsigned)(type & 0x7fff);

    if (normalized <= 64) {
        unsigned size = typesize(bc, type);
        return size ? size : 1;
    }
    if (!bytecode_type_index(bc, type, &index))
        return 0;
    return bc->types[index].align;
}

struct bytecode_type_layout_frame {
    unsigned index;
    unsigned next;
    uint64_t size;
};

/* Resolve all by-value type dependencies without using the C call stack.
 * Pointers and function signatures do not require their contained types to be
 * laid out, so recursive pointer graphs remain valid while recursive
 * structures and arrays are rejected. */
static cl_error_t validate_type_layouts(struct cli_bc *bc)
{
    unsigned i, type_count, top;
    uint8_t *state;
    struct bytecode_type_layout_frame *stack;

    if (bc->num_types <= NUM_STATIC_TYPES)
        return CL_EMALFDB;
    type_count = bc->num_types - NUM_STATIC_TYPES - 1;
    if (!type_count)
        return CL_SUCCESS;
    if (type_count > CLI_MAX_ALLOCATION / sizeof(*state) ||
        type_count > CLI_MAX_ALLOCATION / sizeof(*stack)) {
        cli_errmsg("bytecode: type layout table is too large\n");
        return CL_EMEM;
    }
    state = cli_max_calloc(type_count, sizeof(*state));
    stack = cli_max_malloc(type_count * sizeof(*stack));
    if (!state || !stack) {
        free(state);
        free(stack);
        cli_errmsg("bytecode: unable to allocate type layout state\n");
        return CL_EMEM;
    }

    for (i = NUM_STATIC_TYPES; i < bc->num_types - 1; i++) {
        if (state[i - NUM_STATIC_TYPES] == 2)
            continue;
        top = 0;
        stack[top].index = i;
        stack[top].next  = 0;
        stack[top].size  = 0;
        state[i - NUM_STATIC_TYPES] = 1;
        top++;

        while (top) {
            struct bytecode_type_layout_frame *frame = &stack[top - 1];
            struct cli_bc_type *ty                    = &bc->types[frame->index];
            uint16_t child;
            unsigned child_index;
            unsigned child_size;

            switch (ty->kind) {
                case DFunctionType:
                    ty->size = ty->align = sizeof(void *);
                    state[frame->index - NUM_STATIC_TYPES] = 2;
                    top--;
                    continue;
                case DPointerType:
                    if (!ty->containedTypes || ty->numElements != 1) {
                        cli_errmsg("bytecode: malformed pointer type %u\n",
                                   frame->index + 65);
                        goto malformed;
                    }
                    ty->size = ty->align = 8;
                    state[frame->index - NUM_STATIC_TYPES] = 2;
                    top--;
                    continue;
                case DStructType:
                case DPackedStructType:
                    if (ty->numElements && !ty->containedTypes) {
                        cli_errmsg("bytecode: malformed structure type %u\n",
                                   frame->index + 65);
                        goto malformed;
                    }
                    if (frame->next == ty->numElements) {
                        if (!frame->size || frame->size > CLI_MAX_ALLOCATION) {
                            cli_errmsg("bytecode: structure type %u is too large or empty\n",
                                       frame->index + 65);
                            goto malformed;
                        }
                        ty->size  = (uint32_t)frame->size;
                        ty->align = 8;
                        state[frame->index - NUM_STATIC_TYPES] = 2;
                        top--;
                        continue;
                    }
                    child = ty->containedTypes[frame->next];
                    if (bytecode_type_index(bc, child, &child_index) &&
                        child_index >= NUM_STATIC_TYPES) {
                        if (state[child_index - NUM_STATIC_TYPES] == 1) {
                            cli_errmsg("bytecode: recursive by-value type %u\n",
                                       child);
                            goto malformed;
                        }
                        if (state[child_index - NUM_STATIC_TYPES] == 0) {
                            if (top >= type_count) {
                                cli_errmsg("bytecode: type layout traversal is too deep\n");
                                goto malformed;
                            }
                            stack[top].index = child_index;
                            stack[top].next  = 0;
                            stack[top].size  = 0;
                            state[child_index - NUM_STATIC_TYPES] = 1;
                            top++;
                            continue;
                        }
                    }
                    child_size = typesize(bc, child);
                    if (!child_size || frame->size > CLI_MAX_ALLOCATION - child_size) {
                        cli_errmsg("bytecode: structure type %u exceeds the allocation limit\n",
                                   frame->index + 65);
                        goto malformed;
                    }
                    frame->size += child_size;
                    frame->next++;
                    continue;
                case DArrayType:
                    if (!ty->containedTypes || ty->numElements == 0) {
                        cli_errmsg("bytecode: malformed or empty array type %u\n",
                                   frame->index + 65);
                        goto malformed;
                    }
                    if (frame->next == 0) {
                        frame->next = 1;
                        child = ty->containedTypes[0];
                        if (bytecode_type_index(bc, child, &child_index) &&
                            child_index >= NUM_STATIC_TYPES) {
                            if (state[child_index - NUM_STATIC_TYPES] == 1) {
                                cli_errmsg("bytecode: recursive by-value array type %u\n",
                                           child);
                                goto malformed;
                            }
                            if (state[child_index - NUM_STATIC_TYPES] == 0) {
                                if (top >= type_count) {
                                    cli_errmsg("bytecode: type layout traversal is too deep\n");
                                    goto malformed;
                                }
                                stack[top].index = child_index;
                                stack[top].next  = 0;
                                stack[top].size  = 0;
                                state[child_index - NUM_STATIC_TYPES] = 1;
                                top++;
                                continue;
                            }
                        }
                    }
                    child       = ty->containedTypes[0];
                    child_size  = typesize(bc, child);
                    if (!child_size ||
                        (uint64_t)ty->numElements >
                            CLI_MAX_ALLOCATION / child_size) {
                        cli_errmsg("bytecode: array type %u exceeds the allocation limit\n",
                                   frame->index + 65);
                        goto malformed;
                    }
                    ty->size  = (uint32_t)((uint64_t)ty->numElements * child_size);
                    ty->align = typealign(bc, child);
                    if (!ty->align) {
                        cli_errmsg("bytecode: array type %u has invalid alignment\n",
                                   frame->index + 65);
                        goto malformed;
                    }
                    if (!ty->size) {
                        cli_errmsg("bytecode: array type %u has zero size\n",
                                   frame->index + 65);
                        goto malformed;
                    }
                    state[frame->index - NUM_STATIC_TYPES] = 2;
                    top--;
                    continue;
                default:
                    cli_errmsg("bytecode: invalid type kind %u\n", ty->kind);
                    goto malformed;
            }
        }
    }
    free(state);
    free(stack);
    return CL_SUCCESS;

malformed:
    free(state);
    free(stack);
    return CL_EMALFDB;
}

cl_error_t cli_bytecode_context_setfuncid(struct cli_bc_ctx *ctx, const struct cli_bc *bc, unsigned funcid)
{
    unsigned i, offset = 0;
    size_t layout_size = 0, next_size;
    cl_error_t layout_ret;
    const struct cli_bc_func *func;

    if (!ctx || !bc || !bc->funcs)
        return CL_ENULLARG;
    if (funcid >= bc->num_func) {
        cli_errmsg("bytecode: function ID doesn't exist: %u\n", funcid);
        return CL_EARG;
    }
    func = &bc->funcs[funcid];
    if (func->numArgs && !func->types)
        return CL_EBYTECODE;
    for (i = 0; i < func->numArgs; i++) {
        unsigned al   = typealign(bc, func->types[i]);
        unsigned size = typesize(bc, func->types[i]);
        layout_ret    = cli_bytecode_layout_size_add(layout_size, al, size, &next_size);
        if (layout_ret != CL_SUCCESS) {
            cli_errmsg("bytecode: parameter layout exceeds the allocation limit\n");
            return layout_ret;
        }
        layout_size = next_size;
    }
    layout_ret = cli_bytecode_layout_size_add(layout_size, 1, 8, &next_size);
    if (layout_ret != CL_SUCCESS) {
        cli_errmsg("bytecode: return-value layout exceeds the allocation limit\n");
        return layout_ret;
    }
    layout_size = next_size;
    ctx->func      = func;
    ctx->bc          = bc;
    ctx->numParams   = func->numArgs;
    ctx->funcid      = funcid;
    if (func->numArgs) {
        ctx->operands = cli_max_malloc(sizeof(*ctx->operands) * func->numArgs);
        if (!ctx->operands) {
            cli_errmsg("bytecode: error allocating memory for parameters\n");
            return CL_EMEM;
        }
        ctx->opsizes = cli_max_malloc(sizeof(*ctx->opsizes) * func->numArgs);
        if (!ctx->opsizes) {
            cli_errmsg("bytecode: error allocating memory for opsizes\n");
            free(ctx->operands);
            ctx->operands = NULL;
            return CL_EMEM;
        }
        offset = 0;
        for (i = 0; i < func->numArgs; i++) {
            unsigned al          = typealign(bc, func->types[i]);
            offset               = (offset + al - 1) & ~(al - 1);
            ctx->operands[i]     = offset;
            offset += ctx->opsizes[i] = typesize(bc, func->types[i]);
        }
    }
    ctx->bytes  = (unsigned)layout_size;
    ctx->values = cli_max_malloc(ctx->bytes);
    if (!ctx->values) {
        cli_errmsg("bytecode: error allocating memory for parameters\n");
        free(ctx->opsizes);
        free(ctx->operands);
        ctx->opsizes  = NULL;
        ctx->operands = NULL;
        return CL_EMEM;
    }
    return CL_SUCCESS;
}

static inline bool type_isint(uint16_t type)
{
    return type > 0 && type <= 64;
}

cl_error_t cli_bytecode_context_setparam_int(struct cli_bc_ctx *ctx, unsigned i, uint64_t c)
{
    if (i >= ctx->numParams) {
        cli_errmsg("bytecode: param index out of bounds: %u\n", i);
        return CL_EARG;
    }
    if (!type_isint(ctx->func->types[i])) {
        cli_errmsg("bytecode: parameter type mismatch\n");
        return CL_EARG;
    }
    switch (ctx->opsizes[i]) {
        case 1:
            ctx->values[ctx->operands[i]] = c;
            break;
        case 2:
            *(uint16_t *)&ctx->values[ctx->operands[i]] = c;
            break;
        case 4:
            *(uint32_t *)&ctx->values[ctx->operands[i]] = c;
            break;
        case 8:
            *(uint64_t *)&ctx->values[ctx->operands[i]] = c;
            break;
    }
    return CL_SUCCESS;
}

cl_error_t cli_bytecode_context_setparam_ptr(struct cli_bc_ctx *ctx, unsigned i, void *data, unsigned datalen)
{
    UNUSEDPARAM(ctx);
    UNUSEDPARAM(i);
    UNUSEDPARAM(data);
    UNUSEDPARAM(datalen);
    cli_errmsg("Pointer parameters are not implemented yet!\n");
    return CL_EARG;
}

static inline uint64_t readNumber(const unsigned char *p, unsigned *off, unsigned len, bool *ok)
{
    uint64_t n = 0;
    unsigned i, newoff, lim, p0, shift = 0;

    if (!p || !off || !ok || !*ok || *off >= len) {
        cli_errmsg("End of line encountered while reading number\n");
        if (ok)
            *ok = false;
        return 0;
    }

    p0 = p[*off];

    lim = p0 - 0x60;
    if (lim > 0x10) {
        cli_errmsg("Invalid number type: %c\n", p0);
        *ok = false;
        return 0;
    }
    if (lim >= len - *off) {
        cli_errmsg("End of line encountered while reading number\n");
        *ok = false;
        return 0;
    }
    newoff = *off + lim + 1;

    if (p0 == 0x60) {
        *off = newoff;
        return 0;
    }

    for (i = *off + 1; i < newoff; i++) {
        uint64_t v = p[i];
        if (UNLIKELY((v & 0xf0) != 0x60)) {
            cli_errmsg("Invalid number part: %c\n", (char)v);
            *ok = false;
            return 0;
        }
        v &= 0xf;
        v <<= shift;
        n |= v;
        shift += 4;
    }
    *off = newoff;
    return n;
}

static inline unsigned readUnsigned(const unsigned char *p, unsigned *off,
                                    unsigned len, bool *ok)
{
    uint64_t value = readNumber(p, off, len, ok);

    if (*ok && value > UINT_MAX) {
        cli_errmsg("Bytecode number is too large for the host representation: %llu\n",
                   (unsigned long long)value);
        *ok = false;
        return 0;
    }
    return (unsigned)value;
}

static inline uint16_t readU16(const unsigned char *p, unsigned *off,
                               unsigned len, bool *ok)
{
    uint64_t value = readNumber(p, off, len, ok);

    if (*ok && value > UINT16_MAX) {
        cli_errmsg("Bytecode number is too large for a 16-bit field: %llu\n",
                   (unsigned long long)value);
        *ok = false;
        return 0;
    }
    return (uint16_t)value;
}

static inline bool line_has(unsigned off, unsigned len, unsigned width)
{
    return off <= len && width <= len - off;
}

static inline funcid_t readFuncID(struct cli_bc *bc, unsigned char *p,
                                  unsigned *off, unsigned len, bool *ok)
{
    uint64_t encoded = readNumber(p, off, len, ok);
    funcid_t id;

    if (!*ok || encoded == 0 || encoded > bc->num_func) {
        cli_errmsg("Called function out of range: %llu >= %u\n",
                   (unsigned long long)encoded, bc->num_func);
        *ok = false;
        return ~0;
    }
    id = (funcid_t)(encoded - 1);
    return id;
}

static inline funcid_t readAPIFuncID(struct cli_bc *bc, unsigned char *p,
                                     unsigned *off, unsigned len, bool *ok)
{
    uint64_t encoded = readNumber(p, off, len, ok);
    funcid_t id;

    if (!*ok || encoded == 0 || encoded > cli_apicall_maxapi) {
        cli_errmsg("Called API function out of range: %llu\n",
                   (unsigned long long)encoded);
        *ok = false;
        return ~0;
    }
    id = (funcid_t)(encoded - 1);
    if (!cli_bitset_test(bc->uses_apis, id)) {
        cli_errmsg("Called undeclared API function: %u\n", id);
        *ok = false;
        return ~0;
    }
    return id;
}

static inline unsigned readFixedNumber(const unsigned char *p, unsigned *off,
                                       unsigned len, bool *ok, unsigned width)
{
    unsigned i, newoff, n = 0, shift = 0;

    if (!p || !off || !ok || !*ok || *off > len || width > len - *off) {
        cli_errmsg("Newline encountered while reading number\n");
        if (ok)
            *ok = false;
        return 0;
    }
    newoff = *off + width;
    for (i = *off; i < newoff; i++) {
        unsigned v = p[i];
        if (UNLIKELY((v & 0xf0) != 0x60)) {
            cli_errmsg("Invalid number part: %c\n", v);
            *ok = false;
            return 0;
        }
        v &= 0xf;
        v <<= shift;
        n |= v;
        shift += 4;
    }
    *off = newoff;
    return n;
}

static inline operand_t readOperand(struct cli_bc_func *func, unsigned char *p,
                                    unsigned *off, unsigned len, bool *ok)
{
    uint64_t v;
    if (!p || !off || !ok || !*ok || *off >= len) {
        cli_errmsg("End of line encountered while reading operand\n");
        if (ok)
            *ok = false;
        return MAX_OP;
    }
    if ((p[*off] & 0xf0) == 0x40 || p[*off] == 0x50) {
        uint64_t *dest;
        uint16_t ty;
        p[*off] |= 0x20;
        /* TODO: unique constants */
        if (func->numConstants == UINT32_MAX ||
            (size_t)(func->numConstants + 1) >
                CLI_MAX_ALLOCATION / sizeof(*func->constants)) {
            cli_errmsg("bytecode: constant table is too large\n");
            *ok = false;
            return MAX_OP;
        }
        func->constants = cli_max_realloc_or_free(func->constants, ((size_t)func->numConstants + 1) * sizeof(*func->constants));
        if (!func->constants) {
            *ok = false;
            return MAX_OP;
        }
        v    = readNumber(p, off, len, ok);
        dest = &func->constants[func->numConstants];
        /* Write the constant to the correct place according to its type.
         * This is needed on big-endian machines, because constants are always
         * read as u64, but accessed as one of these types: u8, u16, u32, u64 */
        *dest = 0;
        ty    = 8 * readFixedNumber(p, off, len, ok, 1);
        if (!ty) {
            /* This is a global variable */
            return 0x80000000 | v;
        }
        if (ty <= 8)
            *(uint8_t *)dest = v;
        else if (ty <= 16)
            *(uint16_t *)dest = v;
        else if (ty <= 32)
            *(uint32_t *)dest = v;
        else
            *dest = v;
        return func->numValues + func->numConstants++;
    }
    v = readNumber(p, off, len, ok);
    if (!*ok)
        return MAX_OP;
    if (v >= func->numValues) {
        cli_errmsg("Operand index exceeds bounds: %u >= %u!\n", (unsigned)v, (unsigned)func->numValues);
        *ok = false;
        return MAX_OP;
    }
    return v;
}

static inline char *readData(const unsigned char *p, unsigned *off, unsigned len, bool *ok, unsigned *datalen)
{
    unsigned char *dat, *q;
    uint64_t l64;
    unsigned l, newoff, i;
    if (!p || !off || !ok || !datalen || !*ok || *off >= len) {
        cli_errmsg("End of line encountered while reading data\n");
        if (ok)
            *ok = false;
        return NULL;
    }
    if (p[*off] != '|') {
        cli_errmsg("Data start marker missing: %c\n", p[*off]);
        *ok = false;
        return NULL;
    }
    (*off)++;
    l64 = readNumber(p, off, len, ok);
    if (!*ok || l64 > UINT_MAX) {
        cli_errmsg("Bytecode data length is out of range\n");
        *ok = false;
        *datalen = 0;
        return NULL;
    }
    l = (unsigned)l64;
    if (!l) {
        *datalen = 0;
        return NULL;
    }
    if (*off > len || l > (len - *off) / 2) {
        cli_errmsg("Line ended while reading data\n");
        *ok = false;
        return 0;
    }
    newoff = *off + 2 * l;
    dat    = cli_max_malloc(l);
    if (!dat) {
        cli_errmsg("Cannot allocate memory for data\n");
        *ok = false;
        return NULL;
    }
    q = dat;
    for (i = *off; i < newoff; i += 2) {
        const unsigned char v0 = p[i];
        const unsigned char v1 = p[i + 1];
        if (UNLIKELY((v0 & 0xf0) != 0x60 || (v1 & 0xf0) != 0x60)) {
            cli_errmsg("Invalid data part: %c%c\n", v0, v1);
            *ok = false;
            free(dat);
            return 0;
        }
        *q++ = (v0 & 0xf) | ((v1 & 0xf) << 4);
    }
    *off     = newoff;
    *datalen = l;
    return (char *)dat;
}

static inline char *readString(const unsigned char *p, unsigned *off, unsigned len, bool *ok)
{
    unsigned stringlen = 0;
    char *str          = readData(p, off, len, ok, &stringlen);
    if (*ok && stringlen && str[stringlen - 1] != '\0') {
        str[stringlen - 1] = '\0';
        cli_errmsg("bytecode: string missing \\0 terminator: %s\n", str);
        free(str);
        *ok = false;
        return NULL;
    }
    return str;
}

cl_error_t cli_bytecode_table_size_check(size_t count, size_t element_size)
{
    if (element_size == 0)
        return CL_EARG;

    if (count > SIZE_MAX / element_size || count > CLI_MAX_ALLOCATION / element_size)
        return CL_ERESOURCE;

    return CL_SUCCESS;
}

cl_error_t cli_bytecode_layout_size_add(size_t current, size_t alignment,
                                        size_t amount, size_t *next)
{
    size_t aligned;

    if (!next || !alignment || (alignment & (alignment - 1)) != 0)
        return CL_EARG;
    if (current > SIZE_MAX - (alignment - 1))
        return CL_ERESOURCE;
    aligned = (current + alignment - 1) & ~(alignment - 1);
    if (aligned > CLI_MAX_ALLOCATION || amount > CLI_MAX_ALLOCATION - aligned)
        return CL_ERESOURCE;
    *next = aligned + amount;
    return CL_SUCCESS;
}

static cl_error_t parseHeader(struct cli_bc *bc, unsigned char *buffer, unsigned *linelength)
{
    uint64_t magic1;
    unsigned magic2;
    bool ok = true;
    unsigned offset, len, flevel;
    char *pos;

    if (strncmp((const char *)buffer, BC_HEADER, sizeof(BC_HEADER) - 1)) {
        cli_errmsg("Missing file magic in bytecode");
        return CL_EMALFDB;
    }
    offset                   = sizeof(BC_HEADER) - 1;
    len                      = strlen((const char *)buffer);
    bc->metadata.formatlevel = readUnsigned(buffer, &offset, len, &ok);
    if (!ok) {
        cli_errmsg("Unable to parse (format) functionality level in bytecode header\n");
        return CL_EMALFDB;
    }
    /* v1 formats remain supported; format 8 is the explicit 64-bit ABI. */
    if (bc->metadata.formatlevel != BC_FORMAT_096 &&
        bc->metadata.formatlevel != BC_FORMAT_LEVEL &&
        bc->metadata.formatlevel != BC_FORMAT_LEVEL_V2) {
        cli_dbgmsg("Skipping bytecode with (format) functionality level: %u (current %u)\n",
                   bc->metadata.formatlevel, BC_FORMAT_LEVEL_V2);
        return CL_BREAK;
    }
    /* Optimistic parsing, check for error only at the end.*/
    bc->metadata.timestamp     = readNumber(buffer, &offset, len, &ok);
    bc->metadata.sigmaker      = readString(buffer, &offset, len, &ok);
    bc->metadata.targetExclude = readUnsigned(buffer, &offset, len, &ok);
    bc->kind                   = readUnsigned(buffer, &offset, len, &ok);
    bc->metadata.minfunc       = readUnsigned(buffer, &offset, len, &ok);
    bc->metadata.maxfunc       = readUnsigned(buffer, &offset, len, &ok);
    flevel                     = cl_retflevel();
    /* in 0.96 these 2 fields are unused / zero, in post 0.96 these mean
     * min/max flevel.
     * So 0 for min/max means no min/max
     * Note that post 0.96 bytecode/bytecode lsig needs format 7, because
     * 0.96 doesn't check lsig functionality level.
     */
    if ((bc->metadata.minfunc && bc->metadata.minfunc > flevel) ||
        (bc->metadata.maxfunc && bc->metadata.maxfunc < flevel)) {
        cli_dbgmsg("Skipping bytecode with (engine) functionality level %u-%u (current %u)\n",
                   bc->metadata.minfunc, bc->metadata.maxfunc, flevel);
        return CL_BREAK;
    }
    bc->metadata.maxresource = readUnsigned(buffer, &offset, len, &ok);
    bc->metadata.compiler    = readString(buffer, &offset, len, &ok);
    bc->num_types            = readUnsigned(buffer, &offset, len, &ok);
    bc->num_func             = readUnsigned(buffer, &offset, len, &ok);
    bc->state                = bc_loaded;
    bc->uses_apis            = NULL;
    bc->dbgnodes             = NULL;
    bc->dbgnode_cnt          = 0;
    if (!ok) {
        cli_errmsg("Invalid bytecode header at %u\n", offset);
        return CL_EMALFDB;
    }
    if (bc->num_func > UINT16_MAX) {
        cli_errmsg("Bytecode function table exceeds the function-id width\n");
        return CL_EMALFDB;
    }
    if (cli_bytecode_table_size_check(bc->num_func, sizeof(*bc->funcs)) != CL_SUCCESS ||
        cli_bytecode_table_size_check(bc->num_types, sizeof(*bc->types)) != CL_SUCCESS) {
        cli_errmsg("Bytecode header tables exceed the allocation ceiling\n");
        return CL_ERESOURCE;
    }
    magic1 = readNumber(buffer, &offset, len, &ok);
    magic2 = readFixedNumber(buffer, &offset, len, &ok, 2);
    if (!ok || magic1 != 0x53e5493e9f3d1c30ull || magic2 != 42) {
        unsigned long m0 = magic1 >> 32;
        unsigned long m1 = magic1;
        cli_errmsg("Magic numbers don't match: %lx%lx, %u\n", m0, m1, magic2);
        return CL_EMALFDB;
    }
    if (offset >= len || buffer[offset] != ':') {
        cli_errmsg("Expected : but found: %c\n", offset < len ? buffer[offset] : '\0');
        return CL_EMALFDB;
    }
    offset++;
    if (offset >= len) {
        cli_errmsg("Missing bytecode line length\n");
        return CL_EMALFDB;
    }
    errno = 0;
    {
        long line_length = strtol((const char *)buffer + offset, &pos, 10);
        if (errno || *pos != '\0' || line_length <= 0 ||
            (uint64_t)line_length > CLI_MAX_ALLOCATION ||
            (uint64_t)line_length > UINT_MAX) {
            cli_errmsg("Invalid bytecode line length: %s\n", buffer + offset);
            return CL_EMALFDB;
        }
        *linelength = (unsigned)line_length;
    }

    bc->funcs = cli_max_calloc(bc->num_func, sizeof(*bc->funcs));
    if (!bc->funcs) {
        cli_errmsg("Out of memory allocating %u functions\n", bc->num_func);
        return CL_EMEM;
    }
    bc->types = cli_max_calloc(bc->num_types, sizeof(*bc->types));
    if (!bc->types) {
        cli_errmsg("Out of memory allocating %u types\n", bc->num_types);
        return CL_EMEM;
    }
    return CL_SUCCESS;
}

static cl_error_t parseLSig(struct cli_bc *bc, char *buffer)
{
    // const char *prefix;
    // char *vnames;
    char *vend = strchr(buffer, ';');
    if (vend) {
        bc->lsig = cli_safer_strdup(buffer);
        *vend++  = '\0';
        // prefix   = buffer;
        // vnames   = strchr(vend, '{');
    } else {
        /* Not a logical signature, but we still have a virusname */
        bc->hook_name = cli_safer_strdup(buffer);
        bc->lsig      = NULL;
    }

    return CL_SUCCESS;
}

static uint16_t readTypeID(struct cli_bc *bc, unsigned char *buffer,
                           unsigned *offset, unsigned len, bool *ok)
{
    uint64_t t = readNumber(buffer, offset, len, ok);
    if (!*ok)
        return ~0;
    /* The final type-table slot is reserved by the bytecode format.  Static
     * pointer types occupy 65..68 and parsed types start at BC_START_TID. */
    if (t > UINT16_MAX ||
        (t >= BC_START_TID &&
        (bc->num_types <= NUM_STATIC_TYPES ||
         t - 65 >= bc->num_types - 1))) {
        cli_errmsg("Invalid type id: %llu\n", (unsigned long long)t);
        *ok = false;
        return ~0;
    }
    return t;
}

static void parseType(struct cli_bc *bc, struct cli_bc_type *ty,
                      unsigned char *buffer, unsigned *off, unsigned len,
                      bool *ok)
{
    unsigned j;

    ty->numElements = readUnsigned(buffer, off, len, ok);
    if (!*ok) {
        cli_errmsg("Error parsing type\n");
        *ok = false;
        return;
    }
    if (ty->numElements > CLI_MAX_ALLOCATION / sizeof(*ty->containedTypes)) {
        cli_errmsg("Too many contained types: %u\n", ty->numElements);
        *ok = false;
        return;
    }
    ty->containedTypes = cli_max_malloc(sizeof(*ty->containedTypes) * ty->numElements);
    if (!ty->containedTypes) {
        cli_errmsg("Out of memory allocating %u types\n", ty->numElements);
        *ok = false;
        return;
    }
    for (j = 0; j < ty->numElements; j++) {
        ty->containedTypes[j] = readTypeID(bc, buffer, off, len, ok);
    }
}

static uint16_t containedTy[] = {8, 16, 32, 64};
static void add_static_types(struct cli_bc *bc)
{
    unsigned i;
    for (i = 0; i < NUM_STATIC_TYPES; i++) {
        bc->types[i].kind           = DPointerType;
        bc->types[i].numElements    = 1;
        bc->types[i].containedTypes = &containedTy[i];
        bc->types[i].size = bc->types[i].align = 8;
    }
}

static cl_error_t parseTypes(struct cli_bc *bc, unsigned char *buffer)
{
    unsigned i, offset = 1, len = strlen((const char *)buffer);
    bool ok = true;

    if (buffer[0] != 'T') {
        cli_errmsg("Invalid function types header: %c\n", buffer[0]);
        return CL_EMALFDB;
    }
    bc->start_tid = readFixedNumber(buffer, &offset, len, &ok, 2);
    if (bc->start_tid != BC_START_TID) {
        cli_warnmsg("Type start id mismatch: %u != %u\n", bc->start_tid,
                    BC_START_TID);
        return CL_BREAK;
    }
    if (bc->num_types <= NUM_STATIC_TYPES) {
        cli_errmsg("Bytecode type table is missing its reserved terminator\n");
        return CL_EMALFDB;
    }
    add_static_types(bc);
    for (i = (BC_START_TID - 65); i < bc->num_types - 1; i++) {
        struct cli_bc_type *ty = &bc->types[i];
        uint8_t t              = readFixedNumber(buffer, &offset, len, &ok, 1);
        if (!ok) {
            cli_errmsg("Error reading type kind\n");
            return CL_EMALFDB;
        }
        switch (t) {
            case 1:
                ty->kind = DFunctionType;
                ty->size = ty->align = sizeof(void *);
                parseType(bc, ty, buffer, &offset, len, &ok);
                if (!ok) {
                    cli_errmsg("Error parsing type %u\n", i);
                    return CL_EMALFDB;
                }
                if (!ty->numElements) {
                    cli_errmsg("Function with no return type? %u\n", i);
                    return CL_EMALFDB;
                }
                break;
            case 2:
            case 3:
                ty->kind = (t == 2) ? DPackedStructType : DStructType;
                ty->size = ty->align = 0; /* TODO:calculate size/align of structs */
                ty->align            = 8;
                parseType(bc, ty, buffer, &offset, len, &ok);
                if (!ok) {
                    cli_errmsg("Error parsing type %u\n", i);
                    return CL_EMALFDB;
                }
                break;
            case 4:
                ty->kind = DArrayType;
                /* number of elements of array, not subtypes! */
                ty->numElements = readUnsigned(buffer, &offset, len, &ok);
                if (!ok) {
                    cli_errmsg("Error parsing type %u\n", i);
                    return CL_EMALFDB;
                }
                /* fall-through */
            case 5:
                if (t == 5) {
                    ty->kind        = DPointerType;
                    ty->numElements = 1;
                }
                ty->containedTypes = cli_max_malloc(sizeof(*ty->containedTypes));
                if (!ty->containedTypes) {
                    cli_errmsg("Out of memory allocating containedType\n");
                    return CL_EMALFDB;
                }
                ty->containedTypes[0] = readTypeID(bc, buffer, &offset, len, &ok);
                if (!ok) {
                    cli_errmsg("Error parsing type %u\n", i);
                    return CL_EMALFDB;
                }
                if (t == 5) {
                    /* for interpreter, pointers 64-bit there */
                    ty->size = ty->align = 8;
                } else {
                    /* Array layouts are resolved after every type has been
                     * parsed, so forward references cannot observe an
                     * uninitialized type entry. */
                    ty->size = ty->align = 0;
                }
                break;
            default:
                cli_errmsg("Invalid type kind: %u\n", t);
                return CL_EMALFDB;
        }
    }
    return validate_type_layouts(bc);
}

/* checks whether the type described by tid is the same as the one described by
 * apitid. */
static bool types_equal(const struct cli_bc *bc, uint16_t *apity2ty, uint16_t tid, uint16_t apitid)
{
    unsigned i;
    const struct cli_bc_type *ty    = &bc->types[tid - 65];
    const struct cli_bc_type *apity = &cli_apicall_types[apitid];
    /* If we've already verified type equality, return.
     * Since we need to check equality of recursive types, we assume types are
     * equal while checking equality of contained types, unless proven
     * otherwise. */
    if (apity2ty[apitid] == tid + 1) {
        return true;
    }
    apity2ty[apitid] = tid + 1;

    if (ty->kind != apity->kind) {
        cli_dbgmsg("bytecode: type kind mismatch: %u != %u\n", ty->kind, apity->kind);
        return false;
    }
    if (ty->numElements != apity->numElements) {
        cli_dbgmsg("bytecode: type numElements mismatch: %u != %u\n", ty->numElements, apity->numElements);
        return false;
    }
    for (i = 0; i < ty->numElements; i++) {
        if (apity->containedTypes[i] < BC_START_TID) {
            if (ty->containedTypes[i] != apity->containedTypes[i]) {
                cli_dbgmsg("bytecode: contained type mismatch: %u != %u\n",
                           ty->containedTypes[i], apity->containedTypes[i]);
                return false;
            }
        } else if (!types_equal(bc, apity2ty, ty->containedTypes[i], apity->containedTypes[i] - BC_START_TID))
            return false;
        if (ty->kind == DArrayType)
            break; /* validated the contained type already */
    }
    return true;
}

static cl_error_t parseApis(struct cli_bc *bc, unsigned char *buffer)
{
    unsigned i, offset = 1, len = strlen((const char *)buffer), maxapi, calls;
    bool ok = true;
    uint16_t *apity2ty; /*map of api type to current bytecode type ID */

    if (buffer[0] != 'E') {
        cli_errmsg("bytecode: Invalid api header: %c\n", buffer[0]);
        return CL_EMALFDB;
    }

    maxapi = readUnsigned(buffer, &offset, len, &ok);
    if (!ok)
        return CL_EMALFDB;
    if (maxapi > cli_apicall_maxapi) {
        cli_dbgmsg("bytecode using API %u, but highest API known to libclamav is %u, skipping\n", maxapi, cli_apicall_maxapi);
        return CL_BREAK;
    }
    if (maxapi != 0 && !cli_bytecode_api_allowed_for_format(bc->metadata.formatlevel, maxapi)) {
        cli_errmsg("bytecode format %u cannot declare API %u\n", bc->metadata.formatlevel, maxapi);
        return CL_EMALFDB;
    }
    calls = readUnsigned(buffer, &offset, len, &ok);
    if (!ok)
        return CL_EMALFDB;
    if (calls > maxapi) {
        cli_errmsg("bytecode: attempting to describe more APIs than max: %u > %u\n", calls, maxapi);
        return CL_EMALFDB;
    }
    bc->uses_apis = cli_bitset_init();
    if (!bc->uses_apis) {
        cli_errmsg("Out of memory allocating apis bitset\n");
        return CL_EMEM;
    }
    apity2ty = cli_max_calloc(cli_apicall_maxtypes, sizeof(*cli_apicall_types));
    if (!apity2ty) {
        cli_errmsg("Out of memory allocating apity2ty\n");
        return CL_EMEM;
    }
    for (i = 0; i < calls; i++) {
        unsigned id  = readUnsigned(buffer, &offset, len, &ok);
        uint16_t tid = readTypeID(bc, buffer, &offset, len, &ok);
        char *name   = readString(buffer, &offset, len, &ok);

        /* validate APIcall prototype */
        if (id == 0 || id > maxapi ||
            !cli_bytecode_api_allowed_for_format(bc->metadata.formatlevel, id)) {
            cli_errmsg("bytecode: API id %u out of range, max %u\n", id, maxapi);
            ok = false;
        }
        /* API ids start from 1 */
        id--;
        if (ok && name && strcmp(cli_apicalls[id].name, name)) {
            cli_errmsg("bytecode: API %u name mismatch: %s expected %s\n", id, name, cli_apicalls[id].name);
            ok = false;
        }
        if (ok && !types_equal(bc, apity2ty, tid, cli_apicalls[id].type)) {
            cli_errmsg("bytecode: API %u prototype doesn't match\n", id);
            ok = false;
        }
        /* don't need the name anymore */
        free(name);
        if (!ok) {
            free(apity2ty); /* free temporary map */
            return CL_EMALFDB;
        }

        /* APIcall is valid */
        cli_bitset_set(bc->uses_apis, id);
    }
    free(apity2ty); /* free temporary map */
    cli_dbgmsg("bytecode: Parsed %u APIcalls, maxapi %u\n", calls, maxapi);
    return CL_SUCCESS;
}

struct bytecode_component_frame {
    uint16_t id;
    unsigned next;
    uint64_t total;
};

static unsigned type_components(struct cli_bc *bc, uint16_t id, bool *ok)
{
    unsigned frame_count, top;
    unsigned result = 0;
    bool have_result = false;
    struct bytecode_component_frame *stack;

    if (!*ok)
        return 0;
    if (bc->num_types <= NUM_STATIC_TYPES) {
        cli_errmsg("bytecode: invalid type table for constant\n");
        *ok = false;
        return 0;
    }
    frame_count = bc->num_types - NUM_STATIC_TYPES;
    if (frame_count > (unsigned)UINT16_MAX)
        frame_count = UINT16_MAX;
    if (frame_count > CLI_MAX_ALLOCATION / sizeof(*stack)) {
        cli_errmsg("bytecode: type component traversal is too large\n");
        *ok = false;
        return 0;
    }
    stack = cli_max_malloc(frame_count * sizeof(*stack));
    if (!stack) {
        cli_errmsg("bytecode: unable to allocate type component traversal\n");
        *ok = false;
        return 0;
    }
    top = 0;
    stack[top].id    = id & 0x7fff;
    stack[top].next  = 0;
    stack[top].total = 0;
    top++;

    while (top && *ok) {
        struct bytecode_component_frame *frame = &stack[top - 1];
        unsigned index;
        unsigned child_count;
        const struct cli_bc_type *ty;
        uint16_t child;

        if ((frame->id & 0x7fff) <= 64) {
            result      = 1;
            have_result = true;
        } else if (!bytecode_type_index(bc, frame->id, &index)) {
            cli_errmsg("bytecode: type id out of range for constant: %u\n",
                       frame->id);
            *ok = false;
            break;
        } else {
            ty = &bc->types[index];
            switch (ty->kind) {
                case DFunctionType:
                    cli_errmsg("bytecode: function type not accepted for constant: %u\n",
                               frame->id);
                    *ok = false;
                    break;
                case DPointerType:
                    result      = 2;
                    have_result = true;
                    break;
                case DStructType:
                case DPackedStructType:
                    child_count = ty->numElements;
                    if (child_count && !ty->containedTypes) {
                        cli_errmsg("bytecode: structure constant type is malformed: %u\n",
                                   frame->id);
                        *ok = false;
                        break;
                    }
                    if (frame->next == child_count) {
                        if (!frame->total ||
                            frame->total > CLI_MAX_ALLOCATION / sizeof(*bc->globals[0])) {
                            cli_errmsg("bytecode: structure constant is too large or empty\n");
                            *ok = false;
                            break;
                        }
                        result      = (unsigned)frame->total;
                        have_result = true;
                        break;
                    }
                    child = ty->containedTypes[frame->next++];
                    if (child >= BC_START_TID) {
                        unsigned j;
                        for (j = 0; j < top; j++) {
                            if (stack[j].id == (child & 0x7fff)) {
                                cli_errmsg("bytecode: recursive constant type %u\n", child);
                                *ok = false;
                                break;
                            }
                        }
                        if (!*ok)
                            break;
                    }
                    if (top >= frame_count) {
                        cli_errmsg("bytecode: constant type traversal is too deep\n");
                        *ok = false;
                        break;
                    }
                    stack[top].id    = child & 0x7fff;
                    stack[top].next  = 0;
                    stack[top].total = 0;
                    top++;
                    continue;
                case DArrayType:
                    if (!ty->containedTypes || !ty->numElements) {
                        cli_errmsg("bytecode: array constant type is malformed: %u\n",
                                   frame->id);
                        *ok = false;
                        break;
                    }
                    if (frame->next == 0) {
                        frame->next = 1;
                        child       = ty->containedTypes[0];
                        if (child >= BC_START_TID) {
                            unsigned j;
                            for (j = 0; j < top; j++) {
                                if (stack[j].id == (child & 0x7fff)) {
                                    cli_errmsg("bytecode: recursive array constant type %u\n",
                                               child);
                                    *ok = false;
                                    break;
                                }
                            }
                            if (!*ok)
                                break;
                        }
                        if (top >= frame_count) {
                            cli_errmsg("bytecode: constant type traversal is too deep\n");
                            *ok = false;
                            break;
                        }
                        stack[top].id    = child & 0x7fff;
                        stack[top].next  = 0;
                        stack[top].total = 0;
                        top++;
                        continue;
                    }
                    if (!frame->total ||
                        (uint64_t)frame->total >
                            CLI_MAX_ALLOCATION / sizeof(*bc->globals[0]) / ty->numElements) {
                        cli_errmsg("bytecode: array constant is too large or empty\n");
                        *ok = false;
                        break;
                    }
                    result      = (unsigned)(frame->total * ty->numElements);
                    have_result = true;
                    break;
                default:
                    cli_errmsg("bytecode: invalid constant type kind %u\n", ty->kind);
                    *ok = false;
                    break;
            }
        }

        if (have_result) {
            top--;
            if (top) {
                if (stack[top - 1].total >
                    CLI_MAX_ALLOCATION / sizeof(*bc->globals[0]) - result) {
                    cli_errmsg("bytecode: constant component count is too large\n");
                    *ok = false;
                } else {
                    stack[top - 1].total += result;
                }
                have_result = false;
            }
        }
    }
    free(stack);
    return *ok && !top ? result : 0;
}

static void readConstant(struct cli_bc *bc, unsigned i, unsigned comp,
                         unsigned char *buffer, unsigned *offset,
                         unsigned len, bool *ok)
{
    unsigned j = 0;
    if (!*ok || !line_has(*offset, len, 1))
        goto malformed;
    if (line_has(*offset, len, 2) && buffer[*offset] == 0x40 &&
        buffer[*offset + 1] == 0x60) {
        /* zero initializer */
        memset(bc->globals[i], 0, sizeof(*bc->globals[0]) * comp);
        (*offset) += 2;
        return;
    }
    while (*ok) {
        if (!line_has(*offset, len, 1))
            goto malformed;
        if (buffer[*offset] == 0x60)
            break;
        if (j >= comp) {
            cli_errmsg("bytecode: constant has too many subcomponents, expected %u\n", comp);
            *ok = false;
            return;
        }
        buffer[*offset] |= 0x20;
        bc->globals[i][j++] = readNumber(buffer, offset, len, ok);
    }
    if (!*ok)
        return;
    if (j != comp) {
        cli_errmsg("bytecode: constant has too few subcomponents: %u < %u\n", j, comp);
        *ok = false;
    }
    (*offset)++;
    return;

malformed:
    cli_errmsg("bytecode: constant initializer exceeds line\n");
    *ok = false;
}

/* parse constant globals with constant initializers */
static cl_error_t parseGlobals(struct cli_bc *bc, unsigned char *buffer)
{
    unsigned i, offset = 1, len = strlen((const char *)buffer), numglobals;
    unsigned maxglobal;
    bool ok = true;

    if (buffer[0] != 'G') {
        cli_errmsg("bytecode: Invalid globals header: %c\n", buffer[0]);
        return CL_EMALFDB;
    }
    maxglobal = readUnsigned(buffer, &offset, len, &ok);
    if (maxglobal > cli_apicall_maxglobal) {
        cli_dbgmsg("bytecode using global %u, but highest global known to libclamav is %u, skipping\n", maxglobal, cli_apicall_maxglobal);
        return CL_BREAK;
    }
    if (maxglobal >= _FIRST_GLOBAL &&
        !cli_bytecode_global_allowed_for_format(bc->metadata.formatlevel, maxglobal)) {
        cli_errmsg("bytecode format %u cannot declare global %u\n", bc->metadata.formatlevel, maxglobal);
        return CL_EMALFDB;
    }
    numglobals  = readUnsigned(buffer, &offset, len, &ok);
    if (!ok)
        return CL_EMALFDB;
    bc->globals = cli_max_calloc(numglobals, sizeof(*bc->globals));
    if (!bc->globals) {
        cli_errmsg("bytecode: OOM allocating memory for %u globals\n", numglobals);
        return CL_EMEM;
    }
    bc->globaltys = cli_max_calloc(numglobals, sizeof(*bc->globaltys));
    if (!bc->globaltys) {
        cli_errmsg("bytecode: OOM allocating memory for %u global types\n", numglobals);
        return CL_EMEM;
    }
    bc->num_globals = numglobals;
    if (!ok)
        return CL_EMALFDB;
    for (i = 0; i < numglobals; i++) {
        unsigned comp;
        bc->globaltys[i] = readTypeID(bc, buffer, &offset, len, &ok);
        if (!ok)
            return CL_EMALFDB;
        comp             = type_components(bc, bc->globaltys[i], &ok);
        if (!ok)
            return CL_EMALFDB;
        bc->globals[i] = cli_max_malloc(sizeof(*bc->globals[0]) * comp);
        if (!bc->globals[i])
            return CL_EMEM;
        readConstant(bc, i, comp, buffer, &offset, len, &ok);
        if (ok && bc->globaltys[i] >= BC_START_TID &&
            bc->types[bc->globaltys[i] - 65].kind == DPointerType &&
            bc->globals[i][1] >= _FIRST_GLOBAL &&
            (bc->globals[i][1] > maxglobal ||
             !cli_bytecode_global_allowed_for_format(
                 bc->metadata.formatlevel, (unsigned)bc->globals[i][1]))) {
            cli_errmsg("bytecode format %u cannot reference global " STDu64 "\n",
                       bc->metadata.formatlevel, bc->globals[i][1]);
            return CL_EMALFDB;
        }
    }
    if (!ok)
        return CL_EMALFDB;
    if (offset != len) {
        cli_errmsg("Trailing garbage in globals: %d extra bytes\n",
                   len - offset);
        return CL_EMALFDB;
    }
    return CL_SUCCESS;
}

static cl_error_t parseMD(struct cli_bc *bc, unsigned char *buffer)
{
    unsigned offset = 1, len = strlen((const char *)buffer);
    uint64_t num_md64;
    unsigned numMD, i, b, new_count;
    struct cli_bc_dbgnode *new_nodes;
    bool ok = true;
    if (buffer[0] != 'D')
        return CL_EMALFDB;
    num_md64 = readNumber(buffer, &offset, len, &ok);
    if (!ok) {
        cli_errmsg("Unable to parse number of MD nodes\n");
        return CL_EMALFDB;
    }
    if (num_md64 > UINT_MAX || num_md64 > UINT_MAX - bc->dbgnode_cnt) {
        cli_errmsg("Too many MD nodes\n");
        return CL_EMALFDB;
    }
    numMD = (unsigned)num_md64;
    if (!numMD)
        return CL_SUCCESS;

    b = bc->dbgnode_cnt;
    new_count = b + numMD;
#if SIZE_MAX <= UINT_MAX
    if (new_count > SIZE_MAX / sizeof(*new_nodes)) {
        cli_errmsg("MD node table size overflows native allocation size\n");
        return CL_EMALFDB;
    }
#endif
    new_nodes = cli_max_realloc(bc->dbgnodes, (size_t)new_count * sizeof(*new_nodes));
    if (!new_nodes)
        return CL_EMEM;
    memset(new_nodes + b, 0, (size_t)numMD * sizeof(*new_nodes));
    bc->dbgnodes    = new_nodes;
    bc->dbgnode_cnt = new_count;

    for (i = 0; i < numMD; i++) {
        unsigned j;
        struct cli_bc_dbgnode_element *elts;
        unsigned el = readUnsigned(buffer, &offset, len, &ok);
        if (!ok) {
            cli_errmsg("Unable to parse number of elements\n");
            return CL_EMALFDB;
        }
        bc->dbgnodes[b + i].numelements = el;
        bc->dbgnodes[b + i].elements = elts = cli_max_calloc(el, sizeof(*elts));
        if (!elts)
            return CL_EMEM;
        for (j = 0; j < el; j++) {
            if (!line_has(offset, len, 1)) {
                cli_errmsg("Unable to parse debug node element\n");
                return CL_EMALFDB;
            }
            if (buffer[offset] == '|') {
                elts[j].string = readData(buffer, &offset, len, &ok, &elts[j].len);
                if (!ok)
                    return CL_EMALFDB;
            } else {
                elts[j].len = readUnsigned(buffer, &offset, len, &ok);
                if (!ok)
                    return CL_EMALFDB;
                if (elts[j].len) {
                    elts[j].constant = readNumber(buffer, &offset, len, &ok);
                } else
                    elts[j].nodeid = readUnsigned(buffer, &offset, len, &ok);
                if (!ok)
                    return CL_EMALFDB;
            }
        }
    }
    cli_dbgmsg("bytecode: Parsed %u nodes total\n", bc->dbgnode_cnt);
    return CL_SUCCESS;
}

static cl_error_t parseFunctionHeader(struct cli_bc *bc, unsigned fn, unsigned char *buffer)
{
    bool ok = true;
    unsigned offset, len, all_locals = 0, i;
    struct cli_bc_func *func;

    if (fn >= bc->num_func) {
        cli_errmsg("Found more functions than declared: %u >= %u\n", fn,
                   bc->num_func);
        return CL_EMALFDB;
    }
    func = &bc->funcs[fn];
    len  = strlen((const char *)buffer);

    if (buffer[0] != 'A') {
        cli_errmsg("Invalid function arguments header: %c\n", buffer[0]);
        return CL_EMALFDB;
    }
    offset           = 1;
    func->numArgs    = readFixedNumber(buffer, &offset, len, &ok, 1);
    func->returnType = readTypeID(bc, buffer, &offset, len, &ok);
    if (!ok || !line_has(offset, len, 1) || buffer[offset] != 'L') {
        cli_errmsg("Invalid function locals header: %c\n",
                   line_has(offset, len, 1) ? buffer[offset] : '\0');
        return CL_EMALFDB;
    }
    offset++;
    func->numLocals = readU16(buffer, &offset, len, &ok);
    if (!ok) {
        cli_errmsg("Invalid number of arguments/locals\n");
        return CL_EMALFDB;
    }
    if ((uint64_t)func->numLocals + (uint64_t)func->numArgs > UINT_MAX) {
        cli_errmsg("Too many function arguments and locals\n");
        return CL_EMALFDB;
    }
    all_locals = func->numArgs + func->numLocals;
    if (!all_locals) {
        func->types = NULL;
    } else {
        func->types = cli_max_calloc(all_locals, sizeof(*func->types));
        if (!func->types) {
            cli_errmsg("Out of memory allocating function arguments\n");
            return CL_EMEM;
        }
    }
    for (i = 0; i < all_locals; i++) {
        func->types[i] = readTypeID(bc, buffer, &offset, len, &ok);
        if (readFixedNumber(buffer, &offset, len, &ok, 1))
            func->types[i] |= 0x8000;
    }
    if (!ok) {
        cli_errmsg("Invalid local types\n");
        return CL_EMALFDB;
    }
    if (!line_has(offset, len, 1) || buffer[offset] != 'F') {
        cli_errmsg("Invalid function body header: %c\n",
                   line_has(offset, len, 1) ? buffer[offset] : '\0');
        return CL_EMALFDB;
    }
    offset++;
    func->numInsts = readUnsigned(buffer, &offset, len, &ok);
    if (!ok) {
        cli_errmsg("Invalid instructions count\n");
        return CL_EMALFDB;
    }
    func->numValues    = func->numArgs + func->numLocals;
    func->insn_idx     = 0;
    func->numConstants = 0;
    func->allinsts     = cli_max_calloc(func->numInsts, sizeof(*func->allinsts));
    if (!func->allinsts) {
        cli_errmsg("Out of memory allocating instructions\n");
        return CL_EMEM;
    }
    func->numBB = readU16(buffer, &offset, len, &ok);
    if (!ok) {
        cli_errmsg("Invalid basic block count\n");
        return CL_EMALFDB;
    }
    func->BB = cli_max_calloc(func->numBB, sizeof(*func->BB));
    if (!func->BB) {
        cli_errmsg("Out of memory allocating basic blocks\n");
        return CL_EMEM;
    }
    return CL_SUCCESS;
}

static bbid_t readBBID(struct cli_bc_func *func, const unsigned char *buffer, unsigned *off, unsigned len, bool *ok)
{
    unsigned id = readUnsigned(buffer, off, len, ok);
    if (!id || id >= func->numBB) {
        cli_errmsg("Basic block ID out of range: %u\n", id);
        *ok = false;
    }
    if (!*ok)
        return ~0;
    return id;
}

/*
static uint16_t get_type(struct cli_bc_func *func, operand_t op)
{
    if (op >= func->numValues)
        return 64;
    return func->types[op];
}*/
static int16_t get_optype(const struct cli_bc_func *bcfunc, operand_t op)
{
    if (op >= bcfunc->numArgs + bcfunc->numLocals)
        return 0;
    return bcfunc->types[op] & 0x7fff;
}

static cl_error_t parseBB(struct cli_bc *bc, unsigned func, unsigned bb, unsigned char *buffer)
{
    bool ok = true;
    unsigned offset, len, i, last = 0;
    struct cli_bc_bb *BB;
    struct cli_bc_func *bcfunc = &bc->funcs[func];
    struct cli_bc_inst inst;

    if (bb >= bcfunc->numBB) {
        cli_errmsg("Found too many basic blocks\n");
        return CL_EMALFDB;
    }

    BB  = &bcfunc->BB[bb];
    len = strlen((const char *)buffer);
    if (buffer[0] != 'B') {
        cli_errmsg("Invalid basic block header: %c\n", buffer[0]);
        return CL_EMALFDB;
    }
    offset       = 1;
    BB->numInsts = 0;
    BB->insts    = &bcfunc->allinsts[bcfunc->insn_idx];
    while (!last) {
        unsigned numOp;

        // Initialize instruction to zero
        memset(&inst, 0, sizeof(inst));

        if (!line_has(offset, len, 1)) {
            cli_errmsg("Missing basic block instruction\n");
            return CL_EMALFDB;
        }
        if (buffer[offset] == 'T') {
            last = 1;
            offset++;
            /* terminators are void */
            inst.type = 0;
            inst.dest = 0;
        } else {
            inst.type = readTypeID(bc, buffer, &offset, len, &ok);
            inst.dest = readUnsigned(buffer, &offset, len, &ok);
        }
        inst.opcode = readFixedNumber(buffer, &offset, len, &ok, 2);
        if (!ok) {
            cli_errmsg("Invalid type or operand\n");
            return CL_EMALFDB;
        }
        if (inst.opcode >= OP_BC_INVALID) {
            cli_errmsg("Invalid opcode: %u\n", inst.opcode);
            return CL_EMALFDB;
        }

        switch (inst.opcode) {
            case OP_BC_JMP:
                inst.u.jump = readBBID(bcfunc, buffer, &offset, len, &ok);
                break;
            case OP_BC_RET:
                inst.type      = readTypeID(bc, buffer, &offset, len, &ok);
                inst.u.unaryop = readOperand(bcfunc, buffer, &offset, len, &ok);
                break;
            case OP_BC_BRANCH:
                inst.u.branch.condition = readOperand(bcfunc, buffer, &offset, len, &ok);
                inst.u.branch.br_true   = readBBID(bcfunc, buffer, &offset, len, &ok);
                inst.u.branch.br_false  = readBBID(bcfunc, buffer, &offset, len, &ok);
                break;
            case OP_BC_CALL_API: /* fall-through */
            case OP_BC_CALL_DIRECT:
                numOp = readFixedNumber(buffer, &offset, len, &ok, 1);
                if (ok) {
                    inst.u.ops.numOps  = numOp;
                    inst.u.ops.opsizes = NULL;
                    if (!numOp) {
                        inst.u.ops.ops = NULL;
                    } else {
                        inst.u.ops.ops = cli_max_calloc(numOp, sizeof(*inst.u.ops.ops));
                        if (!inst.u.ops.ops) {
                            cli_errmsg("Out of memory allocating operands\n");
                            return CL_EMEM;
                        }
                    }
                    if (inst.opcode == OP_BC_CALL_DIRECT)
                        inst.u.ops.funcid = readFuncID(bc, buffer, &offset, len, &ok);
                    else
                        inst.u.ops.funcid = readAPIFuncID(bc, buffer, &offset, len, &ok);
                    for (i = 0; i < numOp; i++) {
                        inst.u.ops.ops[i] = readOperand(bcfunc, buffer, &offset, len, &ok);
                    }
                }
                break;
            case OP_BC_ZEXT:
            case OP_BC_SEXT:
            case OP_BC_TRUNC:
                inst.u.cast.source = readOperand(bcfunc, buffer, &offset, len, &ok);
                if (!ok || inst.u.cast.source >= bcfunc->numValues) {
                    ok = false;
                    break;
                }
                inst.u.cast.mask   = bcfunc->types[inst.u.cast.source];
                if (inst.u.cast.mask == 1)
                    inst.u.cast.size = 0;
                else if (inst.u.cast.mask <= 8)
                    inst.u.cast.size = 1;
                else if (inst.u.cast.mask <= 16)
                    inst.u.cast.size = 2;
                else if (inst.u.cast.mask <= 32)
                    inst.u.cast.size = 3;
                else if (inst.u.cast.mask <= 64)
                    inst.u.cast.size = 4;
                /* calculate mask */
                if (inst.opcode != OP_BC_SEXT)
                    inst.u.cast.mask = inst.u.cast.mask != 64 ? (1ull << inst.u.cast.mask) - 1 : ~0ull;
                break;
            case OP_BC_GEP1:
            case OP_BC_GEPZ:
                inst.u.three[0] = readTypeID(bc, buffer, &offset, len, &ok);
                inst.u.three[1] = readOperand(bcfunc, buffer, &offset, len, &ok);
                inst.u.three[2] = readOperand(bcfunc, buffer, &offset, len, &ok);
                break;
            case OP_BC_GEPN:
                numOp = readFixedNumber(buffer, &offset, len, &ok, 1);
                if (ok) {
                    inst.u.ops.numOps  = numOp + 2;
                    inst.u.ops.opsizes = NULL;
                    inst.u.ops.ops     = cli_max_calloc(numOp + 2, sizeof(*inst.u.ops.ops));
                    if (!inst.u.ops.ops) {
                        cli_errmsg("Out of memory allocating operands\n");
                        return CL_EMEM;
                    }
                    inst.u.ops.ops[0] = readUnsigned(buffer, &offset, len, &ok);
                    for (i = 1; i < numOp + 2; i++)
                        inst.u.ops.ops[i] = readOperand(bcfunc, buffer, &offset, len, &ok);
                }
                break;
            case OP_BC_STORE:
                numOp = operand_counts[inst.opcode];
                if (2 != numOp) {
                    // invalid number of operands
                    cli_errmsg("Invalid number of operands (%u) for OP_BC_STORE opcode\n", numOp);
                    return CL_EMALFDB;
                }
                inst.u.binop[0] = readOperand(bcfunc, buffer, &offset, len, &ok);
                inst.u.binop[1] = readOperand(bcfunc, buffer, &offset, len, &ok);

                int16_t t = get_optype(bcfunc, inst.u.binop[0]);
                if (t) {
                    inst.type = t;
                }
                break;
            case OP_BC_COPY:
                numOp = operand_counts[inst.opcode];
                if (2 != numOp) {
                    // invalid number of operands
                    cli_errmsg("Invalid number of operands (%u) for OP_BC_COPY opcode\n", numOp);
                    return CL_EMALFDB;
                }
                inst.u.binop[0] = readOperand(bcfunc, buffer, &offset, len, &ok);
                inst.u.binop[1] = readOperand(bcfunc, buffer, &offset, len, &ok);

                inst.type = get_optype(bcfunc, inst.u.binop[1]);
                break;
            case OP_BC_ICMP_EQ:
            case OP_BC_ICMP_NE:
            case OP_BC_ICMP_UGT:
            case OP_BC_ICMP_UGE:
            case OP_BC_ICMP_ULT:
            case OP_BC_ICMP_ULE:
            case OP_BC_ICMP_SGT:
            case OP_BC_ICMP_SGE:
            case OP_BC_ICMP_SLE:
            case OP_BC_ICMP_SLT:
                /* instruction type must be correct before readOperand! */
                inst.type = readNumber(buffer, &offset, len, &ok);
                /* fall-through */
            default:
                numOp = operand_counts[inst.opcode];
                switch (numOp) {
                    case 0:
                        break;
                    case 1:
                        inst.u.unaryop = readOperand(bcfunc, buffer, &offset, len, &ok);
                        break;
                    case 2:
                        inst.u.binop[0] = readOperand(bcfunc, buffer, &offset, len, &ok);
                        inst.u.binop[1] = readOperand(bcfunc, buffer, &offset, len, &ok);
                        break;
                    case 3:
                        inst.u.three[0] = readOperand(bcfunc, buffer, &offset, len, &ok);
                        inst.u.three[1] = readOperand(bcfunc, buffer, &offset, len, &ok);
                        inst.u.three[2] = readOperand(bcfunc, buffer, &offset, len, &ok);
                        break;
                    default:
                        cli_errmsg("Opcode %u with too many operands: %u?\n", inst.opcode, numOp);
                        ok = false;
                        break;
                }
        }

        if (!ok) {
            cli_errmsg("Invalid instructions or operands\n");
            return CL_EMALFDB;
        }

        if (bcfunc->insn_idx >= bcfunc->numInsts ||
            BB->numInsts >= bcfunc->numInsts - bcfunc->insn_idx) {
            cli_errmsg("More instructions than declared in total: %u > %u!\n",
                       bcfunc->insn_idx + BB->numInsts, bcfunc->numInsts);
            return CL_EMALFDB;
        }

        inst.interp_op = inst.opcode * 5;
        if (inst.type > 1) {
            if (inst.type <= 8)
                inst.interp_op += 1;
            else if (inst.type <= 16)
                inst.interp_op += 2;
            else if (inst.type <= 32)
                inst.interp_op += 3;
            else if (inst.type <= 65)
                inst.interp_op += 4;
            else {
                cli_dbgmsg("unknown inst type: %d\n", inst.type);
            }
        }
        BB->insts[BB->numInsts++] = inst;
    }
    if (bb + 1 == bc->funcs[func].numBB) {
        if (!line_has(offset, len, 1) || buffer[offset] != 'E') {
            cli_errmsg("Missing basicblock terminator, got: %c\n",
                       line_has(offset, len, 1) ? buffer[offset] : '\0');
            return CL_EMALFDB;
        }
        offset++;
    }
    if (line_has(offset, len, 1) && buffer[offset] == 'D') {
        uint32_t num;
        if (!line_has(offset, len, 3))
            return CL_EMALFDB;
        offset += 3;
        num = readUnsigned(buffer, &offset, len, &ok);
        if (!ok)
            return CL_EMALFDB;
        if (num != bcfunc->numInsts) {
            cli_errmsg("invalid number of dbg nodes, expected: %u, got: %u\n", bcfunc->numInsts, num);
            return CL_EMALFDB;
        }
        if (num > CLI_MAX_ALLOCATION / sizeof(*bcfunc->dbgnodes)) {
            cli_errmsg("Too many debug nodes: %u\n", num);
            return CL_EMALFDB;
        }
        bcfunc->dbgnodes = cli_max_malloc(num * sizeof(*bcfunc->dbgnodes));
        if (!bcfunc->dbgnodes) {
            cli_errmsg("Unable to allocate memory for dbg nodes: %u\n", num * (uint32_t)sizeof(*bcfunc->dbgnodes));
            return CL_EMEM;
        }
        for (i = 0; (uint32_t)i < num; i++) {
            bcfunc->dbgnodes[i] = readNumber(buffer, &offset, len, &ok);
            if (!ok)
                return CL_EMALFDB;
        }
    }
    if (offset != len) {
        cli_errmsg("Trailing garbage in basicblock: %d extra bytes\n",
                   len - offset);
        return CL_EMALFDB;
    }
    bcfunc->numBytes = 0;
    bcfunc->insn_idx += BB->numInsts;
    return CL_SUCCESS;
}

enum parse_state {
    PARSE_BC_TYPES = 0,
    PARSE_BC_APIS,
    PARSE_BC_GLOBALS,
    PARSE_BC_LSIG,
    PARSE_MD_OPT_HEADER,
    PARSE_FUNC_HEADER,
    PARSE_BB,
    PARSE_SKIP
};

struct sigperf_elem {
    const char *bc_name;
    uint64_t usecs;
    unsigned long run_count;
    unsigned long match_count;
};

static int sigelem_comp(const void *a, const void *b)
{
    const struct sigperf_elem *ela = a;
    const struct sigperf_elem *elb = b;
    return elb->usecs / elb->run_count - ela->usecs / ela->run_count;
}

void cli_sigperf_print()
{
    struct sigperf_elem stats[MAX_TRACKED_BC], *elem = stats;
    int i, elems = 0, max_name_len = 0, name_len;

    if (!g_sigid || !g_sigevents) {
        cli_warnmsg("cli_sigperf_print: statistics requested but no bytecodes were loaded!\n");
        return;
    }

    memset(stats, 0, sizeof(stats));
    for (i = 0; i < MAX_TRACKED_BC; i++) {
        union ev_val val;
        uint32_t count;
        const char *name = cli_event_get_name(g_sigevents, i * BC_EVENTS_PER_SIG);
        cli_event_get(g_sigevents, i * BC_EVENTS_PER_SIG, &val, &count);
        if (!count) {
            if (name)
                cli_dbgmsg("No event triggered for %s\n", name);
            continue;
        }
        if (name)
            name_len = (int)strlen(name);
        else
            name_len = 0;
        if (name_len > max_name_len)
            max_name_len = name_len;
        elem->bc_name   = name ? name : "\"noname\"";
        elem->usecs     = val.v_int;
        elem->run_count = count;
        cli_event_get(g_sigevents, i * BC_EVENTS_PER_SIG + 1, &val, &count);
        elem->match_count = count;
        elem++;
        elems++;
    }
    if (max_name_len < (int)strlen("Bytecode name"))
        max_name_len = (int)strlen("Bytecode name");

    cli_qsort(stats, elems, sizeof(struct sigperf_elem), sigelem_comp);

    elem = stats;
    /* name runs matches microsecs avg */
    cli_infomsg(NULL, "%-*s %*s %*s %*s %*s\n", max_name_len, "Bytecode name",
                8, "#runs", 8, "#matches", 12, "usecs total", 9, "usecs avg");
    cli_infomsg(NULL, "%-*s %*s %*s %*s %*s\n", max_name_len, "=============",
                8, "=====", 8, "========", 12, "===========", 9, "=========");
    while (elem->run_count) {
        cli_infomsg(NULL, "%-*s %*lu %*lu %*" PRIu64 " %*.2f\n", max_name_len, elem->bc_name,
                    8, elem->run_count, 8, elem->match_count,
                    12, elem->usecs, 9, (double)elem->usecs / elem->run_count);
        elem++;
    }
}

static void sigperf_events_init(struct cli_bc *bc)
{
    int ret;
    char *bc_name;

    if (!g_sigevents)
        g_sigevents = cli_events_new(MAX_BC_SIGEVENT_ID);

    if (!g_sigevents) {
        cli_errmsg("No memory for events table\n");
        return;
    }

    if (g_sigid > MAX_BC_SIGEVENT_ID - BC_EVENTS_PER_SIG - 1) {
        cli_errmsg("sigperf_events_init: events table full. Increase MAX_TRACKED_BC\n");
        return;
    }

    if (!(bc_name = bc->lsig)) {
        if (!(bc_name = bc->hook_name)) {
            cli_dbgmsg("cli_event_define error for time event id %d\n", bc->sigtime_id);
            return;
        }
    }

    cli_dbgmsg("sigperf_events_init(): adding sig ids starting %u for %s\n", g_sigid, bc_name);

    /* register time event */
    bc->sigtime_id = g_sigid;
    ret            = cli_event_define(g_sigevents, g_sigid++, bc_name, ev_time, multiple_sum);
    if (ret) {
        cli_errmsg("sigperf_events_init: cli_event_define() error for time event id %d\n", bc->sigtime_id);
        bc->sigtime_id = MAX_BC_SIGEVENT_ID + 1;
        return;
    }

    /* register match count */
    bc->sigmatch_id = g_sigid;
    ret             = cli_event_define(g_sigevents, g_sigid++, bc_name, ev_int, multiple_sum);
    if (ret) {
        cli_errmsg("sigperf_events_init: cli_event_define() error for matches event id %d\n", bc->sigmatch_id);
        bc->sigmatch_id = MAX_BC_SIGEVENT_ID + 1;
        return;
    }
}

void cli_sigperf_events_destroy()
{
    cli_events_free(g_sigevents);
}

cl_error_t cli_bytecode_load(struct cli_bc *bc, FILE *f, struct cli_dbio *dbio, int trust, int sigperf)
{
    unsigned row = 0, current_func = 0, bb = 0;
    char *buffer;
    unsigned linelength = 0;
    char firstbuf[FILEBUFF];
    enum parse_state state;
    cl_error_t rc;
    int end = 0;

    memset(bc, 0, sizeof(*bc));
    cli_dbgmsg("Loading %s bytecode\n", trust ? "trusted" : "untrusted");
    bc->trusted = trust;
    if (!f && !dbio) {
        cli_errmsg("Unable to load bytecode (null file)\n");
        return CL_ENULLARG;
    }
    if (!cli_dbgets(firstbuf, FILEBUFF, f, dbio)) {
        cli_errmsg("Unable to load bytecode (empty file)\n");
        return CL_EMALFDB;
    }
    cli_chomp(firstbuf);
    rc    = parseHeader(bc, (unsigned char *)firstbuf, &linelength);
    state = PARSE_BC_LSIG;
    if (rc == CL_BREAK) {
        const char *len = strchr(firstbuf, ':');
        bc->state       = bc_skip;
        if (!linelength && len) {
            char *end;
            unsigned long parsed;
            errno = 0;
            parsed = strtoul(len + 1, &end, 10);
            if (!errno && end != len + 1 && *end == '\0' && parsed <= UINT_MAX)
                linelength = (unsigned)parsed;
        }
        if (!linelength)
            linelength = 4096;
        if (linelength < 4096)
            linelength = 4096;
        cli_dbgmsg("line: %d\n", linelength);
        state = PARSE_SKIP;
        rc    = CL_SUCCESS;
    }
    if (rc != CL_SUCCESS) {
        cli_errmsg("Error at bytecode line %u\n", row);
        return rc;
    }
    buffer = cli_max_malloc(linelength);
    if (!buffer) {
        cli_errmsg("Out of memory allocating line of length %u\n", linelength);
        return CL_EMEM;
    }
    while (cli_dbgets(buffer, linelength, f, dbio) && !end) {
        cli_chomp(buffer);
        row++;
        switch (state) {
            case PARSE_BC_LSIG:
                rc = parseLSig(bc, buffer);
#if 0
DEAD CODE
		if (rc == CL_BREAK) /* skip */ { //FIXME: parseLSig always returns CL_SUCCESS
		    bc->state = bc_skip;
		    state = PARSE_SKIP;
		    continue;
		}
		if (rc != CL_SUCCESS) { //FIXME: parseLSig always returns CL_SUCCESS
		    cli_errmsg("Error at bytecode line %u\n", row);
		    free(buffer);
		    return rc;
		}
#endif
                state = PARSE_BC_TYPES;
                break;
            case PARSE_BC_TYPES:
                rc = parseTypes(bc, (unsigned char *)buffer);
                if (rc != CL_SUCCESS) {
                    cli_errmsg("Error at bytecode line %u\n", row);
                    free(buffer);
                    return rc;
                }
                state = PARSE_BC_APIS;
                break;
            case PARSE_BC_APIS:
                rc = parseApis(bc, (unsigned char *)buffer);
                if (rc == CL_BREAK) /* skip */ {
                    bc->state = bc_skip;
                    state     = PARSE_SKIP;
                    continue;
                }
                if (rc != CL_SUCCESS) {
                    cli_errmsg("Error at bytecode line %u\n", row);
                    free(buffer);
                    return rc;
                }
                state = PARSE_BC_GLOBALS;
                break;
            case PARSE_BC_GLOBALS:
                rc = parseGlobals(bc, (unsigned char *)buffer);
                if (rc == CL_BREAK) /* skip */ {
                    bc->state = bc_skip;
                    state     = PARSE_SKIP;
                    continue;
                }
                if (rc != CL_SUCCESS) {
                    cli_errmsg("Error at bytecode line %u\n", row);
                    free(buffer);
                    return rc;
                }
                state = PARSE_MD_OPT_HEADER;
                break;
            case PARSE_MD_OPT_HEADER:
                if (buffer[0] == 'D') {
                    rc = parseMD(bc, (unsigned char *)buffer);
                    if (rc != CL_SUCCESS) {
                        cli_errmsg("Error at bytecode line %u\n", row);
                        free(buffer);
                        return rc;
                    }
                    break;
                }
                /* fall-through */
            case PARSE_FUNC_HEADER:
                if (*buffer == 'S') {
                    end = 1;
                    break;
                }
                rc = parseFunctionHeader(bc, current_func, (unsigned char *)buffer);
                if (rc != CL_SUCCESS) {
                    cli_errmsg("Error at bytecode line %u\n", row);
                    free(buffer);
                    return rc;
                }
                bb    = 0;
                state = PARSE_BB;
                break;
            case PARSE_BB:
                rc = parseBB(bc, current_func, bb++, (unsigned char *)buffer);
                if (rc != CL_SUCCESS) {
                    cli_errmsg("Error at bytecode line %u\n", row);
                    free(buffer);
                    return rc;
                }
                if (bb >= bc->funcs[current_func].numBB) {
                    if (bc->funcs[current_func].insn_idx != bc->funcs[current_func].numInsts) {
                        cli_errmsg("Parsed different number of instructions than declared: %u != %u\n",
                                   bc->funcs[current_func].insn_idx, bc->funcs[current_func].numInsts);
                        free(buffer);
                        return CL_EMALFDB;
                    }
                    cli_dbgmsg("Parsed %u BBs, %u instructions\n",
                               bb, bc->funcs[current_func].numInsts);
                    state = PARSE_FUNC_HEADER;
                    current_func++;
                }
                break;
            case PARSE_SKIP:
                /* stop at S (source code), readdb.c knows how to skip this one
                 * */
                if (buffer[0] == 'S')
                    end = 1;
                /* noop parse, but we need to use dbgets with dynamic buffer,
                 * otherwise we get 'Line too long for provided buffer' */
                break;
        }
    }
    free(buffer);
    cli_dbgmsg("Parsed %d functions\n", current_func);
    if (sigperf)
        sigperf_events_init(bc);
    if (current_func != bc->num_func && bc->state != bc_skip) {
        cli_errmsg("Loaded less functions than declared: %u vs. %u\n",
                   current_func, bc->num_func);
        return CL_EMALFDB;
    }
    return CL_SUCCESS;
}

static struct {
    enum bc_events id;
    const char *name;
    enum ev_type type;
    enum multiple_handling multiple;
} bc_events[] = {
    {BCEV_VIRUSNAME, "virusname", ev_string, multiple_last},
    {BCEV_EXEC_RETURNVALUE, "returnvalue", ev_int, multiple_last},
    {BCEV_WRITE, "bcapi_write", ev_data_fast, multiple_sum},
    {BCEV_OFFSET, "read offset", ev_int, multiple_sum},
    {BCEV_READ, "read data", ev_data_fast, multiple_sum},
    //{BCEV_READ, "read data", ev_data, multiple_concat},
    {BCEV_DBG_STR, "debug message", ev_data_fast, multiple_sum},
    {BCEV_DBG_INT, "debug int", ev_int, multiple_sum},
    {BCEV_MEM_1, "memmem 1", ev_data_fast, multiple_sum},
    {BCEV_MEM_2, "memmem 2", ev_data_fast, multiple_sum},
    {BCEV_FIND, "find", ev_data_fast, multiple_sum},
    {BCEV_EXTRACTED, "extracted files", ev_int, multiple_sum},
    {BCEV_READ_ERR, "read errors", ev_int, multiple_sum},
    {BCEV_DISASM_FAIL, "disasm fails", ev_int, multiple_sum},
    {BCEV_EXEC_TIME, "bytecode execute", ev_time, multiple_sum}};

static int register_events(cli_events_t *ev)
{
    size_t i;
    for (i = 0; i < sizeof(bc_events) / sizeof(bc_events[0]); i++) {
        if (cli_event_define(ev, bc_events[i].id, bc_events[i].name, bc_events[i].type,
                             bc_events[i].multiple) == -1)
            return -1;
    }
    return 0;
}

cl_error_t cli_bytecode_run(const struct cli_all_bc *bcs, const struct cli_bc *bc, struct cli_bc_ctx *ctx)
{
    cl_error_t ret = CL_SUCCESS;
    cl_error_t output_ret = CL_SUCCESS;
    struct cli_bc_inst inst;
    struct cli_bc_func func;
    cli_events_t *jit_ev = NULL, *interp_ev = NULL;

    bool test_mode = 0;
    cli_ctx *cctx;

    if (!bcs || !ctx || !ctx->bc || !ctx->func)
        return CL_ENULLARG;
    cctx = (cli_ctx *)ctx->ctx;
    if (ctx->numParams && (!ctx->values || !ctx->operands))
        return CL_ENULLARG;

    if (cctx && cctx->engine->bytecode_mode == CL_BYTECODE_MODE_TEST)
        test_mode = true;

    if (bc->state == bc_loaded) {
        cli_errmsg("bytecode has to be prepared either for interpreter or JIT!\n");
        return CL_EARG;
    }
    if (bc->state == bc_disabled) {
        cli_dbgmsg("bytecode triggered but running bytecodes is disabled\n");
        if (cctx) {
            cli_mark_scan_incomplete(cctx, "bytecode runtime is unavailable");
            if (cctx->fmap)
                cctx->fmap->dont_cache_flag = 1;
        }
        return CL_EBYTECODE;
    }
    if (cctx)
        cli_event_time_start(cctx->perf, PERFT_BYTECODE);
    ctx->env = &bcs->env;
    context_safe(ctx);
    if (test_mode) {
        jit_ev    = cli_events_new(BCEV_LASTEVENT);
        interp_ev = cli_events_new(BCEV_LASTEVENT);
        if (!jit_ev || !interp_ev) {
            cli_events_free(jit_ev);
            cli_events_free(interp_ev);
            return CL_EMEM;
        }
        if (register_events(jit_ev) == -1 ||
            register_events(interp_ev) == -1) {
            cli_events_free(jit_ev);
            cli_events_free(interp_ev);
            return CL_EBYTECODE_TESTFAIL;
        }
    }
    cli_event_time_start(g_sigevents, bc->sigtime_id);
    if (bc->state == bc_interp || test_mode) {
        ctx->bc_events = interp_ev;
        memset(&func, 0, sizeof(func));
        func.numInsts     = 1;
        func.numValues    = 1;
        func.numConstants = 0;
        func.numBytes     = ctx->bytes;
        memset(ctx->values + ctx->bytes - 8, 0, 8);

        inst.opcode        = OP_BC_CALL_DIRECT;
        inst.interp_op     = OP_BC_CALL_DIRECT * 5;
        inst.dest          = func.numArgs;
        inst.type          = 0;
        inst.u.ops.numOps  = ctx->numParams;
        inst.u.ops.funcid  = ctx->funcid;
        inst.u.ops.ops     = ctx->operands;
        inst.u.ops.opsizes = ctx->opsizes;
        cli_dbgmsg("Bytecode %u: executing in interpreter mode\n", bc->id);

        ctx->on_jit = 0;

        cli_event_time_start(interp_ev, BCEV_EXEC_TIME);
        ret = cli_vm_execute(ctx->bc, ctx, &func, &inst);
        cli_event_time_stop(interp_ev, BCEV_EXEC_TIME);

        cli_event_int(interp_ev, BCEV_EXEC_RETURNVALUE, ret);
        cli_event_string(interp_ev, BCEV_VIRUSNAME, ctx->virname);

        /* need to be called here to catch any extracted but not yet scanned files */
        if (ctx->outfd != -1 && (ret != CL_VIRUS)) {
            output_ret = (cl_error_t)cli_bcapi_extract_new(ctx, -1);
            if (output_ret == (cl_error_t)-1)
                output_ret = CL_EWRITE;
        }
    }
    if (bc->state == bc_jit || test_mode) {
        if (test_mode) {
            ctx->off = 0;
        }
        ctx->bc_events = jit_ev;
        cli_dbgmsg("Bytecode %u: executing in JIT mode\n", bc->id);

        ctx->on_jit = 1;
        cli_event_time_start(jit_ev, BCEV_EXEC_TIME);
        ret = cli_vm_execute_jit(bcs, ctx, &bc->funcs[ctx->funcid]);
        cli_event_time_stop(jit_ev, BCEV_EXEC_TIME);

        cli_event_int(jit_ev, BCEV_EXEC_RETURNVALUE, ret);
        cli_event_string(jit_ev, BCEV_VIRUSNAME, ctx->virname);

        /* need to be called here to catch any extracted but not yet scanned files */
        if (ctx->outfd != -1 && (ret != CL_VIRUS)) {
            cl_error_t extract_ret = (cl_error_t)cli_bcapi_extract_new(ctx, -1);
            if (extract_ret == (cl_error_t)-1)
                extract_ret = CL_EWRITE;
            if (output_ret == CL_SUCCESS)
                output_ret = extract_ret;
        }
    }
    if (output_ret != CL_SUCCESS &&
        (ret == CL_SUCCESS || ret == CL_VERIFIED || ret == CL_BREAK))
        ret = output_ret;
    cli_event_time_stop(g_sigevents, bc->sigtime_id);
    if (ctx->virname)
        cli_event_count(g_sigevents, bc->sigmatch_id);

    if (test_mode) {
        unsigned interp_errors = cli_event_errors(interp_ev);
        unsigned jit_errors    = cli_event_errors(jit_ev);
        unsigned interp_warns = 0, jit_warns = 0;
        bool ok = true;
        enum bc_events evid;

        if (interp_errors || jit_errors) {
            cli_infomsg(cctx, "bytecode %d encountered %u JIT and %u interpreter errors\n",
                        bc->id, interp_errors, jit_errors);
            ok = false;
        }
        if (!ctx->no_diff && cli_event_diff_all(interp_ev, jit_ev, NULL)) {
            cli_infomsg(cctx, "bytecode %d execution different with JIT and interpreter, see --debug for details\n",
                        bc->id);
            ok = false;
        }
        for (evid = BCEV_API_WARN_BEGIN + 1; evid < BCEV_API_WARN_END; evid++) {
            union ev_val v;
            uint32_t count = 0;
            cli_event_get(interp_ev, evid, &v, &count);
            interp_warns += count;
            count = 0;
            cli_event_get(jit_ev, evid, &v, &count);
            jit_warns += count;
        }
        if (interp_warns || jit_warns) {
            cli_infomsg(cctx, "bytecode %d encountered %u JIT and %u interpreter warnings\n",
                        bc->id, interp_warns, jit_warns);
            ok = false;
        }
        /*cli_event_debug(jit_ev, BCEV_EXEC_TIME);
        cli_event_debug(interp_ev, BCEV_EXEC_TIME);
        cli_event_debug(g_sigevents, bc->sigtime_id);*/
        if (!ok) {
            cli_events_free(jit_ev);
            cli_events_free(interp_ev);
            return CL_EBYTECODE_TESTFAIL;
        }
    }
    cli_events_free(jit_ev);
    cli_events_free(interp_ev);
    if (cctx)
        cli_event_time_stop(cctx->perf, PERFT_BYTECODE);
    return ret;
}

uint64_t cli_bytecode_context_getresult_int(struct cli_bc_ctx *ctx)
{
    return *(uint32_t *)ctx->values; /*XXX*/
}

void cli_bytecode_destroy(struct cli_bc *bc)
{
    unsigned i, j, k;
    free(bc->metadata.compiler);
    free(bc->metadata.sigmaker);

    if (bc->funcs) {
        for (i = 0; i < bc->num_func; i++) {
            struct cli_bc_func *f = &bc->funcs[i];
            if (!f)
                continue;
            free(f->types);

            for (j = 0; j < f->numBB; j++) {
                struct cli_bc_bb *BB = &f->BB[j];
                for (k = 0; k < BB->numInsts; k++) {
                    struct cli_bc_inst *ii = &BB->insts[k];
                    if (operand_counts[ii->opcode] > 3 ||
                        ii->opcode == OP_BC_CALL_DIRECT || ii->opcode == OP_BC_CALL_API) {
                        free(ii->u.ops.ops);
                        free(ii->u.ops.opsizes);
                    }
                }
            }
            free(f->BB);
            free(f->allinsts);
            free(f->constants);
        }
        free(bc->funcs);
    }
    if (bc->types) {
        for (i = NUM_STATIC_TYPES; i < bc->num_types; i++) {
            if (bc->types[i].containedTypes)
                free(bc->types[i].containedTypes);
        }
        free(bc->types);
    }

    if (bc->globals) {
        for (i = 0; i < bc->num_globals; i++) {
            free(bc->globals[i]);
        }
        free(bc->globals);
    }
    if (bc->dbgnodes) {
        for (i = 0; i < bc->dbgnode_cnt; i++) {
            for (j = 0; j < bc->dbgnodes[i].numelements; j++) {
                struct cli_bc_dbgnode_element *el = &bc->dbgnodes[i].elements[j];
                if (el && el->string)
                    free(el->string);
            }
        }
        free(bc->dbgnodes);
    }
    free(bc->globaltys);
    if (bc->uses_apis)
        cli_bitset_free(bc->uses_apis);
    free(bc->lsig);
    free(bc->hook_name);
    free(bc->globalBytes);
    memset(bc, 0, sizeof(*bc));
}

#define MAP(val)                                                                                                            \
    do {                                                                                                                    \
        operand_t o = val;                                                                                                  \
        if (o & 0x80000000) {                                                                                               \
            o &= 0x7fffffff;                                                                                                \
            if (o >= bc->num_globals) {                                                                                     \
                cli_errmsg("bytecode: global out of range: %u >= %u, for instruction %u in function %u\n",                  \
                           o, (unsigned)bc->num_globals, j, i);                                                             \
                free(map);                                                                                                  \
                free(gmap);                                                                                                 \
                return CL_EBYTECODE;                                                                                        \
            }                                                                                                               \
            val = 0x80000000 | gmap[o];                                                                                     \
            break;                                                                                                          \
        }                                                                                                                   \
        if (o >= totValues) {                                                                                               \
            cli_errmsg("bytecode: operand out of range: %u > %u, for instruction %u in function %u\n", o, totValues, j, i); \
            free(map);                                                                                                      \
            free(gmap);                                                                                                     \
            return CL_EBYTECODE;                                                                                            \
        }                                                                                                                   \
        val = map[o];                                                                                                       \
    } while (0)

#define MAPPTR(val)                                                   \
    {                                                                 \
        if ((val < bcfunc->numValues) && bcfunc->types[val] & 0x8000) \
            val = map[val] | 0x40000000;                              \
        else                                                          \
            MAP(val);                                                 \
    }

static inline int64_t ptr_compose(int32_t id, uint32_t offset)
{
    uint64_t i = id;
    return (i << 32) | offset;
}

static inline int get_geptypesize(const struct cli_bc *bc, uint16_t tid)
{
    const struct cli_bc_type *ty;
    if (tid >= bc->num_types + 64) {
        cli_errmsg("bytecode: typeid out of range %u >= %u\n", tid, bc->num_types);
        return -1;
    }
    if (tid <= 64) {
        cli_errmsg("bytecode: invalid type for gep (%u)\n", tid);
        return -1;
    }
    ty = &bc->types[tid - 65];
    if (ty->kind != DPointerType) {
        cli_errmsg("bytecode: invalid gep type, must be pointer: %u\n", tid);
        return -1;
    }
    return typesize(bc, ty->containedTypes[0]);
}

static int calc_gepz(struct cli_bc *bc, struct cli_bc_func *func, uint16_t tid, operand_t op)
{
    unsigned off = 0, i;
    uint32_t *gepoff;
    const struct cli_bc_type *ty;
    if (tid >= bc->num_types + 64) {
        cli_errmsg("bytecode: typeid out of range %u >= %u\n", tid, bc->num_types);
        return -1;
    }
    if (tid <= 65) {
        cli_errmsg("bytecode: invalid type for gep (%u)\n", tid);
        return -1;
    }
    ty = &bc->types[tid - 65];
    if (ty->kind != DPointerType || ty->containedTypes[0] < 65) {
        cli_errmsg("bytecode: invalid gep type, must be pointer to nonint: %u\n", tid);
        return -1;
    }
    ty = &bc->types[ty->containedTypes[0] - 65];
    if (ty->kind != DStructType && ty->kind != DPackedStructType)
        return 0;
    if ((op & 0x80000000) || op < func->numValues ||
        op - func->numValues >= func->numConstants) {
        cli_errmsg("bytecode: gep offset is not a valid constant\n");
        return -1;
    }
    gepoff = (uint32_t *)&func->constants[op - func->numValues];
    if (*gepoff >= ty->numElements) {
        cli_errmsg("bytecode: gep offset out of range: %d >= %d\n", (uint32_t)*gepoff, ty->numElements);
        return -1;
    }
    for (i = 0; i < *gepoff; i++) {
        off += typesize(bc, ty->containedTypes[i]);
    }
    *gepoff = off;
    return 1;
}

static cl_error_t cli_bytecode_prepare_interpreter(struct cli_bc *bc)
{
    unsigned i, j, k;
    uint64_t *gmap;
    size_t global_size = 0, next_size;
    unsigned bcglobalid = cli_apicall_maxglobal - _FIRST_GLOBAL + 2;
    cl_error_t ret      = CL_SUCCESS;
    bc->numGlobalBytes  = 0;
    if (bc->num_globals > CLI_MAX_ALLOCATION / sizeof(*gmap)) {
        cli_errmsg("interpreter: global map is too large: %zu\n", bc->num_globals);
        return CL_EMEM;
    }
    gmap                = cli_max_malloc(bc->num_globals * sizeof(*gmap));
    if (!gmap) {
        cli_errmsg("interpreter: Unable to allocate memory for global map: %zu\n", bc->num_globals * sizeof(*gmap));
        return CL_EMEM;
    }
    for (j = 0; j < bc->num_globals; j++) {
        uint16_t ty     = bc->globaltys[j];
        unsigned align  = typealign(bc, ty);
        unsigned size   = typesize(bc, ty);
        if (cli_bytecode_layout_size_add(global_size, align, size, &next_size) != CL_SUCCESS) {
            cli_errmsg("interpreter: global layout exceeds the allocation limit\n");
            free(gmap);
            return CL_ERESOURCE;
        }
        gmap[j]    = global_size;
        global_size = next_size;
    }
    bc->numGlobalBytes = (uint32_t)global_size;
    if (bc->numGlobalBytes) {
        bc->globalBytes = cli_max_calloc(1, bc->numGlobalBytes);
        if (!bc->globalBytes) {
            cli_errmsg("interpreter: Unable to allocate memory for globalBytes: %u\n", bc->numGlobalBytes);
            free(gmap);
            return CL_EMEM;
        }
    } else
        bc->globalBytes = NULL;

    for (j = 0; j < bc->num_globals; j++) {
        struct cli_bc_type *ty;
        if (bc->globaltys[j] < 65)
            continue;
        ty = &bc->types[bc->globaltys[j] - 65];
        switch (ty->kind) {
            case DPointerType: {
                uint64_t ptr;
                if (bc->globals[j][1] >= _FIRST_GLOBAL) {
                    ptr = ptr_compose(bc->globals[j][1] - _FIRST_GLOBAL + 1,
                                      bc->globals[j][0]);
                } else {
                    if (bc->globals[j][1] >= bc->num_globals)
                        continue;
                    ptr = ptr_compose(bcglobalid,
                                      gmap[bc->globals[j][1]] + bc->globals[j][0]);
                }
                memcpy(&bc->globalBytes[gmap[j]], &ptr, sizeof(ptr));
                break;
            }
            case DArrayType: {
                unsigned elsize, i, off = gmap[j];
                /* TODO: support other than ints in arrays */
                elsize = typesize(bc, ty->containedTypes[0]);
                switch (elsize) {
                    case 1:
                        for (i = 0; i < ty->numElements; i++)
                            bc->globalBytes[off + i] = bc->globals[j][i];
                        break;
                    case 2:
                        for (i = 0; i < ty->numElements; i++) {
                            uint16_t value = (uint16_t)bc->globals[j][i];
                            memcpy(&bc->globalBytes[off + i * 2], &value, sizeof(value));
                        }
                        break;
                    case 4:
                        for (i = 0; i < ty->numElements; i++) {
                            uint32_t value = (uint32_t)bc->globals[j][i];
                            memcpy(&bc->globalBytes[off + i * 4], &value, sizeof(value));
                        }
                        break;
                    case 8:
                        for (i = 0; i < ty->numElements; i++) {
                            uint64_t value = bc->globals[j][i];
                            memcpy(&bc->globalBytes[off + i * 8], &value, sizeof(value));
                        }
                        break;
                    default:
                        cli_dbgmsg("interpreter: unsupported elsize: %u\n", elsize);
                }
                break;
            }
            default:
                /*TODO*/
                if (!bc->globals[j][1])
                    continue; /* null */
                break;
        }
    }

    for (i = 0; i < bc->num_func && ret == CL_SUCCESS; i++) {
        struct cli_bc_func *bcfunc = &bc->funcs[i];
        uint64_t total_values      = (uint64_t)bcfunc->numValues +
                                     (uint64_t)bcfunc->numConstants +
                                     (uint64_t)bc->num_globals;
        size_t function_size = 0, next_size;
        unsigned totValues;
        unsigned *map;
        if (total_values > UINT_MAX ||
            total_values > CLI_MAX_ALLOCATION / sizeof(*map)) {
            cli_errmsg("interpreter: value map is too large\n");
            free(gmap);
            return CL_EMEM;
        }
        totValues = (unsigned)total_values;
        map       = cli_max_malloc(sizeof(*map) * (size_t)totValues);
        if (!map) {
            cli_errmsg("interpreter: Unable to allocate memory for map: %zu\n", sizeof(*map) * (size_t)totValues);
            free(gmap);
            return CL_EMEM;
        }
        for (j = 0; j < bcfunc->numValues; j++) {
            uint16_t ty = bcfunc->types[j];
            unsigned align;
            unsigned size;

            align = typealign(bc, ty);
            size  = typesize(bc, ty);
            if (cli_bytecode_layout_size_add(function_size, align, size, &next_size) != CL_SUCCESS) {
                cli_errmsg("interpreter: function value layout exceeds the allocation limit\n");
                free(map);
                free(gmap);
                return CL_ERESOURCE;
            }
            map[j]      = (unsigned)(next_size - size);
            function_size = next_size;
        }
        if (cli_bytecode_layout_size_add(function_size, 8, 0, &next_size) != CL_SUCCESS) {
            cli_errmsg("interpreter: function value alignment exceeds the allocation limit\n");
            free(map);
            free(gmap);
            return CL_ERESOURCE;
        }
        function_size = next_size;
        for (j = 0; j < bcfunc->numConstants; j++) {
            map[bcfunc->numValues + j] = (unsigned)function_size;
            if (cli_bytecode_layout_size_add(function_size, 1, 8, &next_size) != CL_SUCCESS) {
                cli_errmsg("interpreter: function constant layout exceeds the allocation limit\n");
                free(map);
                free(gmap);
                return CL_ERESOURCE;
            }
            function_size = next_size;
        }
        bcfunc->numBytes = (uint32_t)function_size;
        for (j = 0; j < bcfunc->numInsts && ret == CL_SUCCESS; j++) {
            struct cli_bc_inst *inst = &bcfunc->allinsts[j];
            if (inst->opcode != OP_BC_JMP && inst->opcode != OP_BC_BRANCH &&
                inst->opcode != OP_BC_RET && inst->opcode != OP_BC_RET_VOID) {
                if (inst->dest >= totValues) {
                    cli_errmsg("bytecode: destination out of range: %u >= %u, for instruction %u in function %u\n",
                               inst->dest, totValues, j, i);
                    free(map);
                    free(gmap);
                    return CL_EBYTECODE;
                }
                inst->dest = map[inst->dest];
            }
            switch (inst->opcode) {
                case OP_BC_ADD:
                case OP_BC_SUB:
                case OP_BC_MUL:
                case OP_BC_UDIV:
                case OP_BC_SDIV:
                case OP_BC_UREM:
                case OP_BC_SREM:
                case OP_BC_SHL:
                case OP_BC_LSHR:
                case OP_BC_ASHR:
                case OP_BC_AND:
                case OP_BC_OR:
                case OP_BC_XOR:
                case OP_BC_ICMP_EQ:
                case OP_BC_ICMP_NE:
                case OP_BC_ICMP_UGT:
                case OP_BC_ICMP_UGE:
                case OP_BC_ICMP_ULT:
                case OP_BC_ICMP_ULE:
                case OP_BC_ICMP_SGT:
                case OP_BC_ICMP_SGE:
                case OP_BC_ICMP_SLT:
                case OP_BC_ICMP_SLE:
                case OP_BC_COPY:
                case OP_BC_STORE:
                    MAP(inst->u.binop[0]);
                    MAP(inst->u.binop[1]);
                    break;
                case OP_BC_SEXT:
                case OP_BC_ZEXT:
                case OP_BC_TRUNC:
                    MAP(inst->u.cast.source);
                    break;
                case OP_BC_BRANCH:
                    MAP(inst->u.branch.condition);
                    break;
                case OP_BC_JMP:
                    break;
                case OP_BC_RET:
                    MAP(inst->u.unaryop);
                    break;
                case OP_BC_SELECT:
                    MAP(inst->u.three[0]);
                    MAP(inst->u.three[1]);
                    MAP(inst->u.three[2]);
                    break;
                case OP_BC_CALL_API: /* fall-through */
                case OP_BC_CALL_DIRECT: {
                    struct cli_bc_func *target = NULL;
                    if (inst->opcode == OP_BC_CALL_DIRECT) {
                        if (inst->u.ops.funcid >= bc->num_func) {
                            cli_errmsg("bytecode: called function out of range: %u >= %u\n", inst->u.ops.funcid, bc->num_func);
                            ret = CL_EBYTECODE;
                        } else {
                            target = &bc->funcs[inst->u.ops.funcid];
                        }
                        if (ret == CL_SUCCESS && inst->u.ops.numOps != target->numArgs) {
                            cli_errmsg("bytecode: call operands don't match function prototype\n");
                            ret = CL_EBYTECODE;
                        }
                    } else {
                        /* APIs have at most 2 parameters always */
                        if (inst->u.ops.numOps > 5) {
                            cli_errmsg("bytecode: call operands don't match function prototype\n");
                            ret = CL_EBYTECODE;
                        }
                    }
                    if (ret != CL_SUCCESS)
                        break;
                    if (inst->u.ops.numOps > 0) {
                        inst->u.ops.opsizes = cli_max_malloc(sizeof(*inst->u.ops.opsizes) * inst->u.ops.numOps);
                        if (!inst->u.ops.opsizes) {
                            cli_errmsg("Out of memory when allocating operand sizes\n");
                            ret = CL_EMEM;
                            break;
                        }
                    } else {
                        inst->u.ops.opsizes = NULL;
                        break;
                    }
                    for (k = 0; k < inst->u.ops.numOps; k++) {
                        MAPPTR(inst->u.ops.ops[k]);
                        if (inst->opcode == OP_BC_CALL_DIRECT)
                            inst->u.ops.opsizes[k] = typesize(bc, target->types[k]);
                        else
                            inst->u.ops.opsizes[k] = 32; /*XXX*/
                    }
                    break;
                }
                case OP_BC_LOAD:
                    MAPPTR(inst->u.unaryop);
                    break;
                case OP_BC_GEP1:
                    if (inst->u.three[1] & 0x80000000 ||
                        bcfunc->types[inst->u.binop[1]] & 0x8000) {
                        cli_errmsg("bytecode: gep1 of alloca is not allowed\n");
                        ret = CL_EBYTECODE;
                    }
                    if (ret != CL_SUCCESS)
                        break;
                    MAP(inst->u.three[1]);
                    MAP(inst->u.three[2]);
                    inst->u.three[0] = get_geptypesize(bc, inst->u.three[0]);
                    if ((int)(inst->u.three[0]) == -1)
                        ret = CL_EBYTECODE;
                    break;
                case OP_BC_GEPZ:
                    /*three[0] is the type*/
                    if (inst->u.three[1] & 0x80000000 ||
                        bcfunc->types[inst->u.three[1]] & 0x8000)
                        inst->interp_op = 5 * (inst->interp_op / 5);
                    else
                        inst->interp_op = 5 * (inst->interp_op / 5) + 3;
                    MAP(inst->u.three[1]);
                    if (calc_gepz(bc, bcfunc, inst->u.three[0], inst->u.three[2]) == -1)
                        ret = CL_EBYTECODE;
                    if (ret == CL_SUCCESS)
                        MAP(inst->u.three[2]);
                    break;
                    /*		case OP_BC_GEPN:
                    *TODO
                    break;*/
                case OP_BC_MEMSET:
                case OP_BC_MEMCPY:
                case OP_BC_MEMMOVE:
                case OP_BC_MEMCMP:
                    MAPPTR(inst->u.three[0]);
                    MAPPTR(inst->u.three[1]);
                    MAP(inst->u.three[2]);
                    break;
                case OP_BC_RET_VOID:
                case OP_BC_ISBIGENDIAN:
                case OP_BC_ABORT:
                    /* no operands */
                    break;
                case OP_BC_BSWAP16:
                case OP_BC_BSWAP32:
                case OP_BC_BSWAP64:
                    MAP(inst->u.unaryop);
                    break;
                case OP_BC_PTRDIFF32:
                    MAPPTR(inst->u.binop[0]);
                    MAPPTR(inst->u.binop[1]);
                    break;
                case OP_BC_PTRTOINT64:
                    MAPPTR(inst->u.unaryop);
                    break;
                default:
                    cli_warnmsg("Bytecode: unhandled opcode: %d\n", inst->opcode);
                    ret = CL_EBYTECODE;
            }
        }
        if (map)
            free(map);
    }
    free(gmap);
    bc->state = bc_interp;
    return ret;
}

static cl_error_t add_selfcheck(struct cli_all_bc *bcs)
{
    struct cli_bc_func *func;
    struct cli_bc_inst *inst;
    struct cli_bc *bc;

    bcs->all_bcs = cli_safer_realloc_or_free(bcs->all_bcs, sizeof(*bcs->all_bcs) * (bcs->count + 1));
    if (!bcs->all_bcs) {
        cli_errmsg("cli_loadcbc: Can't allocate memory for bytecode entry\n");
        return CL_EMEM;
    }
    bc = &bcs->all_bcs[bcs->count++];
    memset(bc, 0, sizeof(*bc));

    bc->trusted     = 1;
    bc->num_globals = 1;
    bc->globals     = cli_max_calloc(1, sizeof(*bc->globals));
    if (!bc->globals) {
        cli_errmsg("Failed to allocate memory for globals\n");
        return CL_EMEM;
    }
    bc->globals[0] = cli_max_calloc(1, sizeof(*bc->globals[0]));
    if (!bc->globals[0]) {
        cli_errmsg("Failed to allocate memory for globals\n");
        return CL_EMEM;
    }
    bc->globaltys = cli_max_calloc(1, sizeof(*bc->globaltys));
    if (!bc->globaltys) {
        cli_errmsg("Failed to allocate memory for globaltypes\n");
        return CL_EMEM;
    }
    bc->globaltys[0] = 32;
    *bc->globals[0]  = 0;
    bc->id           = ~0;
    bc->kind         = 0;
    bc->num_types    = 5;
    bc->num_func     = 1;
    bc->funcs        = cli_max_calloc(1, sizeof(*bc->funcs));
    if (!bc->funcs) {
        cli_errmsg("Failed to allocate memory for func\n");
        return CL_EMEM;
    }
    func               = bc->funcs;
    func->numInsts     = 2;
    func->numLocals    = 1;
    func->numValues    = 1;
    func->numConstants = 1;
    func->numBB        = 1;
    func->returnType   = 32;
    func->types        = cli_max_calloc(1, sizeof(*func->types));
    if (!func->types) {
        cli_errmsg("Failed to allocate memory for types\n");
        return CL_EMEM;
    }
    func->types[0] = 32;
    func->BB       = cli_max_calloc(1, sizeof(*func->BB));
    if (!func->BB) {
        cli_errmsg("Failed to allocate memory for BB\n");
        return CL_EMEM;
    }
    func->allinsts = cli_max_calloc(2, sizeof(*func->allinsts));
    if (!func->allinsts) {
        cli_errmsg("Failed to allocate memory for insts\n");
        return CL_EMEM;
    }
    func->BB->numInsts = 2;
    func->BB->insts    = func->allinsts;
    func->constants    = cli_max_calloc(1, sizeof(*func->constants));
    if (!func->constants) {
        cli_errmsg("Failed to allocate memory for constants\n");
        return CL_EMEM;
    }
    func->constants[0] = 0xf00d;
    inst               = func->allinsts;

    inst->opcode        = OP_BC_CALL_API;
    inst->u.ops.numOps  = 1;
    inst->u.ops.opsizes = NULL;
    inst->u.ops.ops     = cli_max_calloc(1, sizeof(*inst->u.ops.ops));
    if (!inst->u.ops.ops) {
        cli_errmsg("Failed to allocate memory for instructions\n");
        return CL_EMEM;
    }
    inst->u.ops.ops[0] = 1;
    inst->u.ops.funcid = 18; /* test2 */
    inst->dest         = 0;
    inst->type         = 32;
    inst->interp_op    = inst->opcode * 5 + 3;

    inst            = &func->allinsts[1];
    inst->opcode    = OP_BC_RET;
    inst->type      = 32;
    inst->u.unaryop = 0;
    inst->interp_op = inst->opcode * 5;

    bc->state = bc_loaded;
    return CL_SUCCESS;
}

static cl_error_t run_selfcheck(struct cli_all_bc *bcs)
{
    struct cli_bc_ctx *ctx;
    struct cli_bc *bc = &bcs->all_bcs[bcs->count - 1];
    cl_error_t rc;
    if (bc->state != bc_jit && bc->state != bc_interp) {
        cli_errmsg("Failed to prepare selfcheck bytecode\n");
        return CL_EBYTECODE;
    }
    ctx = cli_bytecode_context_alloc();
    if (!ctx) {
        cli_errmsg("Failed to allocate bytecode context\n");
        return CL_EMEM;
    }
    cli_bytecode_context_setfuncid(ctx, bc, 0);

    cli_dbgmsg("bytecode self test running\n");
    ctx->bytecode_timeout = 0;
    rc                    = cli_bytecode_run(bcs, bc, ctx);
    cli_bytecode_context_destroy(ctx);
    if (rc != CL_SUCCESS) {
        cli_errmsg("bytecode self test failed: %s\n",
                   cl_strerror(rc));
    } else {
        cli_dbgmsg("bytecode self test succeeded\n");
    }
    return rc;
}

static cl_error_t selfcheck(bool jit, struct cli_bcengine *engine)
{
    struct cli_all_bc bcs;
    cl_error_t rc;

    memset(&bcs, 0, sizeof(bcs));
    bcs.all_bcs = NULL;
    bcs.count   = 0;
    bcs.engine  = engine;
    rc          = add_selfcheck(&bcs);
    if (rc == CL_SUCCESS) {
        if (jit) {
            if (!bcs.engine) {
                cli_dbgmsg("bytecode: JIT disabled\n");
                rc = CL_BREAK; /* no JIT - not fatal */
            } else {
                rc = cli_bytecode_prepare_jit(&bcs);
            }
        } else {
            rc = cli_bytecode_prepare_interpreter(bcs.all_bcs);
        }
        if (rc == CL_SUCCESS)
            rc = run_selfcheck(&bcs);
        if (rc == CL_BREAK)
            rc = CL_SUCCESS;
    }
    cli_bytecode_destroy(bcs.all_bcs);
    free(bcs.all_bcs);
    cli_bytecode_done_jit(&bcs, 1);
    if (rc != CL_SUCCESS) {
        cli_errmsg("Bytecode: failed to run selfcheck in %s mode: %s\n",
                   jit ? "JIT" : "interpreter", cl_strerror(rc));
    }
    return rc;
}

static int set_mode(struct cl_engine *engine, enum bytecode_mode mode)
{
    if (engine->bytecode_mode == mode)
        return 0;
    if (engine->bytecode_mode == CL_BYTECODE_MODE_OFF) {
        cli_errmsg("bytecode: already turned off, can't turn it on again!\n");
        return -1;
    }
    cli_dbgmsg("Bytecode: mode changed to %d\n", mode);
    if (engine->bytecode_mode == CL_BYTECODE_MODE_TEST) {
        if (mode == CL_BYTECODE_MODE_OFF || have_clamjit()) {
            cli_errmsg("bytecode: in test mode but JIT/bytecode is about to be disabled: %d\n", mode);
            engine->bytecode_mode = mode;
            return -1;
        }
        return 0;
    }
    if (engine->bytecode_mode == CL_BYTECODE_MODE_JIT) {
        cli_errmsg("bytecode: in JIT mode but JIT is about to be disabled: %d\n", mode);
        engine->bytecode_mode = mode;
        return -1;
    }
    engine->bytecode_mode = mode;
    return 0;
}

/* runs the first bytecode of the specified kind, or the builtin one if no
 * bytecode of that kind is loaded */
static cl_error_t run_builtin_or_loaded(struct cli_all_bc *bcs, uint8_t kind, const char *builtin_cbc, struct cli_bc_ctx *ctx, const char *desc)
{
    unsigned i, builtin = 0, rc = 0;
    struct cli_bc *bc = NULL;

    for (i = 0; i < bcs->count; i++) {
        bc = &bcs->all_bcs[i];
        if (bc->kind == kind)
            break;
    }
    if (i == bcs->count)
        bc = NULL;
    if (!bc) {
        /* no loaded bytecode found, load the builtin one! */
        struct cli_dbio dbio;
        bc = cli_max_calloc(1, sizeof(*bc));
        if (!bc) {
            cli_errmsg("Out of memory allocating bytecode\n");
            return CL_EMEM;
        }
        builtin = 1;

        memset(&dbio, 0, sizeof(dbio));
        dbio.usebuf = 1;
        dbio.bufpt = dbio.buf = (char *)builtin_cbc;
        dbio.bufsize          = strlen(builtin_cbc) + 1;
        if (!dbio.bufsize || dbio.bufpt[dbio.bufsize - 2] != '\n') {
            cli_errmsg("Invalid builtin bytecode: missing terminator\n");
            free(bc);
            return CL_EMALFDB;
        }

        rc = cli_bytecode_load(bc, NULL, &dbio, 1, 0);
        if (rc) {
            cli_errmsg("Failed to load builtin %s bytecode\n", desc);
            free(bc);
            return rc;
        }
    }
    rc = cli_bytecode_prepare_interpreter(bc);
    if (rc) {
        cli_errmsg("Failed to prepare %s %s bytecode for interpreter: %s\n",
                   builtin ? "builtin" : "loaded", desc, cl_strerror(rc));
    }
    if (bc->state != bc_interp) {
        cli_errmsg("Failed to prepare %s %s bytecode for interpreter\n",
                   builtin ? "builtin" : "loaded", desc);
        rc = CL_EMALFDB;
    }
    if (!rc) {
        cli_bytecode_context_setfuncid(ctx, bc, 0);
        cli_dbgmsg("Bytecode: %s running (%s)\n", desc,
                   builtin ? "builtin" : "loaded");
        rc = cli_bytecode_run(bcs, bc, ctx);
    }
    if (rc) {
        cli_errmsg("Failed to execute %s %s bytecode: %s\n", builtin ? "builtin" : "loaded",
                   desc, cl_strerror(rc));
    }
    if (builtin) {
        cli_bytecode_destroy(bc);
        free(bc);
    }
    return rc;
}

cl_error_t cli_bytecode_prepare2(struct cl_engine *engine, struct cli_all_bc *bcs, unsigned dconfmask)
{
    unsigned i, interp = 0, jitcount = 0;
    cl_error_t rc;
    cl_error_t context_status = CL_SUCCESS;
    struct cli_bc_ctx *ctx;

    if (!bcs->count) {
        cli_dbgmsg("No bytecodes loaded, not running builtin test\n");
        return CL_SUCCESS;
    }

    /* The caller selected Auto, forced interpreter/JIT, or comparison mode.
     * Replacing that choice here silently runs qualification in the wrong
     * runtime and also disables the caller's fail-closed forced-JIT policy. */
    cli_detect_environment(&bcs->env);
    switch (bcs->env.arch) {
        case arch_i386:
        case arch_x86_64:
            if (!(dconfmask & BYTECODE_JIT_X86)) {
                cli_dbgmsg("Bytecode: disabled on X86 via DCONF\n");
                if (set_mode(engine, CL_BYTECODE_MODE_INTERPRETER) == -1)
                    return CL_EBYTECODE_TESTFAIL;
            }
            break;
        case arch_ppc32:
        case arch_ppc64:
            if (!(dconfmask & BYTECODE_JIT_PPC)) {
                cli_dbgmsg("Bytecode: disabled on PPC via DCONF\n");
                if (set_mode(engine, CL_BYTECODE_MODE_INTERPRETER) == -1)
                    return CL_EBYTECODE_TESTFAIL;
            }
            break;
        case arch_arm:
            if (!(dconfmask & BYTECODE_JIT_ARM)) {
                cli_dbgmsg("Bytecode: disabled on ARM via DCONF\n");
                if (set_mode(engine, CL_BYTECODE_MODE_INTERPRETER) == -1)
                    return CL_EBYTECODE_TESTFAIL;
            }
            break;
        default:
            cli_dbgmsg("Bytecode: JIT not supported on this architecture, falling back\n");
            if (set_mode(engine, CL_BYTECODE_MODE_INTERPRETER) == -1)
                return CL_EBYTECODE_TESTFAIL;
            break;
    }
    cli_dbgmsg("Bytecode: mode is %d\n", engine->bytecode_mode);

    ctx = cli_bytecode_context_alloc();
    if (!ctx) {
        cli_errmsg("Bytecode: failed to allocate bytecode context\n");
        return CL_EMEM;
    }
    rc = run_builtin_or_loaded(bcs, BC_STARTUP, builtin_bc_startup, ctx, "BC_STARTUP");
    if (rc != CL_SUCCESS) {
        cli_warnmsg("Bytecode: BC_STARTUP failed to run, disabling ALL bytecodes! Please report to https://github.com/Cisco-Talos/clamav/issues\n");
        ctx->bytecode_disable_status = 2;
    } else {
        uint64_t context_result;

        cli_dbgmsg("Bytecode: disable status is %d\n", ctx->bytecode_disable_status);
        context_result = cli_bytecode_context_getresult_int(ctx);
        /* check magic number, don't use 0 here because it is too easy for a
         * buggy bytecode to return 0 */
        if (context_result != (uint64_t)0xda7aba5e) {
            cli_warnmsg("Bytecode: selftest failed with code " STDx64 ". Please report to https://github.com/Cisco-Talos/clamav/issues\n",
                        context_result);
            if (engine->bytecode_mode == CL_BYTECODE_MODE_TEST) {
                context_status = CL_EBYTECODE_TESTFAIL;
                goto context_cleanup;
            }
        }
    }
    switch (ctx->bytecode_disable_status) {
        case 1:
            if (set_mode(engine, CL_BYTECODE_MODE_INTERPRETER) == -1) {
                context_status = CL_EBYTECODE_TESTFAIL;
                goto context_cleanup;
            }
            break;
        case 2:
            if (set_mode(engine, CL_BYTECODE_MODE_OFF) == -1) {
                context_status = CL_EBYTECODE_TESTFAIL;
                goto context_cleanup;
            }
            break;
        default:
            break;
    }

context_cleanup:
    cli_bytecode_context_destroy(ctx);
    if (context_status != CL_SUCCESS)
        return context_status;

    if (engine->bytecode_mode != CL_BYTECODE_MODE_INTERPRETER &&
        engine->bytecode_mode != CL_BYTECODE_MODE_OFF) {
        selfcheck(true, bcs->engine);
        rc = cli_bytecode_prepare_jit(bcs);
        if (rc == CL_SUCCESS) {
            cli_dbgmsg("Bytecode: %u bytecode prepared with JIT\n", bcs->count);
            if (engine->bytecode_mode != CL_BYTECODE_MODE_TEST)
                return CL_SUCCESS;
        }
        if (engine->bytecode_mode == CL_BYTECODE_MODE_JIT) {
            cli_errmsg("Bytecode: JIT required, but not all bytecodes could be prepared with JIT\n");
            return CL_EMALFDB;
        }
        if (rc && engine->bytecode_mode == CL_BYTECODE_MODE_TEST) {
            cli_errmsg("Bytecode: Test mode, but not all bytecodes could be prepared with JIT\n");
            return CL_EBYTECODE_TESTFAIL;
        }
    } else {
        cli_bytecode_done_jit(bcs, 0);
    }

    if (!(dconfmask & BYTECODE_INTERPRETER)) {
        cli_dbgmsg("Bytecode: needs interpreter, but interpreter is disabled\n");
        if (set_mode(engine, CL_BYTECODE_MODE_OFF) == -1)
            return CL_EBYTECODE_TESTFAIL;
    }

    if (engine->bytecode_mode == CL_BYTECODE_MODE_OFF) {
        for (i = 0; i < bcs->count; i++)
            bcs->all_bcs[i].state = bc_disabled;
        cli_dbgmsg("Bytecode: ALL bytecodes disabled\n");
        return CL_SUCCESS;
    }

    for (i = 0; i < bcs->count; i++) {
        struct cli_bc *bc = &bcs->all_bcs[i];
        if (bc->state == bc_jit) {
            jitcount++;
            if (engine->bytecode_mode != CL_BYTECODE_MODE_TEST)
                continue;
        }
        if (bc->state == bc_interp) {
            interp++;
            continue;
        }
        rc = cli_bytecode_prepare_interpreter(bc);
        if (rc != CL_SUCCESS) {
            bc->state = bc_disabled;
            cli_warnmsg("Bytecode: %d failed to prepare for interpreter mode\n", bc->id);
            return rc;
        }
        interp++;
    }
    cli_dbgmsg("Bytecode: %u bytecode prepared with JIT, "
               "%u prepared with interpreter, %u total\n",
               jitcount, interp, bcs->count);
    return CL_SUCCESS;
}

cl_error_t cli_bytecode_init(struct cli_all_bc *allbc)
{
    cl_error_t ret;
    memset(allbc, 0, sizeof(*allbc));
    ret = cli_bytecode_init_jit(allbc, 0 /*XXX*/);
    cli_dbgmsg("Bytecode initialized in %s mode\n",
               allbc->engine ? "JIT" : "interpreter");
    allbc->inited = 1;
    return ret;
}

cl_error_t cli_bytecode_done(struct cli_all_bc *allbc)
{
    return cli_bytecode_done_jit(allbc, 0);
}

cl_error_t cli_bytecode_context_setfile(struct cli_bc_ctx *ctx, fmap_t *map)
{
    if (!ctx || !map)
        return CL_ENULLARG;
    if (!bytecode_uses_v2(ctx->bc) && !cli_bytecode_file_size_compatible((uint64_t)map->len))
        return CL_EMAXSIZE;

    ctx->fmap             = map;
    ctx->file_size64      = (uint64_t)map->len;
    ctx->file_size        = map->len > UINT32_MAX ? UINT32_MAX : (uint32_t)map->len;
    ctx->hooks.filesize   = &ctx->file_size;
    ctx->hooks.filesize64 = &ctx->file_size64;
    return CL_SUCCESS;
}

int cli_bytecode_file_size_compatible(uint64_t file_size)
{
    return file_size <= UINT32_MAX;
}

cl_error_t cli_bytecode_runlsig(cli_ctx *cctx, struct cli_target_info *tinfo,
                                const struct cli_all_bc *bcs, unsigned bc_idx,
                                const uint32_t *lsigcnt,
                                const uint64_t *lsigsuboff, fmap_t *map,
                                uint64_t alert_anchor)
{
    cl_error_t ret;
    struct cli_bc_ctx ctx;
    const struct cli_bc *bc;
    struct cli_pe_hook_data pehookdata;
    uint32_t legacy_offsets[64];
    const char *bc_name = NULL;

    if (!cctx || !bcs || !bcs->all_bcs || bc_idx == 0 || bc_idx > bcs->count ||
        !lsigcnt || !lsigsuboff || !map)
        return CL_ENULLARG;

    bc = &bcs->all_bcs[bc_idx - 1];

    if (NULL != bc->lsig) {
        bc_name = bc->lsig;
    } else if (NULL != bc->hook_name) {
        bc_name = bc->hook_name;
    }

    bytecode_context_initialize(&ctx);
    ret = cli_bytecode_context_setfuncid(&ctx, bc, 0);
    if (ret != CL_SUCCESS) {
        cli_mark_scan_incomplete(cctx, "logical bytecode context could not be initialized");
        if (cctx->fmap != NULL)
            cctx->fmap->dont_cache_flag = 1;
        bytecode_context_reset(&ctx);
        return ret;
    }
    ctx.hooks.match_counts    = lsigcnt;
    ctx.hooks.match_offsets64 = lsigsuboff;
    if (bytecode_uses_v2(bc)) {
        ctx.hooks.match_offsets = nooffsets;
    } else if (!bytecode_offsets_to_legacy(lsigsuboff, legacy_offsets)) {
        cli_warnmsg("Bytecode '%s' (id: %u) cannot represent a logical match offset\n", bc_name, bc->id);
        cli_mark_scan_incomplete(cctx, "logical bytecode requires 64-bit matcher offsets");
        bytecode_context_reset(&ctx);
        return CL_EMAXSIZE;
    } else {
        ctx.hooks.match_offsets = legacy_offsets;
    }
    cli_bytecode_context_setctx(&ctx, cctx);
    ret = cli_bytecode_context_setfile(&ctx, map);
    if (ret != CL_SUCCESS) {
        cli_warnmsg("Bytecode '%s' (id: %u) cannot represent the file size\n", bc_name, bc->id);
        cli_mark_scan_incomplete(cctx, bytecode_uses_v2(bc) ? "logical bytecode v2 cannot represent the file coordinates" : "logical bytecode requires a 32-bit file size");
        bytecode_context_reset(&ctx);
        return ret;
    }
    if (tinfo && tinfo->status == 1) {
        /* Legacy bytecode receives only the 32-bit executable metadata ABI.
         * Do not let a narrowed ELF64 section appear as a valid section at
         * offset zero; the native matcher keeps the complete coordinates and
         * the scan is already marked incomplete for this bridge. */
        const bool legacy_metadata_available = !tinfo->exeinfo.legacy_metadata_incomplete;

        ctx.sections = legacy_metadata_available ? tinfo->exeinfo.sections : NULL;
        memset(&pehookdata, 0, sizeof(pehookdata));
        pehookdata.offset    = tinfo->exeinfo.offset;
        pehookdata.ep        = legacy_metadata_available ? tinfo->exeinfo.ep : 0;
        pehookdata.nsections = legacy_metadata_available ? tinfo->exeinfo.nsections : 0;
        pehookdata.hdr_size  = tinfo->exeinfo.hdr_size;
        ctx.hooks.pedata     = &pehookdata;
        ctx.resaddr          = tinfo->exeinfo.res_addr;
    }
    if (bc->hook_lsig_id) {
        cli_dbgmsg("hook lsig id %d matched (bc %d)\n", bc->hook_lsig_id, bc->id);
        /* this is a bytecode for a hook, defer running it until hook is
         * executed, so that it has all the info for the hook */
        if (cctx->hook_lsig_matches)
            cli_bitset_set(cctx->hook_lsig_matches, bc->hook_lsig_id - 1);
        /* save match counts */
        memcpy(&ctx.lsigcnt, lsigcnt, 64 * 4);
        memcpy(&ctx.lsigoff, lsigsuboff, 64 * sizeof(*lsigsuboff));
        if (bytecode_uses_v2(bc))
            memset(&ctx.lsigoff32, 0, sizeof(ctx.lsigoff32));
        else
            memcpy(&ctx.lsigoff32, legacy_offsets, 64 * sizeof(*legacy_offsets));
        bytecode_context_reset(&ctx);
        return CL_SUCCESS;
    }

    cli_dbgmsg("Running bytecode '%s' (id: %u) for logical signature match.\n", bc_name, bc->id);
    ret = cli_bytecode_run(bcs, bc, &ctx);
    if (ret != CL_SUCCESS) {
        cli_warnmsg("Bytecode '%s' (id: %u) failed to run: %s\n", bc_name, bc->id, cl_strerror(ret));
        bytecode_context_reset(&ctx);

        if (cli_checktimelimit(cctx) != CL_SUCCESS) {
            cli_dbgmsg("Exceeded scan timeout during bytecode run (max: %u)\n", cctx->engine->maxscantime);
            return CL_ETIMEOUT;
        }

        cli_mark_scan_incomplete(cctx, "logical bytecode execution failed");
        if (cctx->fmap != NULL)
            cctx->fmap->dont_cache_flag = 1;
        return ret;
    }
    if (!ctx.virname && cli_checktimelimit(cctx) != CL_SUCCESS) {
        bytecode_context_reset(&ctx);
        return CL_ETIMEOUT;
    }
    if (ctx.virname) {
        cl_error_t rc;
        uint64_t discarded_offset;
        cli_dbgmsg("Bytecode found virus: %s\n", ctx.virname);

        /* This successful CBC detection owns the optional alert coordinate.
         * Do not let prior matcher work supply a stale offset when this
         * logical trigger has no unique anchor. */
        (void)cli_scan_report_take_match_offset(cctx->report, &discarded_offset);
        /* Attribute only a sole, unique logical-trigger anchor supplied by
         * the matcher. This is not an inferred bytecode-internal position;
         * compound/repeated/unknown triggers deliberately supply NONE. */
        if (alert_anchor != CLI_OFF_NONE64 && alert_anchor < (uint64_t)map->len)
            cli_set_match_offset(cctx, alert_anchor);
        rc = cli_append_virus(cctx, ctx.virname);

        bytecode_context_reset(&ctx);
        return rc;
    }
    ret = cli_bytecode_context_getresult_int(&ctx);
    cli_dbgmsg("Bytecode '%s' (id: %u) returned code: %u\n", bc_name, bc->id, ret);
    bytecode_context_reset(&ctx);
    return CL_SUCCESS;
}

cl_error_t cli_bytecode_runhook(cli_ctx *cctx, const struct cl_engine *engine, struct cli_bc_ctx *ctx,
                                unsigned id, fmap_t *map)
{
    const unsigned *hooks;
    unsigned i, hooks_cnt;
    cl_error_t ret;
    cl_error_t error_ret = CL_SUCCESS;
    unsigned executed = 0, breakflag = 0, errorflag = 0;
    bool applicable = false;

    if (!cctx || !engine || !ctx || !map)
        return CL_ENULLARG;
    if (id < _BC_START_HOOKS || id >= _BC_LAST_HOOK)
        return CL_EARG;

    hooks     = engine->hooks[id - _BC_START_HOOKS];
    hooks_cnt = engine->hooks_cnt[id - _BC_START_HOOKS];

    cli_dbgmsg("Bytecode executing hook id %u (%u hooks)\n", id, hooks_cnt);

    /* A v1 bytecode ABI has a 32-bit file-size field, but that matters only if
     * this hook would actually execute v1 bytecode. Large layers with no
     * registered hook (or only logical hooks whose signatures did not match)
     * are fully inspected by the remaining scanners and must not be reported
     * as incomplete merely because this dispatch point was reached. */
    for (i = 0; i < hooks_cnt; i++) {
        const struct cli_bc *bc = &engine->bcs.all_bcs[hooks[i]];

        if (bc->lsig &&
            (!bc->hook_lsig_id || !cctx->hook_lsig_matches ||
             !cli_bitset_test(cctx->hook_lsig_matches, bc->hook_lsig_id - 1)))
            continue;

        applicable = true;
        break;
    }
    if (!applicable) {
        cli_dbgmsg("Bytecode: no applicable bytecode registered for hook %u\n", id);
        return CL_SUCCESS;
    }

    /* Restore match counts. File-size admission is performed after selecting
     * each bytecode so mixed v1/v2 hook sets remain fail-visible. */
    ctx->hooks.match_counts = ctx->lsigcnt;
    for (i = 0; i < hooks_cnt; i++) {
        const struct cli_bc *bc = &engine->bcs.all_bcs[hooks[i]];
        uint32_t legacy_offsets[64];
        if (bc->lsig) {
            if (!cctx->hook_lsig_matches ||
                !cli_bitset_test(cctx->hook_lsig_matches, bc->hook_lsig_id - 1))
                continue;
            cli_dbgmsg("Bytecode: executing bytecode %u (lsig matched)\n", bc->id);
        }
        ret = cli_bytecode_context_setfuncid(ctx, bc, 0);
        if (ret != CL_SUCCESS) {
            cli_mark_scan_incomplete(cctx, "bytecode hook context could not be initialized");
            if (error_ret == CL_SUCCESS)
                error_ret = ret;
            errorflag = 1;
            bytecode_context_reset(ctx);
            continue;
        }
        ret = cli_bytecode_context_setfile(ctx, map);
        if (ret != CL_SUCCESS) {
            cli_dbgmsg("Bytecode hook %u cannot represent map length %zu\n", id, map->len);
            cli_mark_scan_incomplete(cctx, bytecode_uses_v2(bc) ? "bytecode v2 cannot represent the file coordinates" : "bytecode hook requires a 32-bit file size");
            /* A large layer can contain both legacy and v2 hooks.  The
             * legacy entry is incomplete, but returning here would also
             * suppress a later v2 hook that can still inspect the layer. */
            if (error_ret == CL_SUCCESS)
                error_ret = ret;
            errorflag = 1;
            bytecode_context_reset(ctx);
            continue;
        }
        ctx->hooks.match_offsets64 = bytecode_uses_v2(bc) ? ctx->lsigoff : nooffsets64;
        if (bytecode_uses_v2(bc)) {
            ctx->hooks.match_offsets = nooffsets;
        } else {
            if (!bytecode_offsets_to_legacy(ctx->lsigoff, legacy_offsets)) {
                cli_mark_scan_incomplete(cctx, "bytecode hook requires 64-bit matcher offsets");
                /* The legacy entry is unavailable, but a later v2 hook can
                 * still inspect the layer with the native offsets. Preserve
                 * this admission error and continue the mixed-ABI table. */
                if (error_ret == CL_SUCCESS)
                    error_ret = CL_EMAXSIZE;
                errorflag = 1;
                bytecode_context_reset(ctx);
                continue;
            }
            memcpy(ctx->lsigoff32, legacy_offsets, sizeof(ctx->lsigoff32));
            ctx->hooks.match_offsets = ctx->lsigoff32;
        }
        ret = cli_bytecode_run(&engine->bcs, bc, ctx);
        executed++;
        if (ret != CL_SUCCESS) {
            cli_warnmsg("Bytecode %u failed to run: %s\n", bc->id, cl_strerror(ret));
            cli_mark_scan_incomplete(cctx, "bytecode hook execution failed");
            if (error_ret == CL_SUCCESS)
                error_ret = ret;
            errorflag = 1;
            bytecode_context_reset(ctx);
            if (ret == CL_ETIMEOUT)
                return CL_ETIMEOUT;
            continue;
        }
        if (!ctx->virname && cli_checktimelimit(cctx) != CL_SUCCESS) {
            bytecode_context_reset(ctx);
            return CL_ETIMEOUT;
        }
        if (ctx->virname) {
            cli_dbgmsg("Bytecode runhook found virus: %s\n", ctx->virname);

            if (!strncmp(ctx->virname, "BC.Heuristics", 13)) {
                ret = cli_append_potentially_unwanted(cctx, ctx->virname);
            } else {
                ret = cli_append_virus(cctx, ctx->virname);
            }
            if (ret != CL_SUCCESS && ret != CL_VERIFIED) {
                if (ret != CL_VIRUS && ret != CL_BREAK) {
                    cli_mark_scan_incomplete(cctx, "bytecode alert could not be recorded");
                }
                bytecode_context_reset(ctx);
                return ret;
            }
            bytecode_context_reset(ctx);
            continue;
        }
        ret = cli_bytecode_context_getresult_int(ctx);
        /* TODO: use prefix here */
        cli_dbgmsg("Bytecode %u returned %u\n", bc->id, ret);
        if (ret == 0xcea5e) {
            cli_dbgmsg("Bytecode set BREAK flag in hook!\n");
            breakflag = 1;
        }
        if (!ret) {
            char *tempfile;
            uint64_t temporary_reserved = 0;
            int fd;

            fd = cli_bytecode_context_getresult_file(ctx, &tempfile, &temporary_reserved);
            if (fd != -1) {
                if (cctx->engine->keeptmp) {
                    cli_dbgmsg("Bytecode %u unpacked file saved in %s\n",
                               bc->id, tempfile);
                } else {
                    cli_dbgmsg("Bytecode %u unpacked file\n", bc->id);
                }

                if (lseek(fd, 0, SEEK_SET) == -1) {
                    cli_mark_scan_incomplete(cctx, "Bytecode unpacked output could not be rewound");
                    ret = CL_ESEEK;
                } else {
                    cli_dbgmsg("***** Scanning unpacked file ******\n");

                    if (temporary_reserved)
                        ret = cli_magic_scan_desc_type_reserved(fd, tempfile, cctx, CL_TYPE_ANY, NULL, LAYER_ATTRIBUTES_NONE);
                    else
                        ret = cli_magic_scan_desc(fd, tempfile, cctx, NULL, LAYER_ATTRIBUTES_NONE);
                }

                if (!cctx->engine->keeptmp) {
                    if (ftruncate(fd, 0) == -1) {
                        cli_dbgmsg("ftruncate failed on %d\n", fd);
                        cli_mark_scan_incomplete(cctx, "Bytecode unpacked output could not be truncated");
                        ret = cli_merge_cleanup_status(ret, CL_EWRITE);
                    }
                }

                if (close(fd) == -1)
                    bytecode_note_cleanup_failure(cctx, &ret, CL_EWRITE,
                                                   "Bytecode unpacked output could not be closed");

                if (!cctx->engine->keeptmp) {
                    if (tempfile && cli_unlink(tempfile)) {
                        bytecode_note_cleanup_failure(cctx, &ret, CL_EUNLINK,
                                                       "Bytecode unpacked output could not be removed");
                    }
                }

                if (temporary_reserved) {
                    cli_scan_release_temporary(cctx, temporary_reserved);
                    temporary_reserved = 0;
                }

                free(tempfile);

                if (ret != CL_SUCCESS) {
                    cli_dbgmsg("Scanning unpacked file by bytecode %u found a reason to stop: %s\n", bc->id, cl_strerror(ret));
                    bytecode_context_reset(ctx);
                    return ret;
                }

                bytecode_context_reset(ctx);
                continue;
            }
            if (temporary_reserved) {
                cli_scan_release_temporary(cctx, temporary_reserved);
                temporary_reserved = 0;
            }
        }
        bytecode_context_reset(ctx);
    }
    if (executed)
        cli_dbgmsg("Bytecode: executed %u bytecodes for this hook\n", executed);
    else
        cli_dbgmsg("Bytecode: no logical signature matched, no bytecode executed\n");

    if (errorflag) {
        if (cctx->engine->bytecode_mode == CL_BYTECODE_MODE_TEST)
            return CL_EBYTECODE_TESTFAIL;
        return error_ret == CL_SUCCESS ? CL_EBYTECODE : error_ret;
    }

    return breakflag ? CL_BREAK : CL_CLEAN;
}

cl_error_t cli_bytecode_context_setpe(struct cli_bc_ctx *ctx, const struct cli_pe_hook_data *data, const struct cli_exe_section *sections)
{
    ctx->sections     = sections;
    ctx->hooks.pedata = data;
    return CL_SUCCESS;
}

cl_error_t cli_bytecode_context_setpdf(struct cli_bc_ctx *ctx, unsigned phase,
                                       unsigned nobjs,
                                       struct pdf_obj **objs, uint32_t *pdf_flags,
                                       size_t pdfsize, off_t pdfstartoff)
{
    ctx->pdf_nobjs    = nobjs;
    ctx->pdf_objs     = objs;
    ctx->pdf_flags    = pdf_flags;
    ctx->pdf_size     = pdfsize;
    ctx->pdf_startoff = pdfstartoff;
    ctx->pdf_phase    = phase;
    return CL_SUCCESS;
}

void cli_bytecode_context_setctx(struct cli_bc_ctx *ctx, void *cctx)
{
    cli_ctx *scan_ctx = (cli_ctx *)cctx;
    uint32_t timeout;

    ctx->ctx = cctx;
    timeout  = scan_ctx->engine->bytecode_timeout;

    /* Bytecode has its own watchdog, but it must never outlive the scan's
     * configured scan deadline. Round the remaining time upward to the
     * next millisecond because the VM timeout is expressed in milliseconds;
     * the post-run callers still perform the authoritative deadline check. */
    if (scan_ctx->monotonic_time_limit_set || scan_ctx->time_limit.tv_sec != 0) {
        uint32_t remaining_ms = 1;

        if (cli_scan_time_remaining_ms(scan_ctx, &remaining_ms) != CL_SUCCESS)
            remaining_ms = 1;
        if (timeout == 0 || remaining_ms < timeout)
            timeout = remaining_ms;
    }

    ctx->bytecode_timeout = timeout;
}

void cli_bytecode_describe(const struct cli_bc *bc)
{
    char buf[128];
    int cols;
    unsigned i;
    time_t stamp;
    bool had;

    if (!bc) {
        printf("(null bytecode)\n");
        return;
    }

    stamp = bc->metadata.timestamp;
    printf("Bytecode format functionality level: %u\n", bc->metadata.formatlevel);
    printf("Bytecode metadata:\n\tcompiler version: %s\n",
           bc->metadata.compiler ? bc->metadata.compiler : "N/A");
    printf("\tcompiled on: (" STDu64 ") %s",
           (uint64_t)stamp,
           cli_ctime(&stamp, buf, sizeof(buf)));
    printf("\tcompiled by: %s\n", bc->metadata.sigmaker ? bc->metadata.sigmaker : "N/A");
    /*TODO: parse and display arch name, also take it into account when
      JITing*/
    printf("\ttarget exclude: %d\n", bc->metadata.targetExclude);
    printf("\tbytecode type: ");
    switch (bc->kind) {
        case BC_GENERIC:
            puts("generic, not loadable by clamscan/clamd");
            break;
        case BC_STARTUP:
            puts("run on startup (unique)");
            break;
        case BC_LOGICAL:
            puts("logical only");
            break;
        case BC_PE_UNPACKER:
            puts("PE unpacker hook");
            break;
        case BC_PE_ALL:
            puts("all PE hook");
            break;
        case BC_PRECLASS:
            puts("preclass hook");
            break;
        case BC_ELF_UNPACKER:
            puts("ELF unpacker hook");
            break;
        case BC_MACHO_UNPACKER:
            puts("Mach-O unpacker hook");
            break;
        default:
            printf("Unknown (type %u)", bc->kind);
            break;
    }
    /* 0 means no limit */
    printf("\tbytecode functionality level: %u - %u\n",
           bc->metadata.minfunc, bc->metadata.maxfunc);
    printf("\tbytecode logical signature: %s\n",
           bc->lsig ? bc->lsig : "<none>");
    printf("\tvirusname prefix: %s\n",
           bc->vnameprefix);
    printf("\tvirusnames: %u\n", bc->vnames_cnt);
    printf("\tbytecode triggered on: ");
    switch (bc->kind) {
        case BC_GENERIC:
            puts("N/A (loaded in clambc only)");
            break;
        case BC_LOGICAL:
            puts("files matching logical signature");
            break;
        case BC_PE_UNPACKER:
            if (bc->lsig)
                puts("PE files matching logical signature (unpacked)");
            else
                puts("all PE files! (unpacked)");
            break;
        case BC_PDF:
            puts("PDF files");
            break;
        case BC_PE_ALL:
            if (bc->lsig)
                puts("PE files matching logical signature");
            else
                puts("all PE files!");
            break;
        case BC_PRECLASS:
            if (bc->lsig)
                puts("PRECLASS files matching logical signature");
            else
                puts("all PRECLASS files!");
            break;
        case BC_ELF_UNPACKER:
            if (bc->lsig)
                puts("ELF files matching logical signature (unpacked)");
            else
                puts("all ELF files! (unpacked)");
            break;
        case BC_MACHO_UNPACKER:
            if (bc->lsig)
                puts("Mach-O files matching logical signature (unpacked)");
            else
                puts("all Mach-O files! (unpacked)");
            break;
        default:
            puts("N/A (unknown type)\n");
            break;
    }
    printf("\tnumber of functions: %u\n\tnumber of types: %u\n",
           bc->num_func, bc->num_types);
    printf("\tnumber of global constants: %u\n", (unsigned)bc->num_globals);
    printf("\tnumber of debug nodes: %u\n", bc->dbgnode_cnt);
    printf("\tbytecode APIs used:");
    cols = 0; /* remaining */
    had  = false;
    for (i = 0; i < cli_apicall_maxapi; i++) {
        if (cli_bitset_test(bc->uses_apis, i)) {
            unsigned len = strlen(cli_apicalls[i].name);
            if (had)
                printf(",");
            if (len > (unsigned int)cols) {
                printf("\n\t");
                cols = 72;
            }
            printf(" %s", cli_apicalls[i].name);
            had = true;
            cols -= len;
        }
    }
    printf("\n");
}

const char *bc_tystr[] = {
    "DFunctionType",
    "DPointerType",
    "DStructType",
    "DPackedStructType",
    "DArrayType"};

const char *bc_opstr[] = {
    "OP_BC_NULL",
    "OP_BC_ADD", /* =1*/
    "OP_BC_SUB",
    "OP_BC_MUL",
    "OP_BC_UDIV",
    "OP_BC_SDIV",
    "OP_BC_UREM",
    "OP_BC_SREM",
    "OP_BC_SHL",
    "OP_BC_LSHR",
    "OP_BC_ASHR",
    "OP_BC_AND",
    "OP_BC_OR",
    "OP_BC_XOR",

    "OP_BC_TRUNC",
    "OP_BC_SEXT",
    "OP_BC_ZEXT",

    "OP_BC_BRANCH",
    "OP_BC_JMP",
    "OP_BC_RET",
    "OP_BC_RET_VOID",

    "OP_BC_ICMP_EQ",
    "OP_BC_ICMP_NE",
    "OP_BC_ICMP_UGT",
    "OP_BC_ICMP_UGE",
    "OP_BC_ICMP_ULT",
    "OP_BC_ICMP_ULE",
    "OP_BC_ICMP_SGT",
    "OP_BC_ICMP_SGE",
    "OP_BC_ICMP_SLE",
    "OP_BC_ICMP_SLT",
    "OP_BC_SELECT",
    "OP_BC_CALL_DIRECT",
    "OP_BC_CALL_API",
    "OP_BC_COPY",
    "OP_BC_GEP1",
    "OP_BC_GEPZ",
    "OP_BC_GEPN",
    "OP_BC_STORE",
    "OP_BC_LOAD",
    "OP_BC_MEMSET",
    "OP_BC_MEMCPY",
    "OP_BC_MEMMOVE",
    "OP_BC_MEMCMP",
    "OP_BC_ISBIGENDIAN",
    "OP_BC_ABORT",
    "OP_BC_BSWAP16",
    "OP_BC_BSWAP32",
    "OP_BC_BSWAP64",
    "OP_BC_PTRDIFF32",
    "OP_BC_PTRTOINT64",
    "OP_BC_INVALID" /* last */
};

extern unsigned cli_numapicalls;
static void cli_bytetype_helper(const struct cli_bc *bc, unsigned tid)
{
    unsigned i, j;
    const struct cli_bc_type *ty;

    if (tid & 0x8000) {
        printf("alloc ");
        tid &= 0x7fff;
    }

    if (tid < 65) {
        printf("i%d", tid);
        return;
    }

    i = tid - 65;
    if (i >= bc->num_types) {
        printf("invalid type");
        return;
    }
    ty = &bc->types[i];

    switch (ty->kind) {
        case DFunctionType:
            cli_bytetype_helper(bc, ty->containedTypes[0]);
            printf(" func ( ");
            for (j = 1; j < ty->numElements; ++j) {
                cli_bytetype_helper(bc, ty->containedTypes[0]);
                printf(" ");
            }
            printf(")");
            break;
        case DPointerType:
            cli_bytetype_helper(bc, ty->containedTypes[0]);
            printf("*");
            break;
        case DStructType:
        case DPackedStructType:
            printf("{ ");
            for (j = 0; j < ty->numElements; ++j) {
                cli_bytetype_helper(bc, ty->containedTypes[0]);
                printf(" ");
            }
            printf("}");
            break;
        case DArrayType:
            printf("[");
            printf("%d x ", ty->numElements);
            cli_bytetype_helper(bc, ty->containedTypes[0]);
            printf("]");
            break;
        default:
            printf("unhandled type kind %d, cannot parse", ty->kind);
            break;
    }
}

void cli_bytetype_describe(const struct cli_bc *bc)
{
    unsigned i, tid;

    printf("found %d extra types of %d total, starting at tid %d\n",
           bc->num_types, 64 + bc->num_types, bc->start_tid);

    printf("TID  KIND                INTERNAL\n");
    printf("------------------------------------------------------------------------\n");
    for (i = 0, tid = 65; i < bc->num_types - 1; ++i, ++tid) {
        printf("%3d: %-20s", tid, bc_tystr[bc->types[i].kind]);
        cli_bytetype_helper(bc, tid);
        printf("\n");
    }
    printf("------------------------------------------------------------------------\n");
}

void cli_bytevalue_describe(const struct cli_bc *bc, unsigned funcid)
{
    unsigned i, total = 0;
    const struct cli_bc_func *func;

    if (funcid >= bc->num_func) {
        printf("bytecode diagnostic: funcid [%u] outside bytecode numfuncs [%u]\n",
               funcid, bc->num_func);
        return;
    }
    // globals
    printf("found a total of %zu globals\n", bc->num_globals);
    printf("GID  ID    VALUE\n");
    printf("------------------------------------------------------------------------\n");
    for (i = 0; i < bc->num_globals; ++i) {
        printf("%3u [%3u]: ", i, i);
        cli_bytetype_helper(bc, bc->globaltys[i]);
        printf(" unknown\n");
    }
    printf("------------------------------------------------------------------------\n");

    // arguments and local values
    func = &bc->funcs[funcid];
    printf("found %d values with %d arguments and %d locals\n",
           func->numValues, func->numArgs, func->numLocals);
    printf("VID  ID    VALUE\n");
    printf("------------------------------------------------------------------------\n");
    for (i = 0; i < func->numValues; ++i) {
        printf("%3u [%3u]: ", i, total++);
        cli_bytetype_helper(bc, func->types[i]);
        if (i < func->numArgs)
            printf(" argument");
        printf("\n");
    }
    printf("------------------------------------------------------------------------\n");

    // constants
    printf("found a total of %d constants\n", func->numConstants);
    printf("CID  ID    VALUE\n");
    printf("------------------------------------------------------------------------\n");
    for (i = 0; i < func->numConstants; ++i) {
        printf("%3u [%3u]: " STDu64 "(0x" STDx64 ")\n", i, total++, func->constants[i], func->constants[i]);
    }
    printf("------------------------------------------------------------------------\n");
    printf("found a total of %u total values\n", total);
    printf("------------------------------------------------------------------------\n");
    return;
}

void cli_byteinst_describe(const struct cli_bc_inst *inst, unsigned *bbnum)
{
    size_t j;
    char inst_str[256];
    const struct cli_apicall *api;

    if (inst->opcode > OP_BC_INVALID) {
        printf("opcode %u[%u] of type %u is not implemented yet!",
               inst->opcode, inst->interp_op / 5, inst->interp_op % 5);
        return;
    }

    snprintf(inst_str, sizeof(inst_str), "%-20s[%-3d/%3d/%3d]", bc_opstr[inst->opcode],
             inst->opcode, inst->interp_op, inst->interp_op % inst->opcode);
    printf("%-35s", inst_str);
    switch (inst->opcode) {
            // binary operations
        case OP_BC_ADD:
            printf("%d = %d + %d", inst->dest, inst->u.binop[0], inst->u.binop[1]);
            break;
        case OP_BC_SUB:
            printf("%d = %d - %d", inst->dest, inst->u.binop[0], inst->u.binop[1]);
            break;
        case OP_BC_MUL:
            printf("%d = %d * %d", inst->dest, inst->u.binop[0], inst->u.binop[1]);
            break;
        case OP_BC_UDIV:
            printf("%d = %d / %d", inst->dest, inst->u.binop[0], inst->u.binop[1]);
            break;
        case OP_BC_SDIV:
            printf("%d = %d / %d", inst->dest, inst->u.binop[0], inst->u.binop[1]);
            break;
        case OP_BC_UREM:
            printf("%d = %d %% %d", inst->dest, inst->u.binop[0], inst->u.binop[1]);
            break;
        case OP_BC_SREM:
            printf("%d = %d %% %d", inst->dest, inst->u.binop[0], inst->u.binop[1]);
            break;
        case OP_BC_SHL:
            printf("%d = %d << %d", inst->dest, inst->u.binop[0], inst->u.binop[1]);
            break;
        case OP_BC_LSHR:
            printf("%d = %d >> %d", inst->dest, inst->u.binop[0], inst->u.binop[1]);
            break;
        case OP_BC_ASHR:
            printf("%d = %d >> %d", inst->dest, inst->u.binop[0], inst->u.binop[1]);
            break;
        case OP_BC_AND:
            printf("%d = %d & %d", inst->dest, inst->u.binop[0], inst->u.binop[1]);
            break;
        case OP_BC_OR:
            printf("%d = %d | %d", inst->dest, inst->u.binop[0], inst->u.binop[1]);
            break;
        case OP_BC_XOR:
            printf("%d = %d ^ %d", inst->dest, inst->u.binop[0], inst->u.binop[1]);
            break;

            // casting operations
        case OP_BC_TRUNC:
            printf("%d = %d trunc " STDx64, inst->dest, inst->u.cast.source, inst->u.cast.mask);
            break;
        case OP_BC_SEXT:
            printf("%d = %d sext " STDx64, inst->dest, inst->u.cast.source, inst->u.cast.mask);
            break;
        case OP_BC_ZEXT:
            printf("%d = %d zext " STDx64, inst->dest, inst->u.cast.source, inst->u.cast.mask);
            break;

            // control operations (termination instructions)
        case OP_BC_BRANCH:
            printf("br %d ? bb.%d : bb.%d", inst->u.branch.condition,
                   inst->u.branch.br_true, inst->u.branch.br_false);
            (*bbnum)++;
            break;
        case OP_BC_JMP:
            printf("jmp bb.%d", inst->u.jump);
            (*bbnum)++;
            break;
        case OP_BC_RET:
            printf("ret %d", inst->u.unaryop);
            (*bbnum)++;
            break;
        case OP_BC_RET_VOID:
            printf("ret void");
            (*bbnum)++;
            break;

            // comparison operations
        case OP_BC_ICMP_EQ:
            printf("%d = (%d == %d)", inst->dest, inst->u.binop[0], inst->u.binop[1]);
            break;
        case OP_BC_ICMP_NE:
            printf("%d = (%d != %d)", inst->dest, inst->u.binop[0], inst->u.binop[1]);
            break;
        case OP_BC_ICMP_UGT:
            printf("%d = (%d > %d)", inst->dest, inst->u.binop[0], inst->u.binop[1]);
            break;
        case OP_BC_ICMP_UGE:
            printf("%d = (%d >= %d)", inst->dest, inst->u.binop[0], inst->u.binop[1]);
            break;
        case OP_BC_ICMP_ULT:
            printf("%d = (%d < %d)", inst->dest, inst->u.binop[0], inst->u.binop[1]);
            break;
        case OP_BC_ICMP_ULE:
            printf("%d = (%d >= %d)", inst->dest, inst->u.binop[0], inst->u.binop[1]);
            break;
        case OP_BC_ICMP_SGT:
            printf("%d = (%d > %d)", inst->dest, inst->u.binop[0], inst->u.binop[1]);
            break;
        case OP_BC_ICMP_SGE:
            printf("%d = (%d >= %d)", inst->dest, inst->u.binop[0], inst->u.binop[1]);
            break;
        case OP_BC_ICMP_SLE:
            printf("%d = (%d <= %d)", inst->dest, inst->u.binop[0], inst->u.binop[1]);
            break;
        case OP_BC_ICMP_SLT:
            printf("%d = (%d < %d)", inst->dest, inst->u.binop[0], inst->u.binop[1]);
            break;
        case OP_BC_SELECT:
            printf("%d = %d ? %d : %d)", inst->dest, inst->u.three[0],
                   inst->u.three[1], inst->u.three[2]);
            break;

            // function calling
        case OP_BC_CALL_DIRECT:
            printf("%d = call F.%d (", inst->dest, inst->u.ops.funcid);
            for (j = 0; j < inst->u.ops.numOps; ++j) {
                if (j == (size_t)(inst->u.ops.numOps - 1)) {
                    printf("%d", inst->u.ops.ops[j]);
                } else {
                    printf("%d, ", inst->u.ops.ops[j]);
                }
            }
            printf(")");
            break;
        case OP_BC_CALL_API: {
            if (inst->u.ops.funcid > cli_numapicalls) {
                printf("apicall FID %d not yet implemented!\n", inst->u.ops.funcid);
                break;
            }
            api = &cli_apicalls[inst->u.ops.funcid];
            switch (api->kind) {
                case 0:
                    printf("%d = %s[%d] (%d, %d)", inst->dest, api->name,
                           inst->u.ops.funcid, inst->u.ops.ops[0], inst->u.ops.ops[1]);
                    break;
                case 1:
                    printf("%d = %s[%d] (p.%d, %d)", inst->dest, api->name,
                           inst->u.ops.funcid, inst->u.ops.ops[0], inst->u.ops.ops[1]);
                    break;
                case 2:
                    printf("%d = %s[%d] (%d)", inst->dest, api->name,
                           inst->u.ops.funcid, inst->u.ops.ops[0]);
                    break;
                case 3:
                    printf("p.%d = %s[%d] (%d)", inst->dest, api->name,
                           inst->u.ops.funcid, inst->u.ops.ops[0]);
                    break;
                case 4:
                    printf("%d = %s[%d] (p.%d, %d, %d, %d, %d)", inst->dest, api->name,
                           inst->u.ops.funcid, inst->u.ops.ops[0], inst->u.ops.ops[1],
                           inst->u.ops.ops[2], inst->u.ops.ops[3], inst->u.ops.ops[4]);
                    break;
                case 5:
                    printf("%d = %s[%d] ()", inst->dest, api->name,
                           inst->u.ops.funcid);
                    break;
                case 6:
                    printf("p.%d = %s[%d] (%d, %d)", inst->dest, api->name,
                           inst->u.ops.funcid, inst->u.ops.ops[0], inst->u.ops.ops[1]);
                    break;
                case 7:
                    printf("%d = %s[%d] (%d, %d, %d)", inst->dest, api->name,
                           inst->u.ops.funcid, inst->u.ops.ops[0], inst->u.ops.ops[1],
                           inst->u.ops.ops[2]);
                    break;
                case 8:
                    printf("%d = %s[%d] (p.%d, %d, p.%d, %d)", inst->dest, api->name,
                           inst->u.ops.funcid, inst->u.ops.ops[0], inst->u.ops.ops[1],
                           inst->u.ops.ops[2], inst->u.ops.ops[3]);
                    break;
                case 9:
                    printf("%d = %s[%d] (p.%d, %d, %d)", inst->dest, api->name,
                           inst->u.ops.funcid, inst->u.ops.ops[0], inst->u.ops.ops[1],
                           inst->u.ops.ops[2]);
                    break;
                default:
                    printf("type %u apicalls not yet implemented!\n", api->kind);
                    break;
            }
        } break;

            // memory operations
        case OP_BC_COPY:
            printf("cp %d -> %d", inst->u.binop[0], inst->u.binop[1]);
            break;
        case OP_BC_GEP1:
            printf("%d = gep1 p.%d + (%d * %d)", inst->dest, inst->u.three[1],
                   inst->u.three[2], inst->u.three[0]);
            break;
        case OP_BC_GEPZ:
            printf("%d = gepz p.%d + (%d)", inst->dest,
                   inst->u.three[1], inst->u.three[2]);
            break;
        case OP_BC_GEPN:
            printf("illegal opcode, impossible");
            break;
        case OP_BC_STORE:
            printf("store %d -> p.%d", inst->u.binop[0], inst->u.binop[1]);
            break;
        case OP_BC_LOAD:
            printf("load  %d <- p.%d", inst->dest, inst->u.unaryop);
            break;

            // llvm intrinsics
        case OP_BC_MEMSET:
            printf("%d = memset (p.%d, %d, %d)", inst->dest, inst->u.three[0],
                   inst->u.three[1], inst->u.three[2]);
            break;
        case OP_BC_MEMCPY:
            printf("%d = memcpy (p.%d, p.%d, %d)", inst->dest, inst->u.three[0],
                   inst->u.three[1], inst->u.three[2]);
            break;
        case OP_BC_MEMMOVE:
            printf("%d = memmove (p.%d, p.%d, %d)", inst->dest, inst->u.three[0],
                   inst->u.three[1], inst->u.three[2]);
            break;
        case OP_BC_MEMCMP:
            printf("%d = memcmp (p.%d, p.%d, %d)", inst->dest, inst->u.three[0],
                   inst->u.three[1], inst->u.three[2]);
            break;

            // utility operations
        case OP_BC_ISBIGENDIAN:
            printf("%d = isbigendian()", inst->dest);
            break;
        case OP_BC_ABORT:
            printf("ABORT!!");
            break;
        case OP_BC_BSWAP16:
            printf("%d = bswap16 %d", inst->dest, inst->u.unaryop);
            break;
        case OP_BC_BSWAP32:
            printf("%d = bswap32 %d", inst->dest, inst->u.unaryop);
            break;
        case OP_BC_BSWAP64:
            printf("%d = bswap64 %d", inst->dest, inst->u.unaryop);
            break;
        case OP_BC_PTRDIFF32:
            printf("%d = ptrdiff32 p.%d p.%d", inst->dest, inst->u.binop[0], inst->u.binop[1]);
            break;
        case OP_BC_PTRTOINT64:
            printf("%d = ptrtoint64 p.%d", inst->dest, inst->u.unaryop);
            break;
        case OP_BC_INVALID: /* last */
            printf("INVALID!!");
            break;

        default:
            // redundant check
            printf("opcode %u[%u] of type %u is not implemented yet!",
                   inst->opcode, inst->interp_op / 5, inst->interp_op % 5);
            break;
    }
}

void cli_bytefunc_describe(const struct cli_bc *bc, unsigned funcid)
{
    unsigned i, bbnum, bbpre;
    const struct cli_bc_func *func;

    if (funcid >= bc->num_func) {
        printf("bytecode diagnostic: funcid [%u] outside bytecode numfuncs [%u]\n",
               funcid, bc->num_func);
        return;
    }

    func = &bc->funcs[funcid];

    printf("FUNCTION ID: F.%d -> NUMINSTS %d\n", funcid, func->numInsts);
    printf("BB   IDX  OPCODE              [ID /IID/MOD]  INST\n");
    printf("------------------------------------------------------------------------\n");
    bbpre = 0;
    bbnum = 0;
    for (i = 0; i < func->numInsts; ++i) {
        if (bbpre != bbnum) {
            printf("\n");
            bbpre = bbnum;
        }

        printf("%3d  %3d  ", bbnum, i);
        cli_byteinst_describe(&func->allinsts[i], &bbnum);
        printf("\n");
    }
    printf("------------------------------------------------------------------------\n");
}
