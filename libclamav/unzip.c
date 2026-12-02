/*
 *  Copyright (C) 2013-2025 Cisco Systems, Inc. and/or its affiliates. All rights reserved.
 *  Copyright (C) 2007-2013 Sourcefire, Inc.
 *
 *  Authors: Alberto Wu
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

/* FIXME: get a clue about masked stuff */

#if HAVE_CONFIG_H
#include "clamav-config.h"
#endif

#include <sys/types.h>
#include <sys/stat.h>
#if defined(C_LINUX)
#include <sys/mman.h>
#include <sys/vfs.h>
#include <sys/statvfs.h>
#include <linux/magic.h>
#include <sys/socket.h>
#include <limits.h>
#endif
#include <fcntl.h>
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#if HAVE_STRING_H
#include <string.h>
#endif
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>
#include <time.h>

#include <zlib.h>
#include <openssl/evp.h>
#include "inflate64.h"

#include <bzlib.h>

#ifdef NOBZ2PREFIX
#define BZ2_bzDecompress bzDecompress
#define BZ2_bzDecompressEnd bzDecompressEnd
#define BZ2_bzDecompressInit bzDecompressInit
#endif

#include "explode.h"
#include "others.h"
#include "clamav.h"
#include "scanners.h"
#include "matcher.h"
#include "fmap.h"
#include "ram_owned_input.h"
#include "ram_residency_observer.h"
#include "ram_swap_check.h"
#include "deferred-zip.h"
#include "deferred-root.h"
#include "dconf.h"
#include "json_api.h"
#include "str.h"

#define UNZIP_PRIVATE
#define UNZIP_STREAM_PRIVATE
#include "unzip.h"

// clang-format off
#define ZIP_MAGIC_CENTRAL_DIRECTORY_RECORD_BEGIN    (0x02014b50)
#define ZIP_MAGIC_CENTRAL_DIRECTORY_RECORD_END      (0x06054b50)
#define ZIP_MAGIC_LOCAL_FILE_HEADER                 (0x04034b50)
#define ZIP_MAGIC_FILE_BEGIN_SPLIT_OR_SPANNED       (0x08074b50)
#define ZIP_MAGIC_ZIP64_END                         (0x06064b50)
#define ZIP_MAGIC_ZIP64_LOCATOR                     (0x07064b50)
// clang-format on

// Non-malicious zips in enterprise critical JAR-ZIPs have been observed with a 1-byte overlap.
// The goal with overlap detection is to alert on non-recursive zip bombs, so this tiny overlap isn't a concern.
// We'll allow a 2-byte overlap so we don't alert on such zips.
#define ZIP_RECORD_OVERLAP_FUDGE_FACTOR 2
#define ZIP_MAX_NUM_OVERLAPPING_FILES 5
#define ZIP_EOCD_MAX_SEARCH_SIZE (SIZEOF_END_OF_CENTRAL + UINT16_MAX)
#define ZIP64_END_RECORD_SIZE 56
#define ZIP64_LOCATOR_SIZE 20

/* All supported member decoders consume bounded fmap chunks.  Implode uses
 * its explicit state enum plus declared input/output exhaustion to
 * disambiguate EXPLODE_EBUFF (the API's shared need-input/need-output code). */

#define ZIP_CRC32(r, c, b, l) \
    do {                      \
        r = crc32(~c, b, l);  \
        r = ~r;               \
    } while (0)

#define ZIP_RECORDS_CHECK_BLOCKSIZE 100
struct zip_record {
    size_t local_header_offset;
    uint32_t local_header_size;
    uint64_t compressed_size;
    uint64_t uncompressed_size;
    uint32_t crc32;
    uint16_t method;
    uint16_t flags;
    int encrypted;
    size_t record_size; /* Header, payload and validated descriptor. */
    bool from_central;
    char *original_filename;
};

struct zip_central_values {
    uint64_t compressed_size;
    uint64_t uncompressed_size;
    size_t local_header_offset;
    bool zip64_sizes;
};

/* R6 owns only copied metadata. This does NOT certify arbitrary final readers. */
#ifdef C_LINUX
static __thread struct cli_deferred_zip_plan *r6_zip_active;
/* Narrow dynamic provenance: only set AFTER the genuine catalogue compares
 * every authoritative member field; cleared before any child/callback. */
static __thread struct cli_deferred_zip_plan *r10_checked_catalogue;
static uint64_t r6_zip_u64(const unsigned char *p)
{
    return (uint64_t)(uint32_t)cli_readint32(p) |
           ((uint64_t)(uint32_t)cli_readint32(p+4) << 32);
}
static bool r6_zip_env(const char *key)
{
    const char *p = getenv(key);
    return p && strcmp(p,"1")==0;
}
static bool r6_zip_root(const struct cli_deferred_zip_plan *p, const cli_ctx *ctx)
{
    return p && ctx && p->ctx==ctx && ctx->fmap==p->root && ctx->recursion_level==0 &&
           ctx->recursion_stack && ctx->recursion_stack_size &&
           ctx->recursion_stack[0].object_id==p->object_id;
}
#endif
cl_error_t cli_deferred_zip_r6_select(cli_ctx *ctx, bool *selected)
{
#ifdef C_LINUX
    const struct cl_engine *e;
    const struct cli_consumed_ram_profile *p;
    const char *opt;
    unsigned i;
    if (!ctx || !selected) return CL_ENULLARG;
    *selected=false;
    if (cli_ram_stored_view_required(ctx)) return CL_SUCCESS;
    if (ctx->recursion_level!=0) return CL_SUCCESS;
    opt=getenv("CLAMAV_EXPERIMENTAL_DEFERRED_STORED_R6");
    if (!opt || strcmp(opt,"0")==0) return CL_SUCCESS;
    if (strcmp(opt,"1")!=0) return CL_EARG;
    e=ctx->engine;p=ctx->consumed_ram_profile;
    if (!e || !ctx->options || !p || p->version!=CLI_CONSUMED_RAM_PROFILE_VERSION ||
        p->fixed_engine!=e || p->callback_context!=ctx->cb_ctx || !p->no_original_postwork ||
        ctx->options->parse!=8191U || !ctx->dconf || ctx->dconf!=e->dconf ||
        !(ctx->dconf->archive & ARCH_CONF_ZIP) ||
        (ctx->options->general & CL_SCAN_GENERAL_COLLECT_METADATA) ||
        e->keeptmp || e->cdb || !cli_deferred_root_engine_programs_absent(e) ||
        e->cb_scan_pre_hash || e->cb_scan_pre_scan || e->cb_scan_post_scan ||
        e->cb_scan_alert || e->cb_scan_file_type || e->cb_file_inspection ||
        e->cb_pre_scan || e->cb_hash || e->cb_vba || e->cb_file_props || e->cb_stats_add_sample ||
        (e->cb_virus_found && e->cb_virus_found!=p->cb_virus_found) ||
        (e->cb_meta && e->cb_meta!=p->cb_meta) ||
        (e->cb_pre_cache && e->cb_pre_cache!=p->cb_pre_cache) ||
        (e->cb_post_scan && e->cb_post_scan!=p->cb_post_scan) ||
        !fmap_has_consumed_ram(ctx->fmap) || ctx->fmap->aging_owner!=ctx->fmap ||
        ctx->fmap->offset || ctx->fmap->nested_offset || ctx->fmap->real_len!=ctx->fmap->len)
        return CL_ERESOURCE;
    /* First increment supports ordinary independent signatures/hash DBs.
     * Loaded logical/PCRE families REFUSE; never turn flags/rules off. */
    for (i=0;i<CLI_MTARGETS;++i)
        if (e->root[i] && (e->root[i]->ac_lsigs || e->root[i]->pcre_metas))
            return CL_ERESOURCE;
    if (!r6_zip_env("CLAMAV_RAM_RESIDENT_ZIP") || !r6_zip_env("CLAMAV_RAM_ZIP_OWNED_STORED") ||
        getenv("CLAMAV_EXPERIMENTAL_RAM_ZIP_PARENT_FIRST") || getenv("CLAMAV_RAM_VIRTUAL_SCRIPT") ||
        getenv("CLAMAV_ZIP_READBACK_DIAG") || getenv("CLAMAV_ZIP_IMMEDIATE_READBACK_DIAG") ||
        getenv("CLAMAV_ZIP_RETAIN_FAILED_OUTPUT_DIAG") || getenv("CLAMAV_ZIP_MATERIALIZED_TRACE_FD"))
        return CL_ERESOURCE;
    *selected=true;return CL_SUCCESS;
#else
    const char *opt = getenv("CLAMAV_EXPERIMENTAL_DEFERRED_STORED_R6");
    if (!ctx || !selected) return CL_ENULLARG;
    *selected=false;
    return opt && strcmp(opt,"0")!=0 ? CL_ERESOURCE : CL_SUCCESS;
#endif
}
cl_error_t cli_deferred_zip_r6_plan(cli_ctx *ctx, struct cli_deferred_zip_plan *out)
{
#ifdef C_LINUX
    struct cli_deferred_zip_plan p;
    unsigned char end[38], locator[20], z64[56];
    size_t n, i, zoff, coff, cbytes;
    uint64_t z, c, cb;
    bool selected;
    cl_error_t status;
    if (!ctx || !out) return CL_ENULLARG;
    status=cli_deferred_zip_r6_select(ctx,&selected);
    if (status!=CL_SUCCESS || !selected) return status==CL_SUCCESS ? CL_ERESOURCE : status;
    if (!cli_consumed_zip_member_eligible(ctx) || ctx->fmap->len<240)
        return CL_ERESOURCE;
    memset(&p,0,sizeof(p));p.root=ctx->fmap;p.ctx=ctx;p.object_id=ctx->recursion_stack[0].object_id;
    if (!fmap_observe_consumed_root_admission(p.root,&p.admission) || p.admission.epoch!=0)
        return CL_EREAD;
    n=p.root->len;
    if (fmap_readn(p.root,end,n-sizeof(end),sizeof(end))!=sizeof(end) ||
        fmap_readn(p.root,locator,n-sizeof(end)-sizeof(locator),sizeof(locator))!=sizeof(locator))
        return CL_EREAD;
    if ((uint32_t)cli_readint32(end)!=0x06054b50U || cli_readint16(end+4)!=0 ||
        cli_readint16(end+6)!=0 || (uint16_t)cli_readint16(end+8)!=0xffffU ||
        (uint16_t)cli_readint16(end+10)!=0xffffU || (uint32_t)cli_readint32(end+12)!=0xffffffffU ||
        (uint32_t)cli_readint32(end+16)!=0xffffffffU || cli_readint16(end+20)!=16 ||
        (uint32_t)cli_readint32(locator)!=0x07064b50U || cli_readint32(locator+4)!=0 || cli_readint32(locator+16)!=1)
        return CL_ERESOURCE;
    z=r6_zip_u64(locator+8);
    if (z>SIZE_MAX || z!=(uint64_t)n-sizeof(p.tail)) return CL_ERESOURCE;
    zoff=(size_t)z;
    if (fmap_readn(p.root,z64,zoff,sizeof(z64))!=sizeof(z64)) return CL_EREAD;
    if ((uint32_t)cli_readint32(z64)!=0x06064b50U || r6_zip_u64(z64+4)!=44 ||
        cli_readint16(z64+12)!=45 || cli_readint16(z64+14)!=45 || cli_readint32(z64+16)!=0 ||
        cli_readint32(z64+20)!=0 || r6_zip_u64(z64+24)!=1 || r6_zip_u64(z64+32)!=1)
        return CL_ERESOURCE;
    c=r6_zip_u64(z64+48);cb=r6_zip_u64(z64+40);
    if (c>SIZE_MAX || cb>sizeof(p.central) || cb<75 || c>z || cb!=z-c)
        return CL_ERESOURCE;
    coff=(size_t)c;cbytes=(size_t)cb;
    if (fmap_readn(p.root,p.central,coff,cbytes)!=cbytes ||
        fmap_readn(p.root,p.local,0,30)!=30) return CL_EREAD;
    n=(uint16_t)cli_readint16(p.local+26);
    if (n==0 || n>64 || cbytes!=74+n ||
        (uint32_t)cli_readint32(p.local)!=0x04034b50U || cli_readint16(p.local+4)!=45 ||
        cli_readint16(p.local+6)!=0 || cli_readint16(p.local+8)!=ALG_STORED ||
        (uint32_t)cli_readint32(p.local+18)!=0xffffffffU ||
        (uint32_t)cli_readint32(p.local+22)!=0xffffffffU || cli_readint16(p.local+28)!=20)
        return CL_ERESOURCE;
    p.local_bytes=50+n;
    if (fmap_readn(p.root,p.local,0,p.local_bytes)!=p.local_bytes) return CL_EREAD;
    memcpy(p.name,p.local+30,n);p.name[n]='\0';
    for (i=0;i<n;++i)
        if (!((p.name[i]>='a' && p.name[i]<='z') || (p.name[i]>='A' && p.name[i]<='Z') ||
              (p.name[i]>='0' && p.name[i]<='9') || p.name[i]=='_' || p.name[i]=='.' || p.name[i]=='-'))
            return CL_ERESOURCE;
    if (p.name[0]=='.' || strstr(p.name,"..")) return CL_ERESOURCE;
    if ((uint16_t)cli_readint16(p.local+30+n)!=1 || cli_readint16(p.local+32+n)!=16)
        return CL_ERESOURCE;
    p.member_bytes=r6_zip_u64(p.local+34+n);p.data_offset=p.local_bytes;
    p.expected_crc=(uint32_t)cli_readint32(p.local+14);
    if (p.member_bytes==0 || p.member_bytes!=r6_zip_u64(p.local+42+n) ||
        coff<p.data_offset || p.member_bytes!=(uint64_t)coff-p.data_offset)
        return CL_ERESOURCE;
    if ((uint32_t)cli_readint32(p.central)!=0x02014b50U ||
        cli_readint16(p.central+4)!=45 || cli_readint16(p.central+6)!=45 ||
        cli_readint16(p.central+8)!=0 || cli_readint16(p.central+10)!=ALG_STORED ||
        memcmp(p.central+12,p.local+10,4)!=0 || (uint32_t)cli_readint32(p.central+16)!=p.expected_crc ||
        (uint32_t)cli_readint32(p.central+20)!=0xffffffffU || (uint32_t)cli_readint32(p.central+24)!=0xffffffffU ||
        (uint16_t)cli_readint16(p.central+28)!=n || cli_readint16(p.central+30)!=28 ||
        cli_readint16(p.central+32)!=0 || cli_readint16(p.central+34)!=0 ||
        cli_readint16(p.central+36)!=0 || cli_readint32(p.central+38)!=0 ||
        (uint32_t)cli_readint32(p.central+42)!=0xffffffffU ||
        memcmp(p.central+46,p.name,n)!=0 || cli_readint16(p.central+46+n)!=1 ||
        cli_readint16(p.central+48+n)!=24 || r6_zip_u64(p.central+50+n)!=p.member_bytes ||
        r6_zip_u64(p.central+58+n)!=p.member_bytes || r6_zip_u64(p.central+66+n)!=0)
        return CL_ERESOURCE;
    p.central_offset=coff;p.central_bytes=cbytes;
    memcpy(p.tail,z64,56);memcpy(p.tail+56,locator,20);memcpy(p.tail+76,end,38);
    *out=p;return CL_SUCCESS;
#else
    (void)ctx;(void)out;return CL_ERESOURCE;
#endif
}
#ifdef C_LINUX
static cl_error_t r6_zip_check(const struct cli_deferred_zip_plan *p, cli_ctx *ctx)
{
    struct roi_admission_observation now;
    unsigned char copy[138];
    if (p && fmap_original_ancestor_state(p->root) == FMAP_ORIGINAL_MOVING)
        return fmap_consumed_worker_quarantine(FMAP_Q_RETAINED_CUSTODY);
    if (p && fmap_original_ancestor_state(p->root) == FMAP_ORIGINAL_METADATA) {
        if (p != r6_zip_active || !r6_zip_root(p,ctx)) return CL_EARG;
        return cli_deferred_root_check_metadata_catalogue(ctx, p);
    }
    if (!r6_zip_root(p,ctx) || !fmap_observe_consumed_root_admission(p->root,&now) ||
        now.epoch!=0 || now.bytes!=p->admission.bytes || now.device!=p->admission.device ||
        now.inode!=p->admission.inode || memcmp(now.admitted_sha256,p->admission.admitted_sha256,32)!=0)
        return CL_EREAD;
    if (fmap_readn(p->root,copy,0,p->local_bytes)!=p->local_bytes || memcmp(copy,p->local,p->local_bytes)!=0 ||
        fmap_readn(p->root,copy,p->central_offset,p->central_bytes)!=p->central_bytes || memcmp(copy,p->central,p->central_bytes)!=0 ||
        fmap_readn(p->root,copy,p->root->len-114,114)!=114 || memcmp(copy,p->tail,114)!=0)
        return CL_EREAD;
    return CL_SUCCESS;
}
static cl_error_t r6_zip_output_admission(cli_ctx *ctx, fmap_t *map, int fd, uint64_t bytes, bool owned)
{
    struct statfs fs;
    struct statvfs capacity;
    uint64_t page,rounded,available;
    long raw_page;
    if (!r6_zip_root(r6_zip_active,ctx) || map!=r6_zip_active->root) return CL_SUCCESS;
    if (!owned || bytes!=r6_zip_active->member_bytes || r6_zip_check(r6_zip_active,ctx)!=CL_SUCCESS)
        return CL_EREAD;
    raw_page=sysconf(_SC_PAGESIZE);
    if (raw_page<=0 || fstatfs(fd,&fs)!=0 || fs.f_type!=TMPFS_MAGIC || fstatvfs(fd,&capacity)!=0)
        return CL_ERESOURCE;
    page=(uint64_t)raw_page;
    if (bytes>UINT64_MAX-(page-1) || capacity.f_frsize==0 ||
        (uint64_t)capacity.f_bavail>UINT64_MAX/(uint64_t)capacity.f_frsize)
        return CL_ERESOURCE;
    rounded=((bytes+page-1)/page)*page;
    available=(uint64_t)capacity.f_bavail*(uint64_t)capacity.f_frsize;
    /* Conservative snapshot for this materialized-copy experiment, NOT a
     * reservation or global55GiB authority; no near32+32 allocation test. */
    if (rounded>UINT64_MAX/2 || available<2*rounded) return CL_ERESOURCE;
    return CL_SUCCESS;
}
#endif
cl_error_t cli_deferred_zip_checked_catalogue_copy(cli_ctx *ctx,
    struct cli_prepared_zip_catalogue *out)
{
#ifdef C_LINUX
    const struct cli_deferred_zip_plan *p = r10_checked_catalogue;
    struct cli_prepared_zip_catalogue value;
    if (!ctx || !out) return CL_ENULLARG;
    if (!p || p != r6_zip_active || !r6_zip_root(p, ctx) ||
        !p->parser_entered || !p->catalogue_checked) return CL_EARG;
    memset(&value, 0, sizeof(value));
    value.data_offset = p->data_offset; value.central_offset = p->central_offset;
    value.central_bytes = p->central_bytes; value.local_bytes = p->local_bytes;
    value.member_bytes = p->member_bytes; value.expected_crc = p->expected_crc;
    memcpy(value.local, p->local, sizeof(value.local));
    memcpy(value.central, p->central, sizeof(value.central));
    memcpy(value.tail, p->tail, sizeof(value.tail));
    memcpy(value.name, p->name, sizeof(value.name));
    *out = value;
    return CL_SUCCESS;
#else
    (void)ctx; (void)out; return CL_ERESOURCE;
#endif
}

cl_error_t cli_deferred_zip_take_checked_catalogue(cli_ctx *ctx,
    struct cli_prepared_zip_catalogue *out)
{
#ifdef C_LINUX
    struct cli_prepared_zip_catalogue value;
    cl_error_t status;
    if (!out) return CL_ENULLARG;
    status = cli_deferred_zip_checked_catalogue_copy(ctx, &value);
    if (status != CL_SUCCESS) return status;
    r10_checked_catalogue = NULL; /* real source scope consumed, no child TLS */
    *out = value;
    return CL_SUCCESS;
#else
    (void)ctx; (void)out; return CL_ERESOURCE;
#endif
}

cl_error_t cli_deferred_zip_r6_parse(cli_ctx *ctx, struct cli_deferred_zip_plan *p)
{
#ifdef C_LINUX
    cl_error_t status, cleanup;
    struct cli_deferred_stats collected;
    if (!ctx || !p || r6_zip_active) return CL_EBUSY;
    if (!ctx->report || !ctx->report->deferred_root_binding ||
        cli_deferred_root_inspect(ctx->report->deferred_root_binding,&collected)!=CL_SUCCESS ||
        collected.state!=CLI_DEFERRED_ENDED)
        return CL_ERESOURCE;
    status=r6_zip_check(p,ctx);if (status!=CL_SUCCESS) return status;
    r6_zip_active=p;p->parser_entered=true;
    status=cli_unzip(ctx);
    r6_zip_active=NULL;
    /* Run even on child detection/work/CRC failure. This cancels ONLY inert
     * preparation, not the original pin, staged findings or failure status. */
    cleanup=cli_deferred_root_finish_ancestor(ctx,&ctx->report->deferred_root_binding);
    if (cleanup!=CL_SUCCESS) {
        cli_mark_scan_incomplete(ctx,"R10 prepared ancestor cleanup retained custody");
        /* Composition with R14: this actual parser scope still owns a
         * PREPARED root/capsule referring to the live ctx. Do NOT unwind to
         * normal report/parent retries and outlive that context. */
        return fmap_consumed_worker_quarantine(FMAP_Q_RETAINED_CUSTODY);
    }
    if (status==CL_SUCCESS && !p->catalogue_checked && !ctx->abort_scan) {
        cli_mark_scan_incomplete(ctx,"R6 canonical catalogue did not reach checked member dispatch");
        return CL_ERESOURCE;
    }
    return status;
#else
    (void)ctx;(void)p;return CL_ERESOURCE;
#endif
}

static cl_error_t zip_reconcile_status(cli_ctx *ctx, cl_error_t status)
{
    if (ctx != NULL && (status == CL_SUCCESS || status == CL_CLEAN) && ctx->scan_incomplete)
        return CL_EPARSE;

    return status;
}

static cl_error_t zip_masked_sfx_central_check(cli_ctx *ctx, size_t offset, size_t *size);

/* fmap_need_*() uses NULL for both an out-of-range request and a failed
 * backing read.  ZIP callers need to preserve that distinction: a malformed
 * coordinate is a parse failure, while an in-range read failure is an
 * operational failure and must remain CL_EREAD. */
static const void *zip_need_off_status(fmap_t *map, size_t offset, size_t length, int lock, cl_error_t *status)
{
    const void *ptr;

    if (!status)
        return NULL;

    if (!map) {
        *status = CL_EPARSE;
        return NULL;
    }
    if (map->need == NULL) {
        *status = CL_EREAD;
        return NULL;
    }
    if (offset > map->len || length > map->len - offset) {
        *status = CL_EPARSE;
        return NULL;
    }

    ptr = map->need(map, offset, length, lock);
    if (!ptr) {
        *status = CL_EREAD;
        return NULL;
    }

    *status = CL_SUCCESS;
    return ptr;
}

static bool zip_record_end_checked(const struct zip_record *record, size_t *end)
{
    size_t member_size;

    if (!record || !end || record->compressed_size > SIZE_MAX)
        return false;
    if ((size_t)record->compressed_size > SIZE_MAX - (size_t)record->local_header_size)
        return false;
    member_size = (size_t)record->local_header_size + (size_t)record->compressed_size;
    if (record->local_header_offset > SIZE_MAX - member_size)
        return false;

    *end = record->local_header_offset + member_size;
    return true;
}

static bool zip_data_descriptor_matches(
    const uint8_t *descriptor,
    bool zip64_sizes,
    uint32_t expected_crc32,
    uint64_t expected_csize,
    uint64_t expected_usize)
{
    if (!descriptor || (uint32_t)cli_readint32(descriptor) != expected_crc32)
        return false;

    if (zip64_sizes) {
        return (uint64_t)cli_readint64(descriptor + 4) == expected_csize &&
               (uint64_t)cli_readint64(descriptor + 12) == expected_usize;
    }

    return (uint64_t)cli_readint32(descriptor + 4) == expected_csize &&
           (uint64_t)cli_readint32(descriptor + 8) == expected_usize;
}

static cl_error_t zip_validate_data_descriptor(
    cli_ctx *ctx,
    const uint8_t *central_header,
    size_t descriptor_offset,
    size_t available,
    bool zip64_sizes,
    uint64_t csize,
    uint64_t usize,
    size_t *consumed)
{
    const size_t payload_size = zip64_sizes ? 20U : 12U;
    const uint8_t *descriptor;

    if (!ctx || !central_header || !consumed)
        return CL_ENULLARG;
    *consumed = 0;

    if (available < payload_size) {
        cli_mark_scan_incomplete(ctx, "ZIP data descriptor is truncated");
        return CL_EPARSE;
    }

    descriptor = fmap_need_off_once(ctx->fmap, descriptor_offset, 4U);
    if (!descriptor) {
        cli_mark_scan_incomplete(ctx, "ZIP data descriptor could not be read completely");
        return CL_EREAD;
    }

    if (cli_readint32(descriptor) == ZIP_MAGIC_FILE_BEGIN_SPLIT_OR_SPANNED &&
        available >= payload_size + 4U) {
        const uint8_t *signed_payload = fmap_need_off_once(
            ctx->fmap, descriptor_offset + 4U, payload_size);

        if (!signed_payload) {
            cli_mark_scan_incomplete(ctx, "ZIP data descriptor payload could not be read completely");
            return CL_EREAD;
        }

        /* The optional signature is numerically indistinguishable from a
         * CRC32 with the same value.  Treat it as a signature only when the
         * following payload agrees with the authoritative catalogue. */
        if (zip_data_descriptor_matches(signed_payload, zip64_sizes,
                                        CENTRAL_HEADER_crc32, csize, usize)) {
            descriptor_offset += 4U;
            available -= 4U;
            *consumed += 4U;
        }
    }

    if (available < payload_size) {
        cli_mark_scan_incomplete(ctx, "ZIP data descriptor payload is truncated");
        return CL_EPARSE;
    }
    descriptor = fmap_need_off_once(ctx->fmap, descriptor_offset, payload_size);
    if (!descriptor) {
        cli_mark_scan_incomplete(ctx, "ZIP data descriptor payload could not be read completely");
        return CL_EREAD;
    }
    if (!zip_data_descriptor_matches(descriptor, zip64_sizes,
                                     CENTRAL_HEADER_crc32, csize, usize)) {
        cli_mark_scan_incomplete(ctx, "ZIP data descriptor disagrees with the central directory");
        return CL_EFORMAT;
    }

    *consumed += payload_size;
    return CL_SUCCESS;
}

/* Resolve the ZIP64 extra-field values needed by the catalogue without
 * narrowing member sizes.  fmap offsets remain native size_t coordinates,
 * so only a local-header offset that cannot be represented by this process is
 * rejected here.  Extraction and configured-size limits are checked later. */
static bool zip64_read_catalogue_values(
    cli_ctx *ctx,
    const uint8_t *extra,
    size_t extra_len,
    uint32_t compressed_size32,
    uint32_t uncompressed_size32,
    uint32_t local_header_offset32,
    struct zip_central_values *values)
{
    size_t pos = 0;
    uint64_t compressed_size;
    uint64_t uncompressed_size;
    uint64_t local_header_offset;
    bool need_zip64 = compressed_size32 == UINT32_MAX || uncompressed_size32 == UINT32_MAX || local_header_offset32 == UINT32_MAX;

    (void)ctx;

    if (!values)
        return false;
    if (extra_len && !extra)
        return false;

    values->compressed_size     = compressed_size32;
    values->uncompressed_size   = uncompressed_size32;
    values->local_header_offset = local_header_offset32;
    values->zip64_sizes         = compressed_size32 == UINT32_MAX || uncompressed_size32 == UINT32_MAX;

    if (!need_zip64)
        return true;

    compressed_size     = compressed_size32;
    uncompressed_size   = uncompressed_size32;
    local_header_offset = local_header_offset32;

    while (extra_len - pos >= 4) {
        uint16_t field_id  = cli_readint16(extra + pos);
        uint16_t field_len = cli_readint16(extra + pos + 2);
        size_t field_pos   = pos + 4;
        size_t field_end;

        if (field_len > extra_len - field_pos)
            return false;
        field_end = field_pos + field_len;

        if (field_id == 0x0001) { /* ZIP64 extended information */
            if (uncompressed_size32 == UINT32_MAX) {
                if (field_end - field_pos < sizeof(uint64_t))
                    return false;
                uncompressed_size = (uint64_t)cli_readint64(extra + field_pos);
                field_pos += sizeof(uint64_t);
            }
            if (compressed_size32 == UINT32_MAX) {
                if (field_end - field_pos < sizeof(uint64_t))
                    return false;
                compressed_size = (uint64_t)cli_readint64(extra + field_pos);
                field_pos += sizeof(uint64_t);
            }
            if (local_header_offset32 == UINT32_MAX) {
                if (field_end - field_pos < sizeof(uint64_t))
                    return false;
                local_header_offset = (uint64_t)cli_readint64(extra + field_pos);
                field_pos += sizeof(uint64_t);
            }

            if (local_header_offset > SIZE_MAX)
                return false;

            values->compressed_size     = compressed_size;
            values->uncompressed_size   = uncompressed_size;
            values->local_header_offset = (size_t)local_header_offset;
            return true;
        }

        pos = field_end;
    }

    return false;
}

static int wrap_inflateinit2(void *a, int b)
{
    return inflateInit2(a, b);
}

static cl_error_t zip_check_output_limit(cli_ctx *ctx, uint64_t needed)
{
    cl_error_t ret = cli_checklimits("ZIP", ctx, needed, 0, 0);

    if (CL_EMAXSIZE == ret)
        cli_mark_scan_incomplete(ctx, "ZIP member exceeds the configured scan or file-size limit");

    return ret;
}

static cl_error_t zip_check_output_deadline(cli_ctx *ctx, const char *reason)
{
    cl_error_t ret = cli_checktimelimit(ctx);

    if (CL_SUCCESS != ret)
        cli_mark_scan_incomplete(ctx, reason);

    return ret;
}

static cl_error_t zip_bzip_finalize(cli_ctx *ctx, bz_stream *strm, cl_error_t status)
{
    if (BZ2_bzDecompressEnd(strm) != BZ_OK) {
        cli_mark_scan_incomplete(ctx, "ZIP BZIP2 decompressor could not be finalized");
        status = cli_merge_cleanup_status(status, CL_EUNPACK);
    }
    return status;
}

static cl_error_t zip_inflate_finalize(cli_ctx *ctx, int (*end)(void *), void *strm, cl_error_t status)
{
    if (end(strm) != Z_OK) {
        cli_mark_scan_incomplete(ctx, "ZIP inflate decompressor could not be finalized");
        status = cli_merge_cleanup_status(status, CL_EUNPACK);
    }
    return status;
}

static cl_error_t zip_write_output(int out_file, const void *buffer, size_t length,
                                   uint64_t *written, uint64_t admitted_output, cli_ctx *ctx)
{
    cl_error_t ret;

    if (NULL == written)
        return CL_ENULLARG;

    if ((uint64_t)length > UINT64_MAX - *written) {
        cli_mark_scan_incomplete(ctx, "ZIP member output size overflowed");
        return CL_EUNPACK;
    }

    ret = zip_check_output_limit(ctx, *written + (uint64_t)length);
    if (CL_SUCCESS != ret)
        return ret;

    /* The complete declared extent was charged before creating the output.
     * A dishonest decoded size must not grow the physical temporary file
     * past that reservation and only be rejected at decoder completion.
     * Accurate entries keep their full reservation through checked cleanup.
     * Keep configured file/scan-limit refusal precedence above this check. */
    if (*written + (uint64_t)length > admitted_output) {
        cli_mark_scan_incomplete(ctx, "ZIP member output exceeds its admitted temporary extent");
        return CL_EUNPACK;
    }

    ret = zip_check_output_deadline(ctx, "ZIP member output reached the configured time limit");
    if (CL_SUCCESS != ret)
        return ret;

    if (length && cli_writen(out_file, buffer, length) != length) {
        cli_mark_scan_incomplete(ctx, "ZIP member output could not be written completely");
        return CL_EWRITE;
    }

    *written += (uint64_t)length;
    return CL_SUCCESS;
}

/* Operator-only copy provenance for stored ZIP members. A checksum recorded
 * immediately before and after each bounded write helps distinguish a bad
 * extraction buffer from a later temporary-file mismatch. This is never a
 * correctness oracle and never changes the scanner's fail-closed verdict. */
struct zip_copy_crc_pair {
    uint32_t before_write;
    uint32_t after_write;
};

struct zip_copy_crc_ledger {
    struct zip_copy_crc_pair *rows;
    size_t capacity;
    size_t recorded;
};

static void zip_copy_crc_ledger_init(struct zip_copy_crc_ledger *ledger, uint16_t method, uint64_t csize)
{
    const char *enabled = getenv("CLAMAV_ZIP_READBACK_DIAG");
    uint64_t count;

    memset(ledger, 0, sizeof(*ledger));
    if (method != ALG_STORED || enabled == NULL || strcmp(enabled, "1") != 0)
        return;
    count = csize / CLI_ZIP_INPUT_CHUNK_SIZE + (csize % CLI_ZIP_INPUT_CHUNK_SIZE != 0);
    if (count == 0 || count > 1048576U || count > SIZE_MAX / sizeof(*ledger->rows)) {
        cli_dbgmsg("cli_unzip: ZIP copy checksum ledger unavailable: size cap\n");
        return;
    }
    ledger->rows = calloc((size_t)count, sizeof(*ledger->rows));
    if (ledger->rows == NULL) {
        cli_dbgmsg("cli_unzip: ZIP copy checksum ledger unavailable: allocation\n");
        return;
    }
    ledger->capacity = (size_t)count;
}

static void zip_diagnose_copy_crc_ledger(const struct zip_copy_crc_ledger *ledger,
                                         fmap_t *map, size_t data_offset,
                                         int out_file, uint64_t mismatch_offset,
                                         uint64_t written)
{
    const uint64_t chunk_offset =
        (mismatch_offset / CLI_ZIP_INPUT_CHUNK_SIZE) * CLI_ZIP_INPUT_CHUNK_SIZE;
    const size_t index = (size_t)(mismatch_offset / CLI_ZIP_INPUT_CHUNK_SIZE);
    size_t length;
    unsigned char *source = NULL;
    unsigned char *output = NULL;
    size_t have = 0;
    uint32_t source_crc;
    uint32_t output_crc;

    if (ledger == NULL || ledger->rows == NULL || mismatch_offset >= written ||
        index >= ledger->recorded || map == NULL || chunk_offset > SIZE_MAX ||
        data_offset > map->len || chunk_offset > map->len - data_offset ||
        (off_t)chunk_offset < 0 || (uint64_t)(off_t)chunk_offset != chunk_offset) {
        cli_dbgmsg("cli_unzip: ZIP copy checksum comparison unavailable\n");
        return;
    }
    length = (size_t)((written - chunk_offset) < CLI_ZIP_INPUT_CHUNK_SIZE ?
                      (written - chunk_offset) : CLI_ZIP_INPUT_CHUNK_SIZE);
    if (length > map->len - data_offset - (size_t)chunk_offset) {
        cli_dbgmsg("cli_unzip: ZIP copy checksum comparison unavailable: range\n");
        return;
    }
    source = malloc(length);
    output = malloc(length);
    if (source == NULL || output == NULL) {
        cli_dbgmsg("cli_unzip: ZIP copy checksum comparison unavailable: allocation\n");
        goto done;
    }
    if (fmap_readn_full(map, source, data_offset + (size_t)chunk_offset, length) != length) {
        cli_dbgmsg("cli_unzip: ZIP copy checksum comparison unavailable: source read\n");
        goto done;
    }
    if (lseek(out_file, (off_t)chunk_offset, SEEK_SET) != (off_t)chunk_offset) {
        cli_dbgmsg("cli_unzip: ZIP copy checksum comparison unavailable: output seek\n");
        goto done;
    }
    while (have < length) {
        ssize_t got = read(out_file, output + have, length - have);
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0) {
            cli_dbgmsg("cli_unzip: ZIP copy checksum comparison unavailable: output read\n");
            goto done;
        }
        have += (size_t)got;
    }
    source_crc = (uint32_t)crc32(0L, source, (uInt)length);
    output_crc = (uint32_t)crc32(0L, output, (uInt)length);
    cli_dbgmsg("cli_unzip: ZIP copy checksum chunk=" STDu64 " before_matches_source=%d before_matches_output=%d after_matches_source=%d after_matches_output=%d before_matches_after=%d source_matches_output=%d\n",
               mismatch_offset / CLI_ZIP_INPUT_CHUNK_SIZE,
               ledger->rows[index].before_write == source_crc,
               ledger->rows[index].before_write == output_crc,
               ledger->rows[index].after_write == source_crc,
               ledger->rows[index].after_write == output_crc,
               ledger->rows[index].before_write == ledger->rows[index].after_write,
               source_crc == output_crc);
done:
    free(source);
    free(output);
}

static void zip_diagnose_output_metadata(int out_file, const struct stat *before)
{
    struct stat after;

    if (before == NULL || fstat(out_file, &after) != 0) {
        cli_dbgmsg("cli_unzip: ZIP readback output identity comparison unavailable\n");
        return;
    }
    cli_dbgmsg("cli_unzip: ZIP readback output identity dev_changed=%d ino_changed=%d size_changed=%d mtime_changed=%d ctime_changed=%d\n",
               before->st_dev != after.st_dev, before->st_ino != after.st_ino,
               before->st_size != after.st_size,
#if defined(C_LINUX)
               before->st_mtim.tv_sec != after.st_mtim.tv_sec ||
                   before->st_mtim.tv_nsec != after.st_mtim.tv_nsec,
               before->st_ctim.tv_sec != after.st_ctim.tv_sec ||
                   before->st_ctim.tv_nsec != after.st_ctim.tv_nsec);
#else
               before->st_mtime != after.st_mtime,
               before->st_ctime != after.st_ctime);
#endif
}

/* Compare only one aligned block around the first mismatch. O_DIRECT can
 * distinguish a buffered/page-cache observation from a fresh filesystem
 * read, but an unavailable or unsupported direct read is diagnostic only.
 * Never log subject bytes, and never turn a mismatch into a clean scan. */
static void zip_diagnose_direct_output_window(const char *tempfile,
                                              const unsigned char *expected,
                                              const unsigned char *actual,
                                              uint64_t window_offset,
                                              size_t mismatch_in_window,
                                              size_t window_length)
{
#if defined(C_LINUX) && defined(O_DIRECT) && defined(MAP_ANONYMOUS)
    enum { DIRECT_BLOCK = 4096 };
    const uint64_t direct_offset = ((window_offset + mismatch_in_window) / DIRECT_BLOCK) * DIRECT_BLOCK;
    const size_t in_window = (size_t)(direct_offset - window_offset);
    void *block;
    int fd;
    int read_errno;
    ssize_t got;

    if (tempfile == NULL || in_window > window_length || window_length - in_window < DIRECT_BLOCK ||
        (off_t)direct_offset < 0 || (uint64_t)(off_t)direct_offset != direct_offset) {
        cli_dbgmsg("cli_unzip: ZIP readback direct window unavailable: alignment or range\n");
        return;
    }
    block = mmap(NULL, DIRECT_BLOCK, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (block == MAP_FAILED) {
        cli_dbgmsg("cli_unzip: ZIP readback direct window unavailable: buffer allocation\n");
        return;
    }
    fd = open(tempfile, O_RDONLY | O_DIRECT | O_NOFOLLOW);
    if (fd < 0) {
        cli_dbgmsg("cli_unzip: ZIP readback direct window unavailable: open errno=%d\n", errno);
        munmap(block, DIRECT_BLOCK);
        return;
    }
    if (lseek(fd, (off_t)direct_offset, SEEK_SET) != (off_t)direct_offset) {
        cli_dbgmsg("cli_unzip: ZIP readback direct window unavailable: seek errno=%d\n", errno);
        close(fd);
        munmap(block, DIRECT_BLOCK);
        return;
    }
    errno = 0;
    got = read(fd, block, DIRECT_BLOCK);
    read_errno = got < 0 ? errno : 0;
    if (got == DIRECT_BLOCK) {
        cli_dbgmsg("cli_unzip: ZIP readback direct window complete=1 matches_source=%d matches_buffered_output=%d\n",
                   memcmp(block, expected + in_window, DIRECT_BLOCK) == 0,
                   memcmp(block, actual + in_window, DIRECT_BLOCK) == 0);
    } else {
        cli_dbgmsg("cli_unzip: ZIP readback direct window unavailable: read result=%zd errno=%d\n", got, read_errno);
    }
    close(fd);
    munmap(block, DIRECT_BLOCK);
#else
    (void)tempfile;
    (void)expected;
    (void)actual;
    (void)window_offset;
    (void)mismatch_in_window;
    (void)window_length;
    cli_dbgmsg("cli_unzip: ZIP readback direct window unavailable on this build\n");
#endif
}

/* Optional Linux-only diagnostic: inspect each stored ZIP write immediately,
 * before the next input refill or the full-file readback. A clean result is
 * not a durability guarantee; a later mismatch still fails the existing
 * full-file check. This path is never enabled by normal scanner settings. */
#if defined(C_LINUX)
static cl_error_t zip_diagnose_immediate_stored_write(int out_file,
                                                      const uint8_t *source,
                                                      size_t length,
                                                      uint64_t chunk_start,
                                                      uint8_t *observed,
                                                      const char *tempfile,
                                                      cli_ctx *ctx)
{
    size_t have = 0;
    size_t index;

    if (chunk_start > (uint64_t)INT64_MAX || length > (size_t)(INT64_MAX - chunk_start)) {
        cli_mark_scan_incomplete(ctx, "ZIP immediate output readback offset is not representable");
        return CL_ESEEK;
    }
    while (have < length) {
        ssize_t got = pread(out_file, observed + have, length - have,
                            (off_t)(chunk_start + have));
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0) {
            cli_dbgmsg("cli_unzip: immediate stored output readback unavailable at member offset " STDu64 " errno=%d\n",
                       chunk_start + have, got < 0 ? errno : 0);
            cli_mark_scan_incomplete(ctx, "ZIP immediate output readback could not be completed");
            return CL_EREAD;
        }
        have += (size_t)got;
    }
    if (memcmp(source, observed, length) == 0)
        return CL_SUCCESS;
    for (index = 0; index < length && source[index] == observed[index]; index++)
        ;
    cli_dbgmsg("cli_unzip: immediate stored output first mismatch at member offset " STDu64
               " source_crc32=%08x output_crc32=%08x\n",
               chunk_start + index,
               (uint32_t)crc32(0L, source, (uInt)length),
               (uint32_t)crc32(0L, observed, (uInt)length));
    zip_diagnose_direct_output_window(tempfile, source, observed, chunk_start,
                                      index, length);
    cli_mark_scan_incomplete(ctx, "ZIP stored member output differed immediately after write");
    return CL_EUNPACK;
}
#endif

/* Operator-only diagnosis for a stored member whose temporary output changed.
 * The original archive range is the byte-for-byte oracle for this method.
 * Do not enable the extra full read for ordinary scans or log file contents. */
static void zip_diagnose_stored_output_mismatch(int out_file, uint64_t written,
                                                fmap_t *map, size_t data_offset,
                                                const char *tempfile, cli_ctx *ctx,
                                                const struct zip_copy_crc_ledger *ledger)
{
    unsigned char expected[16 * 1024];
    unsigned char actual[16 * 1024];
    unsigned char expected_again[16 * 1024];
    unsigned char actual_again[16 * 1024];
    uint64_t offset = 0;

    if (map == NULL || data_offset > map->len || written > map->len - data_offset) {
        cli_dbgmsg("cli_unzip: ZIP readback diagnosis unavailable: stored source range invalid\n");
        return;
    }
    if (lseek(out_file, 0, SEEK_SET) == -1) {
        cli_dbgmsg("cli_unzip: ZIP readback diagnosis unavailable: output rewind failed\n");
        return;
    }

    while (offset < written) {
        size_t want = written - offset < sizeof(actual) ? (size_t)(written - offset) : sizeof(actual);
        size_t have = 0;
        size_t i;

        if (cli_checktimelimit(ctx) != CL_SUCCESS) {
            cli_dbgmsg("cli_unzip: ZIP readback diagnosis stopped at time limit after " STDu64 " bytes\n", offset);
            return;
        }
        if (fmap_readn_full(map, expected, data_offset + (size_t)offset, want) != want) {
            cli_dbgmsg("cli_unzip: ZIP readback diagnosis source read failed at offset " STDu64 "\n", offset);
            return;
        }
        while (have < want) {
            ssize_t got = read(out_file, actual + have, want - have);
            if (got < 0 && errno == EINTR)
                continue;
            if (got <= 0) {
                cli_dbgmsg("cli_unzip: ZIP readback diagnosis output read failed at offset " STDu64 "\n", offset + have);
                return;
            }
            have += (size_t)got;
        }
        for (i = 0; i < want; i++) {
            if (expected[i] != actual[i]) {
                size_t repeated = 0;
                bool source_stable = false;
                bool output_stable = false;

                /* A single differing read does not establish changed file
                 * bytes. Re-read only this bounded window from both sources
                 * and report stability, never the subject contents. */
                if ((off_t)offset >= 0 && (uint64_t)(off_t)offset == offset &&
                    cli_checktimelimit(ctx) == CL_SUCCESS &&
                    fmap_readn_full(map, expected_again,
                                    data_offset + (size_t)offset, want) == want &&
                    lseek(out_file, (off_t)offset, SEEK_SET) != (off_t)-1) {
                    while (repeated < want) {
                        ssize_t got = read(out_file, actual_again + repeated,
                                           want - repeated);
                        if (got < 0 && errno == EINTR)
                            continue;
                        if (got <= 0)
                            break;
                        repeated += (size_t)got;
                    }
                    if (repeated == want) {
                        source_stable = memcmp(expected, expected_again, want) == 0;
                        output_stable = memcmp(actual, actual_again, want) == 0;
                    }
                }
                cli_dbgmsg("cli_unzip: ZIP readback first source/output difference at member offset " STDu64 "\n",
                           offset + i);
                cli_dbgmsg("cli_unzip: ZIP readback bounded repeat source_stable=%d output_stable=%d complete=%d\n",
                           source_stable, output_stable, repeated == want);
                zip_diagnose_copy_crc_ledger(ledger, map, data_offset, out_file,
                                             offset + i, written);
                zip_diagnose_direct_output_window(tempfile, expected, actual, offset, i, want);
                return;
            }
        }
        offset += want;
    }
    cli_dbgmsg("cli_unzip: ZIP readback diagnosis found no stable source/output difference across " STDu64 " bytes\n", written);
}

/* Operator-only forensics. Keep exactly the failed temporary output, not all
 * scanner temporaries, without copying a potentially huge ZIP member. The
 * unique temporary name and O_EXCL-like link semantics prevent replacement.
 * The caller still closes and unlinks its original name and fails closed. */
static void zip_diagnose_retain_failed_output(const char *tempfile)
{
#if defined(C_LINUX)
    static const char suffix[] = ".zip-readback-failed";
    const char *enabled = getenv("CLAMAV_ZIP_RETAIN_FAILED_OUTPUT_DIAG");
    char *retained;
    size_t length;

    if (enabled == NULL || strcmp(enabled, "1") != 0 || tempfile == NULL)
        return;
    length = strlen(tempfile);
    if (length > SIZE_MAX - sizeof(suffix)) {
        cli_dbgmsg("cli_unzip: ZIP failed output retention unavailable: path overflow\n");
        return;
    }
    retained = malloc(length + sizeof(suffix));
    if (retained == NULL) {
        cli_dbgmsg("cli_unzip: ZIP failed output retention unavailable: allocation\n");
        return;
    }
    memcpy(retained, tempfile, length);
    memcpy(retained + length, suffix, sizeof(suffix));
    if (link(tempfile, retained) == 0)
        cli_dbgmsg("cli_unzip: ZIP failed output retained at %s\n", retained);
    else
        cli_dbgmsg("cli_unzip: ZIP failed output retention unavailable: link errno=%d\n", errno);
    free(retained);
#else
    (void)tempfile;
#endif
}

/* The extraction CRC above covers the input buffer, not the bytes that a
 * subsequent scanner read obtains from the temporary file. Check the latter
 * before reporting the member extracted or scanning it. This uses bounded
 * memory even for a ZIP64 member and treats a short read or changed contents
 * as an incomplete scan, never as a clean result. */
static cl_error_t zip_verify_output_readback(int out_file, uint64_t written,
                                            uint32_t output_crc32, fmap_t *map,
                                            size_t data_offset, uint16_t method,
                                            bool after_child_scan,
                                            const char *tempfile,
                                            const struct stat *pre_scan_stat,
                                            cli_ctx *ctx,
                                            const struct zip_copy_crc_ledger *ledger)
{
    unsigned char buffer[16 * 1024];
    struct stat output_stat;
    uint64_t remaining = written;
    uint32_t readback_crc32 = (uint32_t)crc32(0L, Z_NULL, 0);

    if (fstat(out_file, &output_stat) != 0 || output_stat.st_size < 0 ||
        (uint64_t)output_stat.st_size != written) {
        cli_mark_scan_incomplete(ctx, "ZIP member temporary output size changed before scan");
        return CL_ESTAT;
    }
    if (lseek(out_file, 0, SEEK_SET) == -1) {
        cli_mark_scan_incomplete(ctx, "ZIP member temporary output could not be rewound for verification");
        return CL_ESEEK;
    }
    while (remaining != 0) {
        size_t want = remaining < sizeof(buffer) ? (size_t)remaining : sizeof(buffer);
        ssize_t got;

        if (cli_checktimelimit(ctx) != CL_SUCCESS) {
            cli_mark_scan_incomplete(ctx, "ZIP member temporary output readback reached the configured time limit");
            return CL_ETIMEOUT;
        }
        got = read(out_file, buffer, want);
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0) {
            cli_mark_scan_incomplete(ctx, "ZIP member temporary output could not be read completely");
            return CL_EREAD;
        }
        readback_crc32 = (uint32_t)crc32(readback_crc32, buffer, (uInt)got);
        remaining -= (uint64_t)got;
    }
    if (readback_crc32 != output_crc32) {
        const char *diagnose = getenv("CLAMAV_ZIP_READBACK_DIAG");

        cli_dbgmsg("cli_unzip: %s output readback CRC32 %08x differs from extraction CRC32 %08x\n",
                   after_child_scan ? "post-scan" : "pre-scan", readback_crc32, output_crc32);
        if (diagnose != NULL && strcmp(diagnose, "1") == 0) {
            if (after_child_scan)
                zip_diagnose_output_metadata(out_file, pre_scan_stat);
            if (ALG_STORED == method)
                zip_diagnose_stored_output_mismatch(out_file, written, map, data_offset,
                                                    tempfile, ctx, ledger);
        }
        zip_diagnose_retain_failed_output(tempfile);
        cli_mark_scan_incomplete(ctx, after_child_scan ?
                                 "ZIP member temporary output changed after child scan" :
                                 "ZIP member temporary output changed before child scan");
        return CL_EUNPACK;
    }
    return CL_SUCCESS;
}

/* Opt-in raw-RAM mode: every extracted member must be on no-swap tmpfs and
 * resident before output readback and a child scan. This is not a cache-warming
 * read: cachestat counts existing tmpfs pages without mapping or loading them.
 * The caller owns the file and
 * the pre/post content readback; this check owns no representation. */
static bool zip_ram_mode_enabled(void)
{
    const char *mode = getenv("CLAMAV_RAM_RESIDENT_ZIP");

    return mode != NULL && strcmp(mode, "1") == 0;
}

/* Consumed RAM scanning carries this requirement through ordinary derived
 * maps too. An optional environment variable must not be needed to preserve
 * the root's RAM contract for a nested materialized member or decrypt stage. */
static bool zip_ram_residency_required(const cli_ctx *ctx)
{
    if (zip_ram_mode_enabled())
        return true;
    if (ctx == NULL)
        return false;
    if (fmap_has_consumed_ram(ctx->fmap))
        return true;
    return ctx->recursion_stack != NULL && ctx->recursion_stack_size != 0 &&
           ctx->recursion_level < ctx->recursion_stack_size &&
           fmap_has_consumed_ram(ctx->recursion_stack[0].fmap);
}

static void zip_ram_lifetime_event(const char *event, int fd, const char *path)
{
    /* A removed directory entry cannot witness release of retained backing. */
    if (cli_ram_residency_is_terminal()) {
        if (strcmp(event, "removed") == 0) event = "name-removed-backing-retained";
        else if (strcmp(event, "decrypt-removed") == 0) event = "decrypt-name-removed-backing-retained";
    }
#if defined(C_LINUX)
    struct timespec stamp;
    struct stat output_stat;
    uint64_t bytes = 0;

    if (!zip_ram_mode_enabled())
        return;
    if (fd >= 0 && fstat(fd, &output_stat) == 0 && output_stat.st_size >= 0)
        bytes = (uint64_t)output_stat.st_size;
    if (clock_gettime(CLOCK_MONOTONIC, &stamp) != 0)
        return;
    cli_dbgmsg("cli_unzip: RAM_MEMBER_EVENT event=%s monotonic_ns=" STDu64
               " bytes=" STDu64 " path=%s\n", event,
               (uint64_t)stamp.tv_sec * 1000000000u + (uint64_t)stamp.tv_nsec,
               bytes, path != NULL ? path : "(unknown)");
#else
    (void)event;
    (void)fd;
    (void)path;
#endif
}

cl_error_t cli_zip_check_no_swap(cli_ctx *ctx)
{
#if defined(C_LINUX)
    struct cli_ram_swap_result observed;
    int no_swap = cli_ram_swap_check(&observed);
    if (!observed.table_absent)
        cli_mark_scan_incomplete(ctx, "ZIP RAM member has swap enabled or swap state is unknown");
    if (observed.close_failed) {
        cli_mark_scan_incomplete(ctx, "ZIP RAM swap-state stream cleanup failed");
        cli_scan_report_count_required_cleanup_failure(ctx != NULL ? ctx->report : NULL);
    }
    return no_swap ? CL_SUCCESS : CL_ERESOURCE;
#else
    cli_mark_scan_incomplete(ctx, "ZIP RAM swap-state verification requires Linux");
    return CL_ERESOURCE;
#endif
}

static cl_error_t zip_require_resident_file_internal(int fd, cli_ctx *ctx, const char *kind, bool required)
{
    if (cli_scan_residency_guard(ctx) != CL_SUCCESS) return CL_ERESOURCE;
    if (!required && !zip_ram_residency_required(ctx))
        return CL_SUCCESS;
#if defined(C_LINUX)
    {
        struct stat output_stat;
        struct statfs filesystem;
        struct cli_ram_residency_result observed;
        enum cli_ram_residency_status observation;
        size_t length;
        off_t original_offset, hole_offset, restored_offset;
        cl_error_t ret;

        if (fstat(fd, &output_stat) != 0 || output_stat.st_size < 0 ||
            (uint64_t)output_stat.st_size > SIZE_MAX ||
            !S_ISREG(output_stat.st_mode) || output_stat.st_blocks < 0 ||
            fstatfs(fd, &filesystem) != 0 || filesystem.f_type != TMPFS_MAGIC) {
            cli_mark_scan_incomplete(ctx, "ZIP RAM member is not a regular tmpfs object");
            return CL_ERESOURCE;
        }
        length = (size_t)output_stat.st_size;
        original_offset = lseek(fd, 0, SEEK_CUR);
        if (original_offset < 0) {
            cli_mark_scan_incomplete(ctx, "ZIP RAM member offset is unavailable");
            return CL_ERESOURCE;
        }
        hole_offset = length != 0 ? lseek(fd, 0, SEEK_HOLE) : 0;
        /* Restore even when the extent observation fails; short-circuiting
         * the validation must not leave a borrowed descriptor repositioned. */
        restored_offset = lseek(fd, original_offset, SEEK_SET);
        if ((uint64_t)output_stat.st_blocks < ((uint64_t)length + 511) / 512 ||
            hole_offset != (off_t)length || restored_offset != original_offset) {
            cli_mark_scan_incomplete(ctx, "ZIP RAM member is sparse or incompletely allocated");
            return CL_ERESOURCE;
        }
        ret = cli_zip_check_no_swap(ctx);
        if (ret != CL_SUCCESS)
            return ret;
        /* All bytes must already be written and stable. The selected backend
         * must finish both proof and checked cleanup before CRC/hash/readback. */
        observation = cli_ram_residency_observe(fd, (uint64_t)length, &observed);
        if (observation != CLI_RAM_RESIDENCY_COMPLETE && observation != CLI_RAM_RESIDENCY_EMPTY) {
            cli_dbgmsg("cli_unzip: RAM residency observation refused backend=%u status=%u cache_errno=%d expected_pages=%llu resident=%llu\n",
                       (unsigned)observed.backend, (unsigned)observation, observed.cache.os_errno,
                       (unsigned long long)observed.expected_pages,
                       (unsigned long long)observed.resident_pages);
            (void)cli_scan_residency_guard(ctx);
            cli_mark_scan_incomplete(ctx, "ZIP RAM member residency query unavailable, changed, or incomplete");
            return CL_ERESOURCE;
        }
        cli_dbgmsg("cli_unzip: RAM-resident %s verified bytes=%zu pages=%llu observer=%s\n",
                   kind, length, (unsigned long long)observed.resident_pages,
                   observed.backend == CLI_RAM_RESIDENCY_CACHESTAT ? "cachestat" :
                   observed.backend == CLI_RAM_RESIDENCY_EMPTY_TMPFS ? "empty-tmpfs-metadata" : "owned-mincore-v1");
        return CL_SUCCESS;
    }
#else
    cli_mark_scan_incomplete(ctx, "ZIP RAM member verification requires Linux");
    return CL_ERESOURCE;
#endif
}

static cl_error_t zip_require_resident_file(int fd, cli_ctx *ctx, const char *kind)
{
    return zip_require_resident_file_internal(fd, ctx, kind, false);
}

/* Re-read the complete verified output, independently of the decoder's CRC
 * and output buffers. Caller must prove residency before this or CRC readback.
 * No retained mapping, descriptor alias or unbounded input-sized allocation. */
static cl_error_t zip_owned_output_sha256(int fd, uint64_t bytes, uint32_t expected_crc,
                                          unsigned char digest[32], cli_ctx *ctx)
{
    unsigned char buffer[16 * 1024], result[32];
    EVP_MD_CTX *hash = EVP_MD_CTX_new();
    uint64_t offset = 0;
    unsigned int length = 0;
    uint32_t crc = (uint32_t)crc32(0L, Z_NULL, 0);
    struct stat before, after;
    off_t original_offset = -1;
    cl_error_t status = CL_ERESOURCE;
    if (fstat(fd, &before) != 0 || before.st_size < 0 || (uint64_t)before.st_size != bytes) {
        status = CL_ESTAT;
        goto done;
    }
    original_offset = lseek(fd, 0, SEEK_CUR);
    if (original_offset < 0 || lseek(fd, 0, SEEK_SET) != 0) {
        status = CL_ESEEK;
        goto done;
    }
    if (!hash || EVP_DigestInit_ex(hash, EVP_sha256(), NULL) != 1)
        goto done;
    while (offset < bytes) {
        size_t want = bytes - offset < sizeof(buffer) ? (size_t)(bytes - offset) : sizeof(buffer);
        ssize_t got;
        status = cli_checktimelimit(ctx);
        if (status != CL_SUCCESS)
            goto done;
        if ((off_t)offset < 0 || (uint64_t)(off_t)offset != offset) {
            status = CL_ERESOURCE;
            goto done;
        }
        got = read(fd, buffer, want);
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0 || (size_t)got > want) {
            status = CL_EREAD;
            goto done;
        }
        if (EVP_DigestUpdate(hash, buffer, (size_t)got) != 1) {
            status = CL_ERESOURCE;
            goto done;
        }
        crc = (uint32_t)crc32(crc, buffer, (uInt)got);
        offset += (size_t)got;
    }
    if (crc != expected_crc || fstat(fd, &after) != 0 ||
        before.st_dev != after.st_dev || before.st_ino != after.st_ino ||
        before.st_size != after.st_size || before.st_blocks != after.st_blocks ||
        before.st_mode != after.st_mode || before.st_uid != after.st_uid ||
        before.st_nlink != after.st_nlink ||
#if defined(C_LINUX)
        before.st_mtim.tv_sec != after.st_mtim.tv_sec || before.st_mtim.tv_nsec != after.st_mtim.tv_nsec ||
        before.st_ctim.tv_sec != after.st_ctim.tv_sec || before.st_ctim.tv_nsec != after.st_ctim.tv_nsec ||
#else
        before.st_mtime != after.st_mtime || before.st_ctime != after.st_ctime ||
#endif
        after.st_size < 0 || (uint64_t)after.st_size != bytes) {
        status = CL_EREAD;
        goto done;
    }
    if (EVP_DigestFinal_ex(hash, result, &length) != 1 || length != sizeof(result)) {
        status = CL_ERESOURCE;
        goto done;
    }
    memcpy(digest, result, sizeof(result));
    status = CL_SUCCESS;
done:
    if (original_offset >= 0 && lseek(fd, original_offset, SEEK_SET) != original_offset && status == CL_SUCCESS)
        status = CL_ESEEK;
    EVP_MD_CTX_free(hash);
    if (status != CL_SUCCESS)
        cli_mark_scan_incomplete(ctx, "owned ZIP member complete SHA256 readback failed");
    return status;
}


#if defined(C_LINUX)
/* Qualification-only observer. No descriptor transfer, offset change, scanner
 * status mutation or page release. Collector owns the other AF_UNIX endpoint. */
static int zip_identity_sink(void)
{
    const char *value = getenv("CLAMAV_ZIP_MATERIALIZED_TRACE_FD");
    const char *p;
    unsigned int number = 0;
    int type, flags;
    socklen_t length;
    struct sockaddr_storage address;
    struct stat sb;
    if (!value || !*value)
        return -1;
    for (p = value; *p; ++p) {
        unsigned int digit;
        if (p - value >= 10 || *p < '0' || *p > '9')
            return -1;
        digit = (unsigned int)(*p - '0');
        if (number > ((unsigned int)INT_MAX - digit) / 10)
            return -1;
        number = number * 10 + digit;
    }
    flags = fcntl((int)number, F_GETFL);
    length = sizeof(type);
    if (number < 3 || flags < 0 || !(flags & O_NONBLOCK) ||
        fstat((int)number, &sb) != 0 || !S_ISSOCK(sb.st_mode) ||
        getsockopt((int)number, SOL_SOCKET, SO_TYPE, &type, &length) != 0 ||
        length != sizeof(type) || type != SOCK_DGRAM)
        return -1;
    length = sizeof(address);
    if (getsockname((int)number, (struct sockaddr *)&address, &length) != 0 ||
        length < sizeof(sa_family_t) || address.ss_family != AF_UNIX)
        return -1;
    return (int)number;
}

static bool zip_identity_same(const struct stat *a, const struct stat *b)
{
    return S_ISREG(a->st_mode) && S_ISREG(b->st_mode) &&
        a->st_dev == b->st_dev && a->st_ino == b->st_ino && a->st_size == b->st_size &&
        a->st_mode == b->st_mode && a->st_blocks == b->st_blocks &&
        a->st_uid == b->st_uid && a->st_gid == b->st_gid && a->st_nlink == b->st_nlink &&
        a->st_mtim.tv_sec == b->st_mtim.tv_sec && a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
        a->st_ctim.tv_sec == b->st_ctim.tv_sec && a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}

/* One datagram <=1023 bytes. Nonblocking/no-SIGPIPE even if collector dies.
 * No retries on partial sends, no waits/backoff, no fallback to scanner stderr.
 * Missing/invalid/refused records MUST invalidate independent qualification. */
static bool zip_identity_event(const char *event, cli_ctx *ctx, int fd,
                               uint32_t source_level, bool range_known,
                               size_t at, uint64_t compressed, uint16_t method,
                               const char *sha, cl_error_t status)
{
    int saved_errno = errno, sink, count, attempt;
    bool ok = false;
    struct stat sb;
    struct timespec stamp;
    char record[1024];
    ssize_t sent;
    sink = zip_identity_sink();
    if (sink < 0 || sink == fd || !ctx || !ctx->recursion_stack ||
        ctx->recursion_level >= ctx->recursion_stack_size || source_level > ctx->recursion_level ||
        fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode) || sb.st_size < 0 ||
        clock_gettime(CLOCK_MONOTONIC, &stamp) != 0)
        goto done;
    count = snprintf(record, sizeof(record),
        "RAM_MATERIALIZED_IDENTITY_V2 event=%s ns=" STDu64 " pid=%ld ctx=%p root=%p"
        " source=%p source_object=%zu map=%p object=%zu depth=%u device=" STDu64
        " inode=" STDu64 " bytes=" STDu64 " range_known=%u at=%zu compressed=" STDu64
        " method=%u sha256=%s status=%d\n",
        event, (uint64_t)stamp.tv_sec * 1000000000u + (uint64_t)stamp.tv_nsec,
        (long)getpid(), (void *)ctx, (void *)ctx->recursion_stack[0].fmap,
        (void *)ctx->recursion_stack[source_level].fmap,
        ctx->recursion_stack[source_level].object_id,
        (void *)ctx->fmap, ctx->recursion_stack[ctx->recursion_level].object_id,
        ctx->recursion_level, (uint64_t)sb.st_dev, (uint64_t)sb.st_ino,
        (uint64_t)sb.st_size, range_known ? 1u : 0u, at, compressed,
        (unsigned)method, sha, (int)status);
    if (count <= 0 || (size_t)count >= sizeof(record))
        goto done;
    for (attempt = 0; attempt < 8; ++attempt) {
        sent = send(sink, record, (size_t)count, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (sent < 0 && errno == EINTR)
            continue;
        ok = sent == count;
        break;
    }
 done:
    errno = saved_errno;
    return ok;
}

/* ZIP cache-count admission has just succeeded; 'before' was fstat'ed before
 * that admission. The final fstat covers both the observation and pread interval. */
static void zip_identity_original(int fd, uint64_t bytes, cli_ctx *ctx,
                                  const struct stat *before, bool have_before,
                                  size_t at, uint64_t compressed, uint16_t method)
{
    int saved_errno = errno;
    unsigned char scratch[16 * 1024], digest[32];
    unsigned int digest_length = 0;
    uint64_t offset = 0, now, deadline;
    struct timespec stamp;
    struct stat after;
    EVP_MD_CTX *hash = NULL;
    char hex[65];
    size_t i;
    bool ok = false;
    if (!have_before || !ctx || before->st_size < 0 ||
        (uint64_t)before->st_size != bytes || zip_identity_sink() < 0 ||
        clock_gettime(CLOCK_MONOTONIC, &stamp) != 0)
        goto done;
    now = (uint64_t)stamp.tv_sec * 1000000000u + (uint64_t)stamp.tv_nsec;
    deadline = now + (uint64_t)120 * 1000000000u;
    if (ctx->monotonic_time_limit_set && ctx->monotonic_time_limit_ns < deadline)
        deadline = ctx->monotonic_time_limit_ns;
    if (!zip_identity_event("resident-before-hash", ctx, fd, ctx->recursion_level,
                            true, at, compressed, method, "unknown", CL_SUCCESS))
        goto done;
    hash = EVP_MD_CTX_new();
    if (!hash || EVP_DigestInit_ex(hash, EVP_sha256(), NULL) != 1)
        goto done;
    while (offset < bytes) {
        size_t want = bytes - offset < sizeof(scratch) ? (size_t)(bytes - offset) : sizeof(scratch);
        ssize_t got;
        if (clock_gettime(CLOCK_MONOTONIC, &stamp) != 0)
            goto done;
        now = (uint64_t)stamp.tv_sec * 1000000000u + (uint64_t)stamp.tv_nsec;
        if (now >= deadline || (off_t)offset < 0 || (uint64_t)(off_t)offset != offset)
            goto done;
        got = pread(fd, scratch, want, (off_t)offset);
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0 || (size_t)got > want || EVP_DigestUpdate(hash, scratch, (size_t)got) != 1)
            goto done;
        offset += (size_t)got;
    }
    if (fstat(fd, &after) != 0 || !zip_identity_same(before, &after) ||
        EVP_DigestFinal_ex(hash, digest, &digest_length) != 1 || digest_length != sizeof(digest))
        goto done;
    for (i = 0; i < sizeof(digest); ++i)
        snprintf(hex + i * 2, 3, "%02x", digest[i]);
    ok = zip_identity_event("original-sha256", ctx, fd, ctx->recursion_level,
                            true, at, compressed, method, hex, CL_SUCCESS);
 done:
    EVP_MD_CTX_free(hash);
    if (!ok && ctx)
        (void)zip_identity_event("refused-original", ctx, fd, ctx->recursion_level,
                                true, at, compressed, method, "unknown", CL_ERESOURCE);
    errno = saved_errno;
}
#endif /* C_LINUX */

/* One source-backed root record after real scan_common object0 setup.
 * Snapshot/send failure only removes diagnostic evidence; never changes scan
 * status/evidence/flags. No root content read or sealed-hash dependency. */
void cli_zip_materialized_identity_root(cli_ctx *ctx)
{
#if defined(C_LINUX)
    int saved_errno = errno;
    int sink, count, attempt;
    const char *run;
    size_t i;
    struct roi_admission_observation observed;
    struct timespec stamp;
    char record[1024], hex[65];
    ssize_t sent;
    if (!ctx || !ctx->recursion_stack || ctx->recursion_stack_size == 0 ||
        ctx->recursion_level != 0 || !ctx->fmap ||
        ctx->recursion_stack[0].fmap != ctx->fmap ||
        ctx->recursion_stack[0].object_id != 0)
        goto done;
    run = getenv("CLAMAV_ZIP_MATERIALIZED_TRACE_RUN");
    if (!run)
        goto done;
    for (i = 0; i < 32; ++i) {
        if (!((run[i] >= '0' && run[i] <= '9') ||
              (run[i] >= 'a' && run[i] <= 'f')))
            goto done;
    }
    if (run[32] != '\0')
        goto done;
    sink = zip_identity_sink();
    if (sink < 0 || !fmap_observe_consumed_root_admission(ctx->fmap, &observed) ||
        clock_gettime(CLOCK_MONOTONIC, &stamp) != 0)
        goto done;
    for (i = 0; i < sizeof(observed.admitted_sha256); ++i)
        snprintf(hex + i * 2, 3, "%02x", observed.admitted_sha256[i]);
    count = snprintf(record, sizeof(record),
        "RAM_ROOT_ADMISSION_V1 event=root-admitted run=%s ns=" STDu64
        " pid=%ld ctx=%p root=%p source=%p object=%zu source_object=%zu depth=%u"
        " device=" STDu64 " inode=" STDu64 " bytes=" STDu64 " epoch=" STDu64
        " sha256=%s status=0\n",
        run, (uint64_t)stamp.tv_sec * 1000000000u + (uint64_t)stamp.tv_nsec,
        (long)getpid(), (void *)ctx, (void *)ctx->recursion_stack[0].fmap,
        (void *)ctx->fmap, ctx->recursion_stack[0].object_id,
        ctx->recursion_stack[0].object_id, (unsigned)ctx->recursion_level,
        observed.device, observed.inode, observed.bytes, observed.epoch, hex);
    if (count <= 0 || (size_t)count >= sizeof(record))
        goto done;
    for (attempt = 0; attempt < 8; ++attempt) {
        sent = send(sink, record, (size_t)count, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (sent < 0 && errno == EINTR)
            continue;
        /* Datagram delivery/loss is adjudicated by the independent collector.
         * No retry on refusal/short send and no scanner-state mutation. */
        break;
    }
done:
    errno = saved_errno;
#else
    (void)ctx;
#endif
}

/* Private observer after the actual ordinary child recursion push. Its object
 * id already exists (others.c assigns it in cli_recursion_stack_push). */
void cli_zip_materialized_identity_child(cli_ctx *ctx, int fd)
{
#if defined(C_LINUX)
    int saved_errno = errno;
    uint32_t source_level;
    if (getenv("CLAMAV_ZIP_MATERIALIZED_TRACE_FD") == NULL || !ctx || !ctx->recursion_stack ||
        ctx->recursion_level == 0 || ctx->recursion_level >= ctx->recursion_stack_size)
        return;
    source_level = ctx->recursion_level - 1;
    if (ctx->recursion_stack[source_level].type == CL_TYPE_ZIP &&
        fmap_fd(ctx->fmap) == fd)
        (void)zip_identity_event("child-enter", ctx, fd, source_level,
                                false, 0, 0, 0, "unknown", CL_SUCCESS);
    errno = saved_errno;
#else
    (void)ctx; (void)fd;
#endif
}

static cl_error_t zip_scan_output(int fd, const char *filepath, cli_ctx *ctx, const char *name,
                                  uint32_t attributes, zip_cb zcb)
{
    cl_error_t residency = zip_require_resident_file(fd, ctx, "member");

    if (residency != CL_SUCCESS)
        return residency;
    zip_ram_lifetime_event("verified", fd, filepath);
    if (zcb == cli_magic_scan_desc)
        return cli_magic_scan_desc_type_reserved(fd, filepath, ctx, CL_TYPE_ANY, name, attributes);

    return zcb(fd, filepath, ctx, name, attributes);
}

/* A Stored member's bytes already occupy a range of the archive. In the
 * opt-in RAM mode, copying that range to a second tmpfs file would require
 * two full-size resident representations. Only the normal scan callback may
 * use this view: callers with descriptor-specific callbacks keep the existing
 * extraction path. The archive fd must itself pass the no-swap tmpfs test. */
static cl_error_t zip_stored_view_crc(fmap_t *map, size_t offset, uint64_t length,
                                     uint32_t expected_crc32, cli_ctx *ctx)
{
    struct zip_input input;
    uint32_t actual_crc32 = 0;
    cl_error_t ret = zip_input_init(&input, map, offset, length);

    if (ret != CL_SUCCESS) {
        cli_mark_scan_incomplete(ctx, "ZIP Stored view is outside the archive map");
        return ret;
    }
    while (input.remaining) {
        const uint8_t *data;
        unsigned int size;

        ret = zip_check_output_deadline(ctx, "ZIP Stored view reached the configured time limit");
        if (ret != CL_SUCCESS)
            return ret;
        ret = zip_input_refill(&input, &data, &size);
        if (ret != CL_SUCCESS || size == 0) {
            cli_mark_scan_incomplete(ctx, "ZIP Stored view could not be read completely");
            return ret == CL_SUCCESS ? CL_EREAD : ret;
        }
        actual_crc32 = (uint32_t)crc32(actual_crc32, data, size);
    }
    if (actual_crc32 != expected_crc32) {
        cli_mark_scan_incomplete(ctx, "ZIP Stored view CRC disagrees with archive metadata");
        return CL_EUNPACK;
    }
    return CL_SUCCESS;
}

static void zip_stored_view_event(const char *event, size_t offset, uint64_t length)
{
#if defined(C_LINUX)
    struct timespec stamp;

    if (clock_gettime(CLOCK_MONOTONIC, &stamp) == 0)
        cli_dbgmsg("cli_unzip: RAM_STORED_VIEW_EVENT event=%s monotonic_ns=" STDu64
                   " offset=%zu bytes=" STDu64 " aliases_archive=1\n", event,
                   (uint64_t)stamp.tv_sec * 1000000000u + (uint64_t)stamp.tv_nsec,
                   offset, length);
#else
    (void)event;
    (void)offset;
    (void)length;
#endif
}

static cl_error_t zip_scan_stored_ram_view(fmap_t *map, size_t offset,
                                          uint64_t csize, uint64_t usize,
                                          uint32_t expected_crc32,
                                          size_t *num_files_unzipped,
                                          cli_ctx *ctx, const char *name)
{
    int fd;
    cl_error_t ret;
    struct stat source_before;
    struct stat source_after;

    if (csize != usize || usize > SIZE_MAX) {
        cli_mark_scan_incomplete(ctx, "ZIP Stored view has inconsistent sizes");
        return CL_EUNPACK;
    }
    fd = fmap_fd(map);
    if (fd < 0) {
        cli_mark_scan_incomplete(ctx, "ZIP Stored RAM view has no archive descriptor");
        return CL_ERESOURCE;
    }
    ret = zip_require_resident_file(fd, ctx, "archive");
    if (ret != CL_SUCCESS)
        return ret;
    if (fstat(fd, &source_before) != 0) {
        cli_mark_scan_incomplete(ctx, "ZIP Stored RAM archive identity is unavailable");
        return CL_ESTAT;
    }

    zip_stored_view_event("created", offset, usize);
    ret = zip_stored_view_crc(map, offset, csize, expected_crc32, ctx);
    if (ret != CL_SUCCESS)
        goto view_done;
    (*num_files_unzipped)++;
    cli_dbgmsg("cli_unzip: RAM Stored member view verified bytes=" STDu64
               " offset=%zu; no extracted copy\n", usize, offset);
    zip_stored_view_event("scan_begin", offset, usize);
    ret = cli_magic_scan_nested_fmap_type(map, offset, (size_t)usize, ctx,
                                          CL_TYPE_ANY, name, LAYER_ATTRIBUTES_NONE);
    zip_stored_view_event("scan_end", offset, usize);
    /* A clean child must leave the source view unchanged. As with the
     * extracted-file path, a terminal detection is not read back. */
    if (ret == CL_SUCCESS || ret == CL_VERIFIED) {
        ret = zip_stored_view_crc(map, offset, csize, expected_crc32, ctx);
        if (ret == CL_SUCCESS) {
            if (fstat(fd, &source_after) != 0 ||
                source_before.st_dev != source_after.st_dev ||
                source_before.st_ino != source_after.st_ino ||
                source_before.st_size != source_after.st_size ||
                source_before.st_mtime != source_after.st_mtime ||
                source_before.st_ctime != source_after.st_ctime
#if defined(C_LINUX)
                || source_before.st_mtim.tv_nsec != source_after.st_mtim.tv_nsec
                || source_before.st_ctim.tv_nsec != source_after.st_ctim.tv_nsec
#endif
                ) {
                cli_mark_scan_incomplete(ctx, "ZIP Stored RAM archive changed during child scan");
                ret = CL_ESTAT;
            }
        }
    }
view_done:
    zip_stored_view_event("released", offset, usize);
    return ret;
}

/* Consumed maps expose no fd. Read the admitted range through the shared
 * cache, keep the root whole-input pin, and dispatch the ordinary child scan.
 * Snapshots are private value receipts; the actual alias lease is acquired and
 * checked-closed by the nested-fmap helper. No full member storage is reserved. */
static cl_error_t zip_scan_consumed_stored_view(fmap_t *map, size_t offset,
    uint64_t csize, uint64_t usize, uint32_t crc, size_t *count,
    cli_ctx *ctx, const char *name)
{
    struct fmap_consumed_view_observation before, after;
    cl_error_t ret;
    if (csize != usize || usize == 0 || usize > SIZE_MAX ||
        !fmap_observe_consumed_view(map, offset, (size_t)usize, &before)) {
        cli_mark_scan_incomplete(ctx, "required Stored view lacks a stable pinned range");
        return CL_ERESOURCE;
    }
    cli_dbgmsg("RAM_STORED_MEMBER event=created member_storage=resident_archive_view"
               " device=" STDu64 " inode=" STDu64 " epoch=" STDu64
               " root_offset=" STDu64 " offset=%zu bytes=" STDu64
               " references=" STDu64 " materialized_bytes=0\n",
               before.backing.device, before.backing.inode, before.backing.epoch,
               before.root_offset, offset, usize, before.references);
    ret = zip_stored_view_crc(map, offset, usize, crc, ctx);
    if (ret == CL_SUCCESS) {
        ++*count;
        cli_dbgmsg("RAM_STORED_MEMBER event=scan_begin root_offset=" STDu64 " bytes=" STDu64 " crc_verified=1\n",
                   before.root_offset, usize);
        ret = cli_magic_scan_nested_fmap_type(map, offset, (size_t)usize, ctx,
                                             CL_TYPE_ANY, name, LAYER_ATTRIBUTES_NONE);
        if (ret == CL_SUCCESS || ret == CL_VERIFIED)
            ret = zip_stored_view_crc(map, offset, usize, crc, ctx);
    }
    /* Check identity/lifetime on detection and error exits as well. This is
     * not a second full-residency observation or a continuous-residency proof. */
    if (!fmap_observe_consumed_view(map, offset, (size_t)usize, &after) ||
        before.backing.device != after.backing.device ||
        before.backing.inode != after.backing.inode ||
        before.backing.bytes != after.backing.bytes ||
        before.backing.epoch != after.backing.epoch ||
        memcmp(before.backing.admitted_sha256, after.backing.admitted_sha256, 32) ||
        before.root_offset != after.root_offset || before.length != after.length ||
        before.references != after.references) {
        cli_mark_scan_incomplete(ctx, "required Stored view backing or reader lifetime changed");
        ctx->abort_scan = true;
        return cli_merge_cleanup_status(ret, CL_EREAD);
    }
    cli_dbgmsg("RAM_STORED_MEMBER event=released root_offset=" STDu64
               " bytes=" STDu64 " references=" STDu64 " materialized_bytes=0 status=%d\n",
               after.root_offset, usize, after.references, ret);
    return ret;
}

static bool zip_extraction_error_is_incomplete(cl_error_t ret)
{
    switch (ret) {
        case CL_EUNPACK:
        case CL_EOPEN:
        case CL_ECREAT:
        case CL_EUNLINK:
        case CL_ESTAT:
        case CL_EREAD:
        case CL_ESEEK:
        case CL_EWRITE:
        case CL_ETMPFILE:
        case CL_ETMPDIR:
        case CL_EMAP:
        case CL_EMEM:
        case CL_EMAXSIZE:
        case CL_EPARSE:
        case CL_ERESOURCE:
            return true;
        default:
            return false;
    }
}

/**
 * Extract members from an fmap without acquiring a view of the whole
 * compressed member.  The callback is invoked only after all declared input
 * has been consumed, the decoder reports its terminal state, and the exact
 * declared output size has been produced.
 */
static cl_error_t unz_stream(
    fmap_t *map,
    size_t data_offset,
    uint64_t csize,
    uint64_t usize,
    uint16_t method,
    uint16_t flags,
    uint32_t expected_crc32,
    size_t *num_files_unzipped,
    cli_ctx *ctx,
    char *tmpd,
    zip_cb zcb,
    const char *original_filename,
    bool decrypted,
    bool catalogue_owned_candidate)
{
    struct zip_input input;
    uint8_t obuf[BUFSIZ];
    char *tempfile        = NULL;
    int out_file          = -1;
    uint64_t written            = 0;
    uint32_t output_crc32       = 0;
    uint64_t temporary_reserved = 0;
    uint64_t temporary_size     = 0;
    cl_error_t ret;
    bool complete = false;
    bool owned_candidate = false, still_named = true, cleanup_pending = false;
    const char *stored_owned_mode = NULL;
    unsigned char member_sha256[32];
    struct zip_copy_crc_ledger copy_ledger = {0};
    struct stat pre_scan_stat;
    bool have_pre_scan_stat = false;
#if defined(C_LINUX)
    uint8_t *immediate_readback = NULL;
    bool identity_selected = false, identity_before_ok = false;
    struct stat identity_before;
    int identity_errno;
#endif

    if (NULL == map || NULL == num_files_unzipped || NULL == ctx || NULL == ctx->engine || NULL == zcb)
        return CL_ENULLARG;

#ifdef C_LINUX
    if (fmap_original_ancestor_state(map) == FMAP_ORIGINAL_MOVING)
        return fmap_consumed_worker_quarantine(FMAP_Q_RETAINED_CUSTODY);
    if (fmap_original_ancestor_state(map) == FMAP_ORIGINAL_METADATA) {
        cl_error_t checked = r6_zip_check(r6_zip_active, ctx);
        cli_mark_scan_incomplete(ctx, "R17 metadata-root Stored consumer replacement not activated");
        return checked == CL_SUCCESS ? CL_ERESOURCE : checked;
    }

#endif
    if (ALG_STORED != method && ALG_DEFLATE != method &&
        ALG_DEFLATE64 != method && ALG_BZIP2 != method &&
        ALG_IMPLODE != method) {
        cli_mark_scan_incomplete(ctx, "ZIP method is not implemented by the bounded reader");
        return CL_EUNPACK;
    }

    /* The immediate diagnostic reads partially written Stored output. It
     * cannot coexist with a promise to prove complete residency before the
     * first output read. Refuse before extraction rather than warming pages
     * and later presenting a cache-count result as initial residency. */
    if (zip_ram_residency_required(ctx)) {
        const char *immediate = getenv("CLAMAV_ZIP_IMMEDIATE_READBACK_DIAG");

        if (immediate != NULL && strcmp(immediate, "1") == 0) {
            cli_mark_scan_incomplete(ctx, "ZIP RAM mode forbids immediate output readback diagnostics");
            return CL_ERESOURCE;
        }
    }

    if (cli_ram_stored_view_required(ctx)) {
        if (method != ALG_STORED || decrypted || (flags & ~(F_USEDD | F_UTF8)) ||
            !catalogue_owned_candidate || zcb != cli_magic_scan_desc || map != ctx->fmap ||
            !fmap_has_consumed_ram(map) || ctx->engine->keeptmp ||
            (ctx->engine->engine_options & ENGINE_OPTIONS_FORCE_TO_DISK)) {
            cli_mark_scan_incomplete(ctx, "required Stored view cannot admit this member; extraction fallback forbidden");
            return CL_ERESOURCE;
        }
        ret = zip_check_output_limit(ctx, usize);
        if (ret != CL_SUCCESS)
            return ret;
        return zip_scan_consumed_stored_view(map, data_offset, csize, usize,
            expected_crc32, num_files_unzipped, ctx, original_filename);
    }

    /* Only the one normal, unencrypted Deflate terminal path is eligible.
     * Permit only Deflate option bits, data descriptor and UTF-8 name flag.
     * All diagnostics that can retain/reopen output exclude ownership. */
    owned_candidate = catalogue_owned_candidate && method == ALG_DEFLATE && !decrypted && usize != 0 &&
        (flags & ~(F_ALGO1 | F_ALGO2 | F_USEDD | F_UTF8)) == 0 && zcb == cli_magic_scan_desc && map == ctx->fmap &&
        getenv("CLAMAV_ZIP_READBACK_DIAG") == NULL &&
        getenv("CLAMAV_ZIP_IMMEDIATE_READBACK_DIAG") == NULL &&
        getenv("CLAMAV_ZIP_RETAIN_FAILED_OUTPUT_DIAG") == NULL &&
        cli_consumed_zip_member_eligible(ctx);

    /* Separate materialized Stored opt-in, not a broader Deflate predicate.
     * Stored has no compression option bits and no expansion. Retaining and
     * ordinary materialized-identity observers keep their descriptor path.
     * Promotion grants no authority to retire the containing archive. */
    if (method == ALG_STORED && catalogue_owned_candidate && !decrypted &&
        usize != 0 && csize == usize &&
        (flags & ~(F_USEDD | F_UTF8)) == 0 &&
        zcb == cli_magic_scan_desc && map == ctx->fmap &&
        zip_ram_mode_enabled() && cli_consumed_zip_member_eligible(ctx) &&
        getenv("CLAMAV_ZIP_READBACK_DIAG") == NULL &&
        getenv("CLAMAV_ZIP_IMMEDIATE_READBACK_DIAG") == NULL &&
        getenv("CLAMAV_ZIP_RETAIN_FAILED_OUTPUT_DIAG") == NULL &&
        getenv("CLAMAV_ZIP_MATERIALIZED_TRACE_FD") == NULL) {
        stored_owned_mode = getenv("CLAMAV_RAM_ZIP_OWNED_STORED");
        if (stored_owned_mode != NULL && strcmp(stored_owned_mode, "1") == 0)
            owned_candidate = true;
    }

    ret = zip_input_init(&input, map, data_offset, csize);
    if (CL_SUCCESS != ret) {
        cli_mark_scan_incomplete(ctx, "ZIP member data is outside the archive map");
        return ret;
    }

    /* Stored members have no expansion; for compressed methods, the header
     * value is a useful preflight only.  Runtime checks below remain
     * authoritative because malicious archives may lie about usize. */
    ret = zip_check_output_limit(ctx, ALG_STORED == method ? csize : usize);
    if (CL_SUCCESS != ret)
        return ret;

    if (zip_ram_mode_enabled() && ALG_STORED == method && !decrypted &&
        zcb == cli_magic_scan_desc && usize != 0 && !fmap_has_consumed_ram(map))
        return zip_scan_stored_ram_view(map, data_offset, csize, usize,
                                        expected_crc32, num_files_unzipped,
                                        ctx, original_filename);

    /* This consumed-root path exposes no archive FD and creates no alias.
     * Use the existing complete extraction for Stored members in this class;
     * RAM mode still requires fully allocated, resident tmpfs output before
     * child scanning. This is a distinct materialized member, not a shared
     * Stored view, and its full backing remains charged to temporary usage. */
    temporary_size = ALG_STORED == method ? csize : usize;
    ret = cli_scan_reserve_temporary(ctx, temporary_size);
    if (CL_SUCCESS != ret) {
        cli_mark_scan_incomplete(ctx, "ZIP member temporary output exceeded the configured limit");
        return ret;
    }
    temporary_reserved = temporary_size;

    ret = zip_check_output_deadline(ctx, "ZIP member temporary admission reached the configured time limit");
    if (CL_SUCCESS != ret) {
        cli_scan_release_temporary(ctx, temporary_reserved);
        return ret;
    }

    if (tmpd) {
        if (ctx->engine->keeptmp && (NULL != original_filename)) {
            tempfile = cli_gentemp_with_prefix(tmpd, original_filename);
        } else {
            tempfile = cli_gentemp(tmpd);
        }
    } else {
        if (ctx->engine->keeptmp && (NULL != original_filename)) {
            tempfile = cli_gentemp_with_prefix(ctx->this_layer_tmpdir, original_filename);
        } else {
            tempfile = cli_gentemp(ctx->this_layer_tmpdir);
        }
    }
    if (NULL == tempfile) {
        cli_mark_scan_incomplete(ctx, "ZIP member temporary output could not be allocated");
        if (temporary_reserved)
            cli_scan_release_temporary(ctx, temporary_reserved);
        return CL_EMEM;
    }

    out_file = open(tempfile, O_RDWR | O_CREAT | O_TRUNC | O_BINARY, S_IRUSR | S_IWUSR);
    if (-1 == out_file) {
        cli_warnmsg("cli_unzip: failed to create temporary file %s\n", tempfile);
        cli_mark_scan_incomplete(ctx, "ZIP member temporary output could not be opened");
        free(tempfile);
        if (temporary_reserved)
            cli_scan_release_temporary(ctx, temporary_reserved);
        return CL_ETMPFILE;
    }
    zip_ram_lifetime_event("created", out_file, tempfile);
#ifdef C_LINUX
    ret=r6_zip_output_admission(ctx,map,out_file,temporary_size,owned_candidate);
    if (ret!=CL_SUCCESS) {
        cli_mark_scan_incomplete(ctx,"R6 actual target tmpfs capacity/snapshot rejected before member copy");
        goto r6_stream_cleanup;
    }
#endif
#if defined(C_LINUX)
    identity_errno = errno;
    identity_selected = getenv("CLAMAV_ZIP_MATERIALIZED_TRACE_FD") != NULL &&
        method == ALG_STORED && !decrypted && !owned_candidate && usize != 0 &&
        zcb == cli_magic_scan_desc && map == ctx->fmap && zip_ram_residency_required(ctx);
    if (identity_selected)
        (void)zip_identity_event("created", ctx, out_file, ctx->recursion_level,
                                true, data_offset, csize, method, "unknown", CL_SUCCESS);
    errno = identity_errno;
#endif


    zip_copy_crc_ledger_init(&copy_ledger, method, csize);
#if defined(C_LINUX)
    if (method == ALG_STORED) {
        const char *immediate = getenv("CLAMAV_ZIP_IMMEDIATE_READBACK_DIAG");

        if (immediate != NULL && strcmp(immediate, "1") == 0) {
            immediate_readback = malloc(CLI_ZIP_INPUT_CHUNK_SIZE);
            if (immediate_readback == NULL) {
                cli_mark_scan_incomplete(ctx, "ZIP immediate output diagnostic buffer unavailable");
                ret = CL_EMEM;
                goto extraction_done;
            }
        }
    }
#endif

    ret = CL_EUNPACK;
    if (ALG_STORED == method) {
        while (input.remaining) {
            const uint8_t *data;
            unsigned int length;

            ret = cli_checktimelimit(ctx);
            if (CL_SUCCESS != ret)
                break;

            ret = zip_input_refill(&input, &data, &length);
            if (CL_SUCCESS != ret)
                break;
            if (0 == length) {
                ret = CL_EREAD;
                break;
            }

            if (copy_ledger.rows != NULL && copy_ledger.recorded < copy_ledger.capacity)
                copy_ledger.rows[copy_ledger.recorded].before_write =
                    (uint32_t)crc32(0L, data, length);
            ret = zip_write_output(out_file, data, length, &written, temporary_reserved, ctx);
            if (CL_SUCCESS != ret)
                break;
#if defined(C_LINUX)
            if (immediate_readback != NULL) {
                ret = zip_diagnose_immediate_stored_write(out_file, data, length,
                                                          written - length,
                                                          immediate_readback,
                                                          tempfile, ctx);
                if (CL_SUCCESS != ret)
                    break;
            }
#endif
            if (copy_ledger.rows != NULL && copy_ledger.recorded < copy_ledger.capacity) {
                copy_ledger.rows[copy_ledger.recorded].after_write =
                    (uint32_t)crc32(0L, data, length);
                copy_ledger.recorded++;
            }
            output_crc32 = (uint32_t)crc32(output_crc32, data, length);
        }

        if (CL_SUCCESS == ret && 0 == input.remaining) {
            if (usize != csize) {
                cli_dbgmsg("cli_unzip: stored member size mismatch (compressed " STDu64 ", reported output " STDu64 ")\n", csize, usize);
                ret = CL_EUNPACK;
            } else {
                complete = true;
            }
        }
    } else if (ALG_DEFLATE == method || ALG_DEFLATE64 == method) {
        union {
            z_stream64 strm64;
            z_stream strm;
        } strm;
        typedef int (*unz_init_)(void *, int);
        typedef int (*unz_unz_)(void *, int);
        typedef int (*unz_end_)(void *);
        unz_init_ unz_init;
        unz_unz_ unz_unz;
        unz_end_ unz_end;
        void **next_in;
        void **next_out;
        unsigned int *avail_in;
        unsigned int *avail_out;
        int wbits;
        int zret;
        bool initialized = false;

        memset(&strm, 0, sizeof(strm));
        if (ALG_DEFLATE64 == method) {
            unz_init  = (unz_init_)inflate64Init2;
            unz_unz   = (unz_unz_)inflate64;
            unz_end   = (unz_end_)inflate64End;
            next_in   = (void **)&strm.strm64.next_in;
            next_out  = (void **)&strm.strm64.next_out;
            avail_in  = &strm.strm64.avail_in;
            avail_out = &strm.strm64.avail_out;
            wbits     = MAX_WBITS64;
        } else {
            unz_init  = (unz_init_)wrap_inflateinit2;
            unz_unz   = (unz_unz_)inflate;
            unz_end   = (unz_end_)inflateEnd;
            next_in   = (void **)&strm.strm.next_in;
            next_out  = (void **)&strm.strm.next_out;
            avail_in  = &strm.strm.avail_in;
            avail_out = &strm.strm.avail_out;
            wbits     = MAX_WBITS;
        }
        *next_out  = obuf;
        *avail_out = sizeof(obuf);

        zret = unz_init(&strm, -wbits);
        if (Z_OK != zret) {
            cli_dbgmsg("cli_unzip: bounded inflate initialization failed for method %u\n", method);
            ret = CL_EUNPACK;
        } else {
            initialized = true;
            ret         = CL_SUCCESS;
        }

        while (initialized && !complete && CL_SUCCESS == ret) {
            unsigned int input_before;
            size_t produced;

            ret = cli_checktimelimit(ctx);
            if (CL_SUCCESS != ret)
                break;

            if (0 == *avail_in && input.remaining != 0) {
                const uint8_t *data;
                unsigned int length;

                ret = zip_input_refill(&input, &data, &length);
                if (CL_SUCCESS != ret)
                    break;
                if (0 == length) {
                    ret = CL_EREAD;
                    break;
                }
                *next_in  = (void *)data;
                *avail_in = length;
            }

            /* A decoder can still have buffered output or its terminal
             * status to report after consuming the last input byte.  Give
             * it one bounded opportunity to drain; the no-progress check
             * below rejects truncated streams without looping forever. */

            input_before = *avail_in;
            zret         = unz_unz(&strm, Z_NO_FLUSH);
            produced     = sizeof(obuf) - *avail_out;

            if (produced) {
                ret = zip_write_output(out_file, obuf, produced, &written, temporary_reserved, ctx);
                if (CL_SUCCESS != ret)
                    break;
                output_crc32 = (uint32_t)crc32(output_crc32, obuf, (uInt)produced);
                *next_out    = obuf;
                *avail_out   = sizeof(obuf);
            }

            if (Z_STREAM_END == zret) {
                if (0 != *avail_in || 0 != input.remaining) {
                    cli_dbgmsg("cli_unzip: method %u stream ended before the declared compressed size\n", method);
                    ret = CL_EUNPACK;
                } else if (written != usize) {
                    cli_dbgmsg("cli_unzip: method %u member produced " STDu64 " bytes, expected " STDu64 "\n", method, written, usize);
                    ret = CL_EUNPACK;
                } else {
                    complete = true;
                }
                break;
            }

            if (Z_OK != zret && !(Z_BUF_ERROR == zret && produced)) {
                cli_dbgmsg("cli_unzip: method %u stream failed with status %d\n", method, zret);
                ret = CL_EUNPACK;
                break;
            }

            if (input_before == *avail_in && 0 == produced) {
                cli_dbgmsg("cli_unzip: method %u stream made no progress\n", method);
                ret = CL_EUNPACK;
                break;
            }
        }

        if (initialized)
            ret = zip_inflate_finalize(ctx, unz_end, &strm, ret);
    } else if (ALG_BZIP2 == method) {
        bz_stream strm;
        int bzret;
        bool initialized = false;

        memset(&strm, 0, sizeof(strm));
        strm.next_out  = (char *)obuf;
        strm.avail_out = sizeof(obuf);

        bzret = BZ2_bzDecompressInit(&strm, 0, 0);
        if (BZ_OK != bzret) {
            cli_dbgmsg("cli_unzip: bounded BZIP2 initialization failed\n");
            ret = CL_EUNPACK;
        } else {
            initialized = true;
            ret         = CL_SUCCESS;
        }

        while (initialized && !complete && CL_SUCCESS == ret) {
            unsigned int input_before;
            size_t produced;

            ret = cli_checktimelimit(ctx);
            if (CL_SUCCESS != ret)
                break;

            if (0 == strm.avail_in) {
                const uint8_t *data;
                unsigned int length;

                if (0 == input.remaining) {
                    ret = CL_EUNPACK;
                    break;
                }

                ret = zip_input_refill(&input, &data, &length);
                if (CL_SUCCESS != ret)
                    break;
                if (0 == length) {
                    ret = CL_EREAD;
                    break;
                }
                strm.next_in  = (char *)data;
                strm.avail_in = length;
            }

            input_before = strm.avail_in;
            bzret        = BZ2_bzDecompress(&strm);
            produced     = sizeof(obuf) - strm.avail_out;

            if (produced) {
                ret = zip_write_output(out_file, obuf, produced, &written, temporary_reserved, ctx);
                if (CL_SUCCESS != ret)
                    break;
                output_crc32   = (uint32_t)crc32(output_crc32, obuf, (uInt)produced);
                strm.next_out  = (char *)obuf;
                strm.avail_out = sizeof(obuf);
            }

            if (BZ_STREAM_END == bzret) {
                if (0 != strm.avail_in || 0 != input.remaining) {
                    cli_dbgmsg("cli_unzip: BZIP2 stream ended before the declared compressed size\n");
                    ret = CL_EUNPACK;
                } else if (written != usize) {
                    cli_dbgmsg("cli_unzip: BZIP2 member produced " STDu64 " bytes, expected " STDu64 "\n", written, usize);
                    ret = CL_EUNPACK;
                } else {
                    complete = true;
                }
                break;
            }

            if (BZ_OK != bzret) {
                cli_dbgmsg("cli_unzip: BZIP2 stream failed with status %d\n", bzret);
                ret = CL_EUNPACK;
                break;
            }

            if (input_before == strm.avail_in && 0 == produced) {
                cli_dbgmsg("cli_unzip: BZIP2 stream made no progress\n");
                ret = CL_EUNPACK;
                break;
            }
        }

        if (initialized)
            ret = zip_bzip_finalize(ctx, &strm, ret);
    } else {
        struct xplstate strm;
        bool initialized = false;
        int xret;

        memset(&strm, 0, sizeof(strm));
        strm.next_out  = obuf;
        strm.avail_out = sizeof(obuf);
        xret           = explode_init(&strm, flags);
        if (EXPLODE_OK != xret) {
            cli_dbgmsg("cli_unzip: bounded Implode initialization failed\n");
            ret = CL_EUNPACK;
        } else {
            initialized = true;
            ret         = CL_SUCCESS;
        }

        while (initialized && !complete && CL_SUCCESS == ret) {
            uint32_t input_before;
            uint32_t output_before;
            size_t produced;

            ret = cli_checktimelimit(ctx);
            if (CL_SUCCESS != ret)
                break;

            if (0 == strm.avail_in && input.remaining) {
                const uint8_t *data;
                unsigned int length;

                ret = zip_input_refill(&input, &data, &length);
                if (CL_SUCCESS != ret)
                    break;
                if (0 == length) {
                    ret = CL_EREAD;
                    break;
                }
                strm.next_in  = (uint8_t *)data;
                strm.avail_in = length;
            }

            input_before  = strm.avail_in;
            output_before = strm.avail_out;
            xret          = explode(&strm);
            produced      = sizeof(obuf) - strm.avail_out;

            if (produced) {
                ret = zip_write_output(out_file, obuf, produced, &written, temporary_reserved, ctx);
                if (CL_SUCCESS != ret)
                    break;
                output_crc32   = (uint32_t)crc32(output_crc32, obuf, (uInt)produced);
                strm.next_out  = obuf;
                strm.avail_out = sizeof(obuf);
            }

            if (EXPLODE_ESTREAM == xret) {
                cli_dbgmsg("cli_unzip: Implode decoder rejected the stream\n");
                ret = CL_EUNPACK;
                break;
            }

            if (EXPLODE_EBUFF != xret) {
                cli_dbgmsg("cli_unzip: Implode decoder returned unexpected status %d\n", xret);
                ret = CL_EUNPACK;
                break;
            }

            if (0 == strm.avail_in && 0 == input.remaining &&
                strm.state == EXPLODE && strm.avail_out != 0) {
                if (written != usize) {
                    cli_dbgmsg("cli_unzip: Implode member produced " STDu64 " bytes, expected " STDu64 "\n", written, usize);
                    ret = CL_EUNPACK;
                } else {
                    complete = true;
                }
                break;
            }

            if (input_before == strm.avail_in &&
                output_before == strm.avail_out && 0 == produced) {
                cli_dbgmsg("cli_unzip: Implode stream made no progress\n");
                ret = CL_EUNPACK;
                break;
            }
        }
    }

extraction_done:
    /* Complete materialization, not merely a decoder terminal flag, precedes
     * allocation/cache observation, CRC readback, SHA256 and ROI admission.
     * Keep ordinary Stored and every other method's completion unchanged. */
    if (complete && owned_candidate && method == ALG_STORED &&
        (input.remaining != 0 || written != csize || written != usize)) {
        cli_mark_scan_incomplete(ctx, "owned Stored member extent is incomplete");
        complete = false;
        ret = CL_EUNPACK;
    }
    if (complete && output_crc32 != expected_crc32) {
        cli_dbgmsg("cli_unzip: extracted CRC32 %08x does not match declared CRC32 %08x\n",
                   output_crc32, expected_crc32);
        complete = false;
        ret      = CL_EUNPACK;
    }


#if defined(C_LINUX)
    identity_errno = errno;
    if (identity_selected && complete && ret == CL_SUCCESS)
        identity_before_ok = fstat(out_file, &identity_before) == 0;
    errno = identity_errno;
#endif

    if (complete && CL_SUCCESS == ret && owned_candidate) {
        /* Unlike ordinary legacy readback, no content read may precede this
         * mandatory cache observation. ROI checks residency separately after unlink. */
        ret = zip_require_resident_file_internal(out_file, ctx, "owned-member-before-readback", true);
        if (ret != CL_SUCCESS)
            complete = false;
    } else if (complete && CL_SUCCESS == ret && zip_ram_residency_required(ctx)) {
        /* Ordinary materialized outputs (including Stored under a consumed
         * root) need the same pre-readback boundary. The later child-dispatch
         * check alone could accept pages faulted in by CRC readback. */
        ret = zip_require_resident_file_internal(out_file, ctx, "member-before-readback", true);
        if (ret != CL_SUCCESS)
            complete = false;
    }

    if (complete && CL_SUCCESS == ret) {
#if defined(C_LINUX)
        if (identity_selected)
            zip_identity_original(out_file, written, ctx, &identity_before, identity_before_ok,
                                  data_offset, csize, method);
#endif
        zip_ram_lifetime_event("readback-start", out_file, tempfile);
        ret = zip_verify_output_readback(out_file, written, output_crc32, map,
                                         data_offset, method, false, tempfile, NULL, ctx,
                                         &copy_ledger);
        if (CL_SUCCESS != ret)
            complete = false;
        else
            zip_ram_lifetime_event("readback-complete", out_file, tempfile);
    }

    if (complete && CL_SUCCESS == ret) {
        const char *diagnose = getenv("CLAMAV_ZIP_READBACK_DIAG");

        if (diagnose != NULL && strcmp(diagnose, "1") == 0)
            have_pre_scan_stat = fstat(out_file, &pre_scan_stat) == 0;
        (*num_files_unzipped)++;
        cli_dbgmsg("cli_unzip: extracted " STDu64 " bytes to %s\n", written, tempfile);
        if (lseek(out_file, 0, SEEK_SET) == -1) {
            cli_mark_scan_incomplete(ctx, "ZIP member temporary output could not be rewound");
            ret = CL_ESEEK;
        } else {
            if (owned_candidate) {
                ret = zip_owned_output_sha256(out_file, written, output_crc32, member_sha256, ctx);
                if (ret == CL_SUCCESS) {
                    char hex[65];
                    size_t index;
                    for (index = 0; index < 32; ++index)
                        snprintf(hex + 2 * index, 3, "%02x", member_sha256[index]);
                    cli_dbgmsg("RAM_ZIP_OWNED_EVENT event=verified-member bytes=" STDu64 " crc32=%08x sha256=%s\n",
                               written, output_crc32, hex);
                    ret = cli_magic_scan_zip_owned_member_reserved(&out_file, tempfile, ctx,
                        original_filename, member_sha256, &still_named, &cleanup_pending);
                }
                /* Required owned admission/integrity failure has no legacy
                 * fallback. The helper verifies ROI witnesses after scanning,
                 * including detections, before checked tracked-child close. */
                if (ret != CL_SUCCESS && ret != CL_VIRUS && ret != CL_VERIFIED)
                    cli_mark_scan_incomplete(ctx, "owned ZIP member required scan or admission failed");
                if (cleanup_pending)
                    ctx->abort_scan = true;
            } else {
#if defined(C_LINUX)
                if (identity_selected)
                    (void)zip_identity_event("dispatch", ctx, out_file, ctx->recursion_level,
                                            true, data_offset, csize, method, "unknown", CL_SUCCESS);
#endif
                ret = zip_scan_output(out_file, tempfile, ctx, original_filename,
                                      decrypted ? LAYER_ATTRIBUTES_DECRYPTED : LAYER_ATTRIBUTES_NONE, zcb);
#if defined(C_LINUX)
                if (identity_selected)
                    (void)zip_identity_event("return", ctx, out_file, ctx->recursion_level,
                                            true, data_offset, csize, method, "unknown", ret);
#endif
            }
            /* The first readback only covers the interval before the child
             * scanner runs.  A changed temporary file during that scan must
             * not turn a clean child result into a clean ZIP result.  Do not
             * add a full-file read after a virus or terminal scanner error. */
            if (!owned_candidate && (ret == CL_SUCCESS || ret == CL_VERIFIED))
                ret = zip_verify_output_readback(out_file, written, output_crc32, map,
                                                 data_offset, method, true, tempfile,
                                                 have_pre_scan_stat ? &pre_scan_stat : NULL, ctx,
                                                 &copy_ledger);
        }
    } else if (zip_extraction_error_is_incomplete(ret)) {
        cli_mark_scan_incomplete(ctx, "ZIP member did not reach a complete extraction state");
    }

#ifdef C_LINUX
r6_stream_cleanup:
#endif
    if (cli_scan_residency_guard(ctx) != CL_SUCCESS)
        ret = cli_merge_cleanup_status(ret, CL_ERESOURCE);
    if (owned_candidate && ret != CL_SUCCESS && ret != CL_VIRUS && ret != CL_VERIFIED)
        ctx->abort_scan = true; /* No next member after required owned-path failure. */
    if (out_file >= 0 && close(out_file) == -1) {
        cli_mark_scan_incomplete(ctx, "ZIP member temporary output could not be closed");
        ret = cli_merge_cleanup_status(ret, CL_EWRITE);
    }
    if (!ctx->engine->keeptmp && still_named) {
        if (cli_unlink(tempfile)) {
            cli_mark_scan_incomplete(ctx, "ZIP member temporary output could not be removed");
            ret = cli_merge_cleanup_status(ret, CL_EUNLINK);
        } else {
            zip_ram_lifetime_event("removed", -1, tempfile);
        }
    }
    if (temporary_reserved && !cleanup_pending)
        cli_scan_release_temporary(ctx, temporary_reserved);
    /* A pending parent-owned subtree still occupies RAM: retain its charge
     * for this aborting scan. No subsequent member may be admitted. */
    free(copy_ledger.rows);
#if defined(C_LINUX)
    free(immediate_readback);
#endif
    free(tempfile);
    return ret;
}

/**
 * @brief uncompress file from zip
 *
 * @param src                           pointer to compressed data
 * @param csize                         size of compressed data
 * @param usize                         expected size of uncompressed data
 * @param method                        compression method
 * @param flags                         local header flags
 * @param[in,out] num_files_unzipped    current number of files that have been unzipped
 * @param[in,out] ctx                   scan context
 * @param tmpd                          temp directory path name
 * @param zcb                           callback function to invoke after extraction (default: scan)
 * @return cl_error_t                   CL_EPARSE = could not apply a password
 */
static cl_error_t unz_legacy(
    const uint8_t *src,
    uint64_t csize,
    uint64_t usize,
    uint16_t method,
    uint16_t flags,
    size_t *num_files_unzipped,
    cli_ctx *ctx,
    char *tmpd,
    zip_cb zcb,
    const char *original_filename,
    bool decrypted)
{
    char obuf[BUFSIZ] = {0};
    char *tempfile    = NULL;
    int out_file, ret = CL_EUNPACK;
    int res          = 1;
    uint64_t written            = 0;
    uint64_t temporary_reserved = 0;
    uint64_t temporary_size     = 0;

    if (NULL == src || NULL == num_files_unzipped || NULL == ctx || NULL == ctx->engine || NULL == zcb)
        return CL_ENULLARG;

    ret = zip_check_output_limit(ctx, ALG_STORED == method ? csize : usize);
    if (CL_SUCCESS != ret)
        return ret;
    temporary_size = ALG_STORED == method ? csize : usize;
    ret = cli_scan_reserve_temporary(ctx, temporary_size);
    if (CL_SUCCESS != ret) {
        cli_mark_scan_incomplete(ctx, "ZIP legacy member temporary output exceeded the configured limit");
        return ret;
    }
    temporary_reserved = temporary_size;
    ret = zip_check_output_deadline(ctx, "ZIP legacy member temporary admission reached the configured time limit");
    if (CL_SUCCESS != ret) {
        cli_scan_release_temporary(ctx, temporary_reserved);
        temporary_reserved = 0;
        return ret;
    }
    ret = CL_EUNPACK;

    if (tmpd) {
        if (ctx->engine->keeptmp && (NULL != original_filename)) {
            if (!(tempfile = cli_gentemp_with_prefix(tmpd, original_filename))) {
                cli_mark_scan_incomplete(ctx, "ZIP legacy member temporary output could not be allocated");
                if (temporary_reserved)
                    cli_scan_release_temporary(ctx, temporary_reserved);
                return CL_EMEM;
            }
        } else {
            if (!(tempfile = cli_gentemp(tmpd))) {
                cli_mark_scan_incomplete(ctx, "ZIP legacy member temporary output could not be allocated");
                if (temporary_reserved)
                    cli_scan_release_temporary(ctx, temporary_reserved);
                return CL_EMEM;
            }
        }
    } else {
        if (ctx->engine->keeptmp && (NULL != original_filename)) {
            if (!(tempfile = cli_gentemp_with_prefix(ctx->this_layer_tmpdir, original_filename))) {
                cli_mark_scan_incomplete(ctx, "ZIP legacy member temporary output could not be allocated");
                if (temporary_reserved)
                    cli_scan_release_temporary(ctx, temporary_reserved);
                return CL_EMEM;
            }
        } else {
            if (!(tempfile = cli_gentemp(ctx->this_layer_tmpdir))) {
                cli_mark_scan_incomplete(ctx, "ZIP legacy member temporary output could not be allocated");
                if (temporary_reserved)
                    cli_scan_release_temporary(ctx, temporary_reserved);
                return CL_EMEM;
            }
        }
    }
    if ((out_file = open(tempfile, O_RDWR | O_CREAT | O_TRUNC | O_BINARY, S_IRUSR | S_IWUSR)) == -1) {
        cli_warnmsg("cli_unzip: failed to create temporary file %s\n", tempfile);
        cli_mark_scan_incomplete(ctx, "ZIP legacy member temporary output could not be opened");
        free(tempfile);
        if (temporary_reserved)
            cli_scan_release_temporary(ctx, temporary_reserved);
        return CL_ETMPFILE;
    }
    switch (method) {
        case ALG_STORED:
            ret = zip_write_output(out_file, src, (size_t)csize, &written, temporary_reserved, ctx);
            if (CL_SUCCESS == ret)
                res = 0;
            break;

        case ALG_DEFLATE:
        case ALG_DEFLATE64: {
            union {
                z_stream64 strm64;
                z_stream strm;
            } strm;
            typedef int (*unz_init_)(void *, int);
            typedef int (*unz_unz_)(void *, int);
            typedef int (*unz_end_)(void *);
            unz_init_ unz_init;
            unz_unz_ unz_unz;
            unz_end_ unz_end;
            int wbits;
            void **next_in;
            void **next_out;
            unsigned int *avail_in;
            unsigned int *avail_out;

            if (method == ALG_DEFLATE64) {
                unz_init  = (unz_init_)inflate64Init2;
                unz_unz   = (unz_unz_)inflate64;
                unz_end   = (unz_end_)inflate64End;
                next_in   = (void *)&strm.strm64.next_in;
                next_out  = (void *)&strm.strm64.next_out;
                avail_in  = &strm.strm64.avail_in;
                avail_out = &strm.strm64.avail_out;
                wbits     = MAX_WBITS64;
            } else {
                unz_init  = (unz_init_)wrap_inflateinit2;
                unz_unz   = (unz_unz_)inflate;
                unz_end   = (unz_end_)inflateEnd;
                next_in   = (void *)&strm.strm.next_in;
                next_out  = (void *)&strm.strm.next_out;
                avail_in  = &strm.strm.avail_in;
                avail_out = &strm.strm.avail_out;
                wbits     = MAX_WBITS;
            }

            memset(&strm, 0, sizeof(strm));

            *next_in   = (void *)src;
            *next_out  = obuf;
            *avail_in  = (unsigned int)csize;
            *avail_out = sizeof(obuf);
            if (unz_init(&strm, -wbits) != Z_OK) {
                cli_dbgmsg("cli_unzip: zinit failed\n");
                break;
            }
            while (1) {
                size_t produced;

                res      = unz_unz(&strm, Z_NO_FLUSH);
                produced = sizeof(obuf) - *avail_out;
                if (*avail_out != sizeof(obuf)) {
                    ret = zip_write_output(out_file, obuf, produced, &written, temporary_reserved, ctx);
                    if (CL_SUCCESS != ret) {
                        cli_warnmsg("cli_unzip: failed to write or account for %zu inflated bytes\n", produced);
                        res = 100;
                        break;
                    }
                    *next_out  = obuf;
                    *avail_out = sizeof(obuf);
                }

                if (Z_STREAM_END == res)
                    break;
                if (Z_OK == res || (Z_BUF_ERROR == res && produced))
                    continue;
                break;
            }
            if (unz_end(&strm) != Z_OK) {
                cli_mark_scan_incomplete(ctx, "ZIP inflate decompressor could not be finalized");
                ret = cli_merge_cleanup_status(ret, CL_EUNPACK);
                res = 100;
            }
            if (res == Z_STREAM_END && 0 == *avail_in)
                res = 0;
            break;
        }

        case ALG_BZIP2: {
            bz_stream strm;
            memset(&strm, 0, sizeof(strm));
            strm.next_in   = (char *)src;
            strm.next_out  = obuf;
            strm.avail_in  = (unsigned int)csize;
            strm.avail_out = sizeof(obuf);
            if (BZ2_bzDecompressInit(&strm, 0, 0) != BZ_OK) {
                cli_dbgmsg("cli_unzip: bzinit failed\n");
                break;
            }
            while ((res = BZ2_bzDecompress(&strm)) == BZ_OK || res == BZ_STREAM_END) {
                if (strm.avail_out != sizeof(obuf)) {
                    size_t produced = sizeof(obuf) - strm.avail_out;

                    ret = zip_write_output(out_file, obuf, produced, &written, temporary_reserved, ctx);
                    if (CL_SUCCESS != ret) {
                        cli_warnmsg("cli_unzip: failed to write or account for %zu bunzipped bytes\n", produced);
                        res = 100;
                        break;
                    }
                    strm.next_out  = obuf;
                    strm.avail_out = sizeof(obuf);
                    if (res == BZ_OK) continue; /* after returning BZ_STREAM_END once, decompress returns an error */
                }
                break;
            }
            if (BZ2_bzDecompressEnd(&strm) != BZ_OK) {
                cli_mark_scan_incomplete(ctx, "ZIP BZIP2 decompressor could not be finalized");
                ret = cli_merge_cleanup_status(ret, CL_EUNPACK);
                res = 100;
            }
            if (res == BZ_STREAM_END && 0 == strm.avail_in)
                res = 0;
            break;
        }

        case ALG_IMPLODE: {
            struct xplstate strm;
            strm.next_in   = (void *)src;
            strm.next_out  = (uint8_t *)obuf;
            strm.avail_in  = (uint32_t)csize;
            strm.avail_out = sizeof(obuf);
            if (explode_init(&strm, flags) != EXPLODE_OK) {
                cli_dbgmsg("cli_unzip: explode_init() failed\n");
                break;
            }
            while (1) {
                bool output_full;

                res         = explode(&strm);
                output_full = (0 == strm.avail_out);
                if (strm.avail_out != sizeof(obuf)) {
                    size_t produced = sizeof(obuf) - strm.avail_out;

                    ret = zip_write_output(out_file, obuf, produced, &written, temporary_reserved, ctx);
                    if (CL_SUCCESS != ret) {
                        cli_warnmsg("cli_unzip: failed to write or account for %zu exploded bytes\n", produced);
                        res = 100;
                        break;
                    }
                    strm.next_out  = (uint8_t *)obuf;
                    strm.avail_out = sizeof(obuf);
                }

                if (EXPLODE_EBUFF == res && output_full)
                    continue;
                if (EXPLODE_EBUFF == res && 0 == strm.avail_in) {
                    res = 0;
                    break;
                }
                if (EXPLODE_OK == res)
                    continue;
                break;
            }
            break;
        }

        case ALG_LZMA:
            /* easy but there's not a single sample in the zoo */

        case ALG_SHRUNK:
        case ALG_REDUCE1:
        case ALG_REDUCE2:
        case ALG_REDUCE3:
        case ALG_REDUCE4:
        case ALG_TOKENZD:
        case ALG_OLDTERSE:
        case ALG_RSVD1:
        case ALG_RSVD2:
        case ALG_RSVD3:
        case ALG_RSVD4:
        case ALG_RSVD5:
        case ALG_NEWTERSE:
        case ALG_LZ77:
        case ALG_WAVPACK:
        case ALG_PPMD:
            cli_dbgmsg("cli_unzip: unsupported method (%d)\n", method);
            break;
        default:
            cli_dbgmsg("cli_unzip: unknown method (%d)\n", method);
            break;
    }

    if (!res && written != usize) {
        cli_dbgmsg("cli_unzip: legacy member produced " STDu64 " bytes, expected " STDu64 "\n", written, usize);
        ret = CL_EUNPACK;
        res = 1;
    }

    if (!res) {
        (*num_files_unzipped)++;
        cli_dbgmsg("cli_unzip: extracted to %s\n", tempfile);
        if (lseek(out_file, 0, SEEK_SET) == -1) {
            cli_dbgmsg("cli_unzip: call to lseek() failed\n");
            cli_mark_scan_incomplete(ctx, "ZIP legacy member temporary output could not be rewound");
            ret = CL_ESEEK;
            if (close(out_file) == -1) {
                cli_mark_scan_incomplete(ctx, "ZIP legacy member temporary output could not be closed");
                ret = cli_merge_cleanup_status(ret, CL_EWRITE);
            }
            if (!ctx->engine->keeptmp && cli_unlink(tempfile)) {
                cli_mark_scan_incomplete(ctx, "ZIP legacy member temporary output could not be removed");
                ret = cli_merge_cleanup_status(ret, CL_EUNLINK);
            }
            free(tempfile);
            if (temporary_reserved)
                cli_scan_release_temporary(ctx, temporary_reserved);
            return ret;
        }
        ret = zip_scan_output(out_file, tempfile, ctx, original_filename,
                              decrypted ? LAYER_ATTRIBUTES_DECRYPTED : LAYER_ATTRIBUTES_NONE, zcb);
        if (close(out_file) == -1) {
            cli_mark_scan_incomplete(ctx, "ZIP legacy member temporary output could not be closed");
            ret = cli_merge_cleanup_status(ret, CL_EWRITE);
        }
        if (!ctx->engine->keeptmp && cli_unlink(tempfile)) {
            cli_mark_scan_incomplete(ctx, "ZIP legacy member temporary output could not be removed");
            ret = cli_merge_cleanup_status(ret, CL_EUNLINK);
        }
        free(tempfile);
        if (temporary_reserved)
            cli_scan_release_temporary(ctx, temporary_reserved);
        return ret;
    }

    if (CL_SUCCESS == ret)
        ret = CL_EUNPACK;

    if (close(out_file) == -1) {
        cli_mark_scan_incomplete(ctx, "ZIP legacy member temporary output could not be closed");
        ret = cli_merge_cleanup_status(ret, CL_EWRITE);
    }
    if (!ctx->engine->keeptmp && cli_unlink(tempfile)) {
        cli_mark_scan_incomplete(ctx, "ZIP legacy member temporary output could not be removed");
        ret = cli_merge_cleanup_status(ret, CL_EUNLINK);
    }
    free(tempfile);
    if (temporary_reserved)
        cli_scan_release_temporary(ctx, temporary_reserved);
    cli_dbgmsg("cli_unzip: extraction failed\n");
    if (zip_extraction_error_is_incomplete(ret))
        cli_mark_scan_incomplete(ctx, "ZIP legacy member did not reach a complete extraction state");
    return ret;
}

/* zip update keys, taken from zip specification */
static inline void zupdatekey(uint32_t key[3], unsigned char input)
{
    unsigned char tmp[1];

    tmp[0] = input;
    ZIP_CRC32(key[0], key[0], tmp, 1);

    key[1] = key[1] + (key[0] & 0xff);
    key[1] = key[1] * 134775813 + 1;

    tmp[0] = key[1] >> 24;
    ZIP_CRC32(key[2], key[2], tmp, 1);
}

/* zip init keys */
static inline void zinitkey(uint32_t key[3], struct cli_pwdb *password)
{
    int i;

    /* initialize keys, these are specified but the zip specification */
    key[0] = 305419896L;
    key[1] = 591751049L;
    key[2] = 878082192L;

    /* update keys with password  */
    for (i = 0; i < password->length; i++)
        zupdatekey(key, password->passwd[i]);
}

/* zip decrypt byte */
static inline unsigned char zdecryptbyte(uint32_t key[3])
{
    /* Preserve the specified 16-bit ZipCrypto arithmetic without relying on
     * signed-int promotion for the multiplication.  The maximum product is
     * larger than INT_MAX and was undefined under UBSan on LP64 targets. */
    uint32_t temp = (key[2] & 0xffffU) | 2U;
    return (unsigned char)((temp * (temp ^ 1U)) >> 8);
}

static cl_error_t unz_from_fmap(
    fmap_t *map,
    size_t data_offset,
    uint64_t csize,
    uint64_t usize,
    uint16_t method,
    uint16_t flags,
    uint32_t expected_crc32,
    size_t *num_files_unzipped,
    cli_ctx *ctx,
    char *tmpd,
    zip_cb zcb,
    const char *original_filename,
    bool decrypted,
    bool catalogue_owned_candidate);

/* Traditional ZipCrypto is byte-oriented and has no reason to map the whole
 * member.  Decrypt into a temporary fmap in bounded chunks, then feed that
 * fmap through the same bounded decompressor used for unencrypted members.
 * The intermediate file may be large, but resident input remains bounded and
 * no scan callback is possible until decryption and decompression complete.
 * Strong-encryption extra field 0x0017 is not supported; those members fail
 * password/decode validation and are marked scan-incomplete. */
static cl_error_t zdecrypt_from_fmap(
    fmap_t *map,
    size_t data_offset,
    uint64_t csize,
    uint64_t usize,
    uint32_t expected_crc32,
    const uint8_t *local_header,
    size_t *num_files_unzipped,
    cli_ctx *ctx,
    char *tmpd,
    zip_cb zcb,
    const char *original_filename)
{
    struct cli_pwdb *password;
    struct cli_pwdb *pass_any;
    struct cli_pwdb *pass_zip;
    uint16_t version;
    uint16_t flags;
    uint16_t method;
    uint32_t mtime;
    uint32_t member_crc32;

    if (!map || !local_header || !num_files_unzipped || !ctx || !ctx->engine || !zcb)
        return CL_ENULLARG;

    if (csize < SIZEOF_ENCRYPTION_HEADER) {
        cli_mark_scan_incomplete(ctx, "ZIP encrypted member is shorter than its encryption header");
        return CL_EPARSE;
    }

    version      = LOCAL_HEADER_version;
    flags        = LOCAL_HEADER_flags;
    method       = LOCAL_HEADER_method;
    mtime        = LOCAL_HEADER_mtime;
    member_crc32 = LOCAL_HEADER_crc32;

    if (ctx->dconf && !(ctx->dconf->archive & ARCH_CONF_PASSWD)) {
        cli_dbgmsg("cli_unzip: password attempts are disabled for an encrypted ZIP member\n");
        cli_mark_scan_incomplete(ctx, "ZIP encrypted member was not decrypted because password attempts are disabled");
        return CL_EUNPACK;
    }

    pass_any = ctx->engine->pwdbs ? ctx->engine->pwdbs[CLI_PWDB_ANY] : NULL;
    pass_zip = ctx->engine->pwdbs ? ctx->engine->pwdbs[CLI_PWDB_ZIP] : NULL;

    while (pass_any || pass_zip) {
        struct zip_input input;
        const uint8_t *data = NULL;
        unsigned int length = 0;
        uint8_t encryption_header[SIZEOF_ENCRYPTION_HEADER];
        uint32_t key[3];
        unsigned int i;
        bool password_matches = false;
        cl_error_t ret;

        password = pass_zip ? pass_zip : pass_any;
        zinitkey(key, password);

        ret = zip_input_init(&input, map, data_offset, csize);
        if (CL_SUCCESS != ret) {
            cli_mark_scan_incomplete(ctx, "ZIP encrypted member data is outside the archive map");
            return ret;
        }
        ret = zip_input_refill(&input, &data, &length);
        if (CL_SUCCESS != ret || length < SIZEOF_ENCRYPTION_HEADER) {
            cli_mark_scan_incomplete(ctx, "ZIP encryption header could not be read completely");
            return CL_SUCCESS == ret ? CL_EREAD : ret;
        }

        memcpy(encryption_header, data, SIZEOF_ENCRYPTION_HEADER);
        for (i = 0; i < SIZEOF_ENCRYPTION_HEADER; i++) {
            encryption_header[i] ^= zdecryptbyte(key);
            zupdatekey(key, encryption_header[i]);
        }

        if (version > 20) {
            uint8_t check    = encryption_header[SIZEOF_ENCRYPTION_HEADER - 1];
            uint8_t want     = (uint8_t)(((flags & F_USEDD) ? mtime : member_crc32) >> ((flags & F_USEDD) ? 8 : 24));
            password_matches = check == want;
        } else {
            uint16_t check = (uint16_t)encryption_header[SIZEOF_ENCRYPTION_HEADER - 2] |
                             (uint16_t)((uint16_t)encryption_header[SIZEOF_ENCRYPTION_HEADER - 1] << 8);
            uint16_t want    = (uint16_t)((flags & F_USEDD) ? mtime : (member_crc32 >> 16));
            password_matches = check == want;
        }

        if (password_matches) {
            char name[1024];
            char obuf[BUFSIZ];
            char *tempfile          = name;
            bool allocated_tempfile = false;
            uint64_t temporary_reserved = 0;
            size_t buffered         = 0;
            uint64_t total          = 0;
            unsigned int input_pos  = SIZEOF_ENCRYPTION_HEADER;
            fmap_t *decrypted_map   = NULL;
            int out_file            = -1;

            cli_dbgmsg("cli_unzip: ZipCrypto password [%s] matches\n", password->name ? password->name : "(unnamed)");

            ret = cli_scan_reserve_temporary(ctx, csize - SIZEOF_ENCRYPTION_HEADER);
            if (CL_SUCCESS != ret) {
                cli_mark_scan_incomplete(ctx, "ZIP encrypted member temporary output exceeded the configured limit");
                return ret;
            }
            temporary_reserved = csize - SIZEOF_ENCRYPTION_HEADER;

            ret = zip_check_output_deadline(ctx, "ZIP encrypted member temporary admission reached the configured time limit");
            if (CL_SUCCESS != ret) {
                cli_scan_release_temporary(ctx, temporary_reserved);
                return ret;
            }

            if (tmpd) {
                snprintf(name, sizeof(name), "%s" PATHSEP "zip.decrypt.%03zu", tmpd, *num_files_unzipped);
                name[sizeof(name) - 1] = '\0';
            } else {
                tempfile = cli_gentemp_with_prefix(ctx->this_layer_tmpdir, "zip-decrypt");
                if (!tempfile) {
                    cli_mark_scan_incomplete(ctx, "ZIP encrypted member temporary output could not be allocated");
                    if (temporary_reserved)
                        cli_scan_release_temporary(ctx, temporary_reserved);
                    return CL_EMEM;
                }
                allocated_tempfile = true;
            }

            out_file = open(tempfile, O_RDWR | O_CREAT | O_TRUNC | O_BINARY, S_IRUSR | S_IWUSR);
            if (-1 == out_file) {
                cli_warnmsg("cli_unzip: decrypt - failed to create temporary file %s\n", tempfile);
                cli_mark_scan_incomplete(ctx, "ZIP encrypted member temporary output could not be opened");
                if (allocated_tempfile)
                    free(tempfile);
                if (temporary_reserved)
                    cli_scan_release_temporary(ctx, temporary_reserved);
                return CL_ETMPFILE;
            }

            zip_ram_lifetime_event("decrypt-created", out_file, tempfile);
            ret = CL_SUCCESS;
            for (;;) {
                ret = cli_checktimelimit(ctx);
                if (CL_SUCCESS != ret)
                    break;

                while (input_pos < length) {
                    uint8_t plain = data[input_pos++] ^ zdecryptbyte(key);
                    zupdatekey(key, plain);
                    obuf[buffered++] = (char)plain;

                    if (buffered == sizeof(obuf)) {
                        ret = zip_check_output_deadline(ctx, "ZIP encrypted member output reached the configured time limit");
                        if (CL_SUCCESS != ret)
                            break;
                        if (cli_writen(out_file, obuf, buffered) != buffered) {
                            cli_mark_scan_incomplete(ctx, "ZIP encrypted member could not be staged completely");
                            ret = CL_EWRITE;
                            break;
                        }
                        if ((uint64_t)buffered > UINT64_MAX - total) {
                            ret = CL_EUNPACK;
                            break;
                        }
                        total += buffered;
                        buffered = 0;
                    }
                }
                if (CL_SUCCESS != ret || 0 == input.remaining)
                    break;

                ret = zip_input_refill(&input, &data, &length);
                if (CL_SUCCESS != ret || 0 == length) {
                    if (CL_SUCCESS == ret)
                        ret = CL_EREAD;
                    break;
                }
                input_pos = 0;
            }

            if (CL_SUCCESS == ret && buffered) {
                ret = zip_check_output_deadline(ctx, "ZIP encrypted member output reached the configured time limit");
                if (CL_SUCCESS == ret) {
                    if (cli_writen(out_file, obuf, buffered) != buffered) {
                        cli_mark_scan_incomplete(ctx, "ZIP encrypted member could not be staged completely");
                        ret = CL_EWRITE;
                    } else {
                        total += buffered;
                    }
                }
            }

            if (CL_SUCCESS == ret && total != csize - SIZEOF_ENCRYPTION_HEADER) {
                cli_dbgmsg("cli_unzip: ZipCrypto produced " STDu64 " compressed bytes, expected " STDu64 "\n",
                           total, csize - SIZEOF_ENCRYPTION_HEADER);
                ret = CL_EUNPACK;
            }

            if (CL_SUCCESS == ret) {
                if (total > SIZE_MAX) {
                    cli_mark_scan_incomplete(ctx, "ZIP decrypted member cannot be represented by this process");
                    ret = CL_EUNPACK;
                }
            }

            if (CL_SUCCESS == ret) {
                zip_ram_lifetime_event("decrypt-complete", out_file, tempfile);
                ret = zip_require_resident_file(out_file, ctx, "decrypted-compressed");
            }

            if (CL_SUCCESS == ret) {
                decrypted_map = fmap_new(out_file, 0, (size_t)total, NULL, tempfile);
                if (!decrypted_map) {
                    cli_warnmsg("cli_unzip: decrypt - failed to create bounded fmap on %s\n", tempfile);
                    cli_mark_scan_incomplete(ctx, "ZIP encrypted member temporary map could not be created");
                    ret = CL_EMAP;
                }
            }

            if (CL_SUCCESS == ret) {
                ret = unz_from_fmap(decrypted_map, 0, total, usize, method, flags,
                                    expected_crc32,
                                    num_files_unzipped, ctx, tmpd, zcb,
                                    original_filename, true, false);
            }

            if (cli_scan_residency_guard(ctx) != CL_SUCCESS)
                ret = cli_merge_cleanup_status(ret, CL_ERESOURCE);
            if (decrypted_map)
                fmap_free(decrypted_map);
            zip_ram_lifetime_event("decrypt-close", out_file, tempfile);
            if (close(out_file) == -1) {
                cli_mark_scan_incomplete(ctx, "ZIP encrypted member temporary output could not be closed");
                ret = cli_merge_cleanup_status(ret, CL_EWRITE);
            }
            if (!ctx->engine->keeptmp && cli_unlink(tempfile)) {
                cli_mark_scan_incomplete(ctx, "ZIP encrypted member temporary output could not be removed");
                ret = cli_merge_cleanup_status(ret, CL_EUNLINK);
                zip_ram_lifetime_event("decrypt-remove-failed", -1, tempfile);
            } else {
                zip_ram_lifetime_event(ctx->engine->keeptmp ? "decrypt-retained" : "decrypt-removed", -1, tempfile);
            }
            if (allocated_tempfile)
                free(tempfile);

            if (temporary_reserved)
                cli_scan_release_temporary(ctx, temporary_reserved);

            if (zip_extraction_error_is_incomplete(ret))
                cli_mark_scan_incomplete(ctx, "ZIP encrypted member did not reach a complete extraction state");
            return ret;
        }

        if (pass_zip)
            pass_zip = pass_zip->next;
        else
            pass_any = pass_any->next;
    }

    cli_dbgmsg("cli_unzip: no configured password decrypted the ZipCrypto member\n");
    cli_mark_scan_incomplete(ctx, "ZIP encrypted member could not be decrypted with a configured password");
    return CL_EUNPACK;
}

static cl_error_t unz_from_fmap(
    fmap_t *map,
    size_t data_offset,
    uint64_t csize,
    uint64_t usize,
    uint16_t method,
    uint16_t flags,
    uint32_t expected_crc32,
    size_t *num_files_unzipped,
    cli_ctx *ctx,
    char *tmpd,
    zip_cb zcb,
    const char *original_filename,
    bool decrypted,
    bool catalogue_owned_candidate)
{
    if (ALG_STORED == method || ALG_DEFLATE == method ||
        ALG_DEFLATE64 == method || ALG_BZIP2 == method ||
        ALG_IMPLODE == method) {
        return unz_stream(map, data_offset, csize, usize, method, flags,
                          expected_crc32, num_files_unzipped,
                          ctx, tmpd, zcb, original_filename, decrypted, catalogue_owned_candidate);
    }

    cli_dbgmsg("cli_unzip: unsupported method (%u)\n", method);
    cli_mark_scan_incomplete(ctx, "ZIP compression method is unsupported by a bounded decoder");
    /* Keep the former contiguous decoder compiled until it is removed in a
     * cleanup-only change, but never dispatch archive input to it. */
    (void)unz_legacy;
    return CL_EUNPACK;
}

/**
 * @brief Parse, extract, and scan a file using the local file header.
 *
 * Usage of the `record` parameter will alter behavior so it only collect file record metadata and does not extract or scan any files.
 *
 * @param[in,out] ctx                   scan context
 * @param loff                          offset of the local file header
 * @param[in,out] num_files_unzipped    current number of files that have been unzipped
 * @param file_count                    current number of files that have been discovered
 * @param central_header                pointer to central directory header
 * @param tmpd                          temp directory path name
 * @param detect_encrypted              bool: if encrypted files should raise heuristic alert
 * @param zcb                           callback function to invoke after extraction (default: scan)
 * @param record                        (optional) a pointer to a struct to store file record information.
 * @param[out] file_record_size         (optional) if not NULL, will be set to the size of the file header + file data.
 * @return cl_error_t                   CL_SUCCESS on success, or an error code on failure.
 */
static cl_error_t parse_local_file_header(
    cli_ctx *ctx,
    size_t loff,
    size_t *num_files_unzipped,
    size_t file_count,
    const uint8_t *central_header,
    char *tmpd,
    int detect_encrypted,
    zip_cb zcb,
    const struct zip_central_values *central_values,
    struct zip_record *record,
    size_t *file_record_size)
{
    cl_error_t status = CL_ERROR;
    cl_error_t ret;
    const uint8_t *local_header = NULL;
    uint8_t local_header_copy[SIZEOF_LOCAL_HEADER];
    char name[256]              = {0};
    char *original_filename     = NULL;
    uint64_t csize = 0, usize = 0;
    struct zip_central_values local_values;

    uint32_t name_size = 0;
    const char *src    = NULL;

    const uint8_t *zip       = NULL;
    size_t bytes_remaining   = 0;
    size_t data_offset       = 0;
    size_t after_data_offset = 0;
    size_t descriptor_size   = 0;
    bool zip64_sizes         = false;
    bool masked_local_values = false;
    cl_error_t map_status     = CL_SUCCESS;
    uint32_t expected_crc32  = 0;
    uint32_t metadata_crc32  = 0;

    if (NULL != file_record_size) {
        *file_record_size = 0;
    }

    local_header = zip_need_off_status(ctx->fmap, loff, SIZEOF_LOCAL_HEADER, 1, &map_status);
    if (NULL == local_header) {
        cli_dbgmsg("cli_unzip: local header - %s\n",
                   map_status == CL_EREAD ? "could not be read completely" : "out of file or work complete");
        if (map_status == CL_EREAD)
            cli_mark_scan_incomplete(ctx, "ZIP local header could not be read completely");
        status = map_status;
        goto done;
    }
    if (LOCAL_HEADER_magic != ZIP_MAGIC_LOCAL_FILE_HEADER) {
        cli_dbgmsg("cli_unzip: local header - bad magic\n");
        status = CL_EFORMAT;
        goto done;
    }
    masked_local_values = (LOCAL_HEADER_flags & F_MSKED) != 0;
    bytes_remaining     = ctx->fmap->len - loff;

    zip = local_header + SIZEOF_LOCAL_HEADER;
    bytes_remaining -= SIZEOF_LOCAL_HEADER;

    if (bytes_remaining < LOCAL_HEADER_flen) {
        cli_dbgmsg("cli_unzip: local header - fname out of file\n");
        cli_mark_scan_incomplete(ctx, "ZIP local filename field is outside the archive map");
        status = CL_EPARSE;
        goto done;
    }

    name_size = LOCAL_HEADER_flen >= (sizeof(name) - 1) ? sizeof(name) - 1 : LOCAL_HEADER_flen;
    cli_dbgmsg("cli_unzip: name_size %u\n", name_size);
    src = fmap_need_ptr_once(ctx->fmap, zip, name_size);
    if (name_size && (NULL == src)) {
        cli_mark_scan_incomplete(ctx, "ZIP local filename field could not be read completely");
        status = CL_EREAD;
        goto done;
    }
    if (name_size) {
        memcpy(name, src, name_size);
        if (CL_SUCCESS != cli_basename(name, name_size, &original_filename, true /* posix_support_backslash_pathsep */)) {
            original_filename = NULL;
        }
    }

    zip += LOCAL_HEADER_flen;
    bytes_remaining -= LOCAL_HEADER_flen;

    /* The local extra field contributes to the member-data offset even when
     * this header is not paired with a central record. Validate its complete
     * range before metadata matching so a truncated local-only entry cannot
     * reach cli_matchmeta() or be reported as an unrelated context failure. */
    if (LOCAL_HEADER_elen > bytes_remaining) {
        cli_dbgmsg("cli_unzip: local header - extra out of file\n");
        cli_mark_scan_incomplete(ctx, "ZIP local extra field is outside the archive map");
        status = CL_EPARSE;
        goto done;
    }

    if (central_header) {
        if (LOCAL_HEADER_method != CENTRAL_HEADER_method ||
            LOCAL_HEADER_flags != CENTRAL_HEADER_flags) {
            cli_mark_scan_incomplete(ctx, "ZIP local and central headers disagree on method or flags");
            status = CL_EFORMAT;
            goto done;
        }

        if (!(LOCAL_HEADER_flags & F_USEDD) && !masked_local_values) {
            uint64_t local_csize = LOCAL_HEADER_csize;
            uint64_t local_usize = LOCAL_HEADER_usize;

            if (LOCAL_HEADER_elen > bytes_remaining) {
                cli_mark_scan_incomplete(ctx, "ZIP local extra field is outside the archive map");
                status = CL_EPARSE;
                goto done;
            }
            if (local_csize == UINT32_MAX || local_usize == UINT32_MAX) {
                const uint8_t *extra = fmap_need_off_once(
                    ctx->fmap,
                    loff + SIZEOF_LOCAL_HEADER + LOCAL_HEADER_flen,
                    LOCAL_HEADER_elen);

                if (LOCAL_HEADER_elen && !extra) {
                    cli_mark_scan_incomplete(ctx, "ZIP64 local header extra field could not be read completely");
                    status = CL_EREAD;
                    goto done;
                }
                if (!zip64_read_catalogue_values(ctx, extra, LOCAL_HEADER_elen,
                                                 (uint32_t)local_csize,
                                                 (uint32_t)local_usize,
                                                 0, &local_values)) {
                    cli_mark_scan_incomplete(ctx, "ZIP64 local header has an invalid extended-information field");
                    status = CL_EFORMAT;
                    goto done;
                }
                local_csize = local_values.compressed_size;
                local_usize = local_values.uncompressed_size;
            }

            if (!central_values || local_csize != central_values->compressed_size ||
                local_usize != central_values->uncompressed_size ||
                LOCAL_HEADER_crc32 != CENTRAL_HEADER_crc32) {
                cli_mark_scan_incomplete(ctx, "ZIP local and central headers disagree on member sizes or CRC");
                status = CL_EFORMAT;
                goto done;
            }
        }
    }

    if (central_header && central_values) {
        csize          = central_values->compressed_size;
        usize          = central_values->uncompressed_size;
        zip64_sizes    = central_values->zip64_sizes;
        expected_crc32 = CENTRAL_HEADER_crc32;
    } else {
        csize          = LOCAL_HEADER_csize;
        usize          = LOCAL_HEADER_usize;
        expected_crc32 = LOCAL_HEADER_crc32;

        if (csize == UINT32_MAX || usize == UINT32_MAX) {
            const uint8_t *extra = NULL;

            if (LOCAL_HEADER_elen > bytes_remaining) {
                cli_dbgmsg("cli_unzip: local header - extra out of file\n");
                cli_mark_scan_incomplete(ctx, "ZIP64 local extra field is outside the archive map");
                status = CL_EPARSE;
                goto done;
            }
            extra = fmap_need_off_once(ctx->fmap, loff + SIZEOF_LOCAL_HEADER + LOCAL_HEADER_flen, LOCAL_HEADER_elen);
            /* The local header has no catalogue offset field to resolve. */
            if (LOCAL_HEADER_elen && !extra) {
                cli_mark_scan_incomplete(ctx, "ZIP64 local header extra field could not be read completely");
                status = CL_EREAD;
                goto done;
            }
            if (!zip64_read_catalogue_values(ctx, extra, LOCAL_HEADER_elen, csize, usize, 0, &local_values)) {
                cli_dbgmsg("cli_unzip: local header - invalid ZIP64 extra field\n");
                cli_mark_scan_incomplete(ctx, "ZIP64 local header has an invalid extended-information field");
                status = CL_EFORMAT;
                goto done;
            }
            csize       = local_values.compressed_size;
            usize       = local_values.uncompressed_size;
            zip64_sizes = local_values.zip64_sizes;
        }
    }

    if (masked_local_values && (!central_header || !central_values)) {
        /* A standalone local header cannot establish the member extent when
         * bit 13 masks its CRC and size fields.  It remains fail-visible
         * rather than treating the masked prefix as a complete archive. */
        cli_mark_scan_incomplete(ctx, "ZIP masked local-header values require a central directory");
        status = CL_EPARSE;
        goto done;
    }

    metadata_crc32 = central_header && central_values ? CENTRAL_HEADER_crc32 : LOCAL_HEADER_crc32;

    /* Print ZMD container metadata signature and try matching the metadata AFTER we have all the metadata. */
    cli_dbgmsg("cli_unzip: local header - ZMDNAME:%d:%s:" STDu64 ":" STDu64 ":%x:%u:%zu:%u\n",
               ((LOCAL_HEADER_flags & F_ENCR) != 0), name, usize, csize, metadata_crc32, LOCAL_HEADER_method, file_count, ctx->recursion_level);
    /* ZMDfmt virname:encrypted(0-1):filename(exact|*):usize(exact|*):csize(exact|*):crc32(exact|*):method(exact|*):fileno(exact|*):maxdepth(exact|*) */

    /* Scan file header metadata. */
    if (csize > SIZE_MAX || usize > SIZE_MAX) {
        cli_mark_scan_incomplete(ctx, "ZIP64 member size cannot be represented by the metadata matcher");
        status = CL_EFORMAT;
        goto done;
    }
    ret = cli_matchmeta(ctx, name, (size_t)csize, (size_t)usize,
                        (LOCAL_HEADER_flags & F_ENCR) != 0, file_count, metadata_crc32);
    if (ret != CL_SUCCESS) {
        status = ret;
        goto done;
    }

    /* General-purpose bit 6 selects strong encryption.  Do not infer the
     * encryption scheme solely from F_ENCR: hostile archives can set the bits
     * inconsistently, and feeding opaque ciphertext to a normal decoder can
     * otherwise produce an apparent clean scan. */
    if (LOCAL_HEADER_flags & F_STRNG) {
        cli_mark_scan_incomplete(ctx, "ZIP strong encryption is unsupported");
        status = CL_EUNPACK;
        goto done;
    }

    if (detect_encrypted && (LOCAL_HEADER_flags & F_ENCR) && SCAN_HEURISTIC_ENCRYPTED_ARCHIVE) {
        cli_dbgmsg("cli_unzip: Encrypted files found in archive.\n");
        ret = cli_append_potentially_unwanted(ctx, "Heuristics.Encrypted.Zip");
        if (ret != CL_SUCCESS) {
            status = ret;
            goto done;
        }
    }

    if (LOCAL_HEADER_flags & F_USEDD) {
        cli_dbgmsg("cli_unzip: local header - has data desc\n");
        if (!central_header) {
            /* Without an authoritative central-directory size there is no
             * bounded way to distinguish compressed bytes from the optional
             * descriptor signature.  Fail visibly instead of guessing. */
            cli_mark_scan_incomplete(ctx, "ZIP local-only data descriptors are unsupported");
            status = CL_EPARSE;
            goto done;
        }

        if (!central_values) {
            status = CL_EFORMAT;
            goto done;
        }
    }

    if (bytes_remaining < LOCAL_HEADER_elen) {
        cli_dbgmsg("cli_unzip: local header - extra out of file\n");
        cli_mark_scan_incomplete(ctx, "ZIP local extra field is outside the archive map");
        status = CL_EPARSE;
        goto done;
    }

    zip += LOCAL_HEADER_elen;
    bytes_remaining -= LOCAL_HEADER_elen;
    data_offset = loff + (size_t)(zip - local_header);

    if (csize > (uint64_t)bytes_remaining) {
        cli_dbgmsg("cli_unzip: local header - stream out of file\n");
        cli_mark_scan_incomplete(ctx, "ZIP member data is truncated or outside the archive map");
        status = CL_EPARSE;
        goto done;
    }
    after_data_offset = data_offset + (size_t)csize;

    /* Validate the complete trailing descriptor before extraction so no
     * callback can observe a member whose terminal metadata is malformed. */
    if (LOCAL_HEADER_flags & F_USEDD) {
        ret = zip_validate_data_descriptor(ctx, central_header,
                                           after_data_offset,
                                           bytes_remaining - (size_t)csize,
                                           zip64_sizes, csize, usize,
                                           &descriptor_size);
        if (CL_SUCCESS != ret) {
            status = ret;
            goto done;
        }
    }

    if (0 == csize && 0 == usize && expected_crc32) {
        cli_mark_scan_incomplete(ctx, "ZIP empty member has a non-empty CRC32");
        status = CL_EFORMAT;
        goto done;
    }

    if (NULL != record) {
        /* Don't actually unzip if we're just collecting the file record information (offset, sizes) */
        if (NULL == original_filename) {
            record->original_filename = NULL;
        } else {
            record->original_filename = CLI_STRNDUP(original_filename, strlen(original_filename));
        }
        record->local_header_offset = loff;
        record->local_header_size   = zip - local_header;
        record->compressed_size     = csize;
        record->uncompressed_size   = usize;
        record->crc32               = expected_crc32;
        record->method              = LOCAL_HEADER_method;
        record->flags               = LOCAL_HEADER_flags;
        record->encrypted           = (LOCAL_HEADER_flags & F_ENCR) ? 1 : 0;
        record->record_size         = after_data_offset - loff + descriptor_size;
        record->from_central        = central_header != NULL;

        status = CL_SUCCESS;
    } else {
        /*
         * Unzip or decompress & then unzip.
         */
        if (!csize) {
            if (usize) {
                cli_mark_scan_incomplete(ctx, "ZIP member reports output but has no compressed data");
                status = CL_EPARSE;
                goto done;
            }
            cli_dbgmsg("cli_unzip: local header - skipping empty file\n");
        } else {
            uint16_t local_flags  = LOCAL_HEADER_flags;
            uint16_t local_method = LOCAL_HEADER_method;

            if (LOCAL_HEADER_flags & F_ENCR) {
                /* The decryptor needs a few fixed-header fields while it
                 * performs bounded recursive work. Give it a snapshot rather
                 * than retaining the archive fmap window. */
                memcpy(local_header_copy, local_header, sizeof(local_header_copy));
                fmap_unneed_off(ctx->fmap, loff, SIZEOF_LOCAL_HEADER);
                local_header = local_header_copy;
                ret = zdecrypt_from_fmap(ctx->fmap, data_offset, csize, usize,
                                         expected_crc32, local_header,
                                         num_files_unzipped, ctx, tmpd, zcb, original_filename);
                local_header = NULL;
                if (ret != CL_SUCCESS) {
                    cli_dbgmsg("cli_unzip: local header - zdecrypt failed with %d\n", ret);
                    status = ret;
                    goto done;
                }
            } else {
                /* The ordinary decoder needs only scalar header fields. */
                fmap_unneed_off(ctx->fmap, loff, SIZEOF_LOCAL_HEADER);
                local_header = NULL;
                ret = unz_from_fmap(ctx->fmap, data_offset, csize, usize, local_method,
                                    local_flags, expected_crc32,
                                    num_files_unzipped, ctx, tmpd, zcb,
                                    original_filename, false, false);
                if (ret != CL_SUCCESS) {
                    cli_dbgmsg("cli_unzip: local header - unz failed with %d\n", ret);
                    status = ret;
                    goto done;
                }
            }
        }
    }

    bytes_remaining -= (size_t)csize;
    if (descriptor_size > bytes_remaining) {
        cli_mark_scan_incomplete(ctx, "ZIP descriptor accounting exceeded the archive map");
        status = CL_EPARSE;
        goto done;
    }
    after_data_offset += descriptor_size;
    bytes_remaining -= descriptor_size;

    /* Success */
    if (file_record_size) {
        *file_record_size = after_data_offset - loff;
    }
    status = CL_SUCCESS;

done:
    if (NULL != local_header) {
        fmap_unneed_off(ctx->fmap, loff, SIZEOF_LOCAL_HEADER);
    }

    if (NULL != original_filename) {
        free(original_filename);
    }

    return status;
}

cl_error_t cli_unzip_single_header_check(
    cli_ctx *ctx,
    size_t offset,
    size_t *size,
    bool *central_directory)
{
    cl_error_t status             = CL_ERROR;
    struct zip_record file_record = {0};
    cl_error_t ret;
    cl_error_t map_status;
    const uint8_t *local_header;

    if (NULL == ctx || NULL == ctx->fmap || NULL == size || NULL == central_directory)
        return CL_ENULLARG;

    *size              = 0;
    *central_directory = false;

    local_header = zip_need_off_status(ctx->fmap, offset, SIZEOF_LOCAL_HEADER, 1, &map_status);
    if (NULL == local_header) {
        cli_dbgmsg("cli_unzip: single header check - local header %s\n",
                   map_status == CL_EREAD ? "could not be read completely" : "is truncated");
        if (map_status == CL_EREAD)
            cli_mark_scan_incomplete(ctx, "ZIP local header could not be read completely");
        return map_status;
    }
    if (LOCAL_HEADER_flags & F_MSKED) {
        fmap_unneed_off(ctx->fmap, offset, SIZEOF_LOCAL_HEADER);
        ret = zip_masked_sfx_central_check(ctx, offset, size);
        if (ret == CL_SUCCESS)
            *central_directory = true;
        return ret;
    }
    fmap_unneed_off(ctx->fmap, offset, SIZEOF_LOCAL_HEADER);

    ret = parse_local_file_header(
        ctx,
        offset,
        NULL,  /* num_files_unzipped */
        0,     /* file_count */
        NULL,  /* central_header */
        NULL,  /* tmpd */
        false, /* detect_encrypted */
        NULL,  /* zcb */
        NULL,  /* central_values */
        &file_record,
        size);
    if (ret != CL_SUCCESS) {
        cli_dbgmsg("cli_unzip: single header check - failed to parse local file header: %s (%d)\n", cl_strerror(ret), ret);
        status = ret;
        goto done;
    }

    if (file_record.compressed_size == 0 || file_record.uncompressed_size == 0) {
        cli_dbgmsg("cli_unzip: single header check - empty file\n");
        status = CL_EFORMAT;
        goto done;
    }

    status = CL_SUCCESS;

done:
    if (file_record.original_filename) {
        free(file_record.original_filename);
    }

    return status;
}

/**
 * @brief Parse, extract, and scan a file by iterating the central directory.
 *
 * Usage of the `record` parameter will alter behavior so it only collect file record metadata and does not extract or scan any files.
 *
 * @param[in,out] ctx                   scan context
 * @param central_file_header_offset    offset of the file header in the central directory
 * @param[in,out] num_files_unzipped    current number of files that have been unzipped
 * @param file_count                    current number of files that have been discovered
 * @param tmpd                          temp directory path name
 * @param requests                      (optional) structure use to search the zip for files by name
 * @param record                        (optional) a pointer to a struct to store file record information.
 * @param[out] file_record_size         A pointer to a variable to store the size of the file record.
 * @return cl_error_t                   CL_SUCCESS on success, or an error code on failure.
 */
static cl_error_t parse_central_directory_file_header(
    cli_ctx *ctx,
    size_t central_file_header_offset,
    size_t *num_files_unzipped,
    size_t file_count,
    char *tmpd,
    struct zip_requests *requests,
    struct zip_record *record,
    size_t *file_record_size)
{
    cl_error_t status = CL_ERROR;
    cl_error_t ret;

    char name[256] = {0};

    const uint8_t *central_header = NULL;
    const uint8_t *central_magic  = NULL;
    const uint8_t *central_extra  = NULL;
    uint8_t central_header_copy[SIZEOF_CENTRAL_HEADER];
    struct zip_central_values central_values;
    cl_error_t map_status;
    size_t index;
    uint32_t magic;

    *file_record_size = 0;

    if (cli_checktimelimit(ctx) != CL_SUCCESS) {
        cli_dbgmsg("cli_unzip: central header - Time limit reached (max: %u)\n", ctx->engine->maxscantime);
        status = CL_ETIMEOUT;
        goto done;
    }

    central_magic = zip_need_off_status(ctx->fmap, central_file_header_offset, sizeof(uint32_t), 0, &map_status);
    if (NULL == central_magic) {
        cli_mark_scan_incomplete(ctx, map_status == CL_EREAD
                                          ? "ZIP central-directory record signature could not be read completely"
                                          : "ZIP central-directory record signature is truncated");
        status = map_status;
        goto done;
    }
    magic = cli_readint32(central_magic);

    if (magic == ZIP_MAGIC_CENTRAL_DIRECTORY_RECORD_END || magic == ZIP_MAGIC_ZIP64_END) {
        cli_dbgmsg("cli_unzip: central header - reached end of central directory.\n");
        /* A zero-sized successful record is the iterator sentinel.  Reserve
         * CL_BREAK for an application callback so cancellation cannot be
         * mistaken for an ordinary end-of-directory condition. */
        status = CL_SUCCESS;
        goto done;
    }

    if (magic != ZIP_MAGIC_CENTRAL_DIRECTORY_RECORD_BEGIN) {
        cli_mark_scan_incomplete(ctx, "ZIP central-directory record has invalid magic");
        status = CL_EPARSE;
        goto done;
    }

    central_header = zip_need_off_status(ctx->fmap, central_file_header_offset, SIZEOF_CENTRAL_HEADER, 1, &map_status);
    if (NULL == central_header) {
        cli_mark_scan_incomplete(ctx, map_status == CL_EREAD
                                          ? "ZIP central-directory record could not be read completely"
                                          : "ZIP central-directory record is truncated");
        status = map_status;
        goto done;
    }

    /* Keep the fixed central metadata available to the catalogue pass without
     * retaining a locked archive window across the nested local-member scan. */
    memcpy(central_header_copy, central_header, sizeof(central_header_copy));
    fmap_unneed_off(ctx->fmap, central_file_header_offset, SIZEOF_CENTRAL_HEADER);
    central_header = central_header_copy;

    if (central_file_header_offset > ctx->fmap->len ||
        SIZEOF_CENTRAL_HEADER > ctx->fmap->len - central_file_header_offset) {
        cli_dbgmsg("cli_unzip: central header - fixed header out of file\n");
        status = CL_EPARSE;
        goto done;
    }
    index = central_file_header_offset + SIZEOF_CENTRAL_HEADER;

    cli_dbgmsg("cli_unzip: central header - flags %x - method %x - csize %x - usize %x - flen %x - elen %x - clen %x - disk %x - off %x\n",
               CENTRAL_HEADER_flags, CENTRAL_HEADER_method, CENTRAL_HEADER_csize, CENTRAL_HEADER_usize, CENTRAL_HEADER_flen, CENTRAL_HEADER_extra_len, CENTRAL_HEADER_comment_len, CENTRAL_HEADER_disk_num, CENTRAL_HEADER_off);

    if (CENTRAL_HEADER_flen > ctx->fmap->len - index) {
        cli_mark_scan_incomplete(ctx, "ZIP central filename field is outside the archive map");
        status = CL_EPARSE;
        goto done;
    }

    size_t size     = (CENTRAL_HEADER_flen >= sizeof(name)) ? sizeof(name) - 1 : CENTRAL_HEADER_flen;
    const char *src = fmap_need_off_once(ctx->fmap, index, size);
    if (size && (NULL == src)) {
        cli_mark_scan_incomplete(ctx, "ZIP central filename field could not be read completely");
        status = CL_EREAD;
        goto done;
    }
    if (size) {
        memcpy(name, src, size);
        name[size] = '\0';
        cli_dbgmsg("cli_unzip: central header - fname: %s\n", name);
    }
    index += CENTRAL_HEADER_flen;

    if (CENTRAL_HEADER_extra_len > ctx->fmap->len - index) {
        cli_mark_scan_incomplete(ctx, "ZIP central extra field is outside the archive map");
        status = CL_EPARSE;
        goto done;
    }
    central_extra = fmap_need_off_once(ctx->fmap, index, CENTRAL_HEADER_extra_len);
    if (CENTRAL_HEADER_extra_len && !central_extra) {
        cli_mark_scan_incomplete(ctx, "ZIP64 central header extra field could not be read completely");
        status = CL_EREAD;
        goto done;
    }
    if (!zip64_read_catalogue_values(ctx,
                                     central_extra,
                                     CENTRAL_HEADER_extra_len,
                                     CENTRAL_HEADER_csize,
                                     CENTRAL_HEADER_usize,
                                     CENTRAL_HEADER_off,
                                     &central_values)) {
        cli_dbgmsg("cli_unzip: central header - invalid ZIP64 extra field\n");
        cli_mark_scan_incomplete(ctx, "ZIP64 central header has an invalid extended-information field");
        status = CL_EFORMAT;
        goto done;
    }

    /* requests do not supply a ctx; also prevent multiple scans */
    if (central_values.compressed_size > SIZE_MAX || central_values.uncompressed_size > SIZE_MAX) {
        cli_mark_scan_incomplete(ctx, "ZIP64 member size cannot be represented by the metadata matcher");
        status = CL_EFORMAT;
        goto done;
    }
    ret = cli_matchmeta(ctx, name,
                        (size_t)central_values.compressed_size,
                        (size_t)central_values.uncompressed_size,
                        (CENTRAL_HEADER_flags & F_ENCR) != 0,
                        file_count,
                        CENTRAL_HEADER_crc32);
    if (CL_SUCCESS != ret) {
        /* Metadata and application callbacks may return cancellation, trust,
         * detection, or a critical error.  None may be discarded merely
         * because this is the catalogue pass. */
        status = ret;
        goto done;
    }

    index += CENTRAL_HEADER_extra_len;

    if (CENTRAL_HEADER_comment_len > ctx->fmap->len - index) {
        cli_mark_scan_incomplete(ctx, "ZIP central comment field is outside the archive map");
        status = CL_EPARSE;
        goto done;
    }
    index += CENTRAL_HEADER_comment_len;

    *file_record_size = index - central_file_header_offset;

    if (!requests) {
        // Parse the local file header.
        // We'll verify enough bytes available for a local file header when we parse it.

        status = parse_local_file_header(
            ctx,
            central_values.local_header_offset,
            num_files_unzipped,
            file_count,
            central_header,
            tmpd,
            1, /* detect_encrypted */
            zip_scan_cb,
            &central_values,
            record,
            NULL); /* file_record_size */
    } else {
        int i;
        size_t len;

        for (i = 0; i < requests->namecnt; ++i) {
            cli_dbgmsg("cli_unzip: central header - checking for %i: %s\n", i, requests->names[i]);

            len = MIN(sizeof(name) - 1, requests->namelens[i]);
            if (!strncmp(requests->names[i], name, len)) {
                requests->match = 1;
                requests->found = i;
                requests->loff  = central_values.local_header_offset;
            }
        }

        status = CL_SUCCESS;
    }

done:
    return status;
}

/**
 * @brief Sort zip_record structures based on local file offset.
 *
 * @param first
 * @param second
 * @return int 1 if first record's offset is higher than second's.
 * @return int 0 if first and second record offsets are equal.
 * @return int -1 if first record's offset is less than second's.
 */
static int sort_by_file_offset(const void *first, const void *second)
{
    const struct zip_record *a = (const struct zip_record *)first;
    const struct zip_record *b = (const struct zip_record *)second;

    /* Avoid return x - y, which can cause undefined behaviour
       because of signed integer overflow. */
    if (a->local_header_offset < b->local_header_offset)
        return -1;
    else if (a->local_header_offset > b->local_header_offset)
        return 1;

    return 0;
}

/**
 * @brief Create a catalogue of the central directory.
 *
 * This function indexes every file in the central directory.
 * It creates a zip record catalogue and sorts them by file entry offset.
 * Then it iterates the sorted file records looking for overlapping files.
 *
 * The caller is responsible for freeing the catalogue.
 * The catalogue may contain duplicate items, which should be skipped.
 *
 * @param ctx               The scanning context
 * @param coff              The central directory offset
 * @param[out] catalogue    A catalogue of zip_records found in the central directory.
 * @param[out] num_records  The number of records in the catalogue.
 * @return cl_error_t  CL_SUCCESS if no overlapping files
 * @return cl_error_t  CL_VIRUS if overlapping files and heuristic alerts are enabled
 * @return cl_error_t  CL_EFORMAT if overlapping files and heuristic alerts are disabled
 * @return cl_error_t  CL_ETIMEOUT if the scan time limit is exceeded.
 * @return cl_error_t  CL_EMEM for memory allocation errors.
 */
cl_error_t index_the_central_directory(
    cli_ctx *ctx,
    size_t coff,
    struct zip_record **catalogue,
    size_t *num_records)
{
    cl_error_t status = CL_ERROR;
    cl_error_t ret;

    size_t num_record_blocks = 0;
    size_t index             = 0;

    struct zip_record *zip_catalogue = NULL;
    size_t records_count             = 0;
    struct zip_record *curr_record   = NULL;
    struct zip_record *prev_record   = NULL;
    uint32_t num_overlapping_files   = 0;
    bool keep_catalogue_on_limit     = false;
    bool maxfiles_exceeded           = false;

    size_t record_size   = 0;
    size_t record_offset = coff;

    if (NULL == catalogue || NULL == num_records) {
        cli_errmsg("index_the_central_directory: Invalid NULL arguments\n");
        goto done;
    }

    *catalogue   = NULL;
    *num_records = 0;

    CLI_CALLOC_OR_GOTO_DONE(
        zip_catalogue,
        1,
        sizeof(struct zip_record) * ZIP_RECORDS_CHECK_BLOCKSIZE,
        status = CL_EMEM);

    num_record_blocks = 1;

    cli_dbgmsg("cli_unzip: checking for non-recursive zip bombs...\n");

    do {
        ret = parse_central_directory_file_header(
            ctx,
            record_offset,
            NULL, // num_files_unzipped not required
            records_count + 1,
            NULL, // tmpd not required
            NULL,
            &(zip_catalogue[records_count]),
            &record_size);

        if (ret != CL_SUCCESS) {
            /* Every callback/error result is terminal.  Ordinary iteration
             * completion is CL_SUCCESS with a zero-sized record. */
            status = ret;
            goto done;
        }

        if (record_size == 0) {
            // No more files (previous was last).
            break;
        }

        // Found a record.
        records_count++;

        if (record_offset > ctx->fmap->len || record_size > ctx->fmap->len - record_offset) {
            cli_dbgmsg("cli_unzip: central directory record exceeds the mapped file\n");
            status = CL_EFORMAT;
            goto done;
        }

        // Increment the record offset by the size of the record for the next iteration.
        record_offset += record_size;

        if (cli_checktimelimit(ctx) != CL_SUCCESS) {
            cli_dbgmsg("cli_unzip: Time limit reached (max: %u)\n", ctx->engine->maxscantime);
            status = CL_ETIMEOUT;
            goto done;
        }

        /* The configured count is inclusive: scan exactly MaxFiles records,
         * and fail visibly only after discovering one additional record. */
        if (ctx->engine->maxfiles && records_count > ctx->engine->maxfiles) {
            cli_dbgmsg("cli_unzip: Files limit reached (max: %u)\n", ctx->engine->maxfiles);
            cli_append_potentially_unwanted_if_heur_exceedsmax(ctx, "Heuristics.Limits.Exceeded.MaxFiles", CL_EMAXFILES);
            if (ctx->abort_scan) {
                status = ctx->scan_timed_out ? CL_ETIMEOUT : CL_BREAK;
                goto done;
            }
            /* Keep the permitted prefix so the caller can still scan it. */
            records_count--;
            free(zip_catalogue[records_count].original_filename);
            memset(&zip_catalogue[records_count], 0, sizeof(zip_catalogue[records_count]));
            maxfiles_exceeded = true;
            break;
        }

        if (num_record_blocks * ZIP_RECORDS_CHECK_BLOCKSIZE == records_count + 1) {
            cli_dbgmsg("cli_unzip: Filled a block of zip records. Allocating an additional block for more zip records...\n");

            CLI_MAX_REALLOC_OR_GOTO_DONE(
                zip_catalogue,
                sizeof(struct zip_record) * ZIP_RECORDS_CHECK_BLOCKSIZE * (num_record_blocks + 1),
                status = CL_EMEM);

            num_record_blocks++;
            /* zero out the memory for the new records */
            memset(&(zip_catalogue[records_count]), 0,
                   sizeof(struct zip_record) * (ZIP_RECORDS_CHECK_BLOCKSIZE * num_record_blocks - records_count));
        }
    } while (1);

    if (records_count > 1) {
        /*
         * Sort the records by local file offset
         */
        cli_qsort(zip_catalogue, records_count, sizeof(struct zip_record), sort_by_file_offset);

        /*
         * Detect overlapping files.
         */
        for (index = 1; index < records_count; index++) {
            prev_record = &(zip_catalogue[index - 1]);
            curr_record = &(zip_catalogue[index]);

            size_t prev_record_end;
            size_t curr_record_end;

            /* Check for integer overflow in native catalogue coordinates. */
            if (!zip_record_end_checked(prev_record, &prev_record_end) ||
                !zip_record_end_checked(curr_record, &curr_record_end)) {
                cli_dbgmsg("cli_unzip: Integer overflow detected; invalid data sizes in zip file headers.\n");
                status = CL_EFORMAT;
                goto done;
            }

            if ((curr_record->local_header_offset >= prev_record->local_header_offset &&
                 prev_record_end >= ZIP_RECORD_OVERLAP_FUDGE_FACTOR &&
                 curr_record->local_header_offset < prev_record_end - ZIP_RECORD_OVERLAP_FUDGE_FACTOR) ||
                (prev_record->local_header_offset >= curr_record->local_header_offset &&
                 curr_record_end >= ZIP_RECORD_OVERLAP_FUDGE_FACTOR &&
                 prev_record->local_header_offset < curr_record_end - ZIP_RECORD_OVERLAP_FUDGE_FACTOR)) {
                /* Overlapping file detected */
                num_overlapping_files++;

                if ((curr_record->local_header_offset == prev_record->local_header_offset) &&
                    (curr_record->local_header_size == prev_record->local_header_size) &&
                    (curr_record->compressed_size == prev_record->compressed_size)) {
                    cli_dbgmsg("cli_unzip: Ignoring duplicate file entry at offset: 0x%zx.\n", curr_record->local_header_offset);
                } else {
                    cli_dbgmsg("cli_unzip: Overlapping files detected.\n");
                    cli_dbgmsg("    previous file end:  %zu\n", prev_record_end);
                    cli_dbgmsg("    current file start: %zu\n", curr_record->local_header_offset);

                    if (ZIP_MAX_NUM_OVERLAPPING_FILES < num_overlapping_files) {
                        status = CL_EFORMAT;

                        if (SCAN_HEURISTICS) {
                            ret = cli_append_potentially_unwanted(ctx, "Heuristics.Zip.OverlappingFiles");
                            if (CL_SUCCESS != ret) {
                                status = ret;
                            }
                        }

                        goto done;
                    }
                }
            }

            if (cli_checktimelimit(ctx) != CL_SUCCESS) {
                cli_dbgmsg("cli_unzip: Time limit reached (max: %u)\n", ctx->engine->maxscantime);
                status = CL_ETIMEOUT;
                goto done;
            }
        }
    }

    *catalogue   = zip_catalogue;
    *num_records = records_count;
    if (maxfiles_exceeded) {
        keep_catalogue_on_limit = true;
        status                  = CL_EMAXFILES;
    } else {
        status = CL_SUCCESS;
    }

done:

    if (CL_SUCCESS != status && !keep_catalogue_on_limit) {
        if (NULL != zip_catalogue) {
            size_t i;
            for (i = 0; i < records_count; i++) {
                if (NULL != zip_catalogue[i].original_filename) {
                    free(zip_catalogue[i].original_filename);
                    zip_catalogue[i].original_filename = NULL;
                }
            }
            free(zip_catalogue);
            zip_catalogue = NULL;
        }
    }

    return status;
}

/**
 * @brief Index local file headers between two file offsets
 *
 * This function indexes every file within certain file offsets in a zip file.
 * It places the indexed local file headers into a catalogue. If there are
 * already elements in the catalogue, it appends the found files to the
 * catalogue.
 *
 * The caller is responsible for freeing the catalogue.
 * The catalogue may contain duplicate items, which should be skipped.
 *
 * @param ctx               The scanning context
 * @param map               The file map
 * @param fsize             The file size
 * @param start_offset      The start file offset
 * @param end_offset        The end file offset
 * @param file_count        The number of files extracted from the zip file thus far
 * @param[out] temp_catalogue    A catalogue of zip_records. Found files between the two offset bounds will be appended to this list.
 * @param[out] num_records  The number of records in the catalogue.
 * @return cl_error_t  CL_SUCCESS if no overlapping files
 * @return cl_error_t  CL_VIRUS if overlapping files and heuristic alerts are enabled
 * @return cl_error_t  CL_EFORMAT if overlapping files and heuristic alerts are disabled
 * @return cl_error_t  CL_ETIMEOUT if the scan time limit is exceeded.
 * @return cl_error_t  CL_BREAK if the application requested scan cancellation.
 * @return cl_error_t  CL_EMEM for memory allocation errors.
 */
cl_error_t index_local_file_headers_within_bounds(
    cli_ctx *ctx,
    fmap_t *map,
    size_t fsize,
    size_t start_offset,
    size_t end_offset,
    size_t file_count,
    struct zip_record **temp_catalogue,
    size_t *num_records)
{
    cl_error_t status = CL_ERROR;
    cl_error_t ret;

    size_t num_record_blocks = 0;
    size_t index             = 0;

    size_t search_offset             = 0;
    size_t total_file_count          = file_count;
    struct zip_record *zip_catalogue = NULL;
    bool keep_catalogue_on_limit     = false;

    if (NULL == temp_catalogue || NULL == num_records) {
        cli_errmsg("index_local_file_headers_within_bounds: Invalid NULL arguments\n");
        goto done;
    }

    zip_catalogue = *temp_catalogue;

    /*
     * Allocate zip_record if it is empty. If not empty, we will append file headers to the list
     */
    if (NULL == zip_catalogue) {
        CLI_CALLOC_OR_GOTO_DONE(
            zip_catalogue,
            1,
            sizeof(struct zip_record) * ZIP_RECORDS_CHECK_BLOCKSIZE,
            status = CL_EMEM);

        *num_records = 0;
    }

    num_record_blocks = (*num_records / ZIP_RECORDS_CHECK_BLOCKSIZE) + 1;
    index             = *num_records;

    if (start_offset > fsize || end_offset > fsize || start_offset > end_offset) {
        cli_errmsg("index_local_file_headers_within_bounds: Invalid offset arguments: start_offset=%zu, end_offset=%zu, fsize=%zu\n",
                   start_offset, end_offset, fsize);
        status = CL_EPARSE;
        goto done;
    }

    /*
     * Search for local file headers between the start and end offsets. Append found file headers to zip_catalogue
     */
    for (search_offset = start_offset; search_offset < end_offset; search_offset++) {
        /* Malformed padding may contain no header magic at all. Check the
         * deadline independently of header recognition so a large sparse ZIP
         * cannot spend its entire budget in one-byte probes. */
        if (((search_offset - start_offset) & 0x3ff) == 0) {
            if (ctx && cli_checktimelimit(ctx) != CL_SUCCESS) {
                status = CL_ETIMEOUT;
                goto done;
            }
            if (ctx && ctx->abort_scan) {
                status = ctx->scan_timed_out ? CL_ETIMEOUT : CL_BREAK;
                goto done;
            }
        }

        if (search_offset > fsize || SIZEOF_LOCAL_HEADER > fsize - search_offset)
            break;

        const char *local_file_header = fmap_need_off_once(map, search_offset, SIZEOF_LOCAL_HEADER);
        if (NULL == local_file_header) {
            cli_mark_scan_incomplete(ctx, "ZIP local-header discovery window could not be read completely");
            status = CL_EREAD;
            goto done;
        }

        /* The legacy probe above already admitted exactly one full local
         * header. Search only within those bytes: no speculative larger fmap
         * request can fail before an earlier member has been considered.
         * Four-byte signatures may start at most header-size minus three
         * positions into that admitted range. Reacquire a full legacy header
         * at a later matching start before parsing it.
         */
        size_t candidate_count = SIZEOF_LOCAL_HEADER - 3;
        size_t complete_header_starts = fsize - search_offset - SIZEOF_LOCAL_HEADER + 1;
        size_t until_deadline_check = 0x400 - ((search_offset - start_offset) & 0x3ff);
        const char *probe = local_file_header;
        const char *probe_end;

        if (candidate_count > end_offset - search_offset)
            candidate_count = end_offset - search_offset;
        if (candidate_count > complete_header_starts)
            candidate_count = complete_header_starts;
        if (candidate_count > until_deadline_check)
            candidate_count = until_deadline_check;
        probe_end = local_file_header + candidate_count;
        while (probe < probe_end) {
            probe = (const char *)memchr(probe, 'P', (size_t)(probe_end - probe));
            if (probe == NULL || memcmp(probe, "PK\003\004", 4) == 0)
                break;
            ++probe;
        }
        if (probe == NULL || probe == probe_end) {
            /* Cover the tail of every skipped legacy header request before
             * interval/EOF exit or the next cancellation check. Both requests
             * are exactly SIZEOF_LOCAL_HEADER, and together cover the union
             * of all skipped probes; no larger speculative read is used.
             */
            if (candidate_count > 1 &&
                NULL == fmap_need_off_once(map, search_offset + candidate_count - 1,
                                           SIZEOF_LOCAL_HEADER)) {
                cli_mark_scan_incomplete(ctx, "ZIP local-header discovery window could not be read completely");
                status = CL_EREAD;
                goto done;
            }
            search_offset += candidate_count - 1;
            continue;
        }
        if (probe != local_file_header) {
            search_offset += (size_t)(probe - local_file_header);
            local_file_header = fmap_need_off_once(map, search_offset, SIZEOF_LOCAL_HEADER);
            if (NULL == local_file_header) {
                cli_mark_scan_incomplete(ctx, "ZIP local-header discovery window could not be read completely");
                status = CL_EREAD;
                goto done;
            }
        }

        if (cli_readint32(local_file_header) == ZIP_MAGIC_LOCAL_FILE_HEADER) {
            size_t local_file_header_offset = search_offset;
            size_t file_record_size         = 0;

            ret = parse_local_file_header(
                ctx,
                local_file_header_offset,
                NULL,                    /* num_files_unzipped */
                total_file_count + 1,    /* file_count */
                NULL,                    /* central_header */
                NULL,                    /* tmpd */
                1,                       /* detect_encrypted */
                NULL,                    /* zcb */
                NULL,                    /* central_values */
                &(zip_catalogue[index]), /* record */
                &file_record_size);      /* file_record_size */

            /* Only malformed candidate headers are recoverable while probing
             * byte-by-byte. Cancellation, timeout, detections, and resource or
             * I/O failures must escape before this candidate is counted. */
            if (ret != CL_SUCCESS && ret != CL_EPARSE && ret != CL_EFORMAT) {
                status = ret;
                goto done;
            }

            /* A malformed or truncated candidate may follow complete local
             * records.  Preserve those records so cli_unzip() can still scan
             * their independently validated contents.  The sticky incomplete
             * result remains set and is deferred there only while those
             * complete records are scanned. */

            if (file_record_size != 0 && CL_EPARSE != ret) {
                /* The configured count is inclusive.  This parsed candidate
                 * is the first disallowed record when the permitted prefix is
                 * already full.  Discard only the candidate and return the
                 * prefix to the caller for scanning. */
                if (ctx->engine->maxfiles && total_file_count >= ctx->engine->maxfiles) {
                    cli_dbgmsg("cli_unzip: Files limit reached (max: %u)\n", ctx->engine->maxfiles);
                    free(zip_catalogue[index].original_filename);
                    memset(&zip_catalogue[index], 0, sizeof(zip_catalogue[index]));
                    cli_append_potentially_unwanted_if_heur_exceedsmax(ctx, "Heuristics.Limits.Exceeded.MaxFiles", CL_EMAXFILES);
                    if (ctx->abort_scan) {
                        status = ctx->scan_timed_out ? CL_ETIMEOUT : CL_BREAK;
                        goto done;
                    }
                    *temp_catalogue         = zip_catalogue;
                    *num_records            = index;
                    keep_catalogue_on_limit = true;
                    status                  = CL_EMAXFILES;
                    goto done;
                }

                // Found a record.
                cli_dbgmsg("cli_unzip: Found a record\n");
                index++;
                total_file_count++;

                // increment search_offset by the size of the found local file header + file data
                // but decrement by 1 to account for the increment at the end of the loop
                if (file_record_size > end_offset - search_offset) {
                    search_offset = end_offset;
                } else {
                    search_offset += file_record_size - 1;
                }
            }

            if (cli_checktimelimit(ctx) != CL_SUCCESS) {
                cli_dbgmsg("cli_unzip: Time limit reached (max: %u)\n", ctx->engine->maxscantime);
                status = CL_ETIMEOUT;
                goto done;
            }

            if (num_record_blocks * ZIP_RECORDS_CHECK_BLOCKSIZE == index + 1) {
                // Filled up the current block of zip records, need to allocate more space to fit additional records.
                cli_dbgmsg("cli_unzip: Filled a zip record block. Allocating an additional block for more zip records...\n");

                CLI_MAX_REALLOC_OR_GOTO_DONE(
                    zip_catalogue,
                    sizeof(struct zip_record) * ZIP_RECORDS_CHECK_BLOCKSIZE * (num_record_blocks + 1),
                    status = CL_EMEM);

                num_record_blocks++;
                /* zero out the memory for the new records */
                memset(&(zip_catalogue[index]), 0,
                       sizeof(struct zip_record) * (ZIP_RECORDS_CHECK_BLOCKSIZE * num_record_blocks - index));
            }
        }
    }

    *temp_catalogue = zip_catalogue;
    *num_records    = index;
    status          = CL_SUCCESS;

done:
    if (CL_SUCCESS != status && !keep_catalogue_on_limit) {
        if (NULL != zip_catalogue) {
            size_t i;
            for (i = 0; i < index; i++) {
                if (NULL != zip_catalogue[i].original_filename) {
                    free(zip_catalogue[i].original_filename);
                    zip_catalogue[i].original_filename = NULL;
                }
            }
            free(zip_catalogue);
            zip_catalogue   = NULL;
            *temp_catalogue = NULL; // zip_catalogue and *temp_catalogue have the same value. Set temp_catalogue to NULL to ensure no use after free
        }
    }

    return status;
}

/**
 * @brief Add files not present in the central directory to the catalogue
 *
 * This function indexes every file not present in the central directory.
 * It searches through all the local file headers in the zip file and
 * adds any that are found that were not already in the catalogue.
 *
 * The caller is responsible for freeing the catalogue.
 * The catalogue may contain duplicate items, which should be skipped.
 *
 * @param ctx               The scanning context
 * @param map               The file map
 * @param fsize             The file size
 * @param[in, out] catalogue    A catalogue of zip_records found in the central directory.
 * @param[in, out] num_records  The number of records in the catalogue.
 * @return cl_error_t  CL_SUCCESS if no overlapping files
 * @return cl_error_t  CL_VIRUS if overlapping files and heuristic alerts are enabled
 * @return cl_error_t  CL_EFORMAT if overlapping files and heuristic alerts are disabled
 * @return cl_error_t  CL_ETIMEOUT if the scan time limit is exceeded.
 * @return cl_error_t  CL_EMEM for memory allocation errors.
 */
cl_error_t index_local_file_headers(
    cli_ctx *ctx,
    fmap_t *map,
    size_t fsize,
    struct zip_record **catalogue,
    size_t *num_records)
{
    cl_error_t status = CL_ERROR;
    cl_error_t ret;

    size_t i                 = 0;
    size_t start_offset      = 0;
    size_t end_offset        = 0;
    size_t total_files_found = 0;

    struct zip_record *temp_catalogue     = NULL;
    struct zip_record *combined_catalogue = NULL;
    struct zip_record *curr_record        = NULL;
    struct zip_record *next_record        = NULL;
    struct zip_record *prev_record        = NULL;
    size_t local_file_headers_count       = 0;
    uint32_t num_overlapping_files        = 0;
    bool limit_crossed                    = false;
    bool keep_catalogue_on_limit          = false;

    if (NULL == catalogue || NULL == num_records || NULL == *catalogue) {
        cli_dbgmsg("index_local_file_headers: Invalid NULL arguments\n");
        goto done;
    }

    total_files_found = *num_records;

    /*
     * Generate a list of zip records found before, between, and after the zip records already in catalogue
     * First, scan between the start of the file and the first zip_record offset (or the end of the file if no zip_records have been found)
     */
    if (*num_records == 0) {
        end_offset = fsize;
    } else {
        end_offset = (*catalogue)[0].local_header_offset;
    }

    ret = index_local_file_headers_within_bounds(
        ctx,
        map,
        fsize,
        start_offset,
        end_offset,
        total_files_found,
        &temp_catalogue,
        &local_file_headers_count);
    if (CL_EMAXFILES == ret) {
        limit_crossed = true;
    } else if (CL_SUCCESS != ret) {
        /* Preserve fallback failures such as timeout and allocation errors. */
        status = ret;
        goto done;
    }

    total_files_found = *num_records + local_file_headers_count;

    /*
     * Search for zip records between the zip records already in the catalogue
     */
    for (i = 0; !limit_crossed && i < *num_records; i++) {
        size_t current_record_end;

        curr_record = &((*catalogue)[i]);
        if (!zip_record_end_checked(curr_record, &current_record_end) || current_record_end > fsize) {
            cli_dbgmsg("index_local_file_headers: catalogue record exceeds the mapped file\n");
            status = CL_EFORMAT;
            goto done;
        }
        start_offset = current_record_end;
        if (i + 1 == *num_records) {
            end_offset = fsize;
        } else {
            next_record = &((*catalogue)[i + 1]);
            end_offset  = next_record->local_header_offset;
        }

        ret = index_local_file_headers_within_bounds(
            ctx,
            map,
            fsize,
            start_offset,
            end_offset,
            total_files_found,
            &temp_catalogue,
            &local_file_headers_count);
        if (CL_EMAXFILES == ret) {
            limit_crossed = true;
        } else if (CL_SUCCESS != ret) {
            status = ret;
            goto done;
        }

        total_files_found = *num_records + local_file_headers_count;

        if (cli_checktimelimit(ctx) != CL_SUCCESS) {
            cli_dbgmsg("cli_unzip: Time limit reached (max: %u)\n", ctx->engine->maxscantime);
            status = CL_ETIMEOUT;
            goto done;
        }
    }

    /*
     * Combine the zip records already in the catalogue with the recently found zip records
     * Only do this if new zip records were found
     */
    if (local_file_headers_count > 0) {
        CLI_MAX_CALLOC_OR_GOTO_DONE(
            combined_catalogue,
            total_files_found,
            sizeof(struct zip_record),
            status = CL_EMEM);

        // *num_records is the number of already found files
        // local_file_headers_count is the number of new files found
        // total_files_found is the sum of both of the above
        size_t temp_catalogue_offset = 0;
        size_t catalogue_offset      = 0;

        for (i = 0; i < total_files_found; i++) {
            // Conditions in which we add from temp_catalogue: it is the only one left OR
            if (catalogue_offset >= *num_records ||
                (temp_catalogue_offset < local_file_headers_count &&
                 temp_catalogue[temp_catalogue_offset].local_header_offset < (*catalogue)[catalogue_offset].local_header_offset)) {
                // add entry from temp_catalogue into the list
                combined_catalogue[i] = temp_catalogue[temp_catalogue_offset];
                temp_catalogue_offset++;
            } else {
                // add entry from the catalogue into the list
                combined_catalogue[i] = (*catalogue)[catalogue_offset];
                catalogue_offset++;
            }

            /*
             * Detect overlapping files.
             */
            if (i > 0) {
                prev_record = &(combined_catalogue[i - 1]);
                curr_record = &(combined_catalogue[i]);

                size_t prev_record_end;
                size_t curr_record_end;

                /* Check for integer overflow in native catalogue coordinates. */
                if (!zip_record_end_checked(prev_record, &prev_record_end) ||
                    !zip_record_end_checked(curr_record, &curr_record_end)) {
                    cli_dbgmsg("cli_unzip: Integer overflow detected; invalid data sizes in zip file headers.\n");
                    status = CL_EFORMAT;
                    goto done;
                }

                if ((curr_record->local_header_offset >= prev_record->local_header_offset &&
                     prev_record_end >= ZIP_RECORD_OVERLAP_FUDGE_FACTOR &&
                     curr_record->local_header_offset < prev_record_end - ZIP_RECORD_OVERLAP_FUDGE_FACTOR) ||
                    (prev_record->local_header_offset >= curr_record->local_header_offset &&
                     curr_record_end >= ZIP_RECORD_OVERLAP_FUDGE_FACTOR &&
                     prev_record->local_header_offset < curr_record_end - ZIP_RECORD_OVERLAP_FUDGE_FACTOR)) {
                    /* Overlapping file detected */
                    num_overlapping_files++;

                    if ((curr_record->local_header_offset == prev_record->local_header_offset) &&
                        (curr_record->local_header_size == prev_record->local_header_size) &&
                        (curr_record->compressed_size == prev_record->compressed_size)) {
                        cli_dbgmsg("cli_unzip: Ignoring duplicate file entry at offset: 0x%zx.\n", curr_record->local_header_offset);
                    } else {
                        cli_dbgmsg("cli_unzip: Overlapping files detected.\n");
                        cli_dbgmsg("    previous file end:  %zu\n", prev_record_end);
                        cli_dbgmsg("    current file start: %zu\n", curr_record->local_header_offset);

                        if (ZIP_MAX_NUM_OVERLAPPING_FILES < num_overlapping_files) {
                            status = CL_EFORMAT;
                            if (SCAN_HEURISTICS) {
                                ret = cli_append_potentially_unwanted(ctx, "Heuristics.Zip.OverlappingFiles");
                                if (CL_SUCCESS != ret) {
                                    status = ret;
                                }
                            }
                            goto done;
                        }
                    }
                }
            }

            if (cli_checktimelimit(ctx) != CL_SUCCESS) {
                cli_dbgmsg("cli_unzip: Time limit reached (max: %u)\n", ctx->engine->maxscantime);
                status = CL_ETIMEOUT;
                goto done;
            }
        }

        free(temp_catalogue);
        temp_catalogue = NULL;

        free(*catalogue);
        *catalogue         = combined_catalogue;
        combined_catalogue = NULL;

        *num_records = total_files_found;
    } else {
        free(temp_catalogue);
        temp_catalogue = NULL;
    }

    if (limit_crossed) {
        /* The bounded search retained only the inclusive permitted prefix.
         * Return it to cli_unzip() so those members can still be scanned before
         * the configured-limit result is restored. */
        keep_catalogue_on_limit = true;
        status                  = CL_EMAXFILES;
    } else {
        status = CL_SUCCESS;
    }

done:
    if (CL_SUCCESS != status && !keep_catalogue_on_limit) {
        if (NULL != *catalogue) {
            size_t i;
            for (i = 0; i < *num_records; i++) {
                if (NULL != (*catalogue)[i].original_filename) {
                    free((*catalogue)[i].original_filename);
                    (*catalogue)[i].original_filename = NULL;
                }
            }
            free(*catalogue);
            *catalogue = NULL;
        }
    }

    if (NULL != temp_catalogue) {
        size_t i;
        for (i = 0; i < local_file_headers_count; i++) {
            if (NULL != temp_catalogue[i].original_filename) {
                free(temp_catalogue[i].original_filename);
                temp_catalogue[i].original_filename = NULL;
            }
        }
        free(temp_catalogue);
        temp_catalogue = NULL;
    }

    if (NULL != combined_catalogue) {
        /* Until the successful ownership hand-off above, these are shallow
         * copies whose filename pointers remain owned by the source arrays. */
        free(combined_catalogue);
        combined_catalogue = NULL;
    }

    return status;
}

/**
 * @brief Find the central directory header in a zip file.
 *
 * Find the central directory header, first by finding the End Of Central Directory header.
 *
 * The End Of Central Directory header is located at the end of the zip file and contains the offset of the central
 * directory and ends with a variable length comment.
 * We'll start searching for the magic bytes SIZEOF_END_OF_CENTRAL bytes from the end of the file, and work our way
 * backwards until we find the End Of Central Directory header magic bytes.
 *
 * @param map          The file map
 * @param fsize        The file size
 * @param[out] coff    The central directory offset
 * @param[out] archive_size Exact extent through the EOCD comment, when requested.
 * @param[out] eocd_seen Set when an EOCD signature was encountered, even if malformed.
 * @return cl_error_t CL_SUCCESS if found, CL_EPARSE if absent or malformed,
 *                    CL_ETIMEOUT on deadline expiry, or CL_BREAK when the
 *                    application requested scan cancellation.
 */
static cl_error_t zip_required_view_directory(cli_ctx *ctx, fmap_t *map,
    size_t offset, size_t bytes, uint64_t entries)
{
    unsigned char header[SIZEOF_CENTRAL_HEADER];
    size_t end = offset + bytes, cursor = offset; /* caller checked sum */
    uint64_t count = 0;
    while (cursor < end) {
        size_t extra;
        cl_error_t ret = cli_checktimelimit(ctx);
        if (ret != CL_SUCCESS)
            return ret;
        if (sizeof(header) > end - cursor)
            return CL_EPARSE;
        if (fmap_readn(map, header, cursor, sizeof(header)) != sizeof(header))
            return CL_EREAD;
        if ((uint32_t)cli_readint32(header) != ZIP_MAGIC_CENTRAL_DIRECTORY_RECORD_BEGIN ||
            cli_readint16(header + 34) != 0 || cli_readint16(header + 10) != ALG_STORED ||
            ((uint16_t)cli_readint16(header + 8) & ~(F_USEDD | F_UTF8)))
            return CL_EPARSE;
        extra = (uint16_t)cli_readint16(header + 28) +
                (uint16_t)cli_readint16(header + 30) +
                (uint16_t)cli_readint16(header + 32);
        cursor += sizeof(header);
        if (extra > end - cursor || count == UINT64_MAX)
            return CL_EPARSE;
        cursor += extra;
        ++count;
        if (count > entries)
            return CL_EPARSE;
    }
    return count == entries ? CL_SUCCESS : CL_EPARSE;
}

static cl_error_t find_central_directory_header(
    cli_ctx *ctx,
    fmap_t *map,
    size_t fsize,
    size_t *coff,
    size_t *archive_size,
    bool *eocd_seen)
{
    cl_error_t status = CL_ERROR;
    size_t eocoff     = 0;
    size_t min_eocoff;
    size_t probes = 0;

    if (archive_size)
        *archive_size = 0;
    if (eocd_seen)
        *eocd_seen = false;

    cli_dbgmsg("find_central_directory_header: Searching for End Of Central Directory header...\n");

    /*
     * Find the End Of Central Directory header.
     */
    if (fsize < SIZEOF_END_OF_CENTRAL)
        return CL_EPARSE;

    min_eocoff = fsize > ZIP_EOCD_MAX_SEARCH_SIZE ? fsize - ZIP_EOCD_MAX_SEARCH_SIZE : 0;
    for (eocoff = fsize - SIZEOF_END_OF_CENTRAL;; eocoff--) {
        if ((probes++ & 0x3ff) == 0) {
            if (ctx && cli_checktimelimit(ctx) != CL_SUCCESS) {
                cli_dbgmsg("find_central_directory_header: Time limit reached while searching for EOCD\n");
                return CL_ETIMEOUT;
            }
            if (ctx && ctx->abort_scan)
                return ctx->scan_timed_out ? CL_ETIMEOUT : CL_BREAK;
        }

        const char *eocptr = fmap_need_off_once(
            map,
            eocoff,
            SIZEOF_END_OF_CENTRAL);
        if (!eocptr) {
            /* Every probe is in range by construction. A NULL window is
             * therefore a read failure, not an absent EOCD candidate; do not
             * fall back to local-header discovery after skipping unreadable
             * archive metadata. */
            if (ctx)
                cli_mark_scan_incomplete(ctx, "ZIP end-of-central-directory record could not be read completely");
            return CL_EREAD;
        }

        if (cli_readint32(eocptr) == ZIP_MAGIC_CENTRAL_DIRECTORY_RECORD_END) {
            uint16_t comment_length;
            size_t eocd_end;

            if (eocd_seen)
                *eocd_seen = true;

            comment_length = cli_readint16(&eocptr[20]);
            if (comment_length > fsize - eocoff - SIZEOF_END_OF_CENTRAL)
                goto next_eocd;
            eocd_end = eocoff + SIZEOF_END_OF_CENTRAL + comment_length;

            // Found the End Of Central Directory header.
            // Use it to find the central directory offset.
            cli_dbgmsg("find_central_directory_header: Found End Of Central Directory header at offset: 0x%zx. "
                       "Searching for Central Directory header...\n",
                       eocoff);

            // The offset for the Central Directory header is stored at offset 16 in the End Of Central Directory header.
            uint32_t classic_entries = (uint16_t)cli_readint16(&eocptr[10]);
            uint32_t classic_coff    = cli_readint32(&eocptr[16]);
            uint32_t classic_cdsize  = cli_readint32(&eocptr[12]);
            uint64_t cd_offset       = classic_coff;
            uint64_t cd_size         = classic_cdsize;
            uint64_t entries = classic_entries;
            size_t directory_end = eocoff;
            bool required_view = cli_ram_stored_view_required(ctx);
            if (required_view && (eocd_end != fsize || cli_readint16(eocptr + 4) != 0 ||
                cli_readint16(eocptr + 6) != 0 ||
                (uint16_t)cli_readint16(eocptr + 8) != classic_entries)) {
                cli_mark_scan_incomplete(ctx, "required Stored views need a complete single-disk ZIP directory");
                return CL_EPARSE;
            }

            /* A ZIP64 archive stores the real central-directory placement in
             * the ZIP64 EOCD record referenced by the locator immediately
             * before the classic EOCD. */
            if (classic_entries == UINT16_MAX || classic_coff == UINT32_MAX || classic_cdsize == UINT32_MAX) {
                const char *locator;
                const char *zip64_eocd;
                uint64_t zip64_offset;
                uint64_t zip64_record_size;

                if (eocoff < ZIP64_LOCATOR_SIZE)
                    goto next_eocd;

                locator = fmap_need_off_once(map, eocoff - ZIP64_LOCATOR_SIZE, ZIP64_LOCATOR_SIZE);
                if (!locator) {
                    if (ctx)
                        cli_mark_scan_incomplete(ctx, "ZIP64 locator could not be read completely");
                    return CL_EREAD;
                }
                if (cli_readint32(locator) != ZIP_MAGIC_ZIP64_LOCATOR)
                    goto next_eocd;

                if (required_view && (cli_readint32(locator + 4) != 0 || cli_readint32(locator + 16) != 1)) {
                    cli_mark_scan_incomplete(ctx, "required Stored views reject split ZIP64 archives");
                    return CL_EPARSE;
                }
                zip64_offset = cli_readint64(locator + 8);
                if (fsize < ZIP64_END_RECORD_SIZE || zip64_offset > SIZE_MAX || zip64_offset > fsize - ZIP64_END_RECORD_SIZE)
                    goto next_eocd;

                zip64_eocd = fmap_need_off_once(map, (size_t)zip64_offset, ZIP64_END_RECORD_SIZE);
                if (!zip64_eocd) {
                    if (ctx)
                        cli_mark_scan_incomplete(ctx, "ZIP64 end-of-central-directory record could not be read completely");
                    return CL_EREAD;
                }
                if (cli_readint32(zip64_eocd) != ZIP_MAGIC_ZIP64_END)
                    goto next_eocd;

                zip64_record_size = (uint64_t)cli_readint64(zip64_eocd + 4);

                /* The fixed ZIP64 EOCD fields occupy 56 bytes in total,
                 * while the size field excludes the 12-byte signature/size
                 * prefix.  Do not trust the fixed-field window unless the
                 * record itself declares at least that much structure and
                 * fits inside the containing map. */
                if (zip64_record_size < ZIP64_END_RECORD_SIZE - 12U ||
                    (uint64_t)(ZIP64_END_RECORD_SIZE - 12U) >
                        (uint64_t)(map->len - (size_t)zip64_offset - 12U) ||
                    zip64_record_size >
                        (uint64_t)(map->len - (size_t)zip64_offset - 12U))
                    goto next_eocd;

                if (required_view && (cli_readint32(zip64_eocd + 16) != 0 ||
                    cli_readint32(zip64_eocd + 20) != 0 ||
                    cli_readint64(zip64_eocd + 24) != cli_readint64(zip64_eocd + 32) ||
                    zip64_offset > eocoff - ZIP64_LOCATOR_SIZE ||
                    zip64_record_size + 12 != eocoff - ZIP64_LOCATOR_SIZE - zip64_offset)) {
                    cli_mark_scan_incomplete(ctx, "required Stored views reject inconsistent ZIP64 trailers");
                    return CL_EPARSE;
                }
                entries = (uint64_t)cli_readint64(zip64_eocd + 32);
                directory_end = (size_t)zip64_offset;
                cd_size   = cli_readint64(zip64_eocd + 40);
                cd_offset = cli_readint64(zip64_eocd + 48);
            }

            if (cd_offset > SIZE_MAX || cd_size > SIZE_MAX - (size_t)cd_offset)
                goto next_eocd;

            if (!CLI_ISCONTAINED_0_TO(fsize, (size_t)cd_offset, (size_t)cd_size))
                goto next_eocd;
            if ((size_t)cd_offset > eocoff || (size_t)cd_size > eocoff - (size_t)cd_offset)
                goto next_eocd;

            if (required_view) {
                cl_error_t checked;
                if (cd_offset > directory_end || cd_size != directory_end - cd_offset) {
                    cli_mark_scan_incomplete(ctx, "required Stored view directory extent is inconsistent");
                    return CL_EPARSE;
                }
                checked = zip_required_view_directory(ctx, map, (size_t)cd_offset, (size_t)cd_size, entries);
                if (checked != CL_SUCCESS) {
                    cli_mark_scan_incomplete(ctx, "required Stored view catalogue is unsupported, truncated or inconsistent");
                    return checked;
                }
            }
            {
                size_t maybe_coff = (size_t)cd_offset;

                if (!CLI_ISCONTAINED_0_TO(fsize, maybe_coff, SIZEOF_CENTRAL_HEADER))
                    goto next_eocd;

                /* Found it. */
                cli_dbgmsg("find_central_directory_header: Found Central Directory header at offset: 0x%zx\n", maybe_coff);
                *coff  = maybe_coff;
                if (archive_size)
                    *archive_size = eocd_end;
                status = CL_SUCCESS;
                break;
            }
        }

    next_eocd:
        if (eocoff == min_eocoff)
            break;
    }

    if (CL_SUCCESS != status) {
        cli_dbgmsg("find_central_directory_header: Central directory header not found.\n");
        status = CL_EPARSE;
    }

    return status;
}

/* A masked local header does not contain a usable CRC or member extent.  It
 * is a weak embedded candidate until an EOCD and central record in the same
 * bounded submap identify that local header as offset zero.  This admission
 * pass is structural only; cli_unzip() performs the authoritative catalogue,
 * metadata, extraction, and matcher work after the nested layer is pushed. */
static cl_error_t zip_masked_sfx_central_check(cli_ctx *ctx, size_t offset, size_t *size)
{
    cl_error_t status;
    cl_error_t map_status;
    fmap_t *map                         = NULL;
    const uint8_t *central_header       = NULL;
    const uint8_t *central_extra        = NULL;
    uint8_t central_header_copy[SIZEOF_CENTRAL_HEADER];
    struct zip_central_values central_values;
    size_t archive_size = 0;
    size_t coff         = 0;
    size_t extra_offset;
    size_t central_extra_offset;
    bool eocd_seen = false;

    if (offset > ctx->fmap->len) {
        cli_mark_scan_incomplete(ctx, "ZIP SFX local-header offset is outside the containing map");
        return CL_EPARSE;
    }

    map = fmap_duplicate(ctx->fmap, offset, ctx->fmap->len - offset, NULL);
    if (!map) {
        cli_mark_scan_incomplete(ctx, "ZIP SFX candidate map could not be allocated");
        return CL_EMEM;
    }

    status = find_central_directory_header(ctx, map, map->len, &coff,
                                           &archive_size, &eocd_seen);
    if (status != CL_SUCCESS) {
        if (status == CL_EPARSE && !eocd_seen) {
            /* No catalogue claims this local-only magic, so it remains an
             * unconfirmed weak candidate and must not taint its parent. */
            status = CL_EFORMAT;
        } else if (status == CL_EPARSE) {
            cli_mark_scan_incomplete(ctx, "ZIP SFX end-of-central-directory structure is malformed");
        }
        goto done;
    }

    central_header = zip_need_off_status(map, coff, SIZEOF_CENTRAL_HEADER, 1, &map_status);
    if (!central_header) {
        cli_mark_scan_incomplete(ctx, map_status == CL_EREAD
                                          ? "ZIP SFX central-directory record could not be read completely"
                                          : "ZIP SFX central-directory record is truncated");
        status = map_status;
        goto done;
    }
    memcpy(central_header_copy, central_header, sizeof(central_header_copy));
    fmap_unneed_off(map, coff, SIZEOF_CENTRAL_HEADER);
    central_header = central_header_copy;

    if (cli_readint32(central_header) != ZIP_MAGIC_CENTRAL_DIRECTORY_RECORD_BEGIN) {
        cli_mark_scan_incomplete(ctx, "ZIP SFX EOCD does not reference a central-directory record");
        status = CL_EPARSE;
        goto done;
    }

    if (coff > archive_size || SIZEOF_CENTRAL_HEADER > archive_size - coff) {
        cli_mark_scan_incomplete(ctx, "ZIP SFX central-directory record exceeds the admitted archive extent");
        status = CL_EPARSE;
        goto done;
    }
    extra_offset = coff + SIZEOF_CENTRAL_HEADER;
    if (CENTRAL_HEADER_flen > archive_size - extra_offset) {
        cli_mark_scan_incomplete(ctx, "ZIP SFX central-directory filename is truncated");
        status = CL_EPARSE;
        goto done;
    }
    extra_offset += CENTRAL_HEADER_flen;
    central_extra_offset = extra_offset;
    if (CENTRAL_HEADER_extra_len > archive_size - extra_offset) {
        cli_mark_scan_incomplete(ctx, "ZIP SFX central-directory extra field is truncated");
        status = CL_EPARSE;
        goto done;
    }

    extra_offset += CENTRAL_HEADER_extra_len;
    if (CENTRAL_HEADER_comment_len > archive_size - extra_offset) {
        cli_mark_scan_incomplete(ctx, "ZIP SFX central-directory comment is truncated");
        status = CL_EPARSE;
        goto done;
    }

    central_extra = fmap_need_off_once(map, central_extra_offset, CENTRAL_HEADER_extra_len);
    if (CENTRAL_HEADER_extra_len && !central_extra) {
        cli_mark_scan_incomplete(ctx, "ZIP SFX central-directory extra field could not be read completely");
        status = CL_EREAD;
        goto done;
    }
    if (!zip64_read_catalogue_values(ctx,
                                     central_extra,
                                     CENTRAL_HEADER_extra_len,
                                     CENTRAL_HEADER_csize,
                                     CENTRAL_HEADER_usize,
                                     CENTRAL_HEADER_off,
                                     &central_values)) {
        cli_mark_scan_incomplete(ctx, "ZIP SFX central-directory ZIP64 values are malformed");
        status = CL_EPARSE;
        goto done;
    }

    if (central_values.local_header_offset != 0) {
        /* The EOCD belongs to some other trailing archive.  It does not
         * confirm the local magic at this candidate offset. */
        status = CL_EFORMAT;
        goto done;
    }
    if (!(CENTRAL_HEADER_flags & F_MSKED)) {
        cli_mark_scan_incomplete(ctx, "ZIP SFX local and central masked-header flags disagree");
        status = CL_EPARSE;
        goto done;
    }

    *size  = archive_size;
    status = CL_SUCCESS;

done:
    free_duplicate_fmap(map);
    return status;
}

cl_error_t cli_unzip(cli_ctx *ctx)
{
    cl_error_t status = CL_ERROR;
    cl_error_t ret;
    cl_error_t map_status;

    size_t num_files_unzipped = 0;
    size_t fsize;
    size_t coff = 0;

    fmap_t *map;

    char *tmpd = NULL;

    int toval                        = 0;
    struct zip_record *zip_catalogue = NULL;
    size_t records_count             = 0;
    size_t i;
    bool scan_incomplete_before_index = false;
    bool deferred_index_incomplete    = false;
    bool eocd_seen                    = false;
    cl_error_t deferred_index_result  = CL_SUCCESS;

    cli_dbgmsg("in cli_unzip\n");
    if (ctx == NULL) {
        cli_dbgmsg("cli_unzip: passed context was NULL\n");
        return CL_EARG;
    }
    map = ctx->fmap;
    if (map == NULL) {
        cli_mark_scan_incomplete(ctx, "ZIP input map is unavailable");
        return CL_EPARSE;
    }
    if (ctx->engine == NULL)
        return CL_ENULLARG;
    fsize = map->len;
    if (cli_ram_stored_view_required(ctx) &&
        (!fmap_has_consumed_ram(map) || ctx->engine->keeptmp ||
         (ctx->engine->engine_options & ENGINE_OPTIONS_FORCE_TO_DISK))) {
        cli_mark_scan_incomplete(ctx, "required Stored ZIP policy needs a consumed map without forced materialization");
        status = CL_ERESOURCE;
        goto done;
    }
    if (fsize < SIZEOF_CENTRAL_HEADER) {
        cli_dbgmsg("cli_unzip: file too short\n");
        cli_mark_scan_incomplete(ctx, "ZIP archive ended before a complete central header");
        status = CL_EPARSE;
        goto done;
    }

    /*
     * Find the central directory header
     */
    ret = find_central_directory_header(
        ctx,
        map,
        fsize,
        &coff,
        NULL,
        &eocd_seen);
    if (CL_SUCCESS == ret) {
        cli_dbgmsg("cli_unzip: central directory header offset: 0x%zx\n", coff);

        /*
         * Index the central directory.
         */
        scan_incomplete_before_index = ctx->scan_incomplete;
        ret                          = index_the_central_directory(
            ctx,
            coff,
            &zip_catalogue,
            &records_count);
        if (CL_SUCCESS != ret) {
            if (CL_EMAXFILES == ret && NULL != zip_catalogue) {
                /* The indexer retained the inclusive permitted prefix.  Scan
                 * it before restoring the limit as the archive result. */
                deferred_index_result = CL_EMAXFILES;
                if (!scan_incomplete_before_index && ctx->scan_incomplete) {
                    deferred_index_incomplete = true;
                    ctx->scan_incomplete      = false;
                }
                status = CL_SUCCESS;
                goto scan_catalogue;
            }

            /* Fall back only when the catalogue itself is malformed.  A
             * detection, callback decision, deadline, limit, or critical
             * resource failure is authoritative and must not be replayed by
             * local-header discovery. */
            if (ret != CL_EPARSE && ret != CL_EFORMAT) {
                status = ret;
                goto done;
            }

            if (ctx->scan_incomplete) {
                status = CL_EPARSE;
                goto done;
            }

            cli_dbgmsg("index_central_dir_failed, must rely purely on local file headers\n");

            CLI_CALLOC_OR_GOTO_DONE(
                zip_catalogue,
                1,
                sizeof(struct zip_record) * ZIP_RECORDS_CHECK_BLOCKSIZE,
                status = CL_EMEM);

            records_count = 0;
        }
    } else if (CL_ETIMEOUT == ret || CL_BREAK == ret) {
        status = ret;
        goto done;
    } else if (ret != CL_EPARSE && ret != CL_EFORMAT) {
        /* A bounded metadata read can fail before a central directory is
         * available.  Preserve that operational result instead of falling
         * back to local-header discovery and hiding it as a format error. */
        status = ret;
        goto done;
    } else if (eocd_seen) {
        /* An EOCD signature confirms that this is an attempted ZIP
         * catalogue. Do not reinterpret malformed EOCD/ZIP64 metadata as a
         * local-header-only archive: that would silently skip the confirmed
         * structure and could produce a false clean result. */
        cli_mark_scan_incomplete(ctx, "ZIP end-of-central-directory structure is malformed");
        status = CL_EPARSE;
        goto done;
    } else {
        if (cli_ram_stored_view_required(ctx)) {
            cli_mark_scan_incomplete(ctx, "required Stored views need an authoritative central directory");
            status = CL_EPARSE;
            goto done;
        }
        cli_dbgmsg("cli_unzip: central directory header not found, must rely purely on local file headers\n");

        CLI_CALLOC_OR_GOTO_DONE(
            zip_catalogue,
            1,
            sizeof(struct zip_record) * ZIP_RECORDS_CHECK_BLOCKSIZE,
            status = CL_EMEM);

        records_count = 0;
    }

    /*
     * Add local file headers not referenced by the central directory.
     */
    scan_incomplete_before_index = ctx->scan_incomplete;
    ret                          = index_local_file_headers(
        ctx,
        map,
        fsize,
        &zip_catalogue,
        &records_count);

    /* A split archive segment can contain complete, independently decodable
     * members followed by a member that continues in the next segment.  The
     * incomplete marker has already made the parent non-cacheable.  Defer only
     * a marker newly raised by this indexing pass so the complete records can
     * still reach their scan callbacks.  Pre-existing incomplete state is
     * never cleared. */
    if (!scan_incomplete_before_index && ctx->scan_incomplete) {
        deferred_index_incomplete = true;
        ctx->scan_incomplete      = false;
        deferred_index_result     = (CL_EMAXFILES == ret) ? CL_EMAXFILES : CL_EPARSE;
    }

    if (CL_EMAXFILES == ret && NULL != zip_catalogue) {
        deferred_index_result = CL_EMAXFILES;
    } else if (CL_SUCCESS != ret) {
        cli_dbgmsg("index_local_file_headers_failed\n");
        status = ret;
        goto done;
    }

scan_catalogue:
    if (cli_ram_stored_view_required(ctx)) {
        size_t previous_end = 0;
        if (!eocd_seen || ctx->scan_incomplete || deferred_index_incomplete ||
            deferred_index_result != CL_SUCCESS) {
            cli_mark_scan_incomplete(ctx, "required Stored views refuse an incomplete catalogue");
            status = CL_EPARSE;
            goto done;
        }
        for (i = 0; i < records_count; ++i) {
            const struct zip_record *r = &zip_catalogue[i];
            if (!r->from_central || r->encrypted || r->method != ALG_STORED ||
                (r->flags & ~(F_USEDD | F_UTF8)) || r->compressed_size != r->uncompressed_size ||
                r->local_header_offset < previous_end || r->local_header_offset > coff ||
                r->record_size < r->local_header_size || r->record_size > coff - r->local_header_offset) {
                cli_mark_scan_incomplete(ctx, "required Stored view member catalogue has unsupported or overlapping ranges");
                status = CL_EPARSE;
                goto done;
            }
            previous_end = r->local_header_offset + r->record_size;
        }
    }
#ifdef C_LINUX
    if (r6_zip_root(r6_zip_active,ctx)) {
        struct cli_deferred_zip_plan *plan=r6_zip_active;
        if (r6_zip_check(plan,ctx)!=CL_SUCCESS || records_count!=1 ||
            zip_catalogue[0].local_header_offset!=0 || zip_catalogue[0].local_header_size!=plan->data_offset ||
            zip_catalogue[0].method!=ALG_STORED || zip_catalogue[0].flags!=0 || zip_catalogue[0].encrypted ||
            zip_catalogue[0].compressed_size!=plan->member_bytes || zip_catalogue[0].uncompressed_size!=plan->member_bytes ||
            zip_catalogue[0].crc32!=plan->expected_crc || !zip_catalogue[0].original_filename ||
            strcmp(zip_catalogue[0].original_filename,plan->name)!=0) {
            cli_mark_scan_incomplete(ctx,"R6 authoritative ZIP catalogue disagrees with sealed copied metadata");
            status=CL_ERESOURCE;goto done;
        }
        plan->catalogue_checked=true;
        /* Single-entry controlflow is now established. The transform call is
         * later, after cancellation/offset checks and shared child preflight.
         * No borrowed input pointer is retained in zip_record (owned name and
         * scalar offsets/sizes only); indexer frames have returned. */
    }
#endif
    cli_ram_archive_trace("catalogue-indexed", map, 0, map->len);
    status = CL_SUCCESS;
    if (ctx->abort_scan) {
        /* An indexing-time alert callback may have requested cancellation.
         * Do not start member extraction after that decision. */
        status = ctx->scan_timed_out ? CL_ETIMEOUT : CL_BREAK;
        goto done;
    }

#ifdef C_LINUX
    /* Catalogue was genuinely checked above and indexing cancellation has
     * already been honored. No child or arbitrary callback runs in this scope. */
    if (r6_zip_root(r6_zip_active,ctx)) {
        if (r10_checked_catalogue) { status=CL_EBUSY;goto done; }
        r10_checked_catalogue=r6_zip_active;
        status=cli_deferred_root_prepare_ancestor(ctx,&ctx->report->deferred_root_binding);
        r10_checked_catalogue=NULL;
        if (status!=CL_SUCCESS) {
            cli_mark_scan_incomplete(ctx,"R10 prepared ancestor construction refused");
            goto done;
        }
    }
#endif
    /*
     * Then decrypt/unzip & scan each unique file entry.
     */
    for (i = 0; i < records_count; i++) {
        const uint8_t *local_header = NULL;
        uint8_t local_header_copy[SIZEOF_LOCAL_HEADER];
        size_t data_offset;

        if ((i > 0) &&
            (zip_catalogue[i].local_header_offset == zip_catalogue[i - 1].local_header_offset) &&
            (zip_catalogue[i].local_header_size == zip_catalogue[i - 1].local_header_size) &&
            (zip_catalogue[i].compressed_size == zip_catalogue[i - 1].compressed_size)) {

            /* Duplicate file entry, skip. */
            cli_dbgmsg("cli_unzip: Skipping unzipping of duplicate file entry at offset: 0x%zx\n", zip_catalogue[i].local_header_offset);
            continue;
        }

        if (zip_catalogue[i].compressed_size == 0 && zip_catalogue[i].uncompressed_size == 0) {
            /* An empty ZIP member has no payload to materialize, but it is
             * still a logical child. Charge it to the inclusive MaxFiles
             * budget instead of silently bypassing nested admission. */
            status = cli_updatelimits(ctx, 0);
            if (cli_ram_stored_view_required(ctx)) {
                ++num_files_unzipped;
                cli_dbgmsg("RAM_STORED_MEMBER event=empty_admitted member_storage=resident_archive_view bytes=0 materialized_bytes=0 status=%d\n", status);
            }
            if (status != CL_SUCCESS) {
                if (status != CL_ETIMEOUT && status != CL_BREAK)
                    cli_mark_scan_incomplete(ctx, "ZIP empty member exceeds configured scan limits");
                goto done;
            }
            continue;
        }
        if (zip_catalogue[i].compressed_size == 0) {
            cli_mark_scan_incomplete(ctx, "ZIP member reports output but has no compressed data");
            status = CL_EPARSE;
            goto done;
        }

        if (zip_catalogue[i].local_header_size > SIZE_MAX - zip_catalogue[i].local_header_offset) {
            cli_mark_scan_incomplete(ctx, "ZIP member data offset overflowed");
            status = CL_EPARSE;
            goto done;
        }
        data_offset = zip_catalogue[i].local_header_offset + zip_catalogue[i].local_header_size;

#ifdef C_LINUX
        if (r6_zip_root(r6_zip_active,ctx) && !deferred_index_incomplete &&
            deferred_index_result == CL_SUCCESS) {
            cl_error_t integrity;
            /* Genuine original-reader cut, not TLS-as-certificate:
             * - collector returned and ended matcher TLS (bound stage checks);
             * - both real indexers returned, catalogue agrees with the plan;
             * - cancelled/deferred/partial catalogues never reach this branch;
             * - one normal, unencrypted Stored record means no later input
             *   iteration or encryption/header/payload read is needed;
             * - the shared entry repeats size/recursion/options/budget gates
             *   BEFORE consuming actual owner slots; ROI enforces sole pin,
             *   alias/pager/locked-page quiescence and full root witnesses.
             * Future original consumers are explicit metadata/FP/cache/output
             * adapters, never a raw fallback to the transformed inode. */
            if (i != 0 || records_count != 1 || r10_checked_catalogue ||
                !r6_zip_active->catalogue_checked || data_offset != r6_zip_active->data_offset ||
                zip_catalogue[i].method != ALG_STORED || zip_catalogue[i].flags != 0 ||
                zip_catalogue[i].encrypted || !zip_catalogue[i].original_filename ||
                strcmp(zip_catalogue[i].original_filename,r6_zip_active->name) != 0) {
                status = CL_EARG;
                cli_mark_scan_incomplete(ctx,"single-backing Stored dispatch binding changed");
                goto done;
            }
            /* The take operation inside the constructor clears this scope
             * BEFORE any transform or nested matching. Always clear on early
             * pre-consumption failure too; no capability survives to callbacks. */
            r10_checked_catalogue = r6_zip_active;
            status = cli_magic_scan_prepared_stored_member(ctx, &num_files_unzipped);
            r10_checked_catalogue = NULL;
            if (fmap_original_ancestor_state(map) == FMAP_ORIGINAL_METADATA) {
                integrity = r6_zip_check(r6_zip_active,ctx);
                if (integrity != CL_SUCCESS) {
                    cli_mark_scan_incomplete(ctx,"single-backing Stored post-child identity failed");
                    status = cli_merge_cleanup_status(status,integrity);
                }
            }
            /* Rejoin the unchanged VERIFIED/error/time/abort/allmatch handling
             * below. No post-consumption fallback to unz_stream or re-extract. */
        } else
#endif
        if (zip_catalogue[i].encrypted) {
            /* ZipCrypto still consumes local-header fields through macros.
             * Snapshot the fixed header before bounded streaming ages other
             * fmap pages, then release the archive view. */
            local_header = zip_need_off_status(map, zip_catalogue[i].local_header_offset,
                                               SIZEOF_LOCAL_HEADER, 1, &map_status);
            if (NULL == local_header) {
                cli_mark_scan_incomplete(ctx, map_status == CL_EREAD
                                                  ? "ZIP local header could not be read completely for decryption"
                                                  : "ZIP local header could not be mapped for decryption");
                status = map_status;
                goto done;
            }

            memcpy(local_header_copy, local_header, sizeof(local_header_copy));
            fmap_unneed_off(map, zip_catalogue[i].local_header_offset, SIZEOF_LOCAL_HEADER);
            local_header = local_header_copy;

            status = zdecrypt_from_fmap(
                map,
                data_offset,
                zip_catalogue[i].compressed_size,
                zip_catalogue[i].uncompressed_size,
                zip_catalogue[i].crc32,
                local_header,
                &num_files_unzipped,
                ctx,
                tmpd,
                zip_scan_cb,
                zip_catalogue[i].original_filename);
            local_header = NULL;
        } else {
            status = unz_from_fmap(
                map,
                data_offset,
                zip_catalogue[i].compressed_size,
                zip_catalogue[i].uncompressed_size,
                zip_catalogue[i].method,
                zip_catalogue[i].flags,
                zip_catalogue[i].crc32,
                &num_files_unzipped,
                ctx,
                tmpd,
                zip_scan_cb,
                zip_catalogue[i].original_filename,
                false, true);
        }

        if (status == CL_VERIFIED) {
            /* A child layer trusted by its own callback is clean for this
             * member only; it must not trust or stop the containing ZIP. */
            status = CL_SUCCESS;
        } else if (status != CL_SUCCESS && status != CL_VIRUS) {
            /* Do not replace terminal application, resource, I/O, timeout, or
             * configured-limit results with a generic parse error. */
            switch (status) {
                case CL_BREAK:
                case CL_EUNLINK:
                case CL_ESTAT:
                case CL_ESEEK:
                case CL_EWRITE:
                case CL_EDUP:
                case CL_ETMPFILE:
                case CL_ETMPDIR:
                case CL_EMEM:
                case CL_ETIMEOUT:
                case CL_EMAXREC:
                case CL_EMAXSIZE:
                case CL_EMAXFILES:
                    goto done;
                case CL_EUNPACK:
                case CL_EREAD:
                case CL_EFORMAT:
                case CL_EPARSE:
                    break;
                default:
                    cli_mark_scan_incomplete(ctx, "ZIP member scanning returned an operational error");
                    goto done;
            }

            if (!ctx->abort_scan) {
                cli_mark_scan_incomplete(ctx, "ZIP member extraction or scanning failed");
                status = CL_EPARSE;
                goto done;
            }
        }

        if (cli_checktimelimit(ctx) != CL_SUCCESS) {
            cli_dbgmsg("cli_unzip: Time limit reached (max: %u)\n", ctx->engine->maxscantime);
            status = CL_ETIMEOUT;
            goto done;
        }

        if (cli_json_timeout_cycle_check(ctx, &toval) != CL_SUCCESS) {
            status = CL_ETIMEOUT;
            goto done;
        }

        if (ctx->abort_scan) {
            // The scan was aborted, stop processing files.
            // This also takes into account CL_VIRUS status (to abort on detection when not in allmatch mode).
            break;
        }

        // Continue to the next file entry even if the current one failed.
    }

done:

    if (deferred_index_incomplete) {
        /* Restore fail-visible state after scanning the valid prefix.  In
         * all-match mode a detection is carried by evidence and remains the
         * public verdict even though the underlying scan was incomplete. */
        ctx->scan_incomplete = true;
    }
    if (CL_SUCCESS == status && CL_SUCCESS != deferred_index_result)
        status = deferred_index_result;

    if (NULL != zip_catalogue) {
        /* Clean up zip record resources */
        for (i = 0; i < records_count; i++) {
            if (NULL != zip_catalogue[i].original_filename) {
                free(zip_catalogue[i].original_filename);
                zip_catalogue[i].original_filename = NULL;
            }
        }
        free(zip_catalogue);
        zip_catalogue = NULL;
    }

    if (NULL != tmpd) {
        if (!ctx->engine->keeptmp && cli_rmdirs(tmpd) != 0) {
            cli_mark_scan_incomplete(ctx, "ZIP temporary directory could not be removed");
            status = cli_merge_cleanup_status(status, CL_EUNLINK);
        }
        free(tmpd);
    }

    cli_ram_archive_trace("catalogue-return", map, 0, map->len);
    return zip_reconcile_status(ctx, status);
}

cl_error_t unzip_single_internal(cli_ctx *ctx, size_t local_header_offset, zip_cb zcb)
{
    cl_error_t ret = CL_SUCCESS;

    size_t num_files_unzipped = 0;

    cli_dbgmsg("in cli_unzip_single\n");

    if (NULL == ctx || NULL == ctx->fmap) {
        cli_dbgmsg("cli_unzip_single: Invalid NULL arguments\n");
        return CL_ENULLARG;
    }
    if (ctx->engine == NULL)
        return CL_ENULLARG;

    if (local_header_offset > ctx->fmap->len ||
        SIZEOF_LOCAL_HEADER > ctx->fmap->len - local_header_offset) {
        cli_dbgmsg("cli_unzip: file too short\n");
        cli_mark_scan_incomplete(ctx, "ZIP local header was truncated");
        return CL_EPARSE;
    }

    ret = parse_local_file_header(
        ctx,
        local_header_offset,
        &num_files_unzipped,
        0,    /* file_count */
        NULL, /* central_header*/
        NULL, /* tmpd */
        0,    /* detect_encrypted */
        zcb,
        NULL,  /* central_values */
        NULL,  /* record */
        NULL); /* file_record_size */

    return zip_reconcile_status(ctx, ret);
}

cl_error_t cli_unzip_single(cli_ctx *ctx, size_t local_header_offset)
{
    return unzip_single_internal(ctx, local_header_offset, zip_scan_cb);
}

cl_error_t unzip_search_add(struct zip_requests *requests, const char *name, size_t nlen)
{
    cli_dbgmsg("in unzip_search_add\n");

    if (requests->namecnt >= MAX_ZIP_REQUESTS) {
        cli_dbgmsg("DEBUGGING MESSAGE GOES HERE!\n");
        return CL_BREAK;
    }

    cli_dbgmsg("unzip_search_add: adding %s (len %llu)\n", name, (long long unsigned)nlen);

    requests->names[requests->namecnt]    = name;
    requests->namelens[requests->namecnt] = nlen;
    requests->namecnt++;

    return CL_SUCCESS;
}

cl_error_t unzip_search(cli_ctx *ctx, struct zip_requests *requests)
{
    cl_error_t status = CL_ERROR;
    cl_error_t ret;
    size_t file_count = 0;
    size_t coff       = 0;
    uint32_t toval    = 0;
    bool eocd_seen    = false;

    size_t file_record_size = 0;

    cli_dbgmsg("in unzip_search\n");

    if (NULL == ctx || NULL == ctx->fmap) {
        return CL_ENULLARG;
    }
    if (ctx->engine == NULL)
        return CL_ENULLARG;

    if (ctx->fmap->len < SIZEOF_CENTRAL_HEADER) {
        cli_dbgmsg("unzip_search: file too short\n");
        cli_mark_scan_incomplete(ctx, "ZIP archive ended before a complete central header");
        status = CL_EPARSE;
        goto done;
    }

    /*
     * Find the central directory header
     */
    ret = find_central_directory_header(
        ctx,
        ctx->fmap,
        ctx->fmap->len,
        &coff,
        NULL,
        &eocd_seen);
    if (CL_SUCCESS == ret) {
        size_t central_file_header_offset = coff;
        cli_dbgmsg("unzip_search: central directory header offset: 0x%zx\n", central_file_header_offset);
        do {
            ret = parse_central_directory_file_header(
                ctx,
                central_file_header_offset,
                NULL, /* num_files_unzipped */
                file_count + 1,
                NULL, /* tmpd */
                requests,
                NULL, /* record */
                &file_record_size);

            if (CL_SUCCESS != ret) {
                status = ret;
                goto done;
            }

            if (0 == file_record_size) {
                status = CL_SUCCESS;
                break;
            }

            if (ctx->scan_incomplete) {
                status = CL_EPARSE;
                goto done;
            }

            if (requests->match) {
                // Found a match.
                status = CL_VIRUS;
                goto done;
            }

            /* MaxFiles is inclusive.  Parsing this record proves there is one
             * more entry only when the permitted count was already full. */
            if (ctx->engine->maxfiles && file_count >= ctx->engine->maxfiles) {
                // Note: this check piggybacks on the MaxFiles setting, but is not actually
                //   scanning these files or incrementing the ctx->scannedfiles count
                cli_dbgmsg("cli_unzip: Files limit reached (max: %u)\n", ctx->engine->maxfiles);
                cli_append_potentially_unwanted_if_heur_exceedsmax(ctx, "Heuristics.Limits.Exceeded.MaxFiles", CL_EMAXFILES);
                if (ctx->abort_scan) {
                    status = ctx->scan_timed_out ? CL_ETIMEOUT : CL_BREAK;
                    goto done;
                }
                status = CL_EMAXFILES;
                goto done;
            }
            file_count++;

            if (ctx && cli_json_timeout_cycle_check(ctx, (int *)(&toval)) != CL_SUCCESS) {
                status = CL_ETIMEOUT;
                goto done;
            }

            // Increment to the next central file header.
            if (central_file_header_offset > ctx->fmap->len ||
                file_record_size > ctx->fmap->len - central_file_header_offset) {
                cli_dbgmsg("unzip_search: central directory record exceeds the mapped file\n");
                status = CL_EPARSE;
                goto done;
            }
            central_file_header_offset += file_record_size;
        } while (1);
    } else if (CL_ETIMEOUT == ret || CL_BREAK == ret) {
        status = ret;
        goto done;
    } else if (eocd_seen) {
        cli_mark_scan_incomplete(ctx, "ZIP end-of-central-directory structure is malformed");
        status = CL_EPARSE;
        goto done;
    } else {
        cli_dbgmsg("unzip_search: Cannot locate central directory. unzip_search failed.\n");
        status = CL_EPARSE;
        goto done;
    }

done:
    return zip_reconcile_status(ctx, status);
}

cl_error_t unzip_search_single(cli_ctx *ctx, const char *name, size_t nlen, size_t *loff)
{
    cl_error_t status            = CL_ERROR;
    struct zip_requests requests = {0};

    cli_dbgmsg("in unzip_search_single\n");
    if (!ctx) {
        status = CL_ENULLARG;
        goto done;
    }

    // Add the file name to the requests.
    status = unzip_search_add(&requests, name, nlen);
    if (CL_SUCCESS != status) {
        cli_dbgmsg("unzip_search_single: Failed to add file name to requests\n");
        goto done;
    }

    // Search for the zip file entry in the current layer.
    status = unzip_search(ctx, &requests);
    if (CL_VIRUS == status) {
        *loff = requests.loff;
    }

done:
    return status;
}
