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

#if HAVE_CONFIG_H
#include "clamav-config.h"
#endif

#ifndef _WIN32
#include <sys/time.h>
#include <time.h>
#endif
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <libgen.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <stdbool.h>
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#ifdef HAVE_SYS_PARAM_H
#include <sys/param.h>
#endif
#include <fcntl.h>
#include <dirent.h>
#ifdef HAVE_SYS_TIMES_H
#include <sys/times.h>
#endif

#define DCONF_ARCH ctx->dconf->archive
#define DCONF_DOC ctx->dconf->doc
#define DCONF_MAIL ctx->dconf->mail
#define DCONF_OTHER ctx->dconf->other

#include <zlib.h>

#include "clamav_rust.h"
#include "clamav.h"
#include "others.h"
#include "dconf.h"
#include "scanners.h"
#include "matcher-ac.h"
#include "matcher-bm.h"
#include "matcher.h"
#include "deferred-root.h"
#include "deferred-zip.h"
#include "ole2_extract.h"
#include "vba_extract.h"
#include "xlm_extract.h"
#include "msexpand.h"
#include "mbox.h"
#include "libmspack.h"
#include "pe.h"
#include "clamav_elf.h"
#include "filetypes.h"
#include "htmlnorm.h"
#include "untar.h"
#include "special.h"
#include "binhex.h"
/* #include "uuencode.h" */
#include "tnef.h"
#include "sis.h"
#include "pdf.h"
#include "str.h"
#include "entconv.h"
#include "rtf.h"
#include "unarj.h"
#include "nsis/nulsft.h"
#include "autoit.h"
#include "textnorm.h"
#include "unzip.h"
#include "dlp.h"
#include "default.h"
#include "cpio.h"
#include "macho.h"
#include "ishield.h"
#include "7z_iface.h"
#include "fmap.h"
#include "r89-pcre-trace.h"
#include "ram_owned_input.h"
#include <openssl/evp.h>
#ifdef C_LINUX
#include <sys/vfs.h>
#endif
#include "cache.h"
#include "events.h"
#include "swf.h"
#include "bmp.h"
#include "jp2.h"
#include "jpeg.h"
#include "gif.h"
#include "png.h"
#include "iso9660.h"
#include "udf.h"
#include "dmg.h"
#include "xar.h"
#include "hfsplus.h"
#include "xz_iface.h"
#include "mbr.h"
#include "gpt.h"
#include "apm.h"
#include "ooxml.h"
#include "xdp.h"
#include "json_api.h"
#include "msxml.h"
#include "tiff.h"
#include "hwp.h"
#include "msdoc.h"
#include "execs.h"
#include "egg.h"

// libclamunrar_iface
#include "unrar_iface.h"

#include <bzlib.h>

#include <fcntl.h>
#include <string.h>

cl_error_t cli_merge_cleanup_status(cl_error_t status, cl_error_t cleanup_status)
{
    if (cleanup_status == CL_SUCCESS)
        return status;
    if (status == CL_SUCCESS || status == CL_VERIFIED || status == CL_BREAK)
        return cleanup_status;
    return status;
}

static cl_error_t cli_cleanup_compressed_temp(cli_ctx *ctx, int *fd, char *tempfile,
                                              cl_error_t status, uint64_t temporary_reserved,
                                              const char *close_reason,
                                              const char *remove_reason);

static cl_error_t cli_write_temp_output(cli_ctx *ctx, int fd, const void *data, size_t bytes,
                                        const char *time_reason, const char *write_reason);

static cl_error_t cli_magic_scan_dir_internal(const char *dir, cli_ctx *ctx, uint32_t attributes,
                                              bool temporary_already_reserved);

static cl_error_t cli_magic_scan_validate_recursion_state(cli_ctx *ctx, const char *who)
{
    if (ctx == NULL)
        return CL_ENULLARG;

    if (ctx->recursion_stack == NULL || ctx->recursion_stack_size == 0 ||
        ctx->recursion_level >= ctx->recursion_stack_size) {
        cli_mark_scan_incomplete(ctx, "scan recursion state is unavailable");
        cli_dbgmsg("%s: scan recursion state is unavailable\n", who);
        return CL_ENULLARG;
    }

    return CL_SUCCESS;
}

static cl_error_t cli_magic_scan_validate_options(cli_ctx *ctx, const char *who)
{
    if (ctx == NULL || ctx->options == NULL) {
        if (ctx != NULL && ctx->options == NULL)
            cli_errmsg("%s: CRITICAL: options == NULL\n", who);
        return CL_ENULLARG;
    }

    return CL_SUCCESS;
}

static cl_error_t cli_magic_scan_validate_dconf(cli_ctx *ctx, const char *who)
{
    if (ctx == NULL || ctx->dconf == NULL) {
        if (ctx != NULL && ctx->dconf == NULL) {
            cli_mark_scan_incomplete(ctx, "scan dynamic configuration is unavailable");
            cli_dbgmsg("%s: scan dynamic configuration is unavailable\n", who);
        }
        return CL_ENULLARG;
    }

    return CL_SUCCESS;
}

static cl_error_t cli_magic_scan_file_reserved(const char *filename, cli_ctx *ctx,
                                                const char *original_name, uint32_t attributes)
{
    int fd         = -1;
    cl_error_t ret = CL_EOPEN;

    fd = safe_open(filename, O_RDONLY | O_BINARY);
    if (fd < 0) {
        cli_mark_scan_incomplete(ctx, "reserved temporary directory file could not be opened");
        goto done;
    }

    ret = cli_magic_scan_desc_type_reserved(fd, filename, ctx, CL_TYPE_ANY, original_name, attributes);

done:
    if (fd >= 0) {
        if (close(fd) != 0) {
            cli_mark_scan_incomplete(ctx, "reserved temporary directory file could not be closed");
            ret = cli_merge_cleanup_status(ret, CL_EREAD);
        }
    }

    return ret;
}

cl_error_t cli_magic_scan_dir(const char *dir, cli_ctx *ctx, uint32_t attributes)
{
    return cli_magic_scan_dir_internal(dir, ctx, attributes, false);
}

static cl_error_t cli_magic_scan_dir_internal(const char *dir, cli_ctx *ctx, uint32_t attributes,
                                              bool temporary_already_reserved)
{
    cl_error_t status = CL_SUCCESS;
    DIR *dd           = NULL;
    struct dirent *dent;
    STATBUF statbuf;
    char *fname = NULL;

    if (dir == NULL || ctx == NULL || ctx->engine == NULL)
        return CL_ENULLARG;

    status = cli_magic_scan_validate_recursion_state(ctx, "cli_magic_scan_dir");
    if (status != CL_SUCCESS)
        goto done;

    status = cli_magic_scan_validate_options(ctx, "cli_magic_scan_dir");
    if (status != CL_SUCCESS)
        goto done;

    status = cli_magic_scan_validate_dconf(ctx, "cli_magic_scan_dir");
    if (status != CL_SUCCESS)
        goto done;

    if ((dd = opendir(dir)) != NULL) {
        while (1) {
            errno = 0;
            dent  = readdir(dd);
            if (dent == NULL)
                break;
            if (dent->d_ino) {
                if (strcmp(dent->d_name, ".") && strcmp(dent->d_name, "..")) {
                    /* build the full name */
                    fname = malloc(strlen(dir) + strlen(dent->d_name) + 2);
                    if (!fname) {
                        cli_dbgmsg("cli_magic_scan_dir: Unable to allocate memory for filename\n");
                        status = CL_EMEM;
                        goto done;
                    }

                    sprintf(fname, "%s" PATHSEP "%s", dir, dent->d_name);

                    /* stat the file */
                    if (LSTAT(fname, &statbuf) == -1) {
                        cli_mark_scan_incomplete(ctx, "directory entry could not be inspected");
                        status = CL_ESTAT;
                        goto done;
                    }
                    if (S_ISDIR(statbuf.st_mode) && !S_ISLNK(statbuf.st_mode)) {
                        status = cli_magic_scan_dir_internal(fname, ctx, attributes, temporary_already_reserved);
                        if (CL_SUCCESS != status) {
                            goto done;
                        }
                    } else {
                        if (S_ISREG(statbuf.st_mode)) {
                            if (temporary_already_reserved) {
                                status = cli_magic_scan_file_reserved(fname, ctx, dent->d_name, attributes);
                            } else {
                                status = cli_magic_scan_file(fname, ctx, dent->d_name, attributes);
                            }
                            if (CL_SUCCESS != status) {
                                goto done;
                            }
                        }
                    }
                    free(fname);
                    fname = NULL;
                }
            }
        }
        if (errno != 0) {
            cli_mark_scan_incomplete(ctx, "directory enumeration ended before every entry was inspected");
            status = CL_EREAD;
            goto done;
        }
    } else {
        int open_errno = errno;

        cli_dbgmsg("cli_magic_scan_dir: Can't open directory %s.\n", dir);
        /* Some normalized paths are optional and legitimately absent. A
         * reservation-owned extracted directory, however, was returned by a
         * parser as a required child and cannot disappear silently. */
        if ((open_errno != ENOENT) || temporary_already_reserved) {
            cli_mark_scan_incomplete(ctx, "temporary scan directory could not be opened");
            status = (open_errno == EACCES) ? CL_EACCES : CL_EOPEN;
        } else {
            status = CL_EOPEN;
        }
        goto done;
    }

done:
    if (NULL != dd) {
        if (closedir(dd) != 0) {
            cli_mark_scan_incomplete(ctx, "temporary scan directory could not be closed");
            status = cli_merge_cleanup_status(status, CL_EREAD);
        }
    }
    if (NULL != fname) {
        free(fname);
    }

    return status;
}

static cl_error_t cli_magic_scan_dir_reserved(const char *dir, cli_ctx *ctx, uint32_t attributes)
{
    return cli_magic_scan_dir_internal(dir, ctx, attributes, true);
}

/**
 * @brief  Scan the metadata using cli_matchmeta()
 *
 * @param metadata  unrar metadata structure
 * @param ctx       scanning context structure
 * @param files
 * @return cl_error_t  Returns CL_SUCCESS if nothing found, CL_VIRUS if something found, CL_EUNPACK if encrypted.
 */
static cl_error_t cli_unrar_scanmetadata(unrar_metadata_t *metadata, cli_ctx *ctx, unsigned int files)
{
    cl_error_t status = CL_SUCCESS;

    cli_dbgmsg("RAR: %s, crc32: 0x%x, encrypted: %u, compressed: %u, normal: %u, method: %u, ratio: %u\n",
               metadata->filename, metadata->crc, metadata->encrypted, (unsigned int)metadata->pack_size,
               (unsigned int)metadata->unpack_size, metadata->method,
               metadata->pack_size ? (unsigned int)(metadata->unpack_size / metadata->pack_size) : 0);

    status = cli_matchmeta(ctx, metadata->filename, metadata->pack_size, metadata->unpack_size,
                           metadata->encrypted, files, metadata->crc);
    if (status != CL_SUCCESS)
        return status;

    if (SCAN_HEURISTIC_ENCRYPTED_ARCHIVE && metadata->encrypted) {
        cli_dbgmsg("RAR: Encrypted files found in archive.\n");
        status = CL_EUNPACK;
    }

    return status;
}

static cl_error_t cli_rar_error_to_scan_result(cl_unrar_error_t unrar_ret)
{
    switch (unrar_ret) {
        case UNRAR_EMEM:
            return CL_EMEM;
        case UNRAR_EOPEN:
            return CL_EOPEN;
        case UNRAR_ECREATE:
            return CL_ECREAT;
        case UNRAR_ECLOSE:
            /* The backend uses one close status for extracted output and the
             * archive handle. There is no public CL_ECLOSE, so preserve it as
             * an explicit I/O failure rather than a generic format error. */
            return CL_EWRITE;
        case UNRAR_EREAD:
            return CL_EREAD;
        case UNRAR_EWRITE:
            return CL_EWRITE;
        case UNRAR_EOUTPUT:
            return CL_EUNPACK;
        case UNRAR_ENCRYPTED:
            return CL_EUNPACK;
        case UNRAR_BREAK:
            return CL_BREAK;
        case UNRAR_OK:
            return CL_SUCCESS;
        case UNRAR_ERR:
        default:
            return CL_EPARSE; /* UNRAR_ERR is a generic malformed/incomplete backend result. */
    }
}

static cl_error_t cli_rar_checktimelimit(cli_ctx *ctx, const char *reason)
{
    cl_error_t status = cli_checktimelimit(ctx);

    if (status != CL_SUCCESS)
        cli_mark_scan_incomplete(ctx, reason);

    return status;
}

static cl_error_t cli_rar_reconcile_status(cli_ctx *ctx, cl_error_t status)
{
    if (ctx != NULL && (status == CL_SUCCESS || status == CL_CLEAN) && ctx->scan_incomplete)
        return CL_EPARSE;

    return status;
}

#define RAR_COMMENT_WRITE_CHUNK (64U * 1024U)

static cl_error_t cli_rar_write_comment(cli_ctx *ctx, int fd, const char *comment, uint32_t comment_size)
{
    uint32_t offset = 0;

    while (offset < comment_size) {
        uint32_t remaining = comment_size - offset;
        size_t chunk       = (remaining > RAR_COMMENT_WRITE_CHUNK) ? RAR_COMMENT_WRITE_CHUNK : (size_t)remaining;
        cl_error_t status  = cli_rar_checktimelimit(ctx, "RAR archive comment output reached the configured time limit");

        if (status != CL_SUCCESS)
            return status;
        if (cli_writen(fd, comment + offset, chunk) != chunk) {
            cli_mark_scan_incomplete(ctx, "RAR archive comment could not be written completely");
            return CL_EWRITE;
        }
        offset += (uint32_t)chunk;
    }

    return cli_rar_checktimelimit(ctx, "RAR archive comment output reached the configured time limit");
}

static int cli_rar_progress_callback(void *opaque)
{
    return cli_rar_checktimelimit((cli_ctx *)opaque, "RAR decoder reached the configured time limit") != CL_SUCCESS;
}

static cl_error_t cli_rar_skip_file_with_deadline(void *hArchive, cli_ctx *ctx)
{
    cl_unrar_error_t unrar_ret;
    cl_error_t status;

    status = cli_rar_checktimelimit(ctx, "RAR member skip reached the configured time limit");
    if (status != CL_SUCCESS)
        return status;

    unrar_ret = cli_unrar_skip_file_ex(hArchive, cli_rar_progress_callback, ctx);
    status    = cli_rar_checktimelimit(ctx, "RAR member skip reached the configured time limit");
    if (status != CL_SUCCESS)
        return status;

    return cli_rar_error_to_scan_result(unrar_ret);
}

static cl_error_t cli_rar_skip_failure_to_scan_result(cl_error_t skip_status)
{
    /* Decoder-side read, write, allocation, and output failures are
     * operational failures and must not be relabeled as generic format
     * errors. CL_BREAK while skipping a declared member means the archive
     * ended before that member was consumed, so retain the parse disposition
     * for that one decoder result. */
    if (skip_status == CL_BREAK)
        return CL_EFORMAT;

    return skip_status;
}

static cl_error_t cli_ai_model_malformed(cli_ctx *ctx, const char *reason)
{
    cli_mark_scan_incomplete(ctx, reason);
    return CL_EPARSE;
}

static cl_error_t cli_ai_model_read(cli_ctx *ctx, uint64_t *offset, void *buffer, size_t size)
{
    uint64_t file_len;
    size_t native_offset;
    cl_error_t status;

    if (ctx == NULL || ctx->fmap == NULL || offset == NULL || (buffer == NULL && size != 0))
        return CL_ENULLARG;

    file_len = (uint64_t)ctx->fmap->len;
    if (*offset > file_len || (uint64_t)size > file_len - *offset)
        return cli_ai_model_malformed(ctx, "AI model header or metadata is truncated");

    status = cli_checktimelimit(ctx);
    if (status != CL_SUCCESS)
        return status;

    native_offset = (size_t)*offset;
    {
        size_t bytes_read = fmap_readn(ctx->fmap, buffer, native_offset, size);

        if (bytes_read == (size_t)-1) {
            cli_mark_scan_incomplete(ctx, "AI model input backing read failed");
            return CL_EREAD;
        }
        if (bytes_read != size)
            return cli_ai_model_malformed(ctx, "AI model input could not be read completely");
    }

    *offset += (uint64_t)size;
    return CL_SUCCESS;
}

static cl_error_t cli_ai_model_skip(cli_ctx *ctx, uint64_t *offset, uint64_t size)
{
    uint8_t buffer[4096];
    uint64_t file_len;
    cl_error_t status;
    size_t chunk;
    size_t bytes_read;

    if (ctx == NULL || ctx->fmap == NULL || offset == NULL)
        return CL_ENULLARG;

    file_len = (uint64_t)ctx->fmap->len;
    if (*offset > file_len || size > file_len - *offset)
        return cli_ai_model_malformed(ctx, "AI model header or metadata is truncated");

    while (size != 0) {
        status = cli_checktimelimit(ctx);
        if (status != CL_SUCCESS)
            return status;

        chunk = size > sizeof(buffer) ? sizeof(buffer) : (size_t)size;
        bytes_read = fmap_readn(ctx->fmap, buffer, (size_t)*offset, chunk);
        if (bytes_read == (size_t)-1) {
            cli_mark_scan_incomplete(ctx, "AI model skipped backing read failed");
            return CL_EREAD;
        }
        if (bytes_read != chunk)
            return cli_ai_model_malformed(ctx, "AI model skipped input could not be read completely");

        *offset += (uint64_t)bytes_read;
        size -= (uint64_t)bytes_read;
    }

    return CL_SUCCESS;
}

static cl_error_t cli_ai_model_get_u32(cli_ctx *ctx, uint64_t *offset, uint32_t *value)
{
    uint8_t bytes[sizeof(uint32_t)];
    cl_error_t status;

    status = cli_ai_model_read(ctx, offset, bytes, sizeof(bytes));
    if (status != CL_SUCCESS)
        return status;

    *value = ((uint32_t)bytes[0]) |
             ((uint32_t)bytes[1] << 8) |
             ((uint32_t)bytes[2] << 16) |
             ((uint32_t)bytes[3] << 24);
    return CL_SUCCESS;
}

static cl_error_t cli_ai_model_get_u64(cli_ctx *ctx, uint64_t *offset, uint64_t *value)
{
    uint8_t bytes[sizeof(uint64_t)];
    cl_error_t status;
    unsigned int i;

    status = cli_ai_model_read(ctx, offset, bytes, sizeof(bytes));
    if (status != CL_SUCCESS)
        return status;

    *value = 0;
    for (i = 0; i < sizeof(bytes); i++)
        *value |= (uint64_t)bytes[i] << (i * 8);
    return CL_SUCCESS;
}

static cl_error_t cli_ai_model_skip_gguf_value(cli_ctx *ctx, uint64_t *offset,
                                                uint32_t value_type, unsigned int depth)
{
    cl_error_t status;
    uint64_t size;
    uint64_t count;
    uint32_t element_type;
    uint64_t i;

    if (depth > 32)
        return cli_ai_model_malformed(ctx, "GGUF metadata array nesting is too deep");

    switch (value_type) {
        case 0: /* UINT8 */
        case 1: /* INT8 */
        case 7: /* BOOL */
            return cli_ai_model_skip(ctx, offset, 1);

        case 2: /* UINT16 */
        case 3: /* INT16 */
            return cli_ai_model_skip(ctx, offset, 2);

        case 4: /* UINT32 */
        case 5: /* INT32 */
        case 6: /* FLOAT32 */
            return cli_ai_model_skip(ctx, offset, 4);

        case 8: /* STRING */
            status = cli_ai_model_get_u64(ctx, offset, &size);
            if (status != CL_SUCCESS)
                return status;
            return cli_ai_model_skip(ctx, offset, size);

        case 9: /* ARRAY */
            status = cli_ai_model_get_u32(ctx, offset, &element_type);
            if (status != CL_SUCCESS)
                return status;
            /* Validate the element type even for an empty array. Without
             * this check, an invalid type is only reached through the loop
             * below and a zero-count array can make malformed metadata look
             * structurally complete. */
            if (element_type > 12)
                return cli_ai_model_malformed(ctx, "GGUF metadata array element type is invalid");
            status = cli_ai_model_get_u64(ctx, offset, &count);
            if (status != CL_SUCCESS)
                return status;

            /* Every GGUF scalar consumes at least one byte. This preflight
             * prevents a hostile count from turning into an unbounded loop. */
            if (count > (uint64_t)ctx->fmap->len - *offset)
                return cli_ai_model_malformed(ctx, "GGUF metadata array exceeds the input");

            for (i = 0; i < count; i++) {
                status = cli_ai_model_skip_gguf_value(ctx, offset, element_type, depth + 1);
                if (status != CL_SUCCESS)
                    return status;
            }
            return CL_SUCCESS;

        case 10: /* UINT64 */
        case 11: /* INT64 */
        case 12: /* FLOAT64 */
            return cli_ai_model_skip(ctx, offset, 8);

        default:
            return cli_ai_model_malformed(ctx, "GGUF metadata value type is invalid");
    }
}

/* Return the GGML storage geometry for the GGUF tensor types that this
 * structural parser can validate without decoding model payloads. The byte
 * count is per quantization block, not per element. */
static int cli_ai_model_gguf_tensor_format(uint32_t tensor_type,
                                           uint32_t *block_size,
                                           uint32_t *block_bytes)
{
    if (!block_size || !block_bytes)
        return 0;

    switch (tensor_type) {
        case 0:  /* F32 */
            *block_size = 1;
            *block_bytes = 4;
            break;
        case 1:  /* F16 */
            *block_size = 1;
            *block_bytes = 2;
            break;
        case 2:  /* Q4_0 */
            *block_size = 32;
            *block_bytes = 18;
            break;
        case 3:  /* Q4_1 */
            *block_size = 32;
            *block_bytes = 20;
            break;
        case 6:  /* Q5_0 */
            *block_size = 32;
            *block_bytes = 22;
            break;
        case 7:  /* Q5_1 */
            *block_size = 32;
            *block_bytes = 24;
            break;
        case 8:  /* Q8_0 */
            *block_size = 32;
            *block_bytes = 34;
            break;
        case 9:  /* Q8_1 */
            *block_size = 32;
            *block_bytes = 36;
            break;
        case 10: /* Q2_K */
            *block_size = 256;
            *block_bytes = 84;
            break;
        case 11: /* Q3_K */
            *block_size = 256;
            *block_bytes = 110;
            break;
        case 12: /* Q4_K */
            *block_size = 256;
            *block_bytes = 144;
            break;
        case 13: /* Q5_K */
            *block_size = 256;
            *block_bytes = 176;
            break;
        case 14: /* Q6_K */
            *block_size = 256;
            *block_bytes = 210;
            break;
        case 15: /* Q8_K */
            *block_size = 256;
            *block_bytes = 292;
            break;
        case 16: /* IQ2_XXS */
            *block_size = 256;
            *block_bytes = 66;
            break;
        case 17: /* IQ2_XS */
            *block_size = 256;
            *block_bytes = 74;
            break;
        case 18: /* IQ3_XXS */
            *block_size = 256;
            *block_bytes = 98;
            break;
        case 19: /* IQ1_S */
            *block_size = 256;
            *block_bytes = 50;
            break;
        case 20: /* IQ4_NL */
            *block_size = 32;
            *block_bytes = 18;
            break;
        case 21: /* IQ3_S */
            *block_size = 256;
            *block_bytes = 110;
            break;
        case 22: /* IQ2_S */
            *block_size = 256;
            *block_bytes = 82;
            break;
        case 23: /* IQ4_XS */
            *block_size = 256;
            *block_bytes = 136;
            break;
        case 24: /* I8 */
            *block_size = 1;
            *block_bytes = 1;
            break;
        case 25: /* I16 */
            *block_size = 1;
            *block_bytes = 2;
            break;
        case 26: /* I32 */
            *block_size = 1;
            *block_bytes = 4;
            break;
        case 27: /* I64 */
        case 28: /* F64 */
            *block_size = 1;
            *block_bytes = 8;
            break;
        case 29: /* IQ1_M */
            *block_size = 256;
            *block_bytes = 56;
            break;
        case 30: /* BF16 */
            *block_size = 1;
            *block_bytes = 2;
            break;
        case 34: /* TQ1_0 */
            *block_size = 256;
            *block_bytes = 54;
            break;
        case 35: /* TQ2_0 */
            *block_size = 256;
            *block_bytes = 66;
            break;
        case 39: /* MXFP4 */
            *block_size = 32;
            *block_bytes = 17;
            break;
        case 40: /* NVFP4 */
            *block_size = 64;
            *block_bytes = 36;
            break;
        case 41: /* Q1_0 */
            *block_size = 128;
            *block_bytes = 18;
            break;
        case 42: /* Q2_0 */
            *block_size = 64;
            *block_bytes = 18;
            break;
        default:
            return 0;
    }
    return 1;
}

/* TFLite stores a Model table in a FlatBuffer with the four-byte file
 * identifier "TFL3" at offset four.  Validate the container topology without
 * materializing model weights.  The generic table walk deliberately limits
 * itself to the Model table and its direct table vectors; the tensor and
 * operator payloads remain opaque to this structural parser and are still
 * covered by the mandatory outer matcher. */
#define CLI_AI_MODEL_TFLITE_MAX_TABLES       1048576U
#define CLI_AI_MODEL_TFLITE_MAX_TENSOR_TYPE 22U

typedef struct cli_ai_model_tflite_validator {
    cli_ctx *ctx;
    uint64_t file_len;
    uint32_t tables;
} cli_ai_model_tflite_validator_t;

typedef struct cli_ai_model_tflite_table {
    uint64_t offset;
    uint64_t vtable_offset;
    uint16_t vtable_size;
    uint16_t object_size;
} cli_ai_model_tflite_table_t;

static cl_error_t cli_ai_model_tflite_string(cli_ai_model_tflite_validator_t *validator,
                                              uint64_t field_offset);

static cl_error_t cli_ai_model_tflite_get_u16(cli_ctx *ctx, uint64_t *offset, uint16_t *value)
{
    uint8_t bytes[sizeof(uint16_t)];
    cl_error_t status;

    status = cli_ai_model_read(ctx, offset, bytes, sizeof(bytes));
    if (status != CL_SUCCESS)
        return status;

    *value = (uint16_t)bytes[0] | ((uint16_t)bytes[1] << 8);
    return CL_SUCCESS;
}

static cl_error_t cli_ai_model_tflite_get_u32(cli_ctx *ctx, uint64_t *offset, uint32_t *value)
{
    uint8_t bytes[sizeof(uint32_t)];
    cl_error_t status;

    status = cli_ai_model_read(ctx, offset, bytes, sizeof(bytes));
    if (status != CL_SUCCESS)
        return status;

    *value = ((uint32_t)bytes[0]) |
             ((uint32_t)bytes[1] << 8) |
             ((uint32_t)bytes[2] << 16) |
             ((uint32_t)bytes[3] << 24);
    return CL_SUCCESS;
}

static cl_error_t cli_ai_model_tflite_uoffset(cli_ctx *ctx,
                                               uint64_t file_len,
                                               uint64_t field_offset,
                                               uint64_t *target)
{
    uint64_t offset = field_offset;
    uint32_t relative;
    cl_error_t status;

    status = cli_ai_model_tflite_get_u32(ctx, &offset, &relative);
    if (status != CL_SUCCESS)
        return status;
    if (relative == 0) {
        *target = 0;
        return CL_SUCCESS;
    }
    if ((uint64_t)relative > file_len - field_offset)
        return cli_ai_model_malformed(ctx, "TFLite FlatBuffer offset exceeds the input");

    *target = field_offset + (uint64_t)relative;
    return CL_SUCCESS;
}

static cl_error_t cli_ai_model_tflite_table(cli_ai_model_tflite_validator_t *validator,
                                             uint64_t table_offset,
                                             cli_ai_model_tflite_table_t *table)
{
    uint64_t offset;
    uint32_t raw_vtable_offset;
    uint16_t field_offset;
    uint16_t i;
    cl_error_t status;

    if (!validator || !table)
        return CL_ENULLARG;
    if (validator->tables >= CLI_AI_MODEL_TFLITE_MAX_TABLES)
        return cli_ai_model_malformed(validator->ctx, "TFLite FlatBuffer table count exceeds the parser limit");
    validator->tables++;

    if (table_offset > validator->file_len || validator->file_len - table_offset < sizeof(uint32_t))
        return cli_ai_model_malformed(validator->ctx, "TFLite FlatBuffer table is truncated");

    offset = table_offset;
    status = cli_ai_model_tflite_get_u32(validator->ctx, &offset, &raw_vtable_offset);
    if (status != CL_SUCCESS)
        return status;

    /* FlatBuffers stores a positive backwards vtable distance. Treating its
     * raw word as a signed delta can reinterpret bytes after the table. */
    if (raw_vtable_offset == 0 || (uint64_t)raw_vtable_offset > table_offset)
        return cli_ai_model_malformed(validator->ctx, "TFLite FlatBuffer vtable offset is invalid");
    table->offset        = table_offset;
    table->vtable_offset = table_offset - (uint64_t)raw_vtable_offset;
    offset               = table->vtable_offset;
    status               = cli_ai_model_tflite_get_u16(validator->ctx, &offset, &table->vtable_size);
    if (status != CL_SUCCESS)
        return status;
    status = cli_ai_model_tflite_get_u16(validator->ctx, &offset, &table->object_size);
    if (status != CL_SUCCESS)
        return status;

    if (table->vtable_size < 4 || (table->vtable_size & 1U) != 0 ||
        (uint64_t)table->vtable_size > table->offset - table->vtable_offset ||
        (uint64_t)table->vtable_size > validator->file_len - table->vtable_offset)
        return cli_ai_model_malformed(validator->ctx, "TFLite FlatBuffer vtable is invalid");
    if (table->object_size < sizeof(uint32_t) ||
        (uint64_t)table->object_size > validator->file_len - table->offset)
        return cli_ai_model_malformed(validator->ctx, "TFLite FlatBuffer table size is invalid");

    for (i = 4; i < table->vtable_size; i += sizeof(uint16_t)) {
        offset = table->vtable_offset + i;
        status = cli_ai_model_tflite_get_u16(validator->ctx, &offset, &field_offset);
        if (status != CL_SUCCESS)
            return status;
        if (field_offset != 0 &&
            (field_offset < sizeof(uint32_t) || field_offset >= table->object_size))
            return cli_ai_model_malformed(validator->ctx, "TFLite FlatBuffer field offset is outside its table");
    }

    return CL_SUCCESS;
}

static cl_error_t cli_ai_model_tflite_field(cli_ctx *ctx,
                                             const cli_ai_model_tflite_table_t *table,
                                             uint16_t field_index,
                                             uint64_t *field_offset,
                                             bool *present)
{
    uint64_t entry_offset;
    uint16_t vtable_field_offset;
    cl_error_t status;

    if (!ctx || !table || !field_offset || !present)
        return CL_ENULLARG;
    *present = false;
    entry_offset = (uint64_t)field_index * sizeof(uint16_t) + sizeof(uint32_t);
    if (entry_offset + sizeof(uint16_t) > table->vtable_size)
        return CL_SUCCESS;

    entry_offset += table->vtable_offset;
    status = cli_ai_model_tflite_get_u16(ctx, &entry_offset, &vtable_field_offset);
    if (status != CL_SUCCESS)
        return status;
    if (vtable_field_offset == 0)
        return CL_SUCCESS;
    if ((uint64_t)vtable_field_offset > (uint64_t)table->object_size - sizeof(uint32_t))
        return cli_ai_model_malformed(ctx, "TFLite FlatBuffer field value exceeds its table");

    *field_offset = table->offset + vtable_field_offset;
    *present      = true;
    return CL_SUCCESS;
}

static cl_error_t cli_ai_model_tflite_vector(cli_ai_model_tflite_validator_t *validator,
                                              uint64_t field_offset,
                                              uint32_t element_width,
                                              bool table_elements,
                                              uint32_t *count_out)
{
    uint64_t vector_offset;
    uint64_t element_offset;
    uint64_t target;
    uint32_t count;
    uint32_t i;
    cl_error_t status;

    if (element_width == 0)
        return CL_ENULLARG;
    status = cli_ai_model_tflite_uoffset(validator->ctx, validator->file_len, field_offset, &vector_offset);
    if (status != CL_SUCCESS)
        return status;
    if (vector_offset == 0) {
        if (count_out)
            *count_out = 0;
        return CL_SUCCESS;
    }

    if (vector_offset > validator->file_len || validator->file_len - vector_offset < sizeof(uint32_t))
        return cli_ai_model_malformed(validator->ctx, "TFLite FlatBuffer vector is truncated");
    element_offset = vector_offset;
    status         = cli_ai_model_tflite_get_u32(validator->ctx, &element_offset, &count);
    if (status != CL_SUCCESS)
        return status;
    if (count > (validator->file_len - vector_offset - sizeof(uint32_t)) / element_width)
        return cli_ai_model_malformed(validator->ctx, "TFLite FlatBuffer vector exceeds the input");
    if (count_out)
        *count_out = count;
    if (!table_elements)
        return CL_SUCCESS;
    if (count > CLI_AI_MODEL_TFLITE_MAX_TABLES - validator->tables)
        return cli_ai_model_malformed(validator->ctx, "TFLite FlatBuffer table vector exceeds the parser limit");

    for (i = 0; i < count; i++) {
        cli_ai_model_tflite_table_t table;

        element_offset = vector_offset + sizeof(uint32_t) + (uint64_t)i * element_width;
        status         = cli_ai_model_tflite_uoffset(validator->ctx,
                                                      validator->file_len,
                                                      element_offset,
                                                      &target);
        if (status != CL_SUCCESS)
            return status;
        if (target == 0)
            continue;
        status = cli_ai_model_tflite_table(validator, target, &table);
        if (status != CL_SUCCESS)
            return status;
    }

    return CL_SUCCESS;
}

static cl_error_t cli_ai_model_tflite_scalar_u8(cli_ai_model_tflite_validator_t *validator,
                                                 const cli_ai_model_tflite_table_t *table,
                                                 uint16_t field_index,
                                                 uint8_t default_value,
                                                 uint8_t *value,
                                                 bool *present)
{
    uint64_t field_offset = 0;
    cl_error_t status;

    if (!validator || !table || !value || !present)
        return CL_ENULLARG;
    status = cli_ai_model_tflite_field(validator->ctx, table, field_index, &field_offset, present);
    if (status != CL_SUCCESS || !*present) {
        if (status == CL_SUCCESS)
            *value = default_value;
        return status;
    }
    if (field_offset < table->offset || field_offset - table->offset >
                                               (uint64_t)table->object_size - sizeof(uint8_t) ||
        field_offset > validator->file_len || validator->file_len - field_offset < sizeof(uint8_t))
        return cli_ai_model_malformed(validator->ctx, "TFLite scalar byte field exceeds its table");
    return cli_ai_model_read(validator->ctx, &field_offset, value, sizeof(*value));
}

static cl_error_t cli_ai_model_tflite_scalar_u32(cli_ai_model_tflite_validator_t *validator,
                                                  const cli_ai_model_tflite_table_t *table,
                                                  uint16_t field_index,
                                                  uint32_t default_value,
                                                  uint32_t *value,
                                                  bool *present)
{
    uint64_t field_offset = 0;
    cl_error_t status;

    if (!validator || !table || !value || !present)
        return CL_ENULLARG;
    status = cli_ai_model_tflite_field(validator->ctx, table, field_index, &field_offset, present);
    if (status != CL_SUCCESS || !*present) {
        if (status == CL_SUCCESS)
            *value = default_value;
        return status;
    }
    if (field_offset < table->offset || field_offset - table->offset >
                                               (uint64_t)table->object_size - sizeof(uint32_t) ||
        field_offset > validator->file_len || validator->file_len - field_offset < sizeof(uint32_t))
        return cli_ai_model_malformed(validator->ctx, "TFLite scalar field exceeds its table");
    return cli_ai_model_tflite_get_u32(validator->ctx, &field_offset, value);
}

static cl_error_t cli_ai_model_tflite_signed_vector(cli_ai_model_tflite_validator_t *validator,
                                                     uint64_t field_offset,
                                                     uint32_t maximum_rank)
{
    uint64_t vector_offset;
    uint64_t element_offset;
    uint32_t count;
    uint32_t raw_dimension;
    uint32_t i;
    cl_error_t status;

    status = cli_ai_model_tflite_uoffset(validator->ctx, validator->file_len, field_offset, &vector_offset);
    if (status != CL_SUCCESS || vector_offset == 0)
        return status;
    if (vector_offset > validator->file_len || validator->file_len - vector_offset < sizeof(uint32_t))
        return cli_ai_model_malformed(validator->ctx, "TFLite signed vector is truncated");
    element_offset = vector_offset;
    status         = cli_ai_model_tflite_get_u32(validator->ctx, &element_offset, &count);
    if (status != CL_SUCCESS)
        return status;
    if (count > (validator->file_len - vector_offset - sizeof(uint32_t)) / sizeof(uint32_t))
        return cli_ai_model_malformed(validator->ctx, "TFLite signed vector exceeds the input");
    if (count > maximum_rank)
        return cli_ai_model_malformed(validator->ctx, "TFLite tensor rank exceeds the parser limit");

    for (i = 0; i < count; i++) {
        element_offset = vector_offset + sizeof(uint32_t) + (uint64_t)i * sizeof(uint32_t);
        status         = cli_ai_model_tflite_get_u32(validator->ctx, &element_offset, &raw_dimension);
        if (status != CL_SUCCESS)
            return status;
        /* TFLite uses signed int32 dimensions; -1 is the only negative
         * dimension reserved for an unknown shape component. */
        if (raw_dimension > INT32_MAX && raw_dimension != UINT32_MAX)
            return cli_ai_model_malformed(validator->ctx, "TFLite tensor dimension is outside int32 range");
    }
    return CL_SUCCESS;
}

static cl_error_t cli_ai_model_tflite_tensor_index_vector(cli_ai_model_tflite_validator_t *validator,
                                                           uint64_t field_offset,
                                                           uint32_t tensor_count,
                                                           bool allow_optional)
{
    uint64_t vector_offset;
    uint64_t element_offset;
    uint32_t count;
    uint32_t raw_index;
    uint32_t i;
    cl_error_t status;

    status = cli_ai_model_tflite_uoffset(validator->ctx, validator->file_len, field_offset, &vector_offset);
    if (status != CL_SUCCESS || vector_offset == 0)
        return status;
    if (vector_offset > validator->file_len || validator->file_len - vector_offset < sizeof(uint32_t))
        return cli_ai_model_malformed(validator->ctx, "TFLite tensor-index vector is truncated");
    element_offset = vector_offset;
    status         = cli_ai_model_tflite_get_u32(validator->ctx, &element_offset, &count);
    if (status != CL_SUCCESS)
        return status;
    if (count > (validator->file_len - vector_offset - sizeof(uint32_t)) / sizeof(uint32_t))
        return cli_ai_model_malformed(validator->ctx, "TFLite tensor-index vector exceeds the input");

    for (i = 0; i < count; i++) {
        element_offset = vector_offset + sizeof(uint32_t) + (uint64_t)i * sizeof(uint32_t);
        status         = cli_ai_model_tflite_get_u32(validator->ctx, &element_offset, &raw_index);
        if (status != CL_SUCCESS)
            return status;
        if (raw_index == UINT32_MAX && allow_optional)
            continue;
        if (raw_index > INT32_MAX || raw_index >= tensor_count)
            return cli_ai_model_malformed(validator->ctx, "TFLite tensor index exceeds the subgraph");
    }
    return CL_SUCCESS;
}

static cl_error_t cli_ai_model_tflite_tensor_table(cli_ai_model_tflite_validator_t *validator,
                                                    const cli_ai_model_tflite_table_t *table,
                                                    uint32_t buffer_count)
{
    uint64_t field_offset;
    uint32_t buffer_index;
    uint8_t tensor_type;
    bool present;
    cl_error_t status;

    status = cli_ai_model_tflite_field(validator->ctx, table, 0, &field_offset, &present);
    if (status != CL_SUCCESS)
        return status;
    if (present) {
        status = cli_ai_model_tflite_signed_vector(validator, field_offset, 64);
        if (status != CL_SUCCESS)
            return status;
    }

    status = cli_ai_model_tflite_scalar_u8(validator, table, 1, 0, &tensor_type, &present);
    if (status != CL_SUCCESS)
        return status;
    /* TensorType is an int8 enum in the schema. Keep the accepted range
     * bounded to the currently defined schema values; unknown enum bytes
     * must not silently turn a malformed model into a complete one. */
    if (present && tensor_type > CLI_AI_MODEL_TFLITE_MAX_TENSOR_TYPE)
        return cli_ai_model_malformed(validator->ctx, "TFLite tensor type is unsupported");

    status = cli_ai_model_tflite_scalar_u32(validator, table, 2, 0, &buffer_index, &present);
    if (status != CL_SUCCESS)
        return status;
    if (buffer_count == 0 || buffer_index >= buffer_count)
        return cli_ai_model_malformed(validator->ctx, "TFLite tensor buffer index exceeds the model");

    status = cli_ai_model_tflite_field(validator->ctx, table, 3, &field_offset, &present);
    if (status != CL_SUCCESS)
        return status;
    if (present) {
        status = cli_ai_model_tflite_string(validator, field_offset);
        if (status != CL_SUCCESS)
            return status;
    }
    status = cli_ai_model_tflite_field(validator->ctx, table, 7, &field_offset, &present);
    if (status != CL_SUCCESS)
        return status;
    if (present) {
        status = cli_ai_model_tflite_signed_vector(validator, field_offset, 64);
        if (status != CL_SUCCESS)
            return status;
    }
    return CL_SUCCESS;
}

static cl_error_t cli_ai_model_tflite_tensor_vector(cli_ai_model_tflite_validator_t *validator,
                                                     uint64_t field_offset,
                                                     uint32_t buffer_count,
                                                     uint32_t *count_out)
{
    uint64_t vector_offset;
    uint64_t element_offset;
    uint64_t target;
    uint32_t count;
    uint32_t i;
    cl_error_t status;

    status = cli_ai_model_tflite_uoffset(validator->ctx, validator->file_len, field_offset, &vector_offset);
    if (status != CL_SUCCESS || vector_offset == 0) {
        if (status == CL_SUCCESS && count_out)
            *count_out = 0;
        return status;
    }
    if (vector_offset > validator->file_len || validator->file_len - vector_offset < sizeof(uint32_t))
        return cli_ai_model_malformed(validator->ctx, "TFLite tensor vector is truncated");
    element_offset = vector_offset;
    status         = cli_ai_model_tflite_get_u32(validator->ctx, &element_offset, &count);
    if (status != CL_SUCCESS)
        return status;
    if (count > (validator->file_len - vector_offset - sizeof(uint32_t)) / sizeof(uint32_t))
        return cli_ai_model_malformed(validator->ctx, "TFLite tensor vector exceeds the input");
    if (count > CLI_AI_MODEL_TFLITE_MAX_TABLES - validator->tables)
        return cli_ai_model_malformed(validator->ctx, "TFLite tensor vector exceeds the parser limit");
    if (count_out)
        *count_out = count;

    for (i = 0; i < count; i++) {
        cli_ai_model_tflite_table_t table;

        element_offset = vector_offset + sizeof(uint32_t) + (uint64_t)i * sizeof(uint32_t);
        status         = cli_ai_model_tflite_uoffset(validator->ctx,
                                                      validator->file_len,
                                                      element_offset,
                                                      &target);
        if (status != CL_SUCCESS)
            return status;
        if (target == 0)
            return cli_ai_model_malformed(validator->ctx, "TFLite tensor vector contains a null table");
        status = cli_ai_model_tflite_table(validator, target, &table);
        if (status != CL_SUCCESS)
            return status;
        status = cli_ai_model_tflite_tensor_table(validator, &table, buffer_count);
        if (status != CL_SUCCESS)
            return status;
    }
    return CL_SUCCESS;
}

static cl_error_t cli_ai_model_tflite_operator_table(cli_ai_model_tflite_validator_t *validator,
                                                      const cli_ai_model_tflite_table_t *table,
                                                      uint32_t operator_code_count,
                                                      uint32_t tensor_count)
{
    uint64_t field_offset;
    uint32_t opcode_index;
    bool present;
    cl_error_t status;

    status = cli_ai_model_tflite_scalar_u32(validator, table, 0, 0, &opcode_index, &present);
    if (status != CL_SUCCESS)
        return status;
    if (operator_code_count == 0 || opcode_index >= operator_code_count)
        return cli_ai_model_malformed(validator->ctx, "TFLite operator code index exceeds the model");

    status = cli_ai_model_tflite_field(validator->ctx, table, 1, &field_offset, &present);
    if (status != CL_SUCCESS)
        return status;
    if (present) {
        status = cli_ai_model_tflite_tensor_index_vector(validator, field_offset, tensor_count, true);
        if (status != CL_SUCCESS)
            return status;
    }
    status = cli_ai_model_tflite_field(validator->ctx, table, 2, &field_offset, &present);
    if (status != CL_SUCCESS)
        return status;
    if (present) {
        status = cli_ai_model_tflite_tensor_index_vector(validator, field_offset, tensor_count, false);
        if (status != CL_SUCCESS)
            return status;
    }
    return CL_SUCCESS;
}

static cl_error_t cli_ai_model_tflite_operator_vector(cli_ai_model_tflite_validator_t *validator,
                                                       uint64_t field_offset,
                                                       uint32_t operator_code_count,
                                                       uint32_t tensor_count)
{
    uint64_t vector_offset;
    uint64_t element_offset;
    uint64_t target;
    uint32_t count;
    uint32_t i;
    cl_error_t status;

    status = cli_ai_model_tflite_uoffset(validator->ctx, validator->file_len, field_offset, &vector_offset);
    if (status != CL_SUCCESS || vector_offset == 0)
        return status;
    if (vector_offset > validator->file_len || validator->file_len - vector_offset < sizeof(uint32_t))
        return cli_ai_model_malformed(validator->ctx, "TFLite operator vector is truncated");
    element_offset = vector_offset;
    status         = cli_ai_model_tflite_get_u32(validator->ctx, &element_offset, &count);
    if (status != CL_SUCCESS)
        return status;
    if (count > (validator->file_len - vector_offset - sizeof(uint32_t)) / sizeof(uint32_t))
        return cli_ai_model_malformed(validator->ctx, "TFLite operator vector exceeds the input");
    if (count > CLI_AI_MODEL_TFLITE_MAX_TABLES - validator->tables)
        return cli_ai_model_malformed(validator->ctx, "TFLite operator vector exceeds the parser limit");

    for (i = 0; i < count; i++) {
        cli_ai_model_tflite_table_t table;

        element_offset = vector_offset + sizeof(uint32_t) + (uint64_t)i * sizeof(uint32_t);
        status         = cli_ai_model_tflite_uoffset(validator->ctx,
                                                      validator->file_len,
                                                      element_offset,
                                                      &target);
        if (status != CL_SUCCESS)
            return status;
        if (target == 0)
            return cli_ai_model_malformed(validator->ctx, "TFLite operator vector contains a null table");
        status = cli_ai_model_tflite_table(validator, target, &table);
        if (status != CL_SUCCESS)
            return status;
        status = cli_ai_model_tflite_operator_table(validator, &table, operator_code_count, tensor_count);
        if (status != CL_SUCCESS)
            return status;
    }
    return CL_SUCCESS;
}

static cl_error_t cli_ai_model_tflite_subgraph_table(cli_ai_model_tflite_validator_t *validator,
                                                      const cli_ai_model_tflite_table_t *table,
                                                      uint32_t operator_code_count,
                                                      uint32_t buffer_count)
{
    uint64_t field_offset;
    uint32_t tensor_count;
    bool present;
    cl_error_t status;

    tensor_count = 0;
    status       = cli_ai_model_tflite_field(validator->ctx, table, 0, &field_offset, &present);
    if (status != CL_SUCCESS)
        return status;
    if (present) {
        status = cli_ai_model_tflite_tensor_vector(validator, field_offset, buffer_count, &tensor_count);
        if (status != CL_SUCCESS)
            return status;
    }

    status = cli_ai_model_tflite_field(validator->ctx, table, 1, &field_offset, &present);
    if (status != CL_SUCCESS)
        return status;
    if (present) {
        status = cli_ai_model_tflite_tensor_index_vector(validator, field_offset, tensor_count, false);
        if (status != CL_SUCCESS)
            return status;
    }
    status = cli_ai_model_tflite_field(validator->ctx, table, 2, &field_offset, &present);
    if (status != CL_SUCCESS)
        return status;
    if (present) {
        status = cli_ai_model_tflite_tensor_index_vector(validator, field_offset, tensor_count, false);
        if (status != CL_SUCCESS)
            return status;
    }
    status = cli_ai_model_tflite_field(validator->ctx, table, 3, &field_offset, &present);
    if (status != CL_SUCCESS)
        return status;
    if (present) {
        status = cli_ai_model_tflite_operator_vector(validator, field_offset, operator_code_count, tensor_count);
        if (status != CL_SUCCESS)
            return status;
    }
    status = cli_ai_model_tflite_field(validator->ctx, table, 4, &field_offset, &present);
    if (status != CL_SUCCESS)
        return status;
    if (present)
        return cli_ai_model_tflite_string(validator, field_offset);
    return CL_SUCCESS;
}

static cl_error_t cli_ai_model_tflite_operator_code_vector(cli_ai_model_tflite_validator_t *validator,
                                                            uint64_t field_offset,
                                                            uint32_t *count_out)
{
    uint64_t vector_offset;
    uint64_t element_offset;
    uint64_t target;
    uint32_t count;
    uint32_t builtin_code;
    uint32_t version;
    uint32_t i;
    bool present;
    cl_error_t status;

    status = cli_ai_model_tflite_uoffset(validator->ctx, validator->file_len, field_offset, &vector_offset);
    if (status != CL_SUCCESS || vector_offset == 0) {
        if (status == CL_SUCCESS && count_out)
            *count_out = 0;
        return status;
    }
    if (vector_offset > validator->file_len || validator->file_len - vector_offset < sizeof(uint32_t))
        return cli_ai_model_malformed(validator->ctx, "TFLite operator-code vector is truncated");
    element_offset = vector_offset;
    status         = cli_ai_model_tflite_get_u32(validator->ctx, &element_offset, &count);
    if (status != CL_SUCCESS)
        return status;
    if (count > (validator->file_len - vector_offset - sizeof(uint32_t)) / sizeof(uint32_t))
        return cli_ai_model_malformed(validator->ctx, "TFLite operator-code vector exceeds the input");
    if (count > CLI_AI_MODEL_TFLITE_MAX_TABLES - validator->tables)
        return cli_ai_model_malformed(validator->ctx, "TFLite operator-code vector exceeds the parser limit");
    if (count_out)
        *count_out = count;

    for (i = 0; i < count; i++) {
        cli_ai_model_tflite_table_t table;

        element_offset = vector_offset + sizeof(uint32_t) + (uint64_t)i * sizeof(uint32_t);
        status         = cli_ai_model_tflite_uoffset(validator->ctx,
                                                      validator->file_len,
                                                      element_offset,
                                                      &target);
        if (status != CL_SUCCESS)
            return status;
        if (target == 0)
            return cli_ai_model_malformed(validator->ctx, "TFLite operator-code vector contains a null table");
        status = cli_ai_model_tflite_table(validator, target, &table);
        if (status != CL_SUCCESS)
            return status;

        status = cli_ai_model_tflite_scalar_u32(validator, &table, 2, 1, &version, &present);
        if (status != CL_SUCCESS)
            return status;
        if (present && (version == 0 || version > INT32_MAX))
            return cli_ai_model_malformed(validator->ctx, "TFLite operator-code version is invalid");
        status = cli_ai_model_tflite_scalar_u32(validator, &table, 3, 0, &builtin_code, &present);
        if (status != CL_SUCCESS)
            return status;
        if (present && builtin_code > INT32_MAX)
            return cli_ai_model_malformed(validator->ctx, "TFLite builtin operator code is outside int32 range");
        status = cli_ai_model_tflite_field(validator->ctx, &table, 1, &element_offset, &present);
        if (status != CL_SUCCESS)
            return status;
        if (present) {
            status = cli_ai_model_tflite_string(validator, element_offset);
            if (status != CL_SUCCESS)
                return status;
        }
    }
    return CL_SUCCESS;
}

static cl_error_t cli_ai_model_tflite_subgraph_vector(cli_ai_model_tflite_validator_t *validator,
                                                       uint64_t field_offset,
                                                       uint32_t operator_code_count,
                                                       uint32_t buffer_count,
                                                       uint32_t *count_out)
{
    uint64_t vector_offset;
    uint64_t element_offset;
    uint64_t target;
    uint32_t count;
    uint32_t i;
    cl_error_t status;

    status = cli_ai_model_tflite_uoffset(validator->ctx, validator->file_len, field_offset, &vector_offset);
    if (status != CL_SUCCESS || vector_offset == 0) {
        if (status == CL_SUCCESS && count_out)
            *count_out = 0;
        return status;
    }
    if (vector_offset > validator->file_len || validator->file_len - vector_offset < sizeof(uint32_t))
        return cli_ai_model_malformed(validator->ctx, "TFLite subgraph vector is truncated");
    element_offset = vector_offset;
    status         = cli_ai_model_tflite_get_u32(validator->ctx, &element_offset, &count);
    if (status != CL_SUCCESS)
        return status;
    if (count > (validator->file_len - vector_offset - sizeof(uint32_t)) / sizeof(uint32_t))
        return cli_ai_model_malformed(validator->ctx, "TFLite subgraph vector exceeds the input");
    if (count > CLI_AI_MODEL_TFLITE_MAX_TABLES - validator->tables)
        return cli_ai_model_malformed(validator->ctx, "TFLite subgraph vector exceeds the parser limit");
    if (count_out)
        *count_out = count;

    for (i = 0; i < count; i++) {
        cli_ai_model_tflite_table_t table;

        element_offset = vector_offset + sizeof(uint32_t) + (uint64_t)i * sizeof(uint32_t);
        status         = cli_ai_model_tflite_uoffset(validator->ctx,
                                                      validator->file_len,
                                                      element_offset,
                                                      &target);
        if (status != CL_SUCCESS)
            return status;
        if (target == 0)
            return cli_ai_model_malformed(validator->ctx, "TFLite subgraph vector contains a null table");
        status = cli_ai_model_tflite_table(validator, target, &table);
        if (status != CL_SUCCESS)
            return status;
        status = cli_ai_model_tflite_subgraph_table(validator, &table, operator_code_count, buffer_count);
        if (status != CL_SUCCESS)
            return status;
    }
    return CL_SUCCESS;
}

static cl_error_t cli_ai_model_tflite_buffer_vector(cli_ai_model_tflite_validator_t *validator,
                                                     uint64_t field_offset,
                                                     uint32_t *count_out)
{
    uint64_t vector_offset;
    uint64_t element_offset;
    uint64_t target;
    uint64_t data_offset;
    uint32_t count;
    uint32_t i;
    bool present;
    cl_error_t status;

    status = cli_ai_model_tflite_uoffset(validator->ctx, validator->file_len, field_offset, &vector_offset);
    if (status != CL_SUCCESS)
        return status;
    if (vector_offset == 0) {
        if (count_out)
            *count_out = 0;
        return CL_SUCCESS;
    }
    if (vector_offset > validator->file_len || validator->file_len - vector_offset < sizeof(uint32_t))
        return cli_ai_model_malformed(validator->ctx, "TFLite buffer vector is truncated");

    element_offset = vector_offset;
    status         = cli_ai_model_tflite_get_u32(validator->ctx, &element_offset, &count);
    if (status != CL_SUCCESS)
        return status;
    if (count > (validator->file_len - vector_offset - sizeof(uint32_t)) / sizeof(uint32_t))
        return cli_ai_model_malformed(validator->ctx, "TFLite buffer vector exceeds the input");
    if (count_out)
        *count_out = count;
    if (count > CLI_AI_MODEL_TFLITE_MAX_TABLES - validator->tables)
        return cli_ai_model_malformed(validator->ctx, "TFLite buffer vector exceeds the parser limit");

    for (i = 0; i < count; i++) {
        cli_ai_model_tflite_table_t table;

        element_offset = vector_offset + sizeof(uint32_t) + (uint64_t)i * sizeof(uint32_t);
        status         = cli_ai_model_tflite_uoffset(validator->ctx,
                                                      validator->file_len,
                                                      element_offset,
                                                      &target);
        if (status != CL_SUCCESS)
            return status;
        if (target == 0)
            continue;
        status = cli_ai_model_tflite_table(validator, target, &table);
        if (status != CL_SUCCESS)
            return status;

        /* Buffer.data is a scalar byte vector. Validate its complete range so
         * a recognized model cannot claim a payload outside the FlatBuffer and
         * still be treated as structurally complete. */
        status = cli_ai_model_tflite_field(validator->ctx, &table, 0, &data_offset, &present);
        if (status != CL_SUCCESS)
            return status;
        if (present) {
            status = cli_ai_model_tflite_vector(validator, data_offset, sizeof(uint8_t), false, NULL);
            if (status != CL_SUCCESS)
                return status;
        }
    }

    return CL_SUCCESS;
}

static cl_error_t cli_ai_model_tflite_index_vector(cli_ai_model_tflite_validator_t *validator,
                                                    uint64_t field_offset,
                                                    uint32_t limit)
{
    uint64_t vector_offset;
    uint64_t element_offset;
    uint32_t count;
    uint32_t raw_index;
    uint32_t i;
    cl_error_t status;

    status = cli_ai_model_tflite_uoffset(validator->ctx, validator->file_len, field_offset, &vector_offset);
    if (status != CL_SUCCESS)
        return status;
    if (vector_offset == 0)
        return CL_SUCCESS;
    if (vector_offset > validator->file_len || validator->file_len - vector_offset < sizeof(uint32_t))
        return cli_ai_model_malformed(validator->ctx, "TFLite FlatBuffer index vector is truncated");

    element_offset = vector_offset;
    status         = cli_ai_model_tflite_get_u32(validator->ctx, &element_offset, &count);
    if (status != CL_SUCCESS)
        return status;
    if (count > (validator->file_len - vector_offset - sizeof(uint32_t)) / sizeof(uint32_t))
        return cli_ai_model_malformed(validator->ctx, "TFLite FlatBuffer index vector exceeds the input");

    for (i = 0; i < count; i++) {
        element_offset = vector_offset + sizeof(uint32_t) + (uint64_t)i * sizeof(uint32_t);
        status         = cli_ai_model_tflite_get_u32(validator->ctx, &element_offset, &raw_index);
        if (status != CL_SUCCESS)
            return status;
        /* The schema declares metadata_buffer as [int], not [uint]. Decode
         * the signed range explicitly before comparing it with the buffers
         * vector count; a negative index must never become a large valid
         * buffer reference through an implementation-defined cast. */
        if (raw_index > INT32_MAX)
            return cli_ai_model_malformed(validator->ctx, "TFLite metadata_buffer index is negative");
        if (raw_index >= limit)
            return cli_ai_model_malformed(validator->ctx, "TFLite metadata_buffer index exceeds the buffers vector");
    }

    return CL_SUCCESS;
}

static cl_error_t cli_ai_model_tflite_string(cli_ai_model_tflite_validator_t *validator,
                                              uint64_t field_offset)
{
    uint64_t string_offset;
    uint64_t end;
    uint32_t length;
    uint8_t terminator;
    cl_error_t status;

    status = cli_ai_model_tflite_uoffset(validator->ctx,
                                         validator->file_len,
                                         field_offset,
                                         &string_offset);
    if (status != CL_SUCCESS || string_offset == 0)
        return status;
    if (string_offset > validator->file_len || validator->file_len - string_offset < sizeof(uint32_t))
        return cli_ai_model_malformed(validator->ctx, "TFLite FlatBuffer string is truncated");

    end    = string_offset;
    status = cli_ai_model_tflite_get_u32(validator->ctx, &end, &length);
    if (status != CL_SUCCESS)
        return status;
    if ((uint64_t)length >= validator->file_len - string_offset - sizeof(uint32_t))
        return cli_ai_model_malformed(validator->ctx, "TFLite FlatBuffer string exceeds the input");

    end = string_offset + sizeof(uint32_t) + length;
    status = cli_ai_model_read(validator->ctx, &end, &terminator, sizeof(terminator));
    if (status != CL_SUCCESS)
        return status;
    if (terminator != '\0')
        return cli_ai_model_malformed(validator->ctx, "TFLite FlatBuffer string is not terminated");
    return CL_SUCCESS;
}

static cl_error_t cli_ai_model_parse_tflite(cli_ctx *ctx)
{
    cli_ai_model_tflite_validator_t validator;
    cli_ai_model_tflite_table_t model;
    uint64_t offset;
    uint64_t field_offset;
    uint32_t subgraphs;
    uint32_t operator_codes = 0;
    uint32_t buffers = 0;
    uint32_t root_offset;
    uint8_t identifier[sizeof("TFL3") - 1];
    bool present;
    cl_error_t status;

    if (!ctx || !ctx->fmap)
        return CL_ENULLARG;
    validator.ctx      = ctx;
    validator.file_len = (uint64_t)ctx->fmap->len;
    validator.tables   = 0;

    if (validator.file_len < 8)
        return cli_ai_model_malformed(ctx, "TFLite FlatBuffer header is truncated");
    offset = 4;
    status = cli_ai_model_read(ctx, &offset, identifier, sizeof(identifier));
    if (status != CL_SUCCESS)
        return status;
    if (memcmp(identifier, "TFL3", sizeof(identifier)) != 0)
        return cli_ai_model_malformed(ctx, "TFLite FlatBuffer identifier is invalid");

    offset = 0;
    status = cli_ai_model_tflite_get_u32(ctx, &offset, &root_offset);
    if (status != CL_SUCCESS)
        return status;
    if (root_offset < 8 || (uint64_t)root_offset > validator.file_len - sizeof(uint32_t))
        return cli_ai_model_malformed(ctx, "TFLite FlatBuffer root table offset is invalid");
    status = cli_ai_model_tflite_table(&validator, root_offset, &model);
    if (status != CL_SUCCESS)
        return status;

    /* Model fields are version, operator_codes, subgraphs, description,
     * buffers, metadata_buffer, metadata, signature_defs,
     * external_buffer_groups, and external_buffers. */
    status = cli_ai_model_tflite_field(ctx, &model, 1, &field_offset, &present);
    if (status != CL_SUCCESS)
        return status;
    if (present) {
        status = cli_ai_model_tflite_operator_code_vector(&validator, field_offset, &operator_codes);
        if (status != CL_SUCCESS)
            return status;
    }
    status = cli_ai_model_tflite_field(ctx, &model, 3, &field_offset, &present);
    if (status != CL_SUCCESS)
        return status;
    if (present) {
        status = cli_ai_model_tflite_string(&validator, field_offset);
        if (status != CL_SUCCESS)
            return status;
    }
    status = cli_ai_model_tflite_field(ctx, &model, 4, &field_offset, &present);
    if (status != CL_SUCCESS)
        return status;
    if (present) {
        status = cli_ai_model_tflite_buffer_vector(&validator, field_offset, &buffers);
        if (status != CL_SUCCESS)
            return status;
    }

    status = cli_ai_model_tflite_field(ctx, &model, 2, &field_offset, &present);
    if (status != CL_SUCCESS)
        return status;
    if (!present)
        return cli_ai_model_malformed(ctx, "TFLite model has no subgraph vector");
    status = cli_ai_model_tflite_subgraph_vector(&validator,
                                                  field_offset,
                                                  operator_codes,
                                                  buffers,
                                                  &subgraphs);
    if (status != CL_SUCCESS)
        return status;
    if (subgraphs == 0)
        return cli_ai_model_malformed(ctx, "TFLite model has no subgraphs");

    status = cli_ai_model_tflite_field(ctx, &model, 5, &field_offset, &present);
    if (status != CL_SUCCESS)
        return status;
    if (present) {
        /* Model.metadata_buffer is a vector of scalar int32 buffer indices,
         * not a vector of table offsets. Treating its values as uoffsets can
         * reject a valid model or walk into attacker-controlled table data. */
        status = cli_ai_model_tflite_index_vector(&validator, field_offset, buffers);
        if (status != CL_SUCCESS)
            return status;
    }
    status = cli_ai_model_tflite_field(ctx, &model, 6, &field_offset, &present);
    if (status != CL_SUCCESS)
        return status;
    if (present) {
        status = cli_ai_model_tflite_vector(&validator, field_offset, sizeof(uint32_t), true, NULL);
        if (status != CL_SUCCESS)
            return status;
    }
    status = cli_ai_model_tflite_field(ctx, &model, 7, &field_offset, &present);
    if (status != CL_SUCCESS)
        return status;
    if (present) {
        status = cli_ai_model_tflite_vector(&validator, field_offset, sizeof(uint32_t), true, NULL);
        if (status != CL_SUCCESS)
            return status;
    }
    status = cli_ai_model_tflite_field(ctx, &model, 8, &field_offset, &present);
    if (status != CL_SUCCESS)
        return status;
    if (present) {
        status = cli_ai_model_tflite_vector(&validator, field_offset, sizeof(uint32_t), true, NULL);
        if (status != CL_SUCCESS)
            return status;
    }
    status = cli_ai_model_tflite_field(ctx, &model, 9, &field_offset, &present);
    if (status != CL_SUCCESS)
        return status;
    if (present) {
        status = cli_ai_model_tflite_vector(&validator, field_offset, sizeof(uint32_t), true, NULL);
        if (status != CL_SUCCESS)
            return status;
    }

    return CL_SUCCESS;
}

/* ONNX ModelProto is a protobuf message.  Walk its wire representation
 * directly from the fmap: length-delimited strings and tensor raw_data are
 * skipped after checked range validation, while known message-bearing paths
 * are recursively validated.  This provides structural admission without
 * allocating a model-sized buffer or interpreting model operators. */
#define CLI_AI_MODEL_ONNX_MAX_FIELDS 1048576U
#define CLI_AI_MODEL_ONNX_MAX_DEPTH 64U
#define CLI_AI_MODEL_ONNX_MAX_TENSOR_DATA_TYPE 28U
#define CLI_AI_MODEL_ONNX_MAX_ATTRIBUTE_TYPE 14U

enum cli_ai_model_onnx_message_kind {
    CLI_AI_MODEL_ONNX_MODEL,
    CLI_AI_MODEL_ONNX_GRAPH,
    CLI_AI_MODEL_ONNX_NODE,
    CLI_AI_MODEL_ONNX_ATTRIBUTE,
    CLI_AI_MODEL_ONNX_TENSOR,
    CLI_AI_MODEL_ONNX_SPARSE_TENSOR,
    CLI_AI_MODEL_ONNX_OPERATOR_SET,
    CLI_AI_MODEL_ONNX_METADATA,
    /* A known length-delimited message whose full schema is outside this
     * structural walk. Keep range and wire validation without applying a
     * different message's field-number rules to its payload. */
    CLI_AI_MODEL_ONNX_OPAQUE,
};

typedef struct cli_ai_model_onnx_validator {
    cli_ctx *ctx;
    uint64_t file_len;
    uint32_t fields;
} cli_ai_model_onnx_validator_t;

static cl_error_t cli_ai_model_onnx_varint(cli_ai_model_onnx_validator_t *validator,
                                            uint64_t *offset,
                                            uint64_t end,
                                            uint64_t *value)
{
    uint64_t result = 0;
    uint64_t shift  = 0;
    uint8_t byte;
    unsigned int i;
    cl_error_t status;

    if (!validator || !offset || !value || *offset > end || end > validator->file_len)
        return CL_ENULLARG;
    for (i = 0; i < 10; i++) {
        if (*offset >= end)
            return cli_ai_model_malformed(validator->ctx, "ONNX protobuf varint is truncated");
        status = cli_ai_model_read(validator->ctx, offset, &byte, sizeof(byte));
        if (status != CL_SUCCESS)
            return status;
        if (i == 9 && byte > 1)
            return cli_ai_model_malformed(validator->ctx, "ONNX protobuf varint overflows");
        result |= (uint64_t)(byte & 0x7fU) << shift;
        if ((byte & 0x80U) == 0) {
            *value = result;
            return CL_SUCCESS;
        }
        shift += 7;
    }

    return cli_ai_model_malformed(validator->ctx, "ONNX protobuf varint is too long");
}

static bool cli_ai_model_onnx_message_field(enum cli_ai_model_onnx_message_kind kind,
                                             uint32_t field)
{
    switch (kind) {
        case CLI_AI_MODEL_ONNX_MODEL:
            return field == 7 || field == 8 || field == 14 || field == 20 || field == 25 ||
                   field == 26;
        case CLI_AI_MODEL_ONNX_GRAPH:
            return field == 1 || field == 5 || field == 11 || field == 12 || field == 13 ||
                   field == 14 || field == 15 || field == 16;
        case CLI_AI_MODEL_ONNX_NODE:
            return field == 5 || field == 9 || field == 10;
        case CLI_AI_MODEL_ONNX_ATTRIBUTE:
            return field == 5 || field == 6 || field == 10 || field == 11 || field == 14 ||
                   field == 15 || field == 22 || field == 23;
        case CLI_AI_MODEL_ONNX_TENSOR:
            return field == 3 || field == 13 || field == 16;
        case CLI_AI_MODEL_ONNX_SPARSE_TENSOR:
            return field == 1 || field == 2;
        case CLI_AI_MODEL_ONNX_OPERATOR_SET:
        case CLI_AI_MODEL_ONNX_METADATA:
        case CLI_AI_MODEL_ONNX_OPAQUE:
            return false;
    }
    return false;
}

static enum cli_ai_model_onnx_message_kind cli_ai_model_onnx_child_kind(
    enum cli_ai_model_onnx_message_kind kind,
    uint32_t field)
{
    switch (kind) {
        case CLI_AI_MODEL_ONNX_MODEL:
            if (field == 7)
                return CLI_AI_MODEL_ONNX_GRAPH;
            if (field == 8)
                return CLI_AI_MODEL_ONNX_OPERATOR_SET;
            return CLI_AI_MODEL_ONNX_OPAQUE;
        case CLI_AI_MODEL_ONNX_GRAPH:
            if (field == 1)
                return CLI_AI_MODEL_ONNX_NODE;
            if (field == 5)
                return CLI_AI_MODEL_ONNX_TENSOR;
            if (field == 15)
                return CLI_AI_MODEL_ONNX_SPARSE_TENSOR;
            return CLI_AI_MODEL_ONNX_OPAQUE;
        case CLI_AI_MODEL_ONNX_ATTRIBUTE:
            if (field == 5 || field == 10)
                return CLI_AI_MODEL_ONNX_TENSOR;
            if (field == 6 || field == 11)
                return CLI_AI_MODEL_ONNX_GRAPH;
            if (field == 22 || field == 23)
                return CLI_AI_MODEL_ONNX_SPARSE_TENSOR;
            return CLI_AI_MODEL_ONNX_OPAQUE;
        case CLI_AI_MODEL_ONNX_NODE:
            if (field == 5)
                return CLI_AI_MODEL_ONNX_ATTRIBUTE;
            return CLI_AI_MODEL_ONNX_OPAQUE;
        case CLI_AI_MODEL_ONNX_TENSOR:
            return CLI_AI_MODEL_ONNX_OPAQUE;
        case CLI_AI_MODEL_ONNX_SPARSE_TENSOR:
            if (field == 1 || field == 2)
                return CLI_AI_MODEL_ONNX_TENSOR;
            return CLI_AI_MODEL_ONNX_OPAQUE;
        case CLI_AI_MODEL_ONNX_OPERATOR_SET:
        case CLI_AI_MODEL_ONNX_METADATA:
        case CLI_AI_MODEL_ONNX_OPAQUE:
            return CLI_AI_MODEL_ONNX_OPAQUE;
    }
    return CLI_AI_MODEL_ONNX_METADATA;
}

static bool cli_ai_model_onnx_wire_matches(enum cli_ai_model_onnx_message_kind kind,
                                           uint32_t field,
                                           uint32_t wire)
{
    if (kind == CLI_AI_MODEL_ONNX_MODEL) {
        if (field == 1 || field == 5)
            return wire == 0;
        if (field == 2 || field == 3 || field == 4 || field == 6 || field == 7 ||
            field == 8 || field == 14 || field == 20 || field == 25 || field == 26)
            return wire == 2;
    } else if (kind == CLI_AI_MODEL_ONNX_OPERATOR_SET) {
        if (field == 1)
            return wire == 2;
        if (field == 2)
            return wire == 0;
    } else if (kind == CLI_AI_MODEL_ONNX_GRAPH) {
        if (field == 1 || field == 2 || field == 5 || field == 10 || field == 11 ||
            field == 12 || field == 13 || field == 14 || field == 15 || field == 16)
            return wire == 2;
    } else if (kind == CLI_AI_MODEL_ONNX_NODE) {
        if (field == 1 || field == 2 || field == 3 || field == 4 || field == 5 ||
            field == 6 || field == 7 || field == 8 || field == 9 || field == 10)
            return wire == 2;
    } else if (kind == CLI_AI_MODEL_ONNX_ATTRIBUTE) {
        if (field == 1 || field == 4 || field == 5 || field == 6 || field == 9 ||
            field == 10 || field == 11 || field == 13 || field == 14 || field == 15 ||
            field == 21 || field == 22 || field == 23)
            return wire == 2;
        if (field == 2)
            return wire == 5;
        if (field == 3 || field == 20)
            return wire == 0;
        if (field == 7)
            return wire == 2 || wire == 5;
        if (field == 8)
            return wire == 0 || wire == 2;
    } else if (kind == CLI_AI_MODEL_ONNX_TENSOR) {
        if (field == 1 || field == 5 || field == 7 || field == 11)
            return wire == 0 || wire == 2;
        if (field == 2 || field == 14)
            return wire == 0;
        if (field == 3 || field == 6 || field == 8 || field == 9 || field == 12 ||
            field == 13 || field == 16)
            return wire == 2;
        if (field == 4)
            return wire == 2 || wire == 5;
        if (field == 10)
            return wire == 1 || wire == 2;
    } else if (kind == CLI_AI_MODEL_ONNX_SPARSE_TENSOR) {
        if (field == 1 || field == 2)
            return wire == 2;
        if (field == 3)
            return wire == 0 || wire == 2;
    } else if (kind == CLI_AI_MODEL_ONNX_METADATA) {
        if (field == 1 || field == 2)
            return wire == 2;
    }
    return true;
}

static cl_error_t cli_ai_model_onnx_message(cli_ai_model_onnx_validator_t *validator,
                                             uint64_t start,
                                             uint64_t end,
                                             enum cli_ai_model_onnx_message_kind kind,
                                             unsigned int depth)
{
    uint64_t offset = start;
    uint64_t key;
    uint64_t length;
    uint64_t child_end;
    uint32_t field;
    uint32_t wire;
    uint64_t i;
    bool has_ir_version = false;
    bool has_opset_import = false;
    bool has_graph = false;
    bool has_opset_version = false;
    bool has_attribute_name = false;
    bool has_tensor_data_type = false;
    cl_error_t status;

    if (!validator || start > end || end > validator->file_len)
        return CL_ENULLARG;
    if (depth > CLI_AI_MODEL_ONNX_MAX_DEPTH)
        return cli_ai_model_malformed(validator->ctx, "ONNX protobuf nesting is too deep");

    while (offset < end) {
        if (validator->fields >= CLI_AI_MODEL_ONNX_MAX_FIELDS)
            return cli_ai_model_malformed(validator->ctx, "ONNX protobuf field count exceeds the parser limit");
        validator->fields++;
        status = cli_ai_model_onnx_varint(validator, &offset, end, &key);
        if (status != CL_SUCCESS)
            return status;
        if ((key >> 3) > 0x1fffffffU)
            return cli_ai_model_malformed(validator->ctx, "ONNX protobuf field number is invalid");
        field = (uint32_t)(key >> 3);
        wire  = (uint32_t)(key & 7U);
        if (field == 0 || wire == 3 || wire == 4 || wire > 5)
            return cli_ai_model_malformed(validator->ctx, "ONNX protobuf field wire type is invalid");
        if (!cli_ai_model_onnx_wire_matches(kind, field, wire))
            return cli_ai_model_malformed(validator->ctx, "ONNX protobuf field has an invalid wire type");

        if (kind == CLI_AI_MODEL_ONNX_MODEL) {
            if (field == 1 && wire == 0)
                has_ir_version = true;
            else if (field == 8 && wire == 2)
                has_opset_import = true;
            else if (field == 7 && wire == 2)
                has_graph = true;
        } else if (kind == CLI_AI_MODEL_ONNX_OPERATOR_SET && field == 2 && wire == 0) {
            has_opset_version = true;
        } else if (kind == CLI_AI_MODEL_ONNX_ATTRIBUTE && field == 1 && wire == 2) {
            has_attribute_name = true;
        } else if (kind == CLI_AI_MODEL_ONNX_TENSOR && field == 2 && wire == 0) {
            has_tensor_data_type = true;
        }

        switch (wire) {
            case 0:
                status = cli_ai_model_onnx_varint(validator, &offset, end, &i);
                if (status != CL_SUCCESS)
                    return status;
                if (kind == CLI_AI_MODEL_ONNX_ATTRIBUTE && field == 20 &&
                    i > CLI_AI_MODEL_ONNX_MAX_ATTRIBUTE_TYPE)
                    return cli_ai_model_malformed(validator->ctx, "ONNX AttributeProto type is invalid");
                if (kind == CLI_AI_MODEL_ONNX_TENSOR && field == 2 &&
                    i > CLI_AI_MODEL_ONNX_MAX_TENSOR_DATA_TYPE)
                    return cli_ai_model_malformed(validator->ctx, "ONNX TensorProto data type is invalid");
                if (kind == CLI_AI_MODEL_ONNX_TENSOR && field == 14 && i > 1)
                    return cli_ai_model_malformed(validator->ctx, "ONNX TensorProto data location is invalid");
                break;
            case 1:
                if (end - offset < sizeof(uint64_t))
                    return cli_ai_model_malformed(validator->ctx, "ONNX protobuf fixed64 field is truncated");
                status = cli_ai_model_skip(validator->ctx, &offset, sizeof(uint64_t));
                if (status != CL_SUCCESS)
                    return status;
                break;
            case 2:
                status = cli_ai_model_onnx_varint(validator, &offset, end, &length);
                if (status != CL_SUCCESS)
                    return status;
                if (length > end - offset)
                    return cli_ai_model_malformed(validator->ctx, "ONNX protobuf field exceeds the input");
                child_end = offset + length;
                if (cli_ai_model_onnx_message_field(kind, field)) {
                    status = cli_ai_model_onnx_message(validator,
                                                       offset,
                                                       child_end,
                                                       cli_ai_model_onnx_child_kind(kind, field),
                                                       depth + 1);
                    if (status != CL_SUCCESS)
                        return status;
                }
                status = cli_ai_model_skip(validator->ctx, &offset, length);
                if (status != CL_SUCCESS)
                    return status;
                break;
            case 5:
                if (end - offset < sizeof(uint32_t))
                    return cli_ai_model_malformed(validator->ctx, "ONNX protobuf fixed32 field is truncated");
                status = cli_ai_model_skip(validator->ctx, &offset, sizeof(uint32_t));
                if (status != CL_SUCCESS)
                    return status;
                break;
            default:
                return cli_ai_model_malformed(validator->ctx, "ONNX protobuf field wire type is unsupported");
        }
    }

    if (kind == CLI_AI_MODEL_ONNX_MODEL &&
        (!has_ir_version || !has_opset_import || !has_graph))
        return cli_ai_model_malformed(validator->ctx, "ONNX ModelProto is missing a required field");
    if (kind == CLI_AI_MODEL_ONNX_OPERATOR_SET && !has_opset_version)
        return cli_ai_model_malformed(validator->ctx, "ONNX OperatorSetIdProto is missing its version");
    if (kind == CLI_AI_MODEL_ONNX_ATTRIBUTE && !has_attribute_name)
        return cli_ai_model_malformed(validator->ctx, "ONNX AttributeProto is missing its name");
    if (kind == CLI_AI_MODEL_ONNX_TENSOR && !has_tensor_data_type)
        return cli_ai_model_malformed(validator->ctx, "ONNX TensorProto is missing its data type");
    return CL_SUCCESS;
}

static cl_error_t cli_ai_model_parse_onnx(cli_ctx *ctx)
{
    cli_ai_model_onnx_validator_t validator;

    if (!ctx || !ctx->fmap)
        return CL_ENULLARG;
    validator.ctx      = ctx;
    validator.file_len = (uint64_t)ctx->fmap->len;
    validator.fields   = 0;
    return cli_ai_model_onnx_message(&validator,
                                     0,
                                     validator.file_len,
                                     CLI_AI_MODEL_ONNX_MODEL,
                                     0);
}

static cl_error_t cli_ai_model_parse_gguf(cli_ctx *ctx, uint64_t offset)
{
    const char alignment_name[] = "general.alignment";
    uint64_t file_len;
    uint64_t tensor_count;
    uint64_t metadata_count;
    uint64_t key_size;
    uint64_t expected_tensor_offset = 0;
    uint64_t required_tensor_end;
    uint64_t data_offset;
    uint64_t remainder;
    uint64_t tensor_bytes;
    uint64_t tensor_offset;
    uint64_t padded_tensor_bytes;
    uint64_t tensor_blocks;
    uint64_t elements;
    uint64_t first_dimension = 1;
    uint64_t dimension;
    uint32_t version;
    uint32_t alignment = 32;
    uint32_t value_type;
    uint32_t dimensions;
    uint32_t tensor_type;
    uint32_t block_size;
    uint32_t block_bytes;
    uint32_t dimension_index;
    uint8_t key[sizeof(alignment_name)];
    bool alignment_seen = false;
    cl_error_t status;
    uint64_t i;

    file_len = (uint64_t)ctx->fmap->len;
    required_tensor_end = 0;
    status   = cli_ai_model_get_u32(ctx, &offset, &version);
    if (status != CL_SUCCESS)
        return status;
    if (version < 1 || version > 3)
        return cli_ai_model_malformed(ctx, "GGUF version is unsupported");

    status = cli_ai_model_get_u64(ctx, &offset, &tensor_count);
    if (status != CL_SUCCESS)
        return status;
    status = cli_ai_model_get_u64(ctx, &offset, &metadata_count);
    if (status != CL_SUCCESS)
        return status;

    /* A metadata entry is at least an 8-byte string length, followed by a
     * 4-byte value type. Reject impossible counts before iteration. */
    if (metadata_count > (file_len - offset) / 12)
        return cli_ai_model_malformed(ctx, "GGUF metadata count exceeds the input");

    for (i = 0; i < metadata_count; i++) {
        bool is_alignment_key = false;

        status = cli_ai_model_get_u64(ctx, &offset, &key_size);
        if (status != CL_SUCCESS)
            return status;
        if (key_size == 0)
            return cli_ai_model_malformed(ctx, "GGUF metadata key is empty");
        if (key_size > file_len - offset)
            return cli_ai_model_malformed(ctx, "GGUF metadata key exceeds the input");

        if (key_size < sizeof(key)) {
            status = cli_ai_model_read(ctx, &offset, key, (size_t)key_size);
            if (status != CL_SUCCESS)
                return status;
            key[key_size] = '\0';
            is_alignment_key = key_size == sizeof(alignment_name) - 1 &&
                               memcmp(key, alignment_name, sizeof(alignment_name) - 1) == 0;
        } else {
            status = cli_ai_model_skip(ctx, &offset, key_size);
            if (status != CL_SUCCESS)
                return status;
        }

        status = cli_ai_model_get_u32(ctx, &offset, &value_type);
        if (status != CL_SUCCESS)
            return status;

        if (is_alignment_key) {
            if (alignment_seen)
                return cli_ai_model_malformed(ctx, "GGUF metadata contains duplicate tensor alignment keys");
            alignment_seen = true;
            if (value_type != 4)
                return cli_ai_model_malformed(ctx, "GGUF tensor alignment has the wrong type");
            status = cli_ai_model_get_u32(ctx, &offset, &alignment);
            if (status != CL_SUCCESS)
                return status;
            if (alignment < 8 || (alignment & (alignment - 1)) != 0 || alignment > (1U << 20))
                return cli_ai_model_malformed(ctx, "GGUF tensor alignment is invalid");
        } else {
            status = cli_ai_model_skip_gguf_value(ctx, &offset, value_type, 0);
            if (status != CL_SUCCESS)
                return status;
        }
    }

    /* A tensor descriptor is at least an empty name, dimension count, type,
     * and data offset. Dimensions and names are checked again per entry. */
#define CLI_AI_MODEL_MAX_TENSOR_NAME 64U
    if (tensor_count > (file_len - offset) / 24)
        return cli_ai_model_malformed(ctx, "GGUF tensor count exceeds the input");

    for (i = 0; i < tensor_count; i++) {
        uint64_t name_size;

        status = cli_ai_model_get_u64(ctx, &offset, &name_size);
        if (status != CL_SUCCESS)
            return status;
        if (name_size >= CLI_AI_MODEL_MAX_TENSOR_NAME)
            return cli_ai_model_malformed(ctx, "GGUF tensor name exceeds the format limit");
        status = cli_ai_model_skip(ctx, &offset, name_size);
        if (status != CL_SUCCESS)
            return status;
        status = cli_ai_model_get_u32(ctx, &offset, &dimensions);
        if (status != CL_SUCCESS)
            return status;
        /* GGML represents a scalar tensor with zero dimensions; only the
         * upper rank bound is format-invalid here. */
        if (dimensions > 4 ||
            (uint64_t)dimensions > (file_len - offset) / sizeof(uint64_t))
            return cli_ai_model_malformed(ctx, "GGUF tensor dimensions exceed the input");

        elements = 1;
        for (dimension_index = 0; dimension_index < dimensions; dimension_index++) {
            status = cli_ai_model_get_u64(ctx, &offset, &dimension);
            if (status != CL_SUCCESS)
                return status;
            if (dimension > (UINT64_MAX >> 1))
                return cli_ai_model_malformed(ctx, "GGUF tensor dimension exceeds the signed ggml range");
            if (dimension_index == 0)
                first_dimension = dimension;
            /* GGML permits zero-element tensors. Preserve the zero product
             * after reading the complete shape while retaining overflow
             * checks for non-zero dimensions. */
            if (dimension == 0) {
                elements = 0;
            } else if (elements != 0) {
                if (elements > UINT64_MAX / dimension)
                    return cli_ai_model_malformed(ctx, "GGUF tensor shape is invalid");
                elements *= dimension;
            }
        }

        status = cli_ai_model_get_u32(ctx, &offset, &tensor_type);
        if (status != CL_SUCCESS)
            return status;
        if (!cli_ai_model_gguf_tensor_format(tensor_type, &block_size, &block_bytes))
            return cli_ai_model_malformed(ctx, "GGUF tensor type is unsupported");
        if (first_dimension % block_size != 0)
            return cli_ai_model_malformed(ctx, "GGUF tensor row shape is not aligned to its block size");
        if (elements % block_size != 0)
            return cli_ai_model_malformed(ctx, "GGUF tensor shape is not aligned to its block size");
        tensor_blocks = elements / block_size;
        if (tensor_blocks > UINT64_MAX / block_bytes)
            return cli_ai_model_malformed(ctx, "GGUF tensor size overflows");
        tensor_bytes = tensor_blocks * block_bytes;

        status = cli_ai_model_get_u64(ctx, &offset, &tensor_offset);
        if (status != CL_SUCCESS)
            return status;
        /* GGUF tensor offsets are relative to the tensor-data blob. The
         * reference reader requires each descriptor to begin immediately
         * after the preceding tensor's alignment-padded range; accepting a
         * hole or overlap would make the model layout ambiguous. */
        if (tensor_offset != expected_tensor_offset)
            return cli_ai_model_malformed(ctx, "GGUF tensor data offsets are not contiguous");
        remainder           = tensor_bytes % alignment;
        padded_tensor_bytes = tensor_bytes;
        if (remainder != 0) {
            if (padded_tensor_bytes > UINT64_MAX - (alignment - remainder))
                return cli_ai_model_malformed(ctx, "GGUF tensor data offset overflows");
            padded_tensor_bytes += alignment - remainder;
        }
        if (expected_tensor_offset > UINT64_MAX - padded_tensor_bytes)
            return cli_ai_model_malformed(ctx, "GGUF tensor data offset overflows");
        if (expected_tensor_offset > UINT64_MAX - tensor_bytes)
            return cli_ai_model_malformed(ctx, "GGUF tensor data offset overflows");
        required_tensor_end = expected_tensor_offset + tensor_bytes;
        expected_tensor_offset += padded_tensor_bytes;
    }

    data_offset = offset;
    remainder   = data_offset % alignment;
    if (remainder != 0) {
        uint64_t padding = alignment - remainder;
        if (data_offset > UINT64_MAX - padding)
            return cli_ai_model_malformed(ctx, "GGUF tensor data offset overflows");
        data_offset += padding;
    }
    /* Alignment is required before each tensor, but the file need not carry
     * padding after its final tensor. Check the actual final payload end
     * rather than the padded offset reserved for a possible next tensor. */
    if (data_offset > file_len || required_tensor_end > file_len - data_offset)
        return cli_ai_model_malformed(ctx, "GGUF tensor data exceeds the input");

    return CL_SUCCESS;
}

static cl_error_t cli_scan_ai_model(cli_ctx *ctx)
{
    uint8_t magic[4];
    uint8_t identifier[4];
    uint64_t offset = 0;
    cl_error_t status;

    status = cli_ai_model_read(ctx, &offset, magic, sizeof(magic));
    if (status != CL_SUCCESS)
        return status;

    if (memcmp(magic, "GGUF", sizeof(magic)) != 0)
    {
        if (ctx->fmap->len >= 8) {
            offset = 4;
            status = cli_ai_model_read(ctx, &offset, identifier, sizeof(identifier));
            if (status != CL_SUCCESS)
                return status;
            if (memcmp(identifier, "TFL3", sizeof(identifier)) == 0)
                return cli_ai_model_parse_tflite(ctx);
        }
        return cli_ai_model_parse_onnx(ctx);
    }

    return cli_ai_model_parse_gguf(ctx, offset);
}

/* Python bytecode files contain a small version-dependent header followed by
 * a marshal-encoded code object. The scanner does not execute bytecode or
 * materialize marshal strings; it only walks the bounded object graph so a
 * recognized .pyc is not reported clean after inspecting a raw prefix. */
#define CLI_PYTHON_MAX_OBJECTS 1048576U
#define CLI_PYTHON_MAX_DEPTH   64U
#define CLI_PYTHON_SKIP_CHUNK  4096U

typedef struct cli_python_reader {
    cli_ctx *ctx;
    uint64_t file_len;
    uint64_t offset;
    uint64_t objects;
    uint64_t references;
    uint64_t string_references;
} cli_python_reader_t;

typedef struct cli_python_code_layout {
    unsigned int leading_ints;
    unsigned int object_count;
    bool modern_line_tables;
} cli_python_code_layout_t;

static cl_error_t cli_python_read(cli_python_reader_t *reader, void *buffer, size_t size)
{
    cl_error_t status;

    if (!reader || !reader->ctx || !reader->ctx->fmap || (!buffer && size != 0))
        return CL_ENULLARG;
    if (reader->offset > reader->file_len || (uint64_t)size > reader->file_len - reader->offset)
        return CL_EPARSE;

    status = cli_checktimelimit(reader->ctx);
    if (status != CL_SUCCESS)
        return status;
    {
        size_t bytes_read = fmap_readn(reader->ctx->fmap, buffer, (size_t)reader->offset, size);

        if (bytes_read == (size_t)-1) {
            cli_mark_scan_incomplete(reader->ctx, "Python compiled bytecode input backing read failed");
            return CL_EREAD;
        }
        if (bytes_read != size)
            return CL_EPARSE;
    }

    reader->offset += (uint64_t)size;
    return CL_SUCCESS;
}

static cl_error_t cli_python_skip(cli_python_reader_t *reader, uint64_t size)
{
    uint8_t buffer[CLI_PYTHON_SKIP_CHUNK];
    cl_error_t status;
    size_t chunk;
    size_t bytes_read;

    if (!reader || !reader->ctx || !reader->ctx->fmap || reader->offset > reader->file_len ||
        size > reader->file_len - reader->offset)
        return CL_EPARSE;

    while (size != 0) {
        status = cli_checktimelimit(reader->ctx);
        if (status != CL_SUCCESS)
            return status;

        chunk = size > sizeof(buffer) ? sizeof(buffer) : (size_t)size;
        bytes_read = fmap_readn(reader->ctx->fmap, buffer, (size_t)reader->offset, chunk);
        if (bytes_read == (size_t)-1) {
            cli_mark_scan_incomplete(reader->ctx, "Python compiled bytecode skipped backing read failed");
            return CL_EREAD;
        }
        if (bytes_read != chunk)
            return CL_EPARSE;

        reader->offset += (uint64_t)bytes_read;
        size -= (uint64_t)bytes_read;
    }

    return CL_SUCCESS;
}

static cl_error_t cli_python_u8(cli_python_reader_t *reader, uint8_t *value)
{
    return cli_python_read(reader, value, sizeof(*value));
}

static cl_error_t cli_python_u32(cli_python_reader_t *reader, uint32_t *value)
{
    uint8_t bytes[sizeof(uint32_t)];
    cl_error_t status;

    status = cli_python_read(reader, bytes, sizeof(bytes));
    if (status != CL_SUCCESS)
        return status;
    *value = ((uint32_t)bytes[0]) |
             ((uint32_t)bytes[1] << 8) |
             ((uint32_t)bytes[2] << 16) |
             ((uint32_t)bytes[3] << 24);
    return CL_SUCCESS;
}

static cl_error_t cli_python_i32(cli_python_reader_t *reader, int64_t *value)
{
    uint32_t raw;
    cl_error_t status;

    status = cli_python_u32(reader, &raw);
    if (status != CL_SUCCESS)
        return status;
    if (raw & 0x80000000U)
        *value = -((int64_t)((~raw) + 1U));
    else
        *value = (int64_t)raw;
    return CL_SUCCESS;
}

static cl_error_t cli_python_skip_length(cli_python_reader_t *reader)
{
    int64_t length;
    cl_error_t status;

    status = cli_python_i32(reader, &length);
    if (status != CL_SUCCESS)
        return status;
    if (length < 0)
        return CL_EPARSE;
    return cli_python_skip(reader, (uint64_t)length);
}

static cl_error_t cli_python_skip_object(cli_python_reader_t *reader,
                                         unsigned int depth,
                                         const cli_python_code_layout_t *layout);

static bool cli_python_type_can_reference(uint8_t type)
{
    switch (type & 0x7fU) {
        case 'i':
        case 'I':
        case 'l':
        case 'f':
        case 'g':
        case 'x':
        case 'y':
        case 's':
        case 't':
        case 'u':
        case 'a':
        case 'A':
        case 'z':
        case 'Z':
        case '(':
        case ')':
        case '[':
        case '{':
        case '}':
        case '<':
        case '>':
        case ':':
        case 'c':
            return true;
        default:
            return false;
    }
}

static cl_error_t cli_python_account_object(cli_python_reader_t *reader, uint8_t type)
{
    uint8_t base_type;

    if (!reader || reader->objects >= CLI_PYTHON_MAX_OBJECTS)
        return CL_EPARSE;
    reader->objects++;
    base_type = type & 0x7fU;
    if (base_type == 't') {
        if (reader->string_references >= CLI_PYTHON_MAX_OBJECTS)
            return CL_EPARSE;
        reader->string_references++;
    }
    if ((type & 0x80U) && cli_python_type_can_reference(type)) {
        if (reader->references >= CLI_PYTHON_MAX_OBJECTS)
            return CL_EPARSE;
        reader->references++;
    }
    return CL_SUCCESS;
}

static cl_error_t cli_python_skip_object_type(cli_python_reader_t *reader,
                                              uint8_t encoded_type,
                                              unsigned int depth,
                                              const cli_python_code_layout_t *layout)
{
    uint8_t type = encoded_type & 0x7fU; /* marshal FLAG_REF */
    uint8_t length;
    int64_t count;
    int64_t digits;
    uint64_t i;
    cl_error_t status;

    if (depth > CLI_PYTHON_MAX_DEPTH)
        return CL_EPARSE;
    if ((type == 'r' || type == 'R') && (encoded_type & 0x80U))
        return CL_EPARSE;

    switch (type) {
        case 'N': /* None */
        case 'F': /* False */
        case 'T': /* True */
        case 'S': /* StopIteration */
        case '.': /* Ellipsis */
            return CL_SUCCESS;

        case 'r': { /* reference */
            uint32_t reference;

            status = cli_python_u32(reader, &reference);
            if (status != CL_SUCCESS)
                return status;
            return reference < reader->references ? CL_SUCCESS : CL_EPARSE;
        }

        case 'R': { /* string reference */
            uint32_t reference;

            status = cli_python_u32(reader, &reference);
            if (status != CL_SUCCESS)
                return status;
            /* Python 2's TYPE_STRINGREF indexes the separate table populated
             * by TYPE_INTERNED, not Python 3's FLAG_REF object table. Do not
             * accept a forward or otherwise out-of-range string reference. */
            return reference < reader->string_references ? CL_SUCCESS : CL_EPARSE;
        }

        case 'i': /* 32-bit integer */
            return cli_python_skip(reader, sizeof(uint32_t));
        case 'I': /* 64-bit integer */
            return cli_python_skip(reader, sizeof(uint64_t));
        case 'l': /* arbitrary precision integer */
            status = cli_python_i32(reader, &digits);
            if (status != CL_SUCCESS)
                return status;
            if (digits < 0)
                digits = -digits;
            if ((uint64_t)digits > UINT64_MAX / 2U)
                return CL_EPARSE;
            return cli_python_skip(reader, (uint64_t)digits * 2U);
        case 'f': /* legacy textual float */
        case 'x': /* legacy textual complex */
            status = cli_python_u8(reader, &length);
            if (status != CL_SUCCESS)
                return status;
            status = cli_python_skip(reader, length);
            if (status != CL_SUCCESS || type != 'x')
                return status;
            status = cli_python_u8(reader, &length);
            if (status != CL_SUCCESS)
                return status;
            return cli_python_skip(reader, length);
        case 'g': /* binary float */
            return cli_python_skip(reader, sizeof(double));
        case 'y': /* binary complex */
            return cli_python_skip(reader, sizeof(double) * 2U);

        case 's': /* bytes */
        case 't': /* interned bytes */
        case 'u': /* unicode */
        case 'a': /* ASCII */
        case 'A': /* interned ASCII */
            return cli_python_skip_length(reader);
        case 'z': /* short ASCII */
        case 'Z': /* interned short ASCII */
            status = cli_python_u8(reader, &length);
            if (status != CL_SUCCESS)
                return status;
            return cli_python_skip(reader, length);

        case '(':
        case '[':
        case '<':
        case '>':
            status = cli_python_i32(reader, &count);
            if (status != CL_SUCCESS)
                return status;
            if (count < 0)
                return CL_EPARSE;
            for (i = 0; i < (uint64_t)count; i++) {
                status = cli_python_skip_object(reader, depth + 1U, layout);
                if (status != CL_SUCCESS)
                    return status;
            }
            return CL_SUCCESS;

        case ')': /* small tuple */
            status = cli_python_u8(reader, &length);
            if (status != CL_SUCCESS)
                return status;
            for (i = 0; i < length; i++) {
                status = cli_python_skip_object(reader, depth + 1U, layout);
                if (status != CL_SUCCESS)
                    return status;
            }
            return CL_SUCCESS;

        case '{': /* dictionary, terminated by TYPE_NULL */
        case '}': /* frozendict, terminated by TYPE_NULL */
            for (;;) {
                status = cli_python_u8(reader, &length);
                if (status != CL_SUCCESS)
                    return status;
                if (length == 0)
                    return CL_SUCCESS;
                status = cli_python_account_object(reader, length);
                if (status != CL_SUCCESS)
                    return status;
                status = cli_python_skip_object_type(reader, length, depth + 1U, layout);
                if (status != CL_SUCCESS)
                    return status;
                status = cli_python_skip_object(reader, depth + 1U, layout);
                if (status != CL_SUCCESS)
                    return status;
            }

        case ':': /* slice (marshal protocol version 5+) */
            for (i = 0; i < 3U; i++) {
                status = cli_python_skip_object(reader, depth + 1U, layout);
                if (status != CL_SUCCESS)
                    return status;
            }
            return CL_SUCCESS;

        case 'c': /* code object */
            if (!layout)
                return CL_EPARSE;
            for (i = 0; i < layout->leading_ints; i++) {
                status = cli_python_skip(reader, sizeof(uint32_t));
                if (status != CL_SUCCESS)
                    return status;
            }
            /* The layout-specific eight object fields include code,
             * constants, names, local-variable metadata, filename, and
             * name; modern layouts use locals-plus metadata and add qualname. */
            for (i = 0; i < layout->object_count; i++) {
                status = cli_python_skip_object(reader, depth + 1U, layout);
                if (status != CL_SUCCESS)
                    return status;
            }
            status = cli_python_skip(reader, sizeof(uint32_t)); /* first line */
            if (status != CL_SUCCESS)
                return status;
            status = cli_python_skip_object(reader, depth + 1U, layout); /* line table */
            if (status != CL_SUCCESS || !layout->modern_line_tables)
                return status;
            return cli_python_skip_object(reader, depth + 1U, layout); /* exception table */

        default:
            return CL_EPARSE;
    }
}

static cl_error_t cli_python_skip_object(cli_python_reader_t *reader,
                                         unsigned int depth,
                                         const cli_python_code_layout_t *layout)
{
    uint8_t type;
    cl_error_t status;

    status = cli_python_u8(reader, &type);
    if (status != CL_SUCCESS || type == 0)
        return status == CL_SUCCESS ? CL_EPARSE : status;
    status = cli_python_account_object(reader, type);
    if (status != CL_SUCCESS)
        return status;
    return cli_python_skip_object_type(reader, type, depth, layout);
}

static cl_error_t cli_python_try_layout(cli_ctx *ctx,
                                        uint64_t file_len,
                                        size_t header_size,
                                        const cli_python_code_layout_t *layout)
{
    cli_python_reader_t reader;
    uint8_t type;
    cl_error_t status;

    if ((uint64_t)header_size > file_len)
        return CL_EPARSE;

    reader.ctx      = ctx;
    reader.file_len = file_len;
    reader.offset   = header_size;
    reader.objects   = 0;
    reader.references = 0;
    reader.string_references = 0;

    status = cli_python_u8(&reader, &type);
    if (status != CL_SUCCESS)
        return status;
    if ((type & 0x7fU) != 'c')
        return CL_EPARSE;
    status = cli_python_account_object(&reader, type);
    if (status != CL_SUCCESS)
        return status;
    status = cli_python_skip_object_type(&reader, type, 0, layout);
    if (status != CL_SUCCESS)
        return status;
    return reader.offset == file_len ? CL_SUCCESS : CL_EPARSE;
}

static cl_error_t cli_scan_python_compiled(cli_ctx *ctx)
{
    static const size_t header_sizes[] = {8U, 12U, 16U};
    static const cli_python_code_layout_t layouts[] = {
        {4U, 8U, false}, /* Python 2 and earlier */
        {5U, 8U, false}, /* Python 3.0 through 3.7 */
        {6U, 8U, false}, /* Python 3.8 through 3.10 */
        {6U, 8U, true},  /* Python 3.11 and newer */
    };
    uint8_t magic[4];
    uint64_t file_len;
    cl_error_t status;
    size_t header_index;
    size_t layout_index;

    if (!ctx || !ctx->fmap)
        return CL_ENULLARG;
    file_len = (uint64_t)ctx->fmap->len;
    if (file_len < sizeof(magic))
        goto malformed;

    {
        cli_python_reader_t reader = {ctx, file_len, 0, 0, 0, 0};
        status = cli_python_read(&reader, magic, sizeof(magic));
    }
    if (status != CL_SUCCESS)
        return status;
    if (magic[2] != 0x0d || magic[3] != 0x0a)
        goto malformed;

    for (header_index = 0; header_index < sizeof(header_sizes) / sizeof(header_sizes[0]); header_index++) {
        for (layout_index = 0; layout_index < sizeof(layouts) / sizeof(layouts[0]); layout_index++) {
            status = cli_python_try_layout(ctx, file_len, header_sizes[header_index], &layouts[layout_index]);
            if (status == CL_SUCCESS)
                return CL_SUCCESS;
            if (status != CL_EPARSE)
                return status;
        }
    }

malformed:
    cli_mark_scan_incomplete(ctx, "Python compiled bytecode is malformed or unsupported");
    return CL_EPARSE;
}

static cl_error_t cli_scanrar_file(const char *filepath, int desc, cli_ctx *ctx)
{
    cl_error_t status          = CL_EPARSE;
    cl_error_t deadline_status = CL_SUCCESS;
    cl_error_t skip_status     = CL_SUCCESS;
    cl_unrar_error_t unrar_ret = UNRAR_ERR;

    unsigned int file_count = 0;

    uint32_t nEncryptedFilesFound = 0;

    void *hArchive = NULL;

    char *comment         = NULL;
    uint32_t comment_size = 0;

    unrar_metadata_t metadata;
    char *filename_base    = NULL;
    char *extract_fullpath = NULL;
    char *comment_fullpath = NULL;
    uint64_t temporary_reserved = 0;
    int extracted_fd = -1;

    UNUSEDPARAM(desc);

    if (filepath == NULL || ctx == NULL) {
        cli_dbgmsg("RAR: Invalid arguments!\n");
        return CL_EARG;
    }

    cli_dbgmsg("in scanrar()\n");

    /* Zero out the metadata struct before we read the header */
    memset(&metadata, 0, sizeof(unrar_metadata_t));

    /*
     * Open the archive.
     */
    status = cli_rar_checktimelimit(ctx, "RAR archive inspection reached the configured time limit");
    if (status != CL_SUCCESS)
        goto done;

    if (UNRAR_OK != (unrar_ret = cli_unrar_open(filepath, &hArchive, &comment, &comment_size, cli_debug_flag))) {
        if (unrar_ret == UNRAR_ENCRYPTED) {
            cli_dbgmsg("RAR: Encrypted main header\n");
            cli_mark_scan_incomplete(ctx, "RAR encrypted archive header prevents archive inspection");
            status = CL_EUNPACK;
            nEncryptedFilesFound += 1;
            goto done;
        }
        status = cli_rar_error_to_scan_result(unrar_ret);
        cli_mark_scan_incomplete(ctx, "RAR archive header could not be opened completely");
        goto done;
    }
    status = cli_rar_checktimelimit(ctx, "RAR archive inspection reached the configured time limit");
    if (status != CL_SUCCESS)
        goto done;

    /* If the archive header had a comment, write it to the comment dir. */
    if ((comment != NULL) && (comment_size > 0)) {

        if (ctx->engine->keeptmp) {
            int comment_fd = -1;
            if (!(comment_fullpath = cli_gentemp_with_prefix(ctx->this_layer_tmpdir, "comments"))) {
                cli_mark_scan_incomplete(ctx, "RAR archive comment output could not be allocated");
                status = CL_EMEM;
                goto done;
            }

            comment_fd = open(comment_fullpath, O_WRONLY | O_CREAT | O_TRUNC | O_BINARY, 0600);
            if (comment_fd < 0) {
                cli_dbgmsg("RAR: ERROR: Failed to open output file\n");
                cli_mark_scan_incomplete(ctx, "RAR archive comment output could not be opened");
                status = CL_ECREAT;
                goto done;
            } else {
                cli_dbgmsg("RAR: Writing the archive comment to temp file: %s\n", comment_fullpath);
                status = cli_rar_write_comment(ctx, comment_fd, comment, comment_size);
                if (status != CL_SUCCESS) {
                    cli_dbgmsg("RAR: ERROR: Failed to write to output file\n");
                    if (close(comment_fd) != 0) {
                        cli_mark_scan_incomplete(ctx, "RAR archive comment output could not be closed");
                        status = cli_merge_cleanup_status(status, CL_EWRITE);
                    }
                    comment_fd = -1;
                    goto done;
                }
                if (close(comment_fd) != 0) {
                    cli_mark_scan_incomplete(ctx, "RAR archive comment output could not be closed");
                    status = cli_merge_cleanup_status(status, CL_EWRITE);
                    comment_fd = -1;
                    goto done;
                }
                comment_fd = -1;
            }
        }

        /* Scan the comment */
        status = cli_magic_scan_buff(comment, comment_size, ctx, NULL, LAYER_ATTRIBUTES_NONE);
        if (status != CL_SUCCESS) {
            goto done;
        }
    }

    /*
     * Read & scan each file header.
     * Extract & scan each file.
     *
     * Skip files if they will exceed max filesize or max scansize.
     * Count the number of encrypted file headers and encrypted files.
     *  - Alert if there are encrypted files,
     *      if the Heuristic for encrypted archives is enabled,
     *      and if we have not detected a signature match.
     */
    do {
        status = CL_SUCCESS;

        status = cli_rar_checktimelimit(ctx, "RAR archive inspection reached the configured time limit");
        if (status != CL_SUCCESS)
            goto done;

        /* Zero out the metadata struct before we read the header */
        memset(&metadata, 0, sizeof(unrar_metadata_t));

        /*
         * Get the header information for the next file in the archive.
         */
        unrar_ret = cli_unrar_peek_file_header(hArchive, &metadata);
        deadline_status = cli_rar_checktimelimit(ctx, "RAR archive inspection reached the configured time limit");
        if (deadline_status != CL_SUCCESS) {
            status = deadline_status;
            goto done;
        }
        if (unrar_ret != UNRAR_OK) {
            if (unrar_ret == UNRAR_ENCRYPTED) {
                /* Found an encrypted file header, must skip. */
                cli_dbgmsg("RAR: Encrypted file header, unable to reading file metadata and file contents. Skipping file...\n");
                nEncryptedFilesFound += 1;

                skip_status = cli_rar_skip_file_with_deadline(hArchive, ctx);
                if (CL_SUCCESS != skip_status) {
                    /* Failed to skip!  Break extraction loop. */
                    cli_dbgmsg("RAR: Failed to skip file. RAR archive extraction has failed.\n");
                    if (skip_status != CL_ETIMEOUT) {
                        cli_mark_scan_incomplete(ctx, "RAR encrypted member could not be skipped completely");
                        status = cli_rar_skip_failure_to_scan_result(skip_status);
                    } else {
                        status = skip_status;
                    }
                    break;
                }
                cli_mark_scan_incomplete(ctx, "RAR encrypted member contents were not inspected");
            } else if (unrar_ret == UNRAR_BREAK) {
                /* No more files. Break extraction loop. */
                cli_dbgmsg("RAR: No more files in archive.\n");
                break;
            } else {
                /* Memory error or some other error reading the header info. */
                cli_dbgmsg("RAR: Error (%u) reading file header!\n", unrar_ret);
                status = cli_rar_error_to_scan_result(unrar_ret);
                if (status == CL_SUCCESS || status == CL_BREAK)
                    status = CL_EFORMAT;
                cli_mark_scan_incomplete(ctx, "RAR file header ended before archive inspection completed");
                break;
            }
        } else {
            file_count += 1;

            /*
             * Scan the metadata for the file in question since the content was clean, or we're running in all-match.
             */
            status = cli_unrar_scanmetadata(&metadata, ctx, file_count);
            if (status == CL_EUNPACK) {
                nEncryptedFilesFound += 1;
            } else if (status != CL_SUCCESS) {
                break;
            }

            /* Check if we've already exceeded the scan limit. */
            status = cli_checklimits("RAR", ctx, 0, 0, 0);
            if (status != CL_SUCCESS)
                break;
            status = CL_SUCCESS;

            if (metadata.is_dir) {
                /* Entry is a directory. Skip. */
                cli_dbgmsg("RAR: Found directory. Skipping to next file.\n");

                skip_status = cli_rar_skip_file_with_deadline(hArchive, ctx);
                if (CL_SUCCESS != skip_status) {
                    /* Failed to skip!  Break extraction loop. */
                    cli_dbgmsg("RAR: Failed to skip directory. RAR archive extraction has failed.\n");
                    if (skip_status != CL_ETIMEOUT) {
                        cli_mark_scan_incomplete(ctx, "RAR directory member could not be skipped completely");
                        status = cli_rar_skip_failure_to_scan_result(skip_status);
                    } else {
                        status = skip_status;
                    }
                    break;
                }
            } else if ((status = cli_checklimits("RAR", ctx, metadata.unpack_size, 0, 0)) != CL_SUCCESS) {
                /* File size exceeds maxfilesize, must skip extraction.
                 * Although we may be able to scan the metadata */

                cli_dbgmsg("RAR: Next file is too large (%" PRIu64 " bytes); it would exceed max scansize.  Skipping to next file.\n", metadata.unpack_size);

                skip_status = cli_rar_skip_file_with_deadline(hArchive, ctx);
                if (CL_SUCCESS != skip_status) {
                    /* Failed to skip!  Break extraction loop. */
                    cli_dbgmsg("RAR: Failed to skip file. RAR archive extraction has failed.\n");
                    if (skip_status != CL_ETIMEOUT) {
                        cli_mark_scan_incomplete(ctx, "RAR limited member could not be skipped completely");
                        status = cli_rar_skip_failure_to_scan_result(skip_status);
                    } else {
                        status = skip_status;
                    }
                    break;
                }
            } else if (metadata.encrypted != 0) {
                /* Found an encrypted file, must skip. */
                cli_dbgmsg("RAR: Encrypted file, unable to extract file contents. Skipping file...\n");
                nEncryptedFilesFound += 1;
                cli_mark_scan_incomplete(ctx, "RAR encrypted member contents were not inspected");

                skip_status = cli_rar_skip_file_with_deadline(hArchive, ctx);
                if (CL_SUCCESS != skip_status) {
                    /* Failed to skip!  Break extraction loop. */
                    cli_dbgmsg("RAR: Failed to skip file. RAR archive extraction has failed.\n");
                    status = (skip_status == CL_ETIMEOUT) ? skip_status :
                             cli_rar_skip_failure_to_scan_result(skip_status);
                    break;
                }
            } else {
                /*
                 * Extract the file...
                 */
                status = cli_scan_reserve_temporary(ctx, metadata.unpack_size);
                if (status != CL_SUCCESS)
                    break;
                temporary_reserved = metadata.unpack_size;

                if (0 != metadata.filename[0]) {
                    (void)cli_basename(metadata.filename, strlen(metadata.filename), &filename_base, true /* posix_support_backslash_pathsep */);
                }

                if (!(ctx->engine->keeptmp) ||
                    (NULL == filename_base)) {
                    extract_fullpath = cli_gentemp(ctx->this_layer_tmpdir);
                } else {
                    extract_fullpath = cli_gentemp_with_prefix(ctx->this_layer_tmpdir, filename_base);
                }
                if (NULL == extract_fullpath) {
                    cli_dbgmsg("RAR: Memory error allocating filename for extracted file.");
                    cli_mark_scan_incomplete(ctx, "RAR extracted member temporary output could not be allocated");
                    cli_scan_release_temporary(ctx, temporary_reserved);
                    temporary_reserved = 0;
                    status = CL_EMEM;
                    break;
                }
                cli_dbgmsg("RAR: Extracting file: %s to %s\n", metadata.filename, extract_fullpath);

                status = cli_rar_checktimelimit(ctx, "RAR member extraction reached the configured time limit");
                if (status != CL_SUCCESS)
                    goto done;

                unrar_ret = cli_unrar_extract_file_ex(hArchive, extract_fullpath, NULL,
                                                      cli_rar_progress_callback, ctx,
                                                      metadata.unpack_size);
                deadline_status = cli_rar_checktimelimit(ctx, "RAR member extraction reached the configured time limit");
                if (deadline_status != CL_SUCCESS) {
                    status = deadline_status;
                    if (!ctx->engine->keeptmp && cli_unlink(extract_fullpath)) {
                        cli_mark_scan_incomplete(ctx, "RAR extracted member could not be removed");
                        status = cli_merge_cleanup_status(status, CL_EUNLINK);
                    }
                    cli_scan_release_temporary(ctx, temporary_reserved);
                    temporary_reserved = 0;
                } else if (unrar_ret != UNRAR_OK) {
                    /*
                     * Some other error extracting the file
                     */
                    cli_dbgmsg("RAR: Error extracting file: %s\n", metadata.filename);
                    cli_mark_scan_incomplete(ctx, "RAR member extraction failed before content scanning");
                    status = cli_rar_error_to_scan_result(unrar_ret);
                    if (status == CL_SUCCESS || status == CL_BREAK)
                        status = CL_EUNPACK;
                    if (!ctx->engine->keeptmp && cli_unlink(extract_fullpath)) {
                        cli_mark_scan_incomplete(ctx, "RAR extracted member could not be removed");
                        status = cli_merge_cleanup_status(status, CL_EUNLINK);
                    }
                    cli_scan_release_temporary(ctx, temporary_reserved);
                    temporary_reserved = 0;
                } else {
                    bool extracted_file_exists;
                    STATBUF extracted_stat;

                    /*
                     * File should be extracted...
                     * ... make sure we have read permissions to the file.
                     */
                    if (0 != access(extract_fullpath, R_OK)) {
                        cli_dbgmsg("RAR: Don't have read permissions, attempting to change file permissions to make it readable..\n");
#ifdef _WIN32
                        if (0 != _chmod(extract_fullpath, _S_IREAD)) {
#else
                        if (0 != chmod(extract_fullpath, S_IRUSR | S_IRGRP)) {
#endif
                            cli_dbgmsg("RAR: Failed to change permission bits so the extracted file is readable..\n");
                        }
                    }

                    /*
                     * ... scan the extracted file.
                     */
                    cli_dbgmsg("RAR: Extraction complete.  Scanning now...\n");
                    extracted_file_exists = (access(extract_fullpath, F_OK) == 0);
                    if (!extracted_file_exists) {
                        cli_mark_scan_incomplete(ctx, "RAR extracted member output was not materialized");
                        status = CL_EUNPACK;
                        goto done;
                    }

                    extracted_fd = safe_open(extract_fullpath, O_RDONLY | O_BINARY);
                    if (extracted_fd < 0 || FSTAT(extracted_fd, &extracted_stat) != 0 ||
                        extracted_stat.st_size < 0 || !S_ISREG(extracted_stat.st_mode) ||
                        (uint64_t)extracted_stat.st_size != metadata.unpack_size) {
                        cli_mark_scan_incomplete(ctx, "RAR extracted member size or type did not match its declaration");
                        status = CL_EUNPACK;
                        goto done;
                    }

                    status = cli_magic_scan_desc_type_reserved(extracted_fd, extract_fullpath, ctx, CL_TYPE_ANY,
                                                               filename_base, LAYER_ATTRIBUTES_NONE);
                    if (close(extracted_fd) != 0) {
                        extracted_fd = -1;
                        cli_mark_scan_incomplete(ctx, "RAR extracted member descriptor could not be closed");
                        status = cli_merge_cleanup_status(status, CL_EREAD);
                    } else {
                        extracted_fd = -1;
                    }

                    if (CL_SUCCESS != status) {
                        if (!ctx->engine->keeptmp && extracted_file_exists && cli_unlink(extract_fullpath)) {
                            cli_mark_scan_incomplete(ctx, "RAR extracted member could not be removed");
                            status = cli_merge_cleanup_status(status, CL_EUNLINK);
                        }
                        goto done;
                    }

                    /* Delete the tempfile if not --leave-temps. */
                    if (!ctx->engine->keeptmp && extracted_file_exists) {
                        if (cli_unlink(extract_fullpath)) {
                            cli_dbgmsg("RAR: Failed to unlink the extracted file: %s\n", extract_fullpath);
                            cli_mark_scan_incomplete(ctx, "RAR extracted member could not be removed");
                            status = cli_merge_cleanup_status(status, CL_EUNLINK);
                        }
                    }
                }

                if (temporary_reserved) {
                    cli_scan_release_temporary(ctx, temporary_reserved);
                    temporary_reserved = 0;
                }

                /* Free up that the filepath */
                if (NULL != extract_fullpath) {
                    free(extract_fullpath);
                    extract_fullpath = NULL;
                }
            }
        }

        /*
         * Free up any malloced metadata...
         */
        if (NULL != filename_base) {
            free(filename_base);
            filename_base = NULL;
        }

    } while (status == CL_SUCCESS);

    if (status == CL_BREAK) {
        status = CL_SUCCESS;
    }

done:
    if (extracted_fd != -1) {
        if (close(extracted_fd) != 0) {
            cli_mark_scan_incomplete(ctx, "RAR extracted member descriptor could not be closed");
            status = cli_merge_cleanup_status(status, CL_EREAD);
        }
        extracted_fd = -1;
    }

    if (NULL != comment) {
        free(comment);
        comment = NULL;
    }

    if (NULL != comment_fullpath) {
        if (!ctx->engine->keeptmp && cli_rmdirs(comment_fullpath) != 0) {
            cli_mark_scan_incomplete(ctx, "RAR archive comment temporary directory could not be removed");
            status = cli_merge_cleanup_status(status, CL_EUNLINK);
        }
        free(comment_fullpath);
        comment_fullpath = NULL;
    }

    if (NULL != hArchive) {
        cl_error_t close_status = cli_rar_error_to_scan_result(cli_unrar_close_ex(hArchive));

        if (close_status != CL_SUCCESS) {
            cli_mark_scan_incomplete(ctx, "RAR decoder archive could not be closed");
            status = cli_merge_cleanup_status(status, close_status);
        }
        hArchive = NULL;
    }

    if (NULL != filename_base) {
        free(filename_base);
        filename_base = NULL;
    }

    if (NULL != extract_fullpath) {
        if (!ctx->engine->keeptmp && access(extract_fullpath, F_OK) == 0 &&
            cli_unlink(extract_fullpath)) {
            cli_mark_scan_incomplete(ctx, "RAR extracted member could not be removed");
            status = cli_merge_cleanup_status(status, CL_EUNLINK);
        }
        free(extract_fullpath);
        extract_fullpath = NULL;
    }

    if (temporary_reserved) {
        cli_scan_release_temporary(ctx, temporary_reserved);
        temporary_reserved = 0;
    }

    if ((CL_VIRUS != status) && (nEncryptedFilesFound > 0)) {
        /* If user requests enabled the Heuristic for encrypted archives... */
        if (SCAN_HEURISTIC_ENCRYPTED_ARCHIVE) {
            cl_error_t append_ret = cli_append_potentially_unwanted(ctx, "Heuristics.Encrypted.RAR");
            if (append_ret != CL_SUCCESS) {
                if (append_ret != CL_VIRUS && append_ret != CL_VERIFIED && append_ret != CL_BREAK) {
                    cli_mark_scan_incomplete(ctx, "encrypted RAR alert could not be recorded");
                }
                status = append_ret;
            }
        }
    }

    cli_dbgmsg("RAR: Exit code: %d\n", status);

    return status;
}

static cl_error_t cli_rar_stage_fmap(cli_ctx *ctx, char **tmpname, int *tmpfd)
{
    uint8_t buffer[FILEBUFF];
    size_t copied = 0;
    cl_error_t status;

    if (!ctx || !ctx->fmap || !tmpname || !tmpfd)
        return CL_EARG;

    *tmpname = NULL;
    *tmpfd   = -1;

    status = cli_gentempfd(ctx->this_layer_tmpdir, tmpname, tmpfd);
    if (status != CL_SUCCESS) {
        cli_mark_scan_incomplete(ctx, "RAR temporary input could not be created");
        return status;
    }

    while (copied < ctx->fmap->len) {
        size_t chunk = MIN(sizeof(buffer), ctx->fmap->len - copied);
        size_t nread;

        status = cli_rar_checktimelimit(ctx, "RAR temporary input staging reached the configured time limit");
        if (status != CL_SUCCESS)
            return status;

        nread = fmap_readn(ctx->fmap, buffer, copied, chunk);
        if (nread != chunk) {
            cli_mark_scan_incomplete(ctx, "RAR input could not be staged completely");
            return CL_EREAD;
        }

        status = cli_write_temp_output(ctx, *tmpfd, buffer, chunk,
                                       "RAR temporary input staging reached the configured time limit",
                                       "RAR input could not be staged completely");
        if (status != CL_SUCCESS)
            return status;
        copied += chunk;
    }

    return CL_SUCCESS;
}

static cl_error_t cli_scanrar(cli_ctx *ctx)
{
    cl_error_t status = CL_SUCCESS;

    const char *filepath = NULL;
    int fd               = -1;

    char *tmpname           = NULL;
    int tmpfd               = -1;
    uint64_t temporary_size = 0;
    bool temporary_reserved = false;

    if (ctx == NULL)
        return CL_ENULLARG;
    if (ctx->fmap == NULL) {
        cli_mark_scan_incomplete(ctx, "RAR input map is unavailable");
        return CL_EPARSE;
    }
    if (ctx->engine == NULL)
        return CL_ENULLARG;

    if ((SCAN_UNPRIVILEGED) ||
        (NULL == ctx->fmap->path) ||
        (0 != access(ctx->fmap->path, R_OK)) ||
        (ctx->fmap->nested_offset > 0) || (ctx->fmap->len < ctx->fmap->real_len)) {

        /* If map is not file-backed have to dump to file for scanrar. */
        temporary_size = (uint64_t)ctx->fmap->len;
        status         = cli_scan_reserve_temporary(ctx, temporary_size);
        if (status != CL_SUCCESS)
            goto done;
        temporary_reserved = true;
        status = cli_checktimelimit(ctx);
        if (status != CL_SUCCESS) {
            cli_mark_scan_incomplete(ctx, "RAR temporary input admission reached the configured time limit");
            goto done;
        }
        status             = cli_rar_stage_fmap(ctx, &tmpname, &tmpfd);
        if (status != CL_SUCCESS) {
            cli_dbgmsg("cli_magic_scan: failed to generate temporary file.\n");
            cli_mark_scan_incomplete(ctx, "RAR input could not be staged completely");
            goto done;
        }
        status = cli_rar_checktimelimit(ctx, "RAR temporary input handoff reached the configured time limit");
        if (status != CL_SUCCESS)
            goto done;
        filepath = tmpname;
        fd       = tmpfd;
    } else {
        /* Use the original file and file descriptor. */
        filepath = ctx->fmap->path;
        fd       = fmap_fd(ctx->fmap);
    }

    /* scan file */
    status = cli_scanrar_file(filepath, fd, ctx);

    if ((NULL == tmpname) && (CL_EOPEN == status)) {
        /*
         * Failed to open the file using the original filename.
         * Try writing the file descriptor to a temp file and try again.
         */
        temporary_size = (uint64_t)ctx->fmap->len;
        status         = cli_scan_reserve_temporary(ctx, temporary_size);
        if (status != CL_SUCCESS)
            goto done;
        temporary_reserved = true;
        status = cli_checktimelimit(ctx);
        if (status != CL_SUCCESS) {
            cli_mark_scan_incomplete(ctx, "RAR fallback input admission reached the configured time limit");
            goto done;
        }
        status             = cli_rar_stage_fmap(ctx, &tmpname, &tmpfd);
        if (status != CL_SUCCESS) {
            cli_dbgmsg("cli_magic_scan: failed to generate temporary file.\n");
            cli_mark_scan_incomplete(ctx, "RAR fallback input could not be staged completely");
            goto done;
        }
        status = cli_rar_checktimelimit(ctx, "RAR fallback input handoff reached the configured time limit");
        if (status != CL_SUCCESS)
            goto done;
        filepath = tmpname;
        fd       = tmpfd;

        /* try to scan again */
        status = cli_scanrar_file(filepath, fd, ctx);
    }

done:
    if (tmpfd != -1)
        status = cli_cleanup_compressed_temp(ctx, &tmpfd, tmpname, status,
                                             temporary_reserved ? temporary_size : 0,
                                             "RAR temporary input could not be closed",
                                             "RAR temporary input could not be removed");

    if (tmpname != NULL) {
        free(tmpname);
    }
    return cli_rar_reconcile_status(ctx, status);
}

/**
 * @brief  Scan the metadata using cli_matchmeta()
 *
 * @param metadata  egg metadata structure
 * @param ctx       scanning context structure
 * @param files     number of files
 * @return cl_error_t  Returns CL_SUCCESS if nothing found, CL_VIRUS if something found, CL_EUNPACK if encrypted.
 */
static cl_error_t cli_egg_scanmetadata(cl_egg_metadata *metadata, cli_ctx *ctx, unsigned int files)
{
    cl_error_t status = CL_SUCCESS;

    cli_dbgmsg("EGG: %s, encrypted: %u, compressed: %u, normal: %u, ratio: %u\n",
               metadata->filename, metadata->encrypted, (unsigned int)metadata->pack_size,
               (unsigned int)metadata->unpack_size,
               metadata->pack_size ? (unsigned int)(metadata->unpack_size / metadata->pack_size) : 0);

    status = cli_matchmeta(ctx, metadata->filename, metadata->pack_size, metadata->unpack_size,
                           metadata->encrypted, files, 0);
    if (status != CL_SUCCESS)
        return status;

    if (SCAN_HEURISTIC_ENCRYPTED_ARCHIVE && metadata->encrypted) {
        cli_dbgmsg("EGG: Encrypted files found in archive.\n");
        status = CL_EUNPACK;
    }

    return status;
}

typedef struct {
    cli_ctx *ctx;
    int fd;
} cli_egg_temp_output;

static cl_error_t cli_egg_write_temp(void *opaque, const void *data, size_t length)
{
    cli_egg_temp_output *output = (cli_egg_temp_output *)opaque;

    if (output == NULL || output->ctx == NULL || output->fd < 0 || (data == NULL && length != 0))
        return CL_EARG;

    if (length != 0)
        return cli_write_temp_output(output->ctx, output->fd, data, length,
                                     "EGG member temporary output reached the configured time limit",
                                     "EGG member temporary spool write was incomplete");

    return CL_SUCCESS;
}

static cl_error_t cli_egg_scan_member(void *hArchive, const cl_egg_metadata *metadata,
                                      cli_ctx *ctx, const char *filename)
{
    cl_error_t status              = CL_SUCCESS;
    char *tempfile                 = NULL;
    const char *extracted_filename = NULL;
    int fd                         = -1;
    bool temporary_reserved        = false;
    uint64_t output_length         = 0;
    cli_egg_temp_output output;

    if (hArchive == NULL || metadata == NULL || ctx == NULL)
        return CL_EARG;

    status = cli_scan_reserve_temporary(ctx, metadata->unpack_size);
    if (status != CL_SUCCESS)
        return status;
    temporary_reserved = true;

    status = cli_checktimelimit(ctx);
    if (status != CL_SUCCESS) {
        cli_mark_scan_incomplete(ctx, "EGG member temporary admission reached the configured time limit");
        goto done;
    }
    status = cli_gentempfd_with_prefix(ctx->this_layer_tmpdir, "egg", &tempfile, &fd);
    if (status != CL_SUCCESS) {
        cli_mark_scan_incomplete(ctx, "EGG member temporary spool could not be created");
        goto done;
    }

    output.ctx = ctx;
    output.fd  = fd;
    status     = cli_egg_extract_file_stream(hArchive, cli_egg_write_temp, &output,
                                             &extracted_filename, &output_length);
    if (status != CL_SUCCESS) {
        cli_mark_scan_incomplete(ctx, "EGG member extraction failed before content scanning");
        goto done;
    }

    if (output_length != metadata->unpack_size) {
        cli_mark_scan_incomplete(ctx, "EGG member extraction length disagreed with metadata");
        status = CL_EFORMAT;
        goto done;
    }

    status = cli_checktimelimit(ctx);
    if (status != CL_SUCCESS) {
        cli_mark_scan_incomplete(ctx, "EGG nested member handoff reached the configured time limit");
    } else {
        status = cli_magic_scan_desc_type_reserved(fd, tempfile, ctx, CL_TYPE_ANY, filename,
                                                   LAYER_ATTRIBUTES_NONE);
    }
    if (status != CL_SUCCESS && status != CL_VIRUS)
        cli_mark_scan_incomplete(ctx, "EGG nested member scan did not complete");

done:
    if (fd >= 0) {
        if (close(fd) != 0) {
            cli_mark_scan_incomplete(ctx, "EGG member temporary spool could not be closed");
            status = cli_merge_cleanup_status(status, CL_EWRITE);
        }
        fd = -1;
    }
    if (tempfile != NULL) {
        if (!ctx->engine->keeptmp && cli_unlink(tempfile) != 0) {
            cli_mark_scan_incomplete(ctx, "EGG member temporary spool could not be removed");
            status = cli_merge_cleanup_status(status, CL_EUNLINK);
        }
        free(tempfile);
    }
    free((void *)extracted_filename);
    if (temporary_reserved)
        cli_scan_release_temporary(ctx, metadata->unpack_size);
    return status;
}

#define EGG_METADATA_INPUT_WINDOW (64U * 1024U)

typedef struct {
    cli_ctx *ctx;
    int fd;
    uint64_t reserved;
} cli_egg_metadata_output;

static cl_error_t cli_egg_write_metadata(const unsigned char *data, size_t length, void *opaque)
{
    cli_egg_metadata_output *output = opaque;
    uint64_t projected;
    cl_error_t status;

    if (output == NULL || output->ctx == NULL || output->fd < 0 ||
        (data == NULL && length != 0))
        return CL_EARG;
    if (length == 0)
        return CL_SUCCESS;
    if ((uint64_t)length > UINT64_MAX - output->reserved) {
        cli_mark_scan_incomplete(output->ctx, "EGG converted metadata size accounting overflowed");
        return CL_EFORMAT;
    }

    projected = output->reserved + (uint64_t)length;
    status    = cli_checklimits("EGG string metadata", output->ctx, projected, 0, 0);
    if (status != CL_SUCCESS) {
        cli_mark_scan_incomplete(output->ctx, "EGG converted metadata exceeds configured scan limits");
        return status;
    }
    status = cli_scan_reserve_temporary(output->ctx, (uint64_t)length);
    if (status != CL_SUCCESS)
        return status;
    status = cli_write_temp_output(output->ctx, output->fd, data, length,
                                   "EGG metadata conversion reached the configured time limit",
                                   "EGG metadata conversion spool write was incomplete");
    if (status != CL_SUCCESS) {
        cli_scan_release_temporary(output->ctx, (uint64_t)length);
        return status;
    }

    output->reserved = projected;
    return CL_SUCCESS;
}

static cl_error_t cli_egg_scan_converted_metadata(cli_ctx *ctx, size_t offset, size_t length,
                                                  uint16_t codepage)
{
    unsigned char input[EGG_METADATA_INPUT_WINDOW];
    cli_codepage_utf8_stream_t *converter = NULL;
    cli_egg_metadata_output output;
    uint64_t converted_size = 0;
    char *tempfile           = NULL;
    size_t consumed          = 0;
    int fd                   = -1;
    cl_error_t status;

    memset(&output, 0, sizeof(output));
    output.ctx = ctx;
    output.fd  = -1;

    status = cli_gentempfd_with_prefix(ctx->this_layer_tmpdir, "egg-metadata", &tempfile, &fd);
    if (status != CL_SUCCESS) {
        cli_mark_scan_incomplete(ctx, "EGG metadata conversion spool could not be created");
        goto done;
    }
    output.fd = fd;

    status = cli_codepage_utf8_stream_open(codepage, cli_egg_write_metadata, &output, &converter);
    if (status == CL_BREAK) {
        cli_mark_scan_incomplete(ctx, "EGG filename uses an unsupported codepage converter");
        status = CL_EUNPACK;
        goto done;
    }
    if (status != CL_SUCCESS) {
        cli_mark_scan_incomplete(ctx, "EGG filename codepage conversion could not be initialized");
        goto done;
    }

    while (consumed < length) {
        size_t chunk = MIN(sizeof(input), length - consumed);

        status = cli_checktimelimit(ctx);
        if (status != CL_SUCCESS) {
            cli_mark_scan_incomplete(ctx, "EGG metadata conversion reached the configured time limit");
            goto done;
        }
        if (fmap_readn(ctx->fmap, input, offset + consumed, chunk) != chunk) {
            cli_mark_scan_incomplete(ctx, "EGG metadata could not be read completely during conversion");
            status = CL_EREAD;
            goto done;
        }
        status = cli_codepage_utf8_stream_process(converter, input, chunk);
        if (status != CL_SUCCESS) {
            cli_mark_scan_incomplete(ctx, "EGG filename codepage conversion rejected the complete metadata");
            goto done;
        }
        consumed += chunk;
    }

    status = cli_codepage_utf8_stream_finish(converter, &converted_size);
    if (status != CL_SUCCESS) {
        cli_mark_scan_incomplete(ctx, "EGG filename codepage conversion ended with incomplete state");
        goto done;
    }
    if (converted_size != output.reserved) {
        cli_mark_scan_incomplete(ctx, "EGG converted metadata length disagreed with staged output");
        status = CL_EFORMAT;
        goto done;
    }
    if (lseek(fd, 0, SEEK_SET) == (off_t)-1) {
        cli_mark_scan_incomplete(ctx, "EGG converted metadata spool could not be rewound");
        status = CL_ESEEK;
        goto done;
    }

    status = cli_magic_scan_desc_type_reserved(fd, tempfile, ctx, CL_TYPE_ANY,
                                               "egg-metadata", LAYER_ATTRIBUTES_NORMALIZED);
    if (status != CL_SUCCESS && status != CL_VIRUS)
        cli_mark_scan_incomplete(ctx, "EGG converted metadata scan did not complete");

done:
    cli_codepage_utf8_stream_free(converter);
    status = cli_cleanup_compressed_temp(ctx, &fd, tempfile, status, output.reserved,
                                         "EGG converted metadata spool could not be closed",
                                         "EGG converted metadata spool could not be removed");
    free(tempfile);
    return status;
}

static cl_error_t cli_egg_scan_metadata_ranges(void *hArchive, cli_ctx *ctx)
{
    uint64_t index = 0;

    for (;;) {
        uint16_t codepage;
        size_t offset;
        size_t length;
        cl_error_t status;

        status = cli_egg_metadata_range(hArchive, index, &offset, &length, &codepage);
        if (status == CL_BREAK)
            return CL_SUCCESS;
        if (status != CL_SUCCESS)
            return status;

        status = cli_checktimelimit(ctx);
        if (status != CL_SUCCESS) {
            cli_mark_scan_incomplete(ctx, "EGG metadata traversal reached the configured time limit");
            return status;
        }
        if (codepage == CODEPAGE_UTF8)
            status = cli_magic_scan_nested_fmap_type(ctx->fmap, offset, length, ctx,
                                                     CL_TYPE_ANY, "egg-metadata",
                                                     LAYER_ATTRIBUTES_NONE);
        else
            status = cli_egg_scan_converted_metadata(ctx, offset, length, codepage);
        if (status != CL_SUCCESS)
            return status;
        index++;
    }
}

static cl_error_t egg_reconcile_status(cli_ctx *ctx, cl_error_t status)
{
    if (ctx != NULL && (status == CL_SUCCESS || status == CL_CLEAN) && ctx->scan_incomplete)
        return CL_EPARSE;

    return status;
}

cl_error_t cli_scanegg(cli_ctx *ctx)
{
    cl_error_t status = CL_SUCCESS;
    cl_error_t egg_ret;

    unsigned int file_count = 0;

    uint32_t nEncryptedFilesFound = 0;

    void *hArchive = NULL;

    char **comments    = NULL;
    uint32_t nComments = 0;
    uint32_t comment_index;
    cl_error_t incomplete_status = CL_SUCCESS;

    cl_egg_metadata metadata;
    char *filename_base    = NULL;
    char *comment_fullpath = NULL;

    if (ctx == NULL) {
        cli_dbgmsg("EGG: Invalid arguments!\n");
        return CL_ENULLARG;
    }
    if (ctx->fmap == NULL) {
        cli_mark_scan_incomplete(ctx, "EGG input map is unavailable");
        return CL_EPARSE;
    }
    if (ctx->engine == NULL) {
        return CL_ENULLARG;
    }
    if (ctx->options == NULL) {
        return CL_ENULLARG;
    }

    cli_dbgmsg("in scanegg()\n");

    /* Zero out the metadata struct before we read the header */
    memset(&metadata, 0, sizeof(cl_egg_metadata));

    /*
     * Open the archive.
     */
    if (CL_SUCCESS != (egg_ret = cli_egg_open_ex(ctx->fmap, &hArchive, &comments, &nComments, ctx))) {
        if (egg_ret == CL_EUNPACK) {
            cli_dbgmsg("EGG: Encrypted main header\n");
            nEncryptedFilesFound += 1;
            cli_mark_scan_incomplete(ctx, "EGG encrypted main header prevents archive inspection");
            status = CL_EUNPACK;
            goto done;
        }
        cli_mark_scan_incomplete(ctx, "EGG archive indexing failed before all members were inspected");
        status = egg_ret;
        goto done;
    }

    status = cli_egg_scan_metadata_ranges(hArchive, ctx);
    if (status != CL_SUCCESS)
        goto done;

    /* If the archive header had a comment, write it to the comment dir. */
    if (comments != NULL) {
        uint32_t i;
        for (i = 0; i < nComments; i++) {
            /*
             * Drop the comment to a temp file, if requested
             */
            if (ctx->engine->keeptmp) {
                int comment_fd = -1;
                char prefix[sizeof("comments_") + 10];

                snprintf(prefix, sizeof(prefix), "comments_%u", i);

                if (!(comment_fullpath = cli_gentemp_with_prefix(ctx->this_layer_tmpdir, prefix))) {
                    cli_mark_scan_incomplete(ctx, "EGG archive comment output could not be allocated");
                    status = CL_EMEM;
                    goto done;
                }

                comment_fd = open(comment_fullpath, O_WRONLY | O_CREAT | O_TRUNC | O_BINARY, 0600);
                if (comment_fd < 0) {
                    cli_dbgmsg("EGG: ERROR: Failed to open output file\n");
                    cli_mark_scan_incomplete(ctx, "EGG archive comment output could not be opened");
                    status = CL_ECREAT;
                    goto done;
                } else {
                    cli_dbgmsg("EGG: Writing the archive comment to temp file: %s\n", comment_fullpath);
                    size_t comment_length = strlen(comments[i]);
                    if (cli_writen(comment_fd, comments[i], comment_length) != comment_length) {
                        cli_dbgmsg("EGG: ERROR: Failed to write to output file\n");
                        cli_mark_scan_incomplete(ctx, "EGG archive comment output could not be written completely");
                        status = CL_EWRITE;
                        if (close(comment_fd) != 0) {
                            cli_mark_scan_incomplete(ctx, "EGG archive comment output could not be closed");
                            status = cli_merge_cleanup_status(status, CL_EWRITE);
                        }
                        goto done;
                    }
                    if (close(comment_fd) != 0) {
                        cli_mark_scan_incomplete(ctx, "EGG archive comment output could not be closed");
                        status = cli_merge_cleanup_status(CL_SUCCESS, CL_EWRITE);
                        goto done;
                    }
                }
                free(comment_fullpath);
                comment_fullpath = NULL;
            }

            /* The complete source range was scanned above through the bounded
             * EGG metadata-range interface.  The retained compatibility
             * string is used only for KeepTemporary output here. */
        }
    }

    /*
     * Read & scan each file header.
     * Extract & scan each file.
     *
     * Skip files if they will exceed max filesize or max scansize.
     * Count the number of encrypted file headers and encrypted files.
     *  - Alert if there are encrypted files,
     *      if the Heuristic for encrypted archives is enabled,
     *      and if we have not detected a signature match.
     */
    do {
        status = CL_SUCCESS;

        /* Zero out the metadata struct before we read the header */
        memset(&metadata, 0, sizeof(cl_egg_metadata));

        /*
         * Get the header information for the next file in the archive.
         */
        egg_ret = cli_egg_peek_file_header(hArchive, &metadata);
        if (egg_ret != CL_SUCCESS) {
            if (egg_ret == CL_EUNPACK) {
                /* Found an encrypted file header, must skip. */
                cli_dbgmsg("EGG: Encrypted file header, unable to reading file metadata and file contents. Skipping file...\n");
                nEncryptedFilesFound += 1;
                cli_mark_scan_incomplete(ctx, "EGG encrypted file header prevents member inspection");
                incomplete_status = CL_EUNPACK;

                status = cli_egg_skip_file(hArchive);
                if (status == CL_BREAK)
                    break;
                if (CL_SUCCESS != status) {
                    /* Failed to skip!  Break extraction loop. */
                    cli_dbgmsg("EGG: Failed to skip file. EGG archive extraction has failed.\n");
                    goto done;
                }
            } else if (egg_ret == CL_BREAK) {
                /* No more files. Break extraction loop. */
                cli_dbgmsg("EGG: No more files in archive.\n");
                break;
            } else {
                /* Memory error or some other error reading the header info. */
                cli_dbgmsg("EGG: Error (%u) reading file header!\n", egg_ret);
                cli_mark_scan_incomplete(ctx, "EGG file header parsing failed before archive completion");
                status = egg_ret;
                goto done;
            }
        } else {
            file_count += 1;

            /*
             * Scan the metadata for the file in question since the content was clean, or we're running in all-match.
             */
            status = cli_egg_scanmetadata(&metadata, ctx, file_count);
            if (status == CL_EUNPACK) {
                nEncryptedFilesFound += 1;
                incomplete_status = CL_EUNPACK;
                status            = CL_SUCCESS;
            } else if (status != CL_SUCCESS) {
                break;
            }

            /* Check if we've already exceeded the scan limit */
            status = cli_checklimits("EGG", ctx, 0, 0, 0);
            if (status != CL_SUCCESS) {
                cli_mark_scan_incomplete(ctx, "EGG archive inspection stopped at a configured limit");
                goto done;
            }

            if (metadata.is_dir) {
                /* Entry is a directory. Skip. */
                cli_dbgmsg("EGG: Found directory. Skipping to next file.\n");

                status = cli_egg_skip_file(hArchive);
                if (status == CL_BREAK)
                    break;
                if (CL_SUCCESS != status) {
                    /* Failed to skip!  Break extraction loop. */
                    cli_dbgmsg("EGG: Failed to skip directory. EGG archive extraction has failed.\n");
                    goto done;
                }
            } else if ((status = cli_checklimits("EGG", ctx, metadata.unpack_size, metadata.pack_size, 0)) != CL_SUCCESS) {
                /* File size exceeds maxfilesize, must skip extraction.
                 * Although we may be able to scan the metadata */

                cli_dbgmsg("EGG: Next file is too large (%" PRIu64 " bytes); it would exceed max scansize.  Skipping to next file.\n", metadata.unpack_size);

                cli_mark_scan_incomplete(ctx, "EGG member exceeds configured scan limits");
                goto done;
            } else if (metadata.encrypted != 0) {
                /* Found an encrypted file, must skip. */
                cli_dbgmsg("EGG: Encrypted file, unable to extract file contents. Skipping file...\n");
                nEncryptedFilesFound += 1;
                cli_mark_scan_incomplete(ctx, "EGG encrypted member contents were not inspected");
                incomplete_status = CL_EUNPACK;

                status = cli_egg_skip_file(hArchive);
                if (status == CL_BREAK)
                    break;
                if (CL_SUCCESS != status) {
                    /* Failed to skip!  Break extraction loop. */
                    cli_dbgmsg("EGG: Failed to skip file. EGG archive extraction has failed.\n");
                    goto done;
                }
            } else {
                /*
                 * Extract the file...
                 */

                cli_dbgmsg("EGG: Extracting file: %s\n", metadata.filename);

                if (NULL != metadata.filename)
                    (void)cli_basename(metadata.filename, strlen(metadata.filename), &filename_base, true /* posix_support_backslash_pathsep */);

                cli_dbgmsg("EGG: Streaming extraction directly to a temporary descriptor.\n");
                status = cli_egg_scan_member(hArchive, &metadata, ctx, filename_base);
                if (status != CL_SUCCESS)
                    goto done;

                if (NULL != filename_base) {
                    free(filename_base);
                    filename_base = NULL;
                }
            }
        }

        if (ctx->engine->maxscansize && ctx->scansize >= ctx->engine->maxscansize) {
            cli_mark_scan_incomplete(ctx, "EGG archive inspection reached MaxScanSize");
            status = CL_EMAXSIZE;
            goto done;
        }

        /*
         * TODO: Free up any malloced metadata...
         */
        if (metadata.filename != NULL) {
            free(metadata.filename);
            metadata.filename = NULL;
        }

    } while (status == CL_SUCCESS);

    if (status == CL_BREAK) {
        status = CL_SUCCESS;
    }

    if (status == CL_SUCCESS && incomplete_status != CL_SUCCESS) {
        status = incomplete_status;
    }

done:

    if (NULL != comment_fullpath) {
        free(comment_fullpath);
        comment_fullpath = NULL;
    }

    if (NULL != comments) {
        for (comment_index = 0; comment_index < nComments; comment_index++) {
            free(comments[comment_index]);
        }
        free(comments);
        comments = NULL;
    }

    if (NULL != hArchive) {
        cli_egg_close(hArchive);
        hArchive = NULL;
    }

    if (NULL != filename_base) {
        free(filename_base);
        filename_base = NULL;
    }

    if (metadata.filename != NULL) {
        free(metadata.filename);
        metadata.filename = NULL;
    }

    if ((CL_VIRUS != status) && (nEncryptedFilesFound > 0)) {
        /* If user requests enabled the Heuristic for encrypted archives... */
        if (SCAN_HEURISTIC_ENCRYPTED_ARCHIVE) {
            cl_error_t append_ret = cli_append_potentially_unwanted(ctx, "Heuristics.Encrypted.EGG");
            if (append_ret != CL_SUCCESS) {
                if (append_ret != CL_VIRUS && append_ret != CL_VERIFIED && append_ret != CL_BREAK) {
                    cli_mark_scan_incomplete(ctx, "encrypted EGG alert could not be recorded");
                }
                status = append_ret;
            }
        }
    }

    cli_dbgmsg("EGG: Exit code: %d\n", status);

    return egg_reconcile_status(ctx, status);
}

static void cli_arj_close_output(cli_ctx *ctx, int *fd, cl_error_t *status)
{
    if (fd == NULL || *fd < 0)
        return;

    if (close(*fd) != 0) {
        cli_mark_scan_incomplete(ctx, "ARJ temporary output could not be closed");
        *status = cli_merge_cleanup_status(*status, CL_EWRITE);
    }
    *fd = -1;
}

static cl_error_t cli_arj_cleanup_dir(cli_ctx *ctx, char **dir, cl_error_t status)
{
    if (dir == NULL || *dir == NULL)
        return status;

    if (!ctx->engine->keeptmp && cli_rmdirs(*dir) != 0) {
        cli_mark_scan_incomplete(ctx, "ARJ temporary directory could not be removed");
        status = cli_merge_cleanup_status(status, CL_EUNLINK);
    }

    free(*dir);
    *dir = NULL;
    return status;
}

static cl_error_t cli_arj_reconcile_status(cli_ctx *ctx, cl_error_t status)
{
    if (ctx != NULL && (status == CL_SUCCESS || status == CL_CLEAN) && ctx->scan_incomplete)
        return CL_EPARSE;

    return status;
}

cl_error_t cli_scanarj(cli_ctx *ctx)
{
    cl_error_t ret            = CL_SUCCESS;
    cl_error_t deferred_limit = CL_SUCCESS;
    int file                  = 0;
    arj_metadata_t metadata;
    char *dir                   = NULL;
    uint64_t temporary_reserved = 0;

    cli_dbgmsg("in cli_scanarj()\n");

    if (ctx == NULL)
        return CL_ENULLARG;
    if (ctx->fmap == NULL) {
        cli_mark_scan_incomplete(ctx, "ARJ input map is unavailable");
        return CL_EPARSE;
    }
    if (ctx->engine == NULL)
        return CL_ENULLARG;
    if (ctx->options == NULL)
        return CL_ENULLARG;

    memset(&metadata, 0, sizeof(arj_metadata_t));
    metadata.ctx = ctx;

    /* generate the temporary directory */
    if (!(dir = cli_gentemp_with_prefix(ctx->this_layer_tmpdir, "arj-tmp"))) {
        cli_mark_scan_incomplete(ctx, "ARJ temporary directory could not be allocated");
        return CL_EMEM;
    }

    if (mkdir(dir, 0700)) {
        cli_dbgmsg("ARJ: Can't create temporary directory %s\n", dir);
        cli_mark_scan_incomplete(ctx, "ARJ temporary directory could not be created");
        free(dir);
        return CL_ETMPDIR;
    }

    ret = cli_unarj_open(ctx->fmap, dir, &metadata);
    if (ret != CL_SUCCESS) {
        if (!ctx->scan_incomplete && ret != CL_BREAK) {
            cli_mark_scan_incomplete(ctx,
                                     ret == CL_EREAD
                                         ? "ARJ main header could not be read completely"
                                         : "ARJ main header could not be inspected completely");
        }
        ret = cli_arj_cleanup_dir(ctx, &dir, ret);
        cli_dbgmsg("ARJ: Error: %s\n", cl_strerror(ret));
        return ret;
    }

    do {
        metadata.filename = NULL;

        ret = cli_unarj_prepare_file(&metadata);
        if (ret != CL_SUCCESS) {
            cli_dbgmsg("ARJ: cli_unarj_prepare_file Error: %s\n", cl_strerror(ret));
            if (ret != CL_BREAK && !ctx->scan_incomplete) {
                cli_mark_scan_incomplete(ctx,
                                         ret == CL_EREAD
                                             ? "ARJ member header could not be read completely"
                                             : "ARJ member header could not be inspected completely");
            }
            break;
        }

        file++;

        ret = cli_matchmeta(ctx, metadata.filename, metadata.comp_size, metadata.orig_size, metadata.encrypted, file, 0);
        if (ret != CL_SUCCESS) {
            if (ret != CL_VIRUS && ret != CL_VERIFIED && ret != CL_BREAK)
                cli_mark_scan_incomplete(ctx, "ARJ member metadata matching did not complete");
            if (metadata.filename) {
                free(metadata.filename);
                metadata.filename = NULL;
            }
            break;
        }

        ret = cli_checklimits("ARJ", ctx, metadata.orig_size, metadata.comp_size, 0);
        if (ret != CL_SUCCESS) {
            if (deferred_limit == CL_SUCCESS)
                deferred_limit = ret;
            cli_mark_scan_incomplete(ctx, "ARJ member exceeded configured scan limits");
            if (metadata.filename)
                free(metadata.filename);
            if (ret == CL_ETIMEOUT)
                break;
            ret = CL_SUCCESS;
            continue;
        }

        if (metadata.encrypted) {
            cli_dbgmsg("ARJ: Encrypted member contents were not inspected\n");
            cli_mark_scan_incomplete(ctx, "ARJ encrypted member contents were not inspected");
            if (metadata.filename) {
                free(metadata.filename);
                metadata.filename = NULL;
            }
            continue;
        }

        ret = cli_scan_reserve_temporary(ctx, metadata.orig_size);
        if (ret != CL_SUCCESS) {
            cli_mark_scan_incomplete(ctx, "ARJ member temporary output exceeded the configured limit");
            break;
        }
        temporary_reserved = metadata.orig_size;

        ret = cli_checktimelimit(ctx);
        if (ret != CL_SUCCESS) {
            cli_mark_scan_incomplete(ctx, "ARJ member temporary admission reached the configured time limit");
            cli_scan_release_temporary(ctx, temporary_reserved);
            temporary_reserved = 0;
            break;
        }

        ret = cli_unarj_extract_file(dir, &metadata);
        if (ret != CL_SUCCESS) {
            cli_dbgmsg("ARJ: cli_unarj_extract_file Error: %s; refusing to scan partial output\n", cl_strerror(ret));
            cli_mark_scan_incomplete(ctx, ret == CL_EREAD ? "ARJ member data could not be read completely"
                                                           : "ARJ member extraction was incomplete");
            if (metadata.ofd >= 0) {
                cli_arj_close_output(ctx, &metadata.ofd, &ret);
            }
            if (temporary_reserved) {
                cli_scan_release_temporary(ctx, temporary_reserved);
                temporary_reserved = 0;
            }
            break;
        }

        if (metadata.ofd >= 0) {
            STATBUF extracted_stat;

            if (FSTAT(metadata.ofd, &extracted_stat) != 0 || extracted_stat.st_size < 0 ||
                !S_ISREG(extracted_stat.st_mode) || (uint64_t)extracted_stat.st_size != metadata.orig_size) {
                cli_dbgmsg("ARJ: extracted member size or type did not match its declaration; refusing to scan\n");
                cli_mark_scan_incomplete(ctx, "ARJ extracted member size or type did not match its declaration");
                ret = CL_EUNPACK;
                cli_arj_close_output(ctx, &metadata.ofd, &ret);
                if (temporary_reserved) {
                    cli_scan_release_temporary(ctx, temporary_reserved);
                    temporary_reserved = 0;
                }
                break;
            }

            if (metadata.crc != metadata.orig_crc) {
                cli_dbgmsg("ARJ: extracted CRC32 %08x does not match declared CRC32 %08x; refusing to scan\n",
                           metadata.crc, metadata.orig_crc);
                cli_mark_scan_incomplete(ctx, "ARJ extracted member checksum did not match its declaration");
                ret = CL_EUNPACK;
                cli_arj_close_output(ctx, &metadata.ofd, &ret);
                if (temporary_reserved) {
                    cli_scan_release_temporary(ctx, temporary_reserved);
                    temporary_reserved = 0;
                }
                break;
            }

            if (lseek(metadata.ofd, 0, SEEK_SET) == -1) {
                cli_dbgmsg("ARJ: call to lseek() failed; refusing to scan extracted output\n");
                cli_mark_scan_incomplete(ctx, "ARJ extracted member could not be rewound for scanning");
                cli_arj_close_output(ctx, &metadata.ofd, &ret);
                ret          = CL_ESEEK;
                if (temporary_reserved) {
                    cli_scan_release_temporary(ctx, temporary_reserved);
                    temporary_reserved = 0;
                }
                break;
            }

            ret = cli_checktimelimit(ctx);
            if (ret != CL_SUCCESS)
                cli_mark_scan_incomplete(ctx, "ARJ nested-scan handoff reached the configured time limit");
            else
                ret = cli_magic_scan_desc_type_reserved(metadata.ofd, NULL, ctx, CL_TYPE_ANY, metadata.filename,
                                                         LAYER_ATTRIBUTES_NONE);
            cli_arj_close_output(ctx, &metadata.ofd, &ret);
            if (temporary_reserved) {
                cli_scan_release_temporary(ctx, temporary_reserved);
                temporary_reserved = 0;
            }
            if (ret != CL_SUCCESS) {
                break;
            }
        } else if (temporary_reserved) {
            cli_scan_release_temporary(ctx, temporary_reserved);
            temporary_reserved = 0;
        }

        if (metadata.filename) {
            free(metadata.filename);
            metadata.filename = NULL;
        }

    } while (ret == CL_SUCCESS);

    ret = cli_arj_cleanup_dir(ctx, &dir, ret);

    if (metadata.filename) {
        free(metadata.filename);
    }

    if (temporary_reserved) {
        cli_scan_release_temporary(ctx, temporary_reserved);
    }

    cli_dbgmsg("ARJ: Exit code: %d\n", ret);

    if (ret == CL_BREAK) {
        ret = CL_SUCCESS;
    }

    if (ret == CL_SUCCESS && deferred_limit != CL_SUCCESS)
        ret = deferred_limit;

    return cli_arj_reconcile_status(ctx, ret);
}

static cl_error_t cli_cleanup_compressed_temp(cli_ctx *ctx, int *fd, char *tempfile, cl_error_t status,
                                              uint64_t temporary_reserved, const char *close_reason,
                                              const char *remove_reason)
{
    if (fd && *fd >= 0) {
        if (close(*fd) != 0) {
            cli_mark_scan_incomplete(ctx, close_reason);
            status = cli_merge_cleanup_status(status, CL_EWRITE);
        }
        *fd = -1;
    }

    if (tempfile && !ctx->engine->keeptmp && cli_unlink(tempfile) != 0) {
        cli_mark_scan_incomplete(ctx, remove_reason);
        status = cli_merge_cleanup_status(status, CL_EUNLINK);
    }

    if (temporary_reserved)
        cli_scan_release_temporary(ctx, temporary_reserved);

    return status;
}

static cl_error_t cli_reserve_temp_output(cli_ctx *ctx, uint64_t *reserved, uint64_t bytes,
                                          const char *reason)
{
    cl_error_t status;

    if (bytes == 0)
        return CL_SUCCESS;
    if (NULL == reserved || UINT64_MAX - *reserved < bytes) {
        cli_mark_scan_incomplete(ctx, reason);
        return CL_ERESOURCE;
    }

    status = cli_checktimelimit(ctx);
    if (status != CL_SUCCESS) {
        cli_mark_scan_incomplete(ctx, "compressed decoder output reached the configured time limit");
        return status;
    }

    status = cli_scan_reserve_temporary(ctx, bytes);
    if (status != CL_SUCCESS) {
        cli_mark_scan_incomplete(ctx, reason);
        return status;
    }

    status = cli_checktimelimit(ctx);
    if (status != CL_SUCCESS) {
        cli_scan_release_temporary(ctx, bytes);
        cli_mark_scan_incomplete(ctx, "compressed decoder output reached the configured time limit");
        return status;
    }

    *reserved += bytes;
    return CL_SUCCESS;
}

static cl_error_t cli_write_temp_output(cli_ctx *ctx, int fd, const void *data, size_t bytes,
                                        const char *time_reason, const char *write_reason)
{
    cl_error_t status;

    status = cli_checktimelimit(ctx);
    if (status != CL_SUCCESS) {
        cli_mark_scan_incomplete(ctx, time_reason);
        return status;
    }

    if (cli_writen(fd, data, bytes) != bytes) {
        cli_mark_scan_incomplete(ctx, write_reason);
        return CL_EWRITE;
    }

    return CL_SUCCESS;
}

static cl_error_t cli_stage_gzip_legacy_input(cli_ctx *ctx, unsigned char *buff,
                                              int *fd, char **tmpname,
                                              uint64_t *temporary_reserved)
{
    cl_error_t ret;
    size_t at = 0;

    if (NULL == ctx || NULL == ctx->fmap || NULL == buff || NULL == fd ||
        NULL == tmpname || NULL == temporary_reserved)
        return CL_ENULLARG;

    *fd                 = -1;
    *tmpname            = NULL;
    *temporary_reserved = 0;

    /* The legacy zlib API accepts only a descriptor and has no bounded fmap
     * interface. Stage exactly the visible fmap range so fallback decoding
     * cannot start at a parent-file offset or consume bytes past a nested
     * map's end. Charge the input staging file separately from decoded output.
     */
    ret = cli_reserve_temp_output(ctx, temporary_reserved, (uint64_t)ctx->fmap->len,
                                  "GZip legacy input exceeds temporary storage limits");
    if (ret != CL_SUCCESS)
        return ret;

    ret = cli_gentempfd(ctx->this_layer_tmpdir, tmpname, fd);
    if (ret != CL_SUCCESS) {
        cli_mark_scan_incomplete(ctx, "GZip legacy input temporary file could not be created");
        ret = cli_cleanup_compressed_temp(ctx, fd, *tmpname, ret, *temporary_reserved,
                                          "GZip legacy input temporary file could not be closed",
                                          "GZip legacy input temporary file could not be removed");
        free(*tmpname);
        *tmpname            = NULL;
        *temporary_reserved = 0;
        return ret;
    }

    while (at < ctx->fmap->len) {
        size_t bytes = MIN(ctx->fmap->len - at, (size_t)FILEBUFF);
        size_t nread = fmap_readn_full(ctx->fmap, buff, at, bytes);

        if (nread != bytes) {
            ret = (nread == (size_t)-1) ? CL_EREAD : CL_EPARSE;
            cli_mark_scan_incomplete(ctx, (ret == CL_EREAD)
                                          ? "GZip legacy input could not be read completely"
                                          : "GZip legacy input range was truncated");
            ret = cli_cleanup_compressed_temp(ctx, fd, *tmpname, ret, *temporary_reserved,
                                              "GZip legacy input temporary file could not be closed",
                                              "GZip legacy input temporary file could not be removed");
            free(*tmpname);
            *tmpname            = NULL;
            *temporary_reserved = 0;
            return ret;
        }

        ret = cli_write_temp_output(ctx, *fd, buff, bytes,
                                    "GZip legacy input staging reached the configured time limit",
                                    "GZip legacy input could not be written completely");
        if (ret != CL_SUCCESS) {
            ret = cli_cleanup_compressed_temp(ctx, fd, *tmpname, ret, *temporary_reserved,
                                              "GZip legacy input temporary file could not be closed",
                                              "GZip legacy input temporary file could not be removed");
            free(*tmpname);
            *tmpname            = NULL;
            *temporary_reserved = 0;
            return ret;
        }
        at += bytes;
    }

    if (lseek(*fd, 0, SEEK_SET) == (off_t)-1) {
        cli_mark_scan_incomplete(ctx, "GZip legacy input temporary file could not be rewound");
        ret = cli_cleanup_compressed_temp(ctx, fd, *tmpname, CL_ESEEK, *temporary_reserved,
                                          "GZip legacy input temporary file could not be closed",
                                          "GZip legacy input temporary file could not be removed");
        free(*tmpname);
        *tmpname            = NULL;
        *temporary_reserved = 0;
        return ret;
    }

    return CL_SUCCESS;
}

static cl_error_t cli_scangzip_with_zib_from_the_80s(cli_ctx *ctx, unsigned char *buff)
{
    int fd = -1;
    int sourcefd = -1;
    int gzclose_ret;
    int gzerr = Z_OK;
    cl_error_t ret;
    cl_error_t decode_status    = CL_SUCCESS;
    uint64_t outsize            = 0;
    uint64_t temporary_reserved = 0;
    uint64_t input_reserved     = 0;
    int bytes = 0;
    bool stream_complete = false;
    char *tmpname        = NULL;
    char *source_tmpname = NULL;
    gzFile gz;

    ret = cli_stage_gzip_legacy_input(ctx, buff, &sourcefd, &source_tmpname, &input_reserved);
    if (ret != CL_SUCCESS)
        return ret;

    if (!(gz = gzdopen(sourcefd, "rb"))) {
        cli_mark_scan_incomplete(ctx, "GZip legacy decoder could not be opened");
        ret = CL_EOPEN;
        if (close(sourcefd) != 0) {
            cli_mark_scan_incomplete(ctx, "GZip legacy source descriptor could not be closed");
            ret = cli_merge_cleanup_status(ret, CL_EWRITE);
        }
        sourcefd = -1;
        ret      = cli_cleanup_compressed_temp(ctx, &sourcefd, source_tmpname, ret,
                                               input_reserved,
                                               "GZip legacy input temporary file could not be closed",
                                               "GZip legacy input temporary file could not be removed");
        free(source_tmpname);
        return ret;
    }
    sourcefd = -1; /* gzdopen owns and closes the staged source descriptor. */

    fd = -1;
    if ((ret = cli_gentempfd(ctx->this_layer_tmpdir, &tmpname, &fd)) != CL_SUCCESS) {
        cli_dbgmsg("GZip: Can't generate temporary file.\n");
        cli_mark_scan_incomplete(ctx, "GZip legacy temporary output could not be created");
        gzclose_ret = gzclose(gz);
        if (gzclose_ret != Z_OK) {
            cli_mark_scan_incomplete(ctx, "GZip legacy decoder did not close cleanly");
            ret = cli_merge_cleanup_status(ret, CL_EUNPACK);
        }
        ret = cli_cleanup_compressed_temp(ctx, &sourcefd, source_tmpname, ret,
                                          input_reserved,
                                          "GZip legacy input temporary file could not be closed",
                                          "GZip legacy input temporary file could not be removed");
        free(source_tmpname);
        return ret;
    }

    for (;;) {
        decode_status = cli_checktimelimit(ctx);
        if (decode_status != CL_SUCCESS)
            break;

        bytes = gzread(gz, buff, FILEBUFF);
        if (bytes <= 0)
            break;

        if (outsize > UINT64_MAX - (uint64_t)bytes) {
            cli_mark_scan_incomplete(ctx, "GZip legacy output size overflowed");
            decode_status = CL_EPARSE;
            break;
        }
        outsize += bytes;
        if ((decode_status = cli_checklimits("GZip", ctx, outsize, 0, 0)) != CL_SUCCESS)
            break;
        if ((decode_status = cli_reserve_temp_output(
                 ctx, &temporary_reserved, (uint64_t)bytes,
                 "GZip legacy output exceeds temporary storage limits")) != CL_SUCCESS)
            break;
        if ((decode_status = cli_write_temp_output(ctx, fd, buff, (size_t)bytes,
                                                   "GZip legacy output reached the configured time limit",
                                                   "GZip legacy output could not be written completely")) != CL_SUCCESS) {
            break;
        }
    }

    if (bytes < 0) {
        const char *gzmsg = gzerror(gz, &gzerr);
        cli_dbgmsg("GZip: legacy decoder error %d: %s; refusing to scan partial output\n",
                   gzerr, gzmsg ? gzmsg : "unknown error");
        cli_mark_scan_incomplete(ctx, "GZip legacy stream did not reach a complete decoder state");
        decode_status = CL_EUNPACK;
    } else if (decode_status == CL_SUCCESS) {
        stream_complete = true;
    }

    gzclose_ret = gzclose(gz);
    if (gzclose_ret != Z_OK) {
        cli_dbgmsg("GZip: legacy decoder close failed: %d; refusing to scan partial output\n", gzclose_ret);
        cli_mark_scan_incomplete(ctx, "GZip legacy decoder did not close cleanly");
        if (decode_status == CL_SUCCESS)
            decode_status = CL_EUNPACK;
        stream_complete = false;
    }

    ret = cli_cleanup_compressed_temp(ctx, &sourcefd, source_tmpname, decode_status,
                                      input_reserved,
                                      "GZip legacy input temporary file could not be closed",
                                      "GZip legacy input temporary file could not be removed");
    free(source_tmpname);
    source_tmpname = NULL;
    input_reserved = 0;
    decode_status  = ret;

    if (decode_status != CL_SUCCESS || !stream_complete) {
        if (decode_status == CL_SUCCESS) {
            cli_mark_scan_incomplete(ctx, "GZip legacy stream ended before decompression completed");
            decode_status = CL_EUNPACK;
        }
        decode_status = cli_cleanup_compressed_temp(ctx, &fd, tmpname, decode_status,
                                                    temporary_reserved,
                                                    "GZip legacy temporary output could not be closed",
                                                    "GZip legacy temporary output could not be removed");
        free(tmpname);
        return decode_status;
    }

    ret = cli_magic_scan_desc_type_reserved(fd, tmpname, ctx, CL_TYPE_ANY, NULL, LAYER_ATTRIBUTES_NONE);
    ret = cli_cleanup_compressed_temp(ctx, &fd, tmpname, ret,
                                      temporary_reserved,
                                      "GZip legacy temporary output could not be closed",
                                      "GZip legacy temporary output could not be removed");
    free(tmpname);
    return ret;
}

static cl_error_t cli_scangzip(cli_ctx *ctx)
{
    int fd                   = -1;
    cl_error_t ret           = CL_SUCCESS;
    cl_error_t decode_status = CL_SUCCESS;
    unsigned char buff[FILEBUFF];
    char *tmpname;
    z_stream z;
    size_t at                   = 0;
    uint64_t outsize            = 0;
    uint64_t temporary_reserved = 0;
    fmap_t *map                 = ctx->fmap;
    bool stream_complete        = false;

    cli_dbgmsg("in cli_scangzip()\n");

    memset(&z, 0, sizeof(z));
    if ((ret = inflateInit2(&z, MAX_WBITS + 16)) != Z_OK) {
        cli_dbgmsg("GZip: InflateInit failed: %d\n", ret);
        return cli_scangzip_with_zib_from_the_80s(ctx, buff);
    }

    if ((ret = cli_gentempfd(ctx->this_layer_tmpdir, &tmpname, &fd)) != CL_SUCCESS) {
        cli_dbgmsg("GZip: Can't generate temporary file.\n");
        cli_mark_scan_incomplete(ctx, "GZip temporary output could not be created");
        if (inflateEnd(&z) != Z_OK) {
            cli_mark_scan_incomplete(ctx, "GZip decompressor could not be finalized");
            ret = cli_merge_cleanup_status(ret, CL_EUNPACK);
        }
        return ret;
    }

    while (at < map->len) {
        decode_status = cli_checktimelimit(ctx);
        if (decode_status != CL_SUCCESS)
            break;

        stream_complete    = false;
        unsigned int bytes = MIN(map->len - at, map->pgsz);
        if (!(z.next_in = (void *)fmap_need_off_once(map, at, bytes))) {
            cl_error_t input_status = (at < map->len) ? CL_EREAD : CL_EUNPACK;
            cli_dbgmsg("GZip: Can't read %u bytes @ %lu.\n", bytes, (long unsigned)at);
            cli_mark_scan_incomplete(ctx, (input_status == CL_EREAD)
                                          ? "GZip compressed input could not be read completely"
                                          : "GZip stream ended before compressed input was complete");
            if (inflateEnd(&z) != Z_OK) {
                cli_mark_scan_incomplete(ctx, "GZip decompressor could not be finalized");
                input_status = cli_merge_cleanup_status(input_status, CL_EUNPACK);
            }
            ret = cli_cleanup_compressed_temp(ctx, &fd, tmpname, input_status,
                                              temporary_reserved,
                                              "GZip temporary output could not be closed",
                                              "GZip temporary output could not be removed");
            free(tmpname);
            return ret;
        }
        at += bytes;
        z.avail_in = bytes;
        do {
            int inf;
            size_t produced;
            uint64_t next_outsize;

            decode_status = cli_checktimelimit(ctx);
            if (decode_status != CL_SUCCESS) {
                at = map->len;
                break;
            }

            z.avail_out = sizeof(buff);
            z.next_out  = buff;
            inf         = inflate(&z, Z_NO_FLUSH);
            if (inf != Z_OK && inf != Z_STREAM_END && inf != Z_BUF_ERROR) {
                cli_dbgmsg("GZip: Bad stream; refusing to scan partial output.\n");
                cli_mark_scan_incomplete(ctx, "GZip stream did not reach a complete decoder state");
                decode_status = CL_EUNPACK;
                at            = map->len;
                break;
            }
            produced = sizeof(buff) - z.avail_out;
            if (UINT64_MAX - outsize < (uint64_t)produced) {
                cli_mark_scan_incomplete(ctx, "GZip decompressed output size overflowed");
                decode_status = CL_EPARSE;
                at            = map->len;
                break;
            }
            next_outsize = outsize + (uint64_t)produced;
            if ((decode_status = cli_checklimits("GZip", ctx, next_outsize, 0, 0)) != CL_SUCCESS) {
                at = map->len;
                break;
            }
            if ((decode_status = cli_reserve_temp_output(
                     ctx, &temporary_reserved, (uint64_t)produced,
                     "GZip output exceeds temporary storage limits")) != CL_SUCCESS) {
                at = map->len;
                break;
            }
            if ((decode_status = cli_write_temp_output(ctx, fd, buff, produced,
                                                       "GZip output reached the configured time limit",
                                                       "GZip output could not be written completely")) != CL_SUCCESS) {
                if (inflateEnd(&z) != Z_OK) {
                    cli_mark_scan_incomplete(ctx, "GZip decompressor could not be finalized");
                    decode_status = cli_merge_cleanup_status(decode_status, CL_EUNPACK);
                }
                ret = cli_cleanup_compressed_temp(ctx, &fd, tmpname, decode_status,
                                                  temporary_reserved,
                                                  "GZip temporary output could not be closed",
                                                  "GZip temporary output could not be removed");
                free(tmpname);
                return ret;
            }
            outsize = next_outsize;
            if (inf == Z_STREAM_END) {
                if (inflateReset(&z) != Z_OK) {
                    cli_dbgmsg("GZip: decoder reset failed; refusing to scan partial output.\n");
                    cli_mark_scan_incomplete(ctx, "GZip decoder could not be reset between members");
                    decode_status = CL_EUNPACK;
                    at            = map->len;
                    break;
                }
                stream_complete = true;
                at -= z.avail_in;
                break;
            } else if (inf != Z_OK && inf != Z_BUF_ERROR) {
                cli_dbgmsg("GZip: decoder stopped before stream completion; refusing partial output.\n");
                cli_mark_scan_incomplete(ctx, "GZip stream ended before decompression completed");
                decode_status = CL_EUNPACK;
                at            = map->len;
                break;
            }
        } while (z.avail_out == 0);
    }

    if (inflateEnd(&z) != Z_OK) {
        cli_mark_scan_incomplete(ctx, "GZip decompressor could not be finalized");
        decode_status = cli_merge_cleanup_status(decode_status, CL_EUNPACK);
    }

    /* A decoder error, configured limit, or EOF before Z_STREAM_END leaves a
     * partial temporary member. Never pass that member to the nested scanner
     * as though it were a complete GZip layer. */
    if (decode_status != CL_SUCCESS || !stream_complete) {
        if (decode_status == CL_SUCCESS) {
            cli_mark_scan_incomplete(ctx, "GZip stream ended before decompression completed");
            decode_status = CL_EUNPACK;
        }
        decode_status = cli_cleanup_compressed_temp(ctx, &fd, tmpname, decode_status,
                                                    temporary_reserved,
                                                    "GZip temporary output could not be closed",
                                                    "GZip temporary output could not be removed");
        free(tmpname);
        return decode_status;
    }

    ret = cli_magic_scan_desc_type_reserved(fd, tmpname, ctx, CL_TYPE_ANY, NULL, LAYER_ATTRIBUTES_NONE);
    ret = cli_cleanup_compressed_temp(ctx, &fd, tmpname, ret,
                                      temporary_reserved,
                                      "GZip temporary output could not be closed",
                                      "GZip temporary output could not be removed");
    free(tmpname);

    return ret;
}

#ifdef NOBZ2PREFIX
#define BZ2_bzDecompressInit bzDecompressInit
#define BZ2_bzDecompress bzDecompress
#define BZ2_bzDecompressEnd bzDecompressEnd
#endif

static cl_error_t cli_scanbzip_finalize(cli_ctx *ctx, bz_stream *strm, cl_error_t status)
{
    if (BZ2_bzDecompressEnd(strm) != BZ_OK) {
        cli_mark_scan_incomplete(ctx, "Bzip decompressor could not be finalized");
        status = cli_merge_cleanup_status(status, CL_EUNPACK);
    }
    return status;
}

static cl_error_t cli_scanbzip(cli_ctx *ctx)
{
    cl_error_t ret           = CL_SUCCESS;
    cl_error_t decode_status = CL_SUCCESS;
    int fd, rc;
    uint64_t size = 0;
    char *tmpname;
    bz_stream strm;
    size_t off = 0;
    size_t avail;
    char buf[FILEBUFF];
    bool stream_complete        = false;
    bool stream_initialized     = false;
    uint64_t temporary_reserved = 0;

    memset(&strm, 0, sizeof(strm));
    strm.next_out  = buf;
    strm.avail_out = sizeof(buf);
    rc             = BZ2_bzDecompressInit(&strm, 0, 0);
    if (BZ_OK != rc) {
        cli_dbgmsg("Bzip: DecompressInit failed: %d\n", rc);
        cli_mark_scan_incomplete(ctx, "Bzip decoder could not be initialized");
        return CL_EOPEN;
    }
    stream_initialized = true;

    if ((ret = cli_gentempfd(ctx->this_layer_tmpdir, &tmpname, &fd))) {
        cli_dbgmsg("Bzip: Can't generate temporary file.\n");
        cli_mark_scan_incomplete(ctx, "Bzip temporary output could not be created");
        ret = cli_scanbzip_finalize(ctx, &strm, ret);
        return ret;
    }

    do {
        decode_status = cli_checktimelimit(ctx);
        if (decode_status != CL_SUCCESS)
            break;

        if (!strm.avail_in) {
            avail         = 0;
            strm.next_in  = (void *)fmap_need_off_once_len(ctx->fmap, off, FILEBUFF, &avail);
            strm.avail_in = avail;
            off += avail;
            if (!strm.next_in || !strm.avail_in) {
                if (off < ctx->fmap->len) {
                    cli_dbgmsg("Bzip: compressed input could not be read; refusing partial output\n");
                    cli_mark_scan_incomplete(ctx, "Bzip compressed input could not be read completely");
                    decode_status = CL_EREAD;
                } else {
                    cli_dbgmsg("Bzip: premature end of compressed stream; refusing partial output\n");
                    cli_mark_scan_incomplete(ctx, "Bzip stream ended before decompression completed");
                    decode_status = CL_EUNPACK;
                }
                break;
            }
        }

        {
            unsigned int before_avail_in  = strm.avail_in;
            unsigned int before_avail_out = strm.avail_out;

            rc = BZ2_bzDecompress(&strm);
            if (BZ_OK == rc && before_avail_in != 0 && before_avail_in == strm.avail_in &&
                before_avail_out == strm.avail_out) {
                cli_dbgmsg("Bzip: decompressor made no progress; refusing partial output\n");
                cli_mark_scan_incomplete(ctx, "Bzip decompressor made no progress");
                decode_status = CL_EUNPACK;
                break;
            }
        }
        if (BZ_OK != rc && BZ_STREAM_END != rc) {
            cli_dbgmsg("Bzip: decompress error: %d\n", rc);
            cli_mark_scan_incomplete(ctx, "Bzip stream did not reach a complete decoder state");
            decode_status = CL_EUNPACK;
            break;
        }

        if (!strm.avail_out || BZ_STREAM_END == rc) {
            size_t produced = sizeof(buf) - strm.avail_out;
            uint64_t next_size;

            if (UINT64_MAX - size < (uint64_t)produced) {
                cli_mark_scan_incomplete(ctx, "Bzip decompressed output size overflowed");
                decode_status = CL_EPARSE;
                break;
            }
            next_size = size + (uint64_t)produced;
            if ((decode_status = cli_checklimits("Bzip", ctx, next_size, 0, 0)) != CL_SUCCESS)
                break;
            if ((decode_status = cli_reserve_temp_output(
                     ctx, &temporary_reserved, (uint64_t)produced,
                     "Bzip output exceeds temporary storage limits")) != CL_SUCCESS)
                break;

            if ((decode_status = cli_write_temp_output(ctx, fd, buf, produced,
                                                       "Bzip output reached the configured time limit",
                                                       "Bzip output could not be written completely")) != CL_SUCCESS) {
                cli_dbgmsg("Bzip: Can't write to file.\n");
                decode_status = cli_scanbzip_finalize(ctx, &strm, decode_status);
                decode_status = cli_cleanup_compressed_temp(ctx, &fd, tmpname, decode_status,
                                                            temporary_reserved,
                                                            "Bzip temporary output could not be closed",
                                                            "Bzip temporary output could not be removed");
                free(tmpname);
                return decode_status;
            }
            size = next_size;

            strm.next_out  = buf;
            strm.avail_out = sizeof(buf);
        }
        if (BZ_STREAM_END == rc) {
            if (strm.avail_in != 0 || off < ctx->fmap->len) {
                char *next_in           = strm.next_in;
                unsigned int avail_in   = strm.avail_in;
                int init_status;

                /* bzip2 permits concatenated streams. Reinitialize only
                 * after the current stream has reached BZ_STREAM_END, while
                 * preserving any unread bytes in the current fmap window. */
                decode_status = cli_scanbzip_finalize(ctx, &strm, decode_status);
                stream_initialized = false;
                if (decode_status != CL_SUCCESS)
                    break;
                memset(&strm, 0, sizeof(strm));
                init_status = BZ2_bzDecompressInit(&strm, 0, 0);
                if (BZ_OK != init_status) {
                    cli_dbgmsg("Bzip: concatenated stream could not be initialized: %d\n", init_status);
                    if (BZ_MEM_ERROR == init_status) {
                        cli_mark_scan_incomplete(ctx, "Bzip concatenated stream could not be allocated");
                        decode_status = CL_EMEM;
                    } else {
                        cli_mark_scan_incomplete(ctx, "Bzip concatenated stream could not be initialized");
                        decode_status = CL_EOPEN;
                    }
                    break;
                }
                stream_initialized = true;
                strm.next_in   = next_in;
                strm.avail_in  = avail_in;
                strm.next_out  = buf;
                strm.avail_out = sizeof(buf);
                rc = BZ_OK;
                continue;
            }
            stream_complete = true;
        }
    } while (BZ_STREAM_END != rc);

    if (stream_initialized)
        decode_status = cli_scanbzip_finalize(ctx, &strm, decode_status);

    /* Do not scan a temporary member unless the BZip2 decoder reached its
     * terminal state and no configured limit/error stopped extraction. */
    if (decode_status != CL_SUCCESS || !stream_complete) {
        if (decode_status == CL_SUCCESS) {
            cli_mark_scan_incomplete(ctx, "Bzip stream ended before decompression completed");
            decode_status = CL_EUNPACK;
        }
        decode_status = cli_cleanup_compressed_temp(ctx, &fd, tmpname, decode_status,
                                                    temporary_reserved,
                                                    "Bzip temporary output could not be closed",
                                                    "Bzip temporary output could not be removed");
        free(tmpname);
        return decode_status;
    }

    ret = cli_magic_scan_desc_type_reserved(fd, tmpname, ctx, CL_TYPE_ANY, NULL, LAYER_ATTRIBUTES_NONE);
    ret = cli_cleanup_compressed_temp(ctx, &fd, tmpname, ret,
                                      temporary_reserved,
                                      "Bzip temporary output could not be closed",
                                      "Bzip temporary output could not be removed");
    free(tmpname);

    return ret;
}

static cl_error_t cli_scanxz(cli_ctx *ctx)
{
    cl_error_t ret = CL_SUCCESS;
    int fd, rc;
    uint64_t size = 0;
    char *tmpname;
    struct CLI_XZ strm;
    size_t off = 0;
    size_t avail;
    unsigned char *buf;
    uint64_t temporary_reserved = 0;

    buf = malloc(CLI_XZ_OBUF_SIZE);
    if (buf == NULL) {
        cli_errmsg("cli_scanxz: nomemory for decompress buffer.\n");
        cli_mark_scan_incomplete(ctx, "XZ decompression buffer could not be allocated");
        return CL_EMEM;
    }
    memset(&strm, 0x00, sizeof(struct CLI_XZ));
    strm.next_out  = buf;
    strm.avail_out = CLI_XZ_OBUF_SIZE;
    rc             = cli_XzInit(&strm);
    if (rc != XZ_RESULT_OK) {
        cli_errmsg("cli_scanxz: DecompressInit failed: %i\n", rc);
        cli_mark_scan_incomplete(ctx, "XZ decoder could not be initialized");
        free(buf);
        return CL_EPARSE;
    }

    if ((ret = cli_gentempfd(ctx->this_layer_tmpdir, &tmpname, &fd))) {
        cli_errmsg("cli_scanxz: Can't generate temporary file.\n");
        cli_mark_scan_incomplete(ctx, "XZ output temporary file could not be created");
        cli_XzShutdown(&strm);
        free(buf);
        return ret;
    }
    cli_dbgmsg("cli_scanxz: decompressing to file %s\n", tmpname);

    do {
        ret = cli_checktimelimit(ctx);
        if (ret != CL_SUCCESS)
            goto xz_exit;

        /* set up input buffer */
        if (!strm.avail_in) {
            strm.next_in  = (void *)fmap_need_off_once_len(ctx->fmap, off, CLI_XZ_IBUF_SIZE, &avail);
            strm.avail_in = avail;
            off += avail;
            if (!strm.avail_in) {
                if (off < ctx->fmap->len) {
                    cli_errmsg("cli_scanxz: compressed input could not be read\n");
                    cli_mark_scan_incomplete(ctx, "XZ compressed input could not be read completely");
                    ret = CL_EREAD;
                } else {
                    cli_errmsg("cli_scanxz: premature end of compressed stream\n");
                    cli_mark_scan_incomplete(ctx, "XZ stream ended before the decoder reached XZ_STREAM_END");
                    ret = CL_EFORMAT;
                }
                goto xz_exit;
            }
        }

        /* xz decompress a chunk */
        rc = cli_XzDecode(&strm);
        if (XZ_RESULT_OK != rc && XZ_STREAM_END != rc) {
            cli_dbgmsg("cli_scanxz: decompress error: %d\n", rc);
            cli_mark_scan_incomplete(ctx, "XZ decoder failed before the stream completed");
            ret = CL_EUNPACK;
            goto xz_exit;
        }
        // cli_dbgmsg("cli_scanxz: xz decompressed %li of %li available bytes\n",
        //            avail - strm.avail_in, avail);

        /* write decompress buffer */
        if (!strm.avail_out || rc == XZ_STREAM_END) {
            size_t towrite = CLI_XZ_OBUF_SIZE - strm.avail_out;
            uint64_t next_size;
            if (size > UINT64_MAX - towrite) {
                cli_mark_scan_incomplete(ctx, "XZ decompressed output size overflowed");
                ret = CL_EPARSE;
                goto xz_exit;
            }
            next_size = size + (uint64_t)towrite;

            ret = cli_checklimits("cli_scanxz", ctx, next_size, 0, 0);
            if (ret != CL_SUCCESS) {
                cli_warnmsg("cli_scanxz: decompress file size exceeds limits - "
                            "refusing to scan partial output at " STDu64 " bytes\n",
                            next_size);
                cli_mark_scan_incomplete(ctx, "XZ decompressed output exceeds configured scan limits");
                goto xz_exit;
            }
            ret = cli_reserve_temp_output(ctx, &temporary_reserved, (uint64_t)towrite,
                                          "XZ output exceeds temporary storage limits");
            if (ret != CL_SUCCESS)
                goto xz_exit;

            // cli_dbgmsg("Writing %li bytes to XZ decompress temp file(%li byte total)\n",
            //            towrite, size);

            if ((ret = cli_write_temp_output(ctx, fd, buf, towrite,
                                             "XZ output reached the configured time limit",
                                             "XZ decompressed output could not be written completely")) != CL_SUCCESS) {
                cli_errmsg("cli_scanxz: Can't write to file.\n");
                goto xz_exit;
            }
            size           = next_size;
            strm.next_out  = buf;
            strm.avail_out = CLI_XZ_OBUF_SIZE;
        }
    } while (XZ_STREAM_END != rc);

    /* The bundled decoder accepts concatenated XZ streams and may consume
     * them in one call.  This scanner handles one logical compressed member;
     * reject a second stream instead of silently scanning a merged result. */
    if (strm.state.numStreams != 1) {
        cli_mark_scan_incomplete(ctx, "XZ input contained multiple streams");
        ret = CL_EUNPACK;
        goto xz_exit;
    }

    /* A stream end does not prove that the containing XZ input is exhausted:
     * the decoder may leave a concatenated stream or trailing bytes in its
     * current input window, or the fmap may contain another window that was
     * never requested. Do not publish a clean result while that required
     * content remains uninspected. */
    if (strm.avail_in != 0 || off < ctx->fmap->len) {
        cli_mark_scan_incomplete(ctx, "XZ trailing compressed input was not inspected");
        ret = CL_EUNPACK;
        goto xz_exit;
    }

    /* scan decompressed file; the output quota is already held by this layer */
    ret = cli_magic_scan_desc_type_reserved(fd, tmpname, ctx, CL_TYPE_ANY, NULL, LAYER_ATTRIBUTES_NONE);

xz_exit:
    cli_XzShutdown(&strm);
    ret = cli_cleanup_compressed_temp(ctx, &fd, tmpname, ret,
                                      temporary_reserved,
                                      "XZ temporary output could not be closed",
                                      "XZ temporary output could not be removed");
    free(tmpname);
    free(buf);
    return ret;
}

static cl_error_t cli_scanszdd(cli_ctx *ctx)
{
    int ofd;
    cl_error_t ret;
    char *tmpname;
    uint64_t temporary_reserved = 0;

    cli_dbgmsg("in cli_scanszdd()\n");

    if ((ret = cli_gentempfd(ctx->this_layer_tmpdir, &tmpname, &ofd))) {
        cli_dbgmsg("MSEXPAND: Can't generate temporary file/descriptor\n");
        cli_mark_scan_incomplete(ctx, "SZDD temporary output could not be created");
        return ret;
    }

    ret = cli_msexpand(ctx, ofd, &temporary_reserved);

    if (ret != CL_SUCCESS) { /* CL_VIRUS or some error */
        if (ret != CL_VIRUS && ret != CL_BREAK && !ctx->scan_incomplete)
            cli_mark_scan_incomplete(ctx, "SZDD decompression did not complete");
        ret = cli_cleanup_compressed_temp(ctx, &ofd, tmpname, ret,
                                          temporary_reserved,
                                          "SZDD temporary output could not be closed",
                                          "SZDD temporary output could not be removed");
        free(tmpname);
        return ret;
    }

    cli_dbgmsg("MSEXPAND: Decompressed into %s\n", tmpname);
    ret = cli_magic_scan_desc_type_reserved(ofd, tmpname, ctx, CL_TYPE_ANY, NULL, LAYER_ATTRIBUTES_NONE);
    ret = cli_cleanup_compressed_temp(ctx, &ofd, tmpname, ret,
                                      temporary_reserved,
                                      "SZDD temporary output could not be closed",
                                      "SZDD temporary output could not be removed");
    free(tmpname);

    return ret;
}

static cl_error_t vba_scandata(const unsigned char *data, size_t len, cli_ctx *ctx)
{
    cl_error_t ret;
    fmap_t *new_map;

    if ((NULL == data) || (NULL == ctx)) {
        if (NULL != ctx)
            cli_mark_scan_incomplete(ctx, "VBA decompressed content had no scan context");
        return CL_ENULLARG;
    }

    /* Use the 64-bit fmap matcher path rather than narrowing the decompressed
     * project to cli_scan_buff()'s legacy uint32_t length. This also keeps
     * full-subject PCRE matching and logical/YARA evaluation on the same
     * child fmap as the raw matcher. */
    new_map = fmap_open_memory(data, len, NULL);
    if (NULL == new_map) {
        cli_mark_scan_incomplete(ctx, "VBA decompressed content fmap could not be created");
        return CL_EMEM;
    }

    ret = cli_recursion_stack_push(ctx, new_map, CL_TYPE_MSOLE2, true, LAYER_ATTRIBUTES_NONE);
    if (CL_SUCCESS == ret) {
        ret = cli_scan_fmap(ctx, CL_TYPE_MSOLE2, false, NULL, AC_SCAN_VIR, NULL);
        (void)cli_recursion_stack_pop(ctx);
        fmap_free(new_map);
    } else {
        fmap_free(new_map);
    }

    return ret;
}

/**
 * Find a file in a directory tree.
 * \param filename Name of the file to find
 * \param dir Directory path where to find the file
 * \param A pointer to the string to store the result into
 * \param Size of the string to store the result in
 */
cl_error_t find_file(const char *filename, const char *dir, char *result, size_t result_size)
{
    DIR *dd;
    struct dirent *dent;
    char fullname[PATH_MAX];
    cl_error_t ret = CL_EOPEN;
    size_t len;
    STATBUF statbuf;

    if (!result) {
        return CL_ENULLARG;
    }

    if ((dd = opendir(dir)) != NULL) {
        for (;;) {
            errno = 0;
            dent  = readdir(dd);
            if (NULL == dent) {
                if (errno != 0)
                    ret = CL_EREAD;
                break;
            }

            if (dent->d_ino) {
                if (strcmp(dent->d_name, ".") != 0 && strcmp(dent->d_name, "..") != 0) {

                    snprintf(fullname, sizeof(fullname), "%s" PATHSEP "%s", dir, dent->d_name);
                    fullname[sizeof(fullname) - 1] = '\0';

                    /* stat the file */
                    if (LSTAT(fullname, &statbuf) != -1) {
                        if (S_ISDIR(statbuf.st_mode) && !S_ISLNK(statbuf.st_mode)) {
                            ret = find_file(filename, fullname, result, result_size);
                            if (ret == CL_SUCCESS) {
                                goto done;
                            } else if (ret != CL_EOPEN) {
                                goto done;
                            }
                        } else if (S_ISREG(statbuf.st_mode)) {
                            if (strcmp(dent->d_name, filename) == 0) {
                                len = MIN(strlen(dir) + 1, result_size);
                                memcpy(result, dir, len);
                                result[len - 1] = '\0';
                                ret = CL_SUCCESS;
                                goto done;
                            }
                        }
                    } else {
                        ret = CL_ESTAT;
                        goto done;
                    }
                }
            }
        }
    } else {
        ret = (errno == ENOENT) ? CL_EOPEN : CL_ESTAT;
    }

done:
    if (dd != NULL && closedir(dd) != 0) {
        ret = CL_EREAD;
    }

    return ret;
}

static void cli_ole2_note_vba_cleanup_failure(cli_ctx *ctx, cl_error_t *status,
                                              cl_error_t cleanup_status, const char *reason)
{
    cli_mark_scan_incomplete(ctx, reason);
    *status = cli_merge_cleanup_status(*status, cleanup_status);
}

cl_error_t cli_ole2_record_vba_metadata(cli_ctx *ctx)
{
    cl_error_t status;
    json_object *macro_languages;

    if (!SCAN_COLLECT_METADATA || ctx->this_layer_metadata_json == NULL)
        return CL_SUCCESS;

    status = cli_jsonbool(ctx->this_layer_metadata_json, "HasMacros", 1);
    if (status != CL_SUCCESS) {
        cli_mark_scan_incomplete(ctx, "OLE2 VBA macro metadata could not be recorded");
        return status;
    }

    macro_languages = cli_jsonarray(ctx->this_layer_metadata_json, "MacroLanguages");
    if (macro_languages == NULL) {
        cli_mark_scan_incomplete(ctx, "OLE2 VBA language metadata could not be allocated");
        return CL_EMEM;
    }

    status = cli_jsonstr(macro_languages, NULL, "VBA");
    if (status != CL_SUCCESS)
        cli_mark_scan_incomplete(ctx, "OLE2 VBA language metadata could not be recorded");

    return status;
}

/**
 * Scan an OLE directory for a VBA project.
 * Contrary to cli_ole2_tempdir_scan_vba, this function uses the dir file to locate VBA modules.
 */
static cl_error_t cli_ole2_tempdir_scan_vba_new(const char *dir, cli_ctx *ctx, struct uniq *U, int *has_macros)
{
    cl_error_t ret                   = CL_SUCCESS;
    cl_error_t first_candidate_error = CL_SUCCESS;
    uint32_t hashcnt                 = 0;
    bool found_dir_file              = false;
    bool candidate_succeeded         = false;
    char *hash                       = NULL;
    char path[PATH_MAX];
    char filename[PATH_MAX];
    int tempfd     = -1;
    char *tempfile = NULL;
    uint64_t temporary_reserved = 0;

    if (CL_SUCCESS != (ret = uniq_get(U, "dir", 3, &hash, &hashcnt))) {
        cli_dbgmsg("cli_ole2_tempdir_scan_vba_new: uniq_get('dir') failed with ret code (%d)!\n", ret);
        return ret;
    }

    while (hashcnt) {
        // Find the directory containing the extracted dir file. This is complicated
        // because ClamAV doesn't use the file names from the OLE file, but temporary names,
        // and we have neither the complete path of the dir file in the OLE container,
        // nor the mapping of the temporary directory names to their OLE names.
        snprintf(filename, sizeof(filename), "%s_%u", hash, hashcnt);
        filename[sizeof(filename) - 1] = '\0';

        ret = find_file(filename, dir, path, sizeof(path));
        if (CL_SUCCESS == ret) {
            found_dir_file = true;
            cli_dbgmsg("cli_ole2_tempdir_scan_vba_new: Found dir file: %s\n", path);
            if ((ret = cli_vba_readdir_new(ctx, path, U, hash, hashcnt, &tempfd, has_macros, &tempfile,
                                           &temporary_reserved)) != CL_SUCCESS) {
                // FIXME: Since we only know the stream name of the OLE2 stream, but not its path inside the
                //        OLE2 archive, we don't know if we have the right file. The only thing we can do is
                //        iterate all of them until one succeeds.
                cli_dbgmsg("cli_ole2_tempdir_scan_vba_new: Failed to read dir from %s, trying others (error: %s (%d))\n", path, cl_strerror(ret), (int)ret);

                if (tempfile) {
                        if (!ctx->engine->keeptmp) {
                            if (remove(tempfile) != 0)
                            cli_ole2_note_vba_cleanup_failure(ctx, &ret, CL_EUNLINK,
                                                               "VBA project temporary output could not be removed");
                    }
                    free(tempfile);
                    tempfile = NULL;
                }

                if (CL_SUCCESS == first_candidate_error)
                    first_candidate_error = ret;

                ret = CL_SUCCESS;
                if (tempfd != -1) {
                    if (close(tempfd) == -1)
                        cli_ole2_note_vba_cleanup_failure(ctx, &ret, CL_EWRITE,
                                                           "VBA project temporary output could not be closed");
                    tempfd = -1;
                }
                if (temporary_reserved) {
                    cli_scan_release_temporary(ctx, temporary_reserved);
                    temporary_reserved = 0;
                }
                hashcnt--;
                continue;
            }

            candidate_succeeded = true;

            if (*has_macros && SCAN_COLLECT_METADATA && (ctx->this_layer_metadata_json != NULL)) {
                ret = cli_ole2_record_vba_metadata(ctx);
                if (ret != CL_SUCCESS)
                    goto done;
            }

            if (SCAN_HEURISTIC_MACROS && *has_macros) {
                ret = cli_append_potentially_unwanted(ctx, "Heuristics.OLE2.ContainsMacros.VBA");
                if (ret != CL_SUCCESS) {
                    if (ret != CL_VIRUS && ret != CL_VERIFIED && ret != CL_BREAK) {
                        cli_mark_scan_incomplete(ctx, "VBA macro alert could not be recorded");
                    }
                    goto done;
                }
            }

            /*
             * Now rewind the extracted vba-project output FD and scan it!
             */
            if (lseek(tempfd, 0, SEEK_SET) != 0) {
                cli_dbgmsg("cli_ole2_tempdir_scan_vba_new: Failed to seek to beginning of temporary VBA project file\n");
                ret = CL_ESEEK;
                goto done;
            }

            ret = cli_magic_scan_desc_type_reserved(tempfd, tempfile, ctx, CL_TYPE_SCRIPT,
                                                    "extracted-vba-project", LAYER_ATTRIBUTES_NONE);
            if (CL_SUCCESS != ret) {
                goto done;
            }

            if (close(tempfd) == -1)
                cli_ole2_note_vba_cleanup_failure(ctx, &ret, CL_EWRITE,
                                                   "VBA project temporary output could not be closed");
            tempfd = -1;

            if (tempfile) {
                if (!ctx->engine->keeptmp) {
                    if (remove(tempfile) != 0)
                        cli_ole2_note_vba_cleanup_failure(ctx, &ret, CL_EUNLINK,
                                                           "VBA project temporary output could not be removed");
                }
                free(tempfile);
                tempfile = NULL;
            }
            if (temporary_reserved) {
                cli_scan_release_temporary(ctx, temporary_reserved);
                temporary_reserved = 0;
            }
        } else if (ret != CL_EOPEN) {
            cli_mark_scan_incomplete(ctx, "OLE2 temporary directory search did not complete");
            if (CL_SUCCESS == first_candidate_error)
                first_candidate_error = ret;
            ret = CL_SUCCESS;
        }

        hashcnt--;
    }

done:
    if (tempfd != -1) {
        if (close(tempfd) == -1)
            cli_ole2_note_vba_cleanup_failure(ctx, &ret, CL_EWRITE,
                                               "VBA project temporary output could not be closed");
        tempfd = -1;
    }

    if (tempfile) {
        if (!ctx->engine->keeptmp) {
            if (remove(tempfile) != 0)
                cli_ole2_note_vba_cleanup_failure(ctx, &ret, CL_EUNLINK,
                                                   "VBA project temporary output could not be removed");
        }
        free(tempfile);
        tempfile = NULL;
    }

    if (temporary_reserved) {
        cli_scan_release_temporary(ctx, temporary_reserved);
        temporary_reserved = 0;
    }

    if (CL_SUCCESS == ret && first_candidate_error != CL_SUCCESS && !candidate_succeeded) {
        cli_mark_scan_incomplete(ctx, "OLE2 VBA project search did not complete");
        ret = first_candidate_error;
    } else if (CL_SUCCESS == ret && found_dir_file && !candidate_succeeded) {
        cli_mark_scan_incomplete(ctx, "OLE2 VBA project directory could not be parsed");
        ret = (CL_SUCCESS == first_candidate_error) ? CL_EPARSE : first_candidate_error;
    }

    return ret;
}

/**
 * @brief find the summary information files and write out the meta to the JSON.
 *
 * @param dir   The directory containing ole2 temp files
 * @param ctx       The scan context
 * @param U         The unique structure indicating while files exist in the directory
 * @return cl_error_t
 */
static cl_error_t cli_ole2_tempdir_scan_summary(const char *dir, cli_ctx *ctx, struct uniq *U)
{
    cl_error_t status = CL_SUCCESS;
    cl_error_t ret;
    char summary_filename[1024];
    char *hash;
    uint32_t hashcnt = 0;

    if (CL_SUCCESS != (ret = uniq_get(U, "_5_summaryinformation", 21, &hash, &hashcnt))) {
        cli_dbgmsg("cli_ole2_tempdir_scan_summary: uniq_get('_5_summaryinformation') failed with ret code (%d)!\n", ret);
        status = ret;
        goto done;
    }
    while (hashcnt) {
        int fd = -1;

        snprintf(summary_filename, sizeof(summary_filename), "%s" PATHSEP "%s_%u", dir, hash, hashcnt);
        summary_filename[sizeof(summary_filename) - 1] = '\0';

        fd = open(summary_filename, O_RDONLY | O_BINARY);
        if (fd < 0) {
            int open_errno = errno;

            cli_mark_scan_incomplete(ctx, "OLE2 summary information stream could not be opened");
            if (status == CL_SUCCESS || status == CL_CLEAN || status == CL_BREAK)
                status = (open_errno == EACCES) ? CL_EACCES : CL_EOPEN;
        } else {
            cl_error_t summary_status;

            cli_dbgmsg("cli_ole2_tempdir_scan_summary: detected a '_5_summaryinformation' stream\n");
            summary_status = cli_ole2_summary_json(ctx, fd, 0, summary_filename);
            if (summary_status != CL_SUCCESS) {
                cli_mark_scan_incomplete(ctx, "OLE2 summary information could not be inspected completely");
                if (status == CL_SUCCESS || status == CL_CLEAN || status == CL_BREAK)
                    status = summary_status;
            }
            if (close(fd) != 0) {
                cli_mark_scan_incomplete(ctx, "OLE2 summary information could not be closed");
                status = cli_merge_cleanup_status(status, CL_EREAD);
            }
        }
        hashcnt--;
    }

    if (CL_SUCCESS != (ret = uniq_get(U, "_5_documentsummaryinformation", 29, &hash, &hashcnt))) {
        cli_dbgmsg("cli_ole2_tempdir_scan_summary: uniq_get('_5_documentsummaryinformation') failed with ret code (%d)!\n", ret);
        status = ret;
        goto done;
    }
    while (hashcnt) {
        int fd = -1;

        snprintf(summary_filename, sizeof(summary_filename), "%s" PATHSEP "%s_%u", dir, hash, hashcnt);
        summary_filename[sizeof(summary_filename) - 1] = '\0';

        fd = open(summary_filename, O_RDONLY | O_BINARY);
        if (fd < 0) {
            int open_errno = errno;

            cli_mark_scan_incomplete(ctx, "OLE2 document summary information stream could not be opened");
            if (status == CL_SUCCESS || status == CL_CLEAN || status == CL_BREAK)
                status = (open_errno == EACCES) ? CL_EACCES : CL_EOPEN;
        } else {
            cl_error_t summary_status;

            cli_dbgmsg("cli_ole2_tempdir_scan_summary: detected a '_5_documentsummaryinformation' stream\n");
            summary_status = cli_ole2_summary_json(ctx, fd, 1, summary_filename);
            if (summary_status != CL_SUCCESS) {
                cli_mark_scan_incomplete(ctx, "OLE2 document summary information could not be inspected completely");
                if (status == CL_SUCCESS || status == CL_CLEAN || status == CL_BREAK)
                    status = summary_status;
            }
            if (close(fd) != 0) {
                cli_mark_scan_incomplete(ctx, "OLE2 document summary information could not be closed");
                status = cli_merge_cleanup_status(status, CL_EREAD);
            }
        }
        hashcnt--;
    }

done:

    return status;
}

/**
 * @brief Check the ole2 temp directory for embedded OLE objects
 *
 * @param dir   The ole2 temp directory
 * @param ctx       The scan context
 * @param U         The uniq structure which recors what files are in the temp directory
 * @return cl_error_t
 */
static cl_error_t cli_ole2_tempdir_scan_embedded_ole10(const char *dir, cli_ctx *ctx, struct uniq *U)
{
    cl_error_t status = CL_SUCCESS;
    cl_error_t ret;
    char ole10_filename[1024];
    char *hash;
    uint32_t hashcnt = 0;
    STATBUF statbuf;

    int fd = -1;

    /* Check directory for embedded OLE objects */
    if (CL_SUCCESS != (ret = uniq_get(U, "_1_ole10native", 14, &hash, &hashcnt))) {
        cli_dbgmsg("cli_ole2_tempdir_scan_embedded_ole10: uniq_get('_1_ole10native') failed with ret code (%d)!\n", ret);
        status = ret;
        goto done;
    }
    while (hashcnt) {
        snprintf(ole10_filename, sizeof(ole10_filename), "%s" PATHSEP "%s_%u", dir, hash, hashcnt);
        ole10_filename[sizeof(ole10_filename) - 1] = '\0';

        /* The unique-name table spans the complete extraction tree, so a
         * missing path in this recursive directory is normal. Once the path
         * exists, however, every open/scan/close failure is a missed embedded
         * object and must remain visible. */
        if (LSTAT(ole10_filename, &statbuf) == -1) {
            if (errno == ENOENT) {
                hashcnt--;
                continue;
            }
            cli_mark_scan_incomplete(ctx, "OLE2 embedded OLE10 stream could not be inspected");
            status = CL_ESTAT;
            goto done;
        }

        fd = open(ole10_filename, O_RDONLY | O_BINARY);
        if (fd < 0) {
            cli_mark_scan_incomplete(ctx, "OLE2 embedded OLE10 stream could not be opened");
            status = CL_EOPEN;
            goto done;
        }

        ret = cli_scan_ole10(fd, ctx);
        if (CL_SUCCESS != ret) {
            status = ret;
            goto done;
        }

        if (close(fd) != 0) {
            fd = -1;
            cli_mark_scan_incomplete(ctx, "OLE2 embedded OLE10 stream could not be closed");
            status = cli_merge_cleanup_status(status, CL_EREAD);
            goto done;
        }
        fd = -1;

        hashcnt--;
    }

done:

    if (fd >= 0) {
        if (close(fd) != 0) {
            cli_mark_scan_incomplete(ctx, "OLE2 embedded OLE10 stream could not be closed");
            status = cli_merge_cleanup_status(status, CL_EREAD);
        }
    }

    return status;
}

static cl_error_t cli_ole2_tempdir_scan_vba(const char *dir, cli_ctx *ctx, struct uniq *U, int *has_macros)
{
    cl_error_t status           = CL_SUCCESS;
    cl_error_t deferred_failure = CL_SUCCESS;
    cl_error_t ret;
    int i, j;
    size_t data_len;
    vba_project_t *vba_project = NULL;
    char *fullname             = NULL;
    char vbaname[1024];
    unsigned char *data = NULL;
    char *hash;
    uint32_t hashcnt = 0;
    STATBUF statbuf;

    int fd = -1;

    int proj_contents_fd      = -1;
    char *proj_contents_fname = NULL;
    uint64_t ppt_temporary_reserved = 0;

    if (CL_SUCCESS != (status = uniq_get(U, "_vba_project", 12, &hash, &hashcnt))) {
        cli_dbgmsg("cli_ole2_tempdir_scan_vba: uniq_get('_vba_project') failed with ret code (%d)!\n", status);
        goto done;
    }
    while (hashcnt) {
        snprintf(vbaname, sizeof(vbaname), "%s" PATHSEP "%s_%u", dir, hash, hashcnt);
        vbaname[sizeof(vbaname) - 1] = '\0';
        if (LSTAT(vbaname, &statbuf) == -1) {
            if (errno == ENOENT) {
                hashcnt--;
                continue;
            }
            cli_mark_scan_incomplete(ctx, "VBA project input could not be inspected");
            if (deferred_failure == CL_SUCCESS)
                deferred_failure = CL_ESTAT;
            hashcnt--;
            continue;
        }

        if (!(vba_project = (vba_project_t *)cli_vba_readdir(dir, U, hashcnt))) {
            cli_mark_scan_incomplete(ctx, "VBA project directory could not be parsed");
            if (deferred_failure == CL_SUCCESS)
                deferred_failure = CL_EPARSE;
            hashcnt--;
            continue;
        }

        for (i = 0; i < vba_project->count; i++) {
            for (j = 1; (unsigned int)j <= vba_project->colls[i]; j++) {
                snprintf(vbaname, 1024, "%s" PATHSEP "%s_%u", vba_project->dir, vba_project->name[i], j);
                vbaname[sizeof(vbaname) - 1] = '\0';

                fd = open(vbaname, O_RDONLY | O_BINARY);
                if (fd == -1) {
                    cli_mark_scan_incomplete(ctx, "VBA project module could not be opened");
                    if (deferred_failure == CL_SUCCESS)
                        deferred_failure = CL_EOPEN;
                    continue;
                }

                cli_dbgmsg("cli_ole2_tempdir_scan_vba: Decompress VBA project '%s_%u'\n", vba_project->name[i], j);

                data = (unsigned char *)cli_vba_inflate(fd, vba_project->offset[i], &data_len);

                if (close(fd) != 0) {
                    cli_mark_scan_incomplete(ctx, "VBA project module input could not be closed");
                    deferred_failure = cli_merge_cleanup_status(deferred_failure, CL_EREAD);
                }
                fd = -1;

                *has_macros = *has_macros + 1;

                if (NULL != data) {
                    /* cli_dbgmsg("Project content:\n%s", data); */
                    if (ctx->engine->keeptmp) {
                        if (CL_SUCCESS != (status = cli_gentempfd(ctx->this_layer_tmpdir, &proj_contents_fname, &proj_contents_fd))) {
                            cli_warnmsg("WARNING: VBA project '%s_%u' cannot be dumped to file\n", vba_project->name[i], j);
                            goto done;
                        }

                        if ((status = cli_write_temp_output(ctx, proj_contents_fd, data, data_len,
                                                            "VBA project temporary output reached the configured time limit",
                                                            "VBA project temporary output could not be written completely")) !=
                            CL_SUCCESS) {
                            cli_warnmsg("WARNING: VBA project '%s_%u' failed to write to file\n", vba_project->name[i], j);
                            goto done;
                        }

                        if (close(proj_contents_fd) != 0) {
                            cli_mark_scan_incomplete(ctx, "VBA project temporary output could not be closed");
                            deferred_failure = cli_merge_cleanup_status(deferred_failure, CL_EWRITE);
                        }
                        proj_contents_fd = -1;

                        cli_dbgmsg("cli_ole2_tempdir_scan_vba: VBA project '%s_%u' dumped to %s\n", vba_project->name[i], j, proj_contents_fname);

                        free(proj_contents_fname);
                        proj_contents_fname = NULL;
                    }

                    status = vba_scandata(data, data_len, ctx);
                    if (CL_SUCCESS != status) {
                        goto done;
                    }

                    free(data);
                    data = NULL;
                } else {
                    cli_mark_scan_incomplete(ctx, "VBA project module could not be decompressed completely");
                    if (deferred_failure == CL_SUCCESS)
                        deferred_failure = CL_EPARSE;
                }
            }
        }

        cli_free_vba_project(vba_project);
        vba_project = NULL;

        hashcnt--;
    }

    if (CL_SUCCESS != (status = uniq_get(U, "powerpoint document", 19, &hash, &hashcnt))) {
        cli_dbgmsg("cli_ole2_tempdir_scan_vba: uniq_get('powerpoint document') failed with ret code (%d)!\n", status);
        goto done;
    }
    while (hashcnt) {
        snprintf(vbaname, 1024, "%s" PATHSEP "%s_%u", dir, hash, hashcnt);
        vbaname[sizeof(vbaname) - 1] = '\0';

        if (LSTAT(vbaname, &statbuf) == -1) {
            if (errno == ENOENT) {
                hashcnt--;
                continue;
            }
            cli_mark_scan_incomplete(ctx, "PowerPoint VBA input could not be inspected");
            if (deferred_failure == CL_SUCCESS)
                deferred_failure = CL_ESTAT;
            hashcnt--;
            continue;
        }

        fd = open(vbaname, O_RDONLY | O_BINARY);
        if (fd == -1) {
            cli_mark_scan_incomplete(ctx, "PowerPoint VBA input could not be opened");
            if (deferred_failure == CL_SUCCESS)
                deferred_failure = CL_EOPEN;
            hashcnt--;
            continue;
        }

        fullname = cli_ppt_vba_read_ex(fd, ctx, &ppt_temporary_reserved);
        if (NULL != fullname) {
            status = cli_magic_scan_dir_reserved(fullname, ctx, LAYER_ATTRIBUTES_NONE);
            if (CL_SUCCESS != status) {
                goto done;
            }

            if (!ctx->engine->keeptmp) {
                if (cli_rmdirs(fullname) != 0) {
                    cli_mark_scan_incomplete(ctx, "PowerPoint temporary directory could not be removed");
                    status = cli_merge_cleanup_status(status, CL_EUNLINK);
                }
            }
            cli_scan_release_temporary(ctx, ppt_temporary_reserved);
            ppt_temporary_reserved = 0;
            free(fullname);
            fullname = NULL;
        } else {
            cli_mark_scan_incomplete(ctx, "PowerPoint VBA project could not be extracted completely");
            if (deferred_failure == CL_SUCCESS)
                deferred_failure = CL_EPARSE;
        }

        if (close(fd) != 0) {
            cli_mark_scan_incomplete(ctx, "PowerPoint VBA input could not be closed");
            deferred_failure = cli_merge_cleanup_status(deferred_failure, CL_EREAD);
        }
        fd = -1;

        hashcnt--;
    }

    if (CL_SUCCESS != (status = uniq_get(U, "worddocument", 12, &hash, &hashcnt))) {
        cli_dbgmsg("cli_ole2_tempdir_scan_vba: uniq_get('worddocument') failed with ret code (%d)!\n", status);
        goto done;
    }
    while (hashcnt) {
        snprintf(vbaname, sizeof(vbaname), "%s" PATHSEP "%s_%u", dir, hash, hashcnt);
        vbaname[sizeof(vbaname) - 1] = '\0';

        if (LSTAT(vbaname, &statbuf) == -1) {
            if (errno == ENOENT) {
                hashcnt--;
                continue;
            }
            cli_mark_scan_incomplete(ctx, "Word macro input could not be inspected");
            if (deferred_failure == CL_SUCCESS)
                deferred_failure = CL_ESTAT;
            hashcnt--;
            continue;
        }

        fd = open(vbaname, O_RDONLY | O_BINARY);
        if (fd == -1) {
            cli_mark_scan_incomplete(ctx, "Word macro input could not be opened");
            if (deferred_failure == CL_SUCCESS)
                deferred_failure = CL_EOPEN;
            hashcnt--;
            continue;
        }

        vba_project = NULL;
        status = cli_wm_readdir_status(fd, ctx, &vba_project);
        if (status != CL_SUCCESS || vba_project == NULL) {
            if (vba_project == NULL && status == CL_SUCCESS)
                cli_mark_scan_incomplete(ctx, "Word macro directory could not be parsed");
            if (deferred_failure == CL_SUCCESS)
                deferred_failure = status == CL_SUCCESS ? CL_EPARSE : status;
            if (close(fd) != 0) {
                cli_mark_scan_incomplete(ctx, "Word macro input could not be closed");
                deferred_failure = cli_merge_cleanup_status(deferred_failure, CL_EREAD);
            }
            fd = -1;
            hashcnt--;
            continue;
        }

        for (i = 0; i < vba_project->count; i++) {
            cli_dbgmsg("cli_ole2_tempdir_scan_vba: Decompress WM project macro:%d key:%d length:%d\n", i, vba_project->key[i], vba_project->length[i]);

            data = (unsigned char *)cli_wm_decrypt_macro(fd, vba_project->offset[i], vba_project->length[i], vba_project->key[i]);
            if (!data) {
                cli_dbgmsg("cli_ole2_tempdir_scan_vba: WARNING: WM project '%s' macro %d decrypted to NULL\n", vba_project->name[i], i);
                cli_mark_scan_incomplete(ctx, "VBA macro could not be decrypted completely");
                if (deferred_failure == CL_SUCCESS)
                    deferred_failure = CL_EPARSE;
            } else {
                cli_dbgmsg("cli_ole2_tempdir_scan_vba: Project content:\n%s", data);

                status = vba_scandata(data, vba_project->length[i], ctx);
                if (CL_SUCCESS != status) {
                    goto done;
                }

                free(data);
                data = NULL;
            }
        }

        if (close(fd) != 0) {
            cli_mark_scan_incomplete(ctx, "Word macro input could not be closed");
            deferred_failure = cli_merge_cleanup_status(deferred_failure, CL_EREAD);
        }
        fd = -1;

        cli_free_vba_project(vba_project);
        vba_project = NULL;

        hashcnt--;
    }

done:

    if (status == CL_SUCCESS && deferred_failure != CL_SUCCESS)
        status = deferred_failure;

    if (*has_macros) {
        status = cli_merge_scan_status(status, cli_ole2_record_vba_metadata(ctx));

        if (SCAN_HEURISTIC_MACROS) {
            ret = cli_append_potentially_unwanted(ctx, "Heuristics.OLE2.ContainsMacros.VBA");
            if (ret != CL_SUCCESS) {
                if (ret != CL_VIRUS && ret != CL_VERIFIED && ret != CL_BREAK) {
                    cli_mark_scan_incomplete(ctx, "VBA macro alert could not be recorded");
                }
                status = ret;
            }
        }
    }

    if (proj_contents_fd >= 0) {
        if (close(proj_contents_fd) != 0) {
            cli_mark_scan_incomplete(ctx, "VBA project temporary output could not be closed");
            status = cli_merge_cleanup_status(status, CL_EWRITE);
        }
    }
    if (NULL != proj_contents_fname) {
        free(proj_contents_fname);
    }

    if (NULL != vba_project) {
        cli_free_vba_project(vba_project);
    }

    if (NULL != data) {
        free(data);
    }

    if (NULL != fullname) {
        if (!ctx->engine->keeptmp) {
            if (cli_rmdirs(fullname) != 0) {
                cli_mark_scan_incomplete(ctx, "PowerPoint temporary directory could not be removed");
                status = cli_merge_cleanup_status(status, CL_EUNLINK);
            }
        }

        free(fullname);
    }

    if (ppt_temporary_reserved != 0)
        cli_scan_release_temporary(ctx, ppt_temporary_reserved);

    if (fd >= 0) {
        if (close(fd) != 0) {
            cli_mark_scan_incomplete(ctx, "VBA input descriptor could not be closed");
            status = cli_merge_cleanup_status(status, CL_EREAD);
        }
    }

    return status;
}

static cl_error_t cli_ole2_tempdir_scan_for_xlm_and_images(const char *dir, cli_ctx *ctx, struct uniq *U)
{
    cl_error_t ret              = CL_SUCCESS;
    cl_error_t deferred_failure = CL_SUCCESS;
    char *hash                  = NULL;
    uint32_t hashcnt            = 0;
    char STR_WORKBOOK[]         = "workbook";
    char STR_BOOK[]             = "book";
    char fullname[PATH_MAX];
    STATBUF statbuf;

    if (CL_SUCCESS != (ret = uniq_get(U, STR_WORKBOOK, sizeof(STR_WORKBOOK) - 1, &hash, &hashcnt))) {
        if (CL_SUCCESS != (ret = uniq_get(U, STR_BOOK, sizeof(STR_BOOK) - 1, &hash, &hashcnt))) {
            cli_dbgmsg("cli_ole2_tempdir_scan_for_xlm_and_images: uniq_get('%s') failed with ret code (%d)!\n", STR_BOOK, ret);
            goto done;
        }
    }

    for (; hashcnt > 0; hashcnt--) {
        snprintf(fullname, sizeof(fullname), "%s" PATHSEP "%s_%u", dir, hash, hashcnt);
        fullname[sizeof(fullname) - 1] = '\0';

        /* The unique-name table covers the whole OLE2 extraction tree, while
         * this function is called once per directory. A stream that is not in
         * this subtree is normal and must not be reported as a failed parser. */
        if (LSTAT(fullname, &statbuf) == -1) {
            if (errno == ENOENT)
                continue;
            cli_mark_scan_incomplete(ctx, "OLE2 XLM/image stream could not be inspected");
            if (CL_SUCCESS == deferred_failure)
                deferred_failure = CL_ESTAT;
            continue;
        }

        if (CL_SUCCESS != (ret = cli_extract_xlm_macros_and_images(dir, ctx, hash, hashcnt))) {
            switch (ret) {
                case CL_VIRUS:
                case CL_EMEM:
                case CL_BREAK:
                case CL_ETIMEOUT:
                    goto done;
                default:
                    cli_mark_scan_incomplete(ctx, "OLE2 XLM/image stream could not be extracted completely");
                    if (CL_SUCCESS == deferred_failure)
                        deferred_failure = ret;
                    cli_dbgmsg("cli_ole2_tempdir_scan_for_xlm_and_images: An error occurred when parsing XLM BIFF temp file, trying the next file (error: %s (%d)).\n", cl_strerror(ret), (int)ret);
            }
        }
    }

done:
    if (CL_SUCCESS == ret && CL_SUCCESS != deferred_failure)
        ret = deferred_failure;

    return ret;
}

const char *const HTML_URIS_JSON_KEY = "URIs";
/* https://www.iana.org/assignments/uri-schemes/uri-schemes.xhtml  */
const char *URI_LIST[] = {
    "aaa://",
    "aaas://",
    "about://",
    "acap://",
    "acct://",
    "acd://",
    "acr://",
    "adiumxtra://",
    "adt://",
    "afp://",
    "afs://",
    "aim://",
    "amss://",
    "android://",
    "appdata://",
    "apt://",
    "ar://",
    "ark://",
    "at://",
    "attachment://",
    "aw://",
    "barion://",
    "bb://",
    "beshare://",
    "bitcoin://",
    "bitcoincash://",
    "blob://",
    "bolo://",
    "brid://",
    "browserext://",
    "cabal://",
    "calculator://",
    "callto://",
    "cap://",
    "cast://",
    "casts://",
    "chrome://",
    "chrome-extension://",
    "cid://",
    "coap://",
    "coap+tcp://",
    "coap+ws://",
    "coaps://",
    "coaps+tcp://",
    "coaps+ws://",
    "com-eventbrite-attendee://",
    "content://",
    "content-type://",
    "crid://",
    "cstr://",
    "cvs://",
    "dab://",
    "dat://",
    "data://",
    "dav://",
    "dhttp://",
    "diaspora://",
    "dict://",
    "did://",
    "dis://",
    "dlna-playcontainer://",
    "dlna-playsingle://",
    "dns://",
    "dntp://",
    "doi://",
    "dpp://",
    "drm://",
    "drop://",
    "dtmi://",
    "dtn://",
    "dvb://",
    "dvx://",
    "dweb://",
    "ed2k://",
    "eid://",
    "elsi://",
    "embedded://",
    "ens://",
    "ethereum://",
    "example://",
    "facetime://",
    "fax://",
    "feed://",
    "feedready://",
    "fido://",
    "file://",
    "filesystem://",
    "finger://",
    "first-run-pen-experience://",
    "fish://",
    "fm://",
    "ftp://",
    "fuchsia-pkg://",
    "geo://",
    "gg://",
    "git://",
    "gitoid://",
    "gizmoproject://",
    "go://",
    "gopher://",
    "graph://",
    "grd://",
    "gtalk://",
    "h323://",
    "ham://",
    "hcap://",
    "hcp://",
    "hs20://",
    "http://",
    "https://",
    "hxxp://",
    "hxxps://",
    "hydrazone://",
    "hyper://",
    "iax://",
    "icap://",
    "icon://",
    "im://",
    "imap://",
    "info://",
    "iotdisco://",
    "ipfs://",
    "ipn://",
    "ipns://",
    "ipp://",
    "ipps://",
    "irc://",
    "irc6://",
    "ircs://",
    "iris://",
    "iris.beep://",
    "iris.lwz://",
    "iris.xpc://",
    "iris.xpcs://",
    "isostore://",
    "itms://",
    "jabber://",
    "jar://",
    "jms://",
    "keyparc://",
    "lastfm://",
    "lbry://",
    "ldap://",
    "ldaps://",
    "leaptofrogans://",
    "lid://",
    "lorawan://",
    "lpa://",
    "lvlt://",
    "machineProvisioningProgressReporter://",
    "magnet://",
    "mailserver://",
    "mailto://",
    "maps://",
    "market://",
    "matrix://",
    "message://",
    "microsoft.windows.camera://",
    "microsoft.windows.camera.multipicker://",
    "microsoft.windows.camera.picker://",
    "mid://",
    "mms://",
    "modem://",
    "mongodb://",
    "moz://",
    "ms-access://",
    "ms-appinstaller://",
    "ms-browser-extension://",
    "ms-calculator://",
    "ms-drive-to://",
    "ms-enrollment://",
    "ms-excel://",
    "ms-eyecontrolspeech://",
    "ms-gamebarservices://",
    "ms-gamingoverlay://",
    "ms-getoffice://",
    "ms-help://",
    "ms-infopath://",
    "ms-inputapp://",
    "ms-launchremotedesktop://",
    "ms-lockscreencomponent-config://",
    "ms-media-stream-id://",
    "ms-meetnow://",
    "ms-mixedrealitycapture://",
    "ms-mobileplans://",
    "ms-newsandinterests://",
    "ms-officeapp://",
    "ms-people://",
    "ms-project://",
    "ms-powerpoint://",
    "ms-publisher://",
    "ms-recall://",
    "ms-remotedesktop://",
    "ms-remotedesktop-launch://",
    "ms-restoretabcompanion://",
    "ms-screenclip://",
    "ms-screensketch://",
    "ms-search://",
    "ms-search-repair://",
    "ms-secondary-screen-controller://",
    "ms-secondary-screen-setup://",
    "ms-settings://",
    "ms-settings-airplanemode://",
    "ms-settings-bluetooth://",
    "ms-settings-camera://",
    "ms-settings-cellular://",
    "ms-settings-cloudstorage://",
    "ms-settings-connectabledevices://",
    "ms-settings-displays-topology://",
    "ms-settings-emailandaccounts://",
    "ms-settings-language://",
    "ms-settings-location://",
    "ms-settings-lock://",
    "ms-settings-nfctransactions://",
    "ms-settings-notifications://",
    "ms-settings-power://",
    "ms-settings-privacy://",
    "ms-settings-proximity://",
    "ms-settings-screenrotation://",
    "ms-settings-wifi://",
    "ms-settings-workplace://",
    "ms-spd://",
    "ms-stickers://",
    "ms-sttoverlay://",
    "ms-transit-to://",
    "ms-useractivityset://",
    "ms-virtualtouchpad://",
    "ms-visio://",
    "ms-walk-to://",
    "ms-whiteboard://",
    "ms-whiteboard-cmd://",
    "ms-word://",
    "msnim://",
    "msrp://",
    "msrps://",
    "mss://",
    "mt://",
    "mtqp://",
    "mumble://",
    "mupdate://",
    "mvn://",
    "mvrp://",
    "mvrps://",
    "news://",
    "nfs://",
    "ni://",
    "nih://",
    "nntp://",
    "notes://",
    "num://",
    "ocf://",
    "oid://",
    "onenote://",
    "onenote-cmd://",
    "opaquelocktoken://",
    "openid://",
    "openpgp4fpr://",
    "otpauth://",
    "p1://",
    "pack://",
    "palm://",
    "paparazzi://",
    "payment://",
    "payto://",
    "pkcs11://",
    "platform://",
    "pop://",
    "pres://",
    "prospero://",
    "proxy://",
    "pwid://",
    "psyc://",
    "pttp://",
    "qb://",
    "query://",
    "quic-transport://",
    "redis://",
    "rediss://",
    "reload://",
    "res://",
    "resource://",
    "rmi://",
    "rsync://",
    "rtmfp://",
    "rtmp://",
    "rtsp://",
    "rtsps://",
    "rtspu://",
    "sarif://",
    "secondlife://",
    "secret-token://",
    "service://",
    "session://",
    "sftp://",
    "sgn://",
    "shc://",
    "shttp://",
    "sieve://",
    "simpleledger://",
    "simplex://",
    "sip://",
    "sips://",
    "skype://",
    "smb://",
    "smp://",
    "sms://",
    "smtp://",
    "snews://",
    "snmp://",
    "soap.beep://",
    "soap.beeps://",
    "soldat://",
    "spiffe://",
    "spotify://",
    "ssb://",
    "ssh://",
    "starknet://",
    "steam://",
    "stun://",
    "stuns://",
    "submit://",
    "svn://",
    "swh://",
    "swid://",
    "swidpath://",
    "tag://",
    "taler://",
    "teamspeak://",
    "tel://",
    "teliaeid://",
    "telnet://",
    "tftp://",
    "things://",
    "thismessage://",
    "tip://",
    "tn3270://",
    "tool://",
    "turn://",
    "turns://",
    "tv://",
    "udp://",
    "unreal://",
    "upt://",
    "urn://",
    "ut2004://",
    "uuid-in-package://",
    "v-event://",
    "vemmi://",
    "ventrilo://",
    "ves://",
    "videotex://",
    "vnc://",
    "view-source://",
    "vscode://",
    "vscode-insiders://",
    "vsls://",
    "w3://",
    "wais://",
    "web3://",
    "wcr://",
    "webcal://",
    "web+ap://",
    "wifi://",
    "wpid://",
    "ws://",
    "wss://",
    "wtai://",
    "wyciwyg://",
    "xcon://",
    "xcon-userid://",
    "xfire://",
    "xmlrpc.beep://",
    "xmlrpc.beeps://",
    "xmpp://",
    "xftp://",
    "xrcp://",
    "xri://",
    "ymsgr://",
    "z39.50://",
    "z39.50r://",
    "z39.50s://"};

static bool is_url(const char *const str, size_t str_len)
{
    bool bRet = false;
    size_t i;

    for (i = 0; i < sizeof(URI_LIST) / sizeof(URI_LIST[0]); i++) {
        if (str && (str_len > strlen(URI_LIST[i])) && (0 == strncasecmp(str, URI_LIST[i], strlen(URI_LIST[i])))) {
            bRet = true;
            goto done;
        }
    }
done:
    return bRet;
}

static cl_error_t save_urls(cli_ctx *ctx, tag_arguments_t *hrefs, form_data_t *form_data)
{
    cl_error_t status = CL_SUCCESS;
    cl_error_t ret;
    int i = 0;
    json_object *ary = NULL;

    if (NULL == hrefs) {
        return CL_SUCCESS;
    }

    if (!(SCAN_STORE_HTML_URIS && SCAN_COLLECT_METADATA && (ctx->this_layer_metadata_json != NULL))) {
        return CL_SUCCESS;
    }

    /*Add hrefs*/
    for (i = 0; i < hrefs->count; i++) {
        if (is_url((const char *)hrefs->value[i], strlen((const char *)hrefs->value[i]))) {
            if (NULL == ary) {
                ary = cli_jsonarray(ctx->this_layer_metadata_json, HTML_URIS_JSON_KEY);
                if (!ary) {
                    cli_dbgmsg("[cli_scanhtml] Failed to add \"%s\" entry JSON array\n", HTML_URIS_JSON_KEY);
                    cli_mark_scan_incomplete(ctx, "HTML URI metadata array could not be allocated");
                    return CL_EMEM;
                }
            }
            ret = cli_jsonstr(ary, NULL, (const char *)hrefs->value[i]);
            if (ret != CL_SUCCESS) {
                cli_mark_scan_incomplete(ctx, "HTML URI metadata could not be recorded");
                status = cli_merge_scan_status(status, ret);
            }
        }
    }

    /*Add form_data*/
    for (i = 0; i < (int)form_data->count; i++) {
        if (is_url((const char *)form_data->urls[i], strlen((const char *)form_data->urls[i]))) {
            if (NULL == ary) {
                ary = cli_jsonarray(ctx->this_layer_metadata_json, HTML_URIS_JSON_KEY);
                if (!ary) {
                    cli_dbgmsg("[cli_scanhtml] Failed to add \"%s\" entry JSON array\n", HTML_URIS_JSON_KEY);
                    cli_mark_scan_incomplete(ctx, "HTML URI metadata array could not be allocated");
                    return (status == CL_SUCCESS) ? CL_EMEM : status;
                }
            }
            ret = cli_jsonstr(ary, NULL, (const char *)form_data->urls[i]);
            if (ret != CL_SUCCESS) {
                cli_mark_scan_incomplete(ctx, "HTML URI metadata could not be recorded");
                status = cli_merge_scan_status(status, ret);
            }
        }
    }

    return status;
}

static void cli_scanhtml_note_cleanup_failure(cli_ctx *ctx, cl_error_t *status,
                                              cl_error_t failure, const char *reason)
{
    if ((NULL == ctx) || (NULL == status))
        return;

    cli_mark_scan_incomplete(ctx, reason);
    /* Preserve a detection or an earlier parser failure, but never allow a
     * clean/verified/abort result after a required normalized view could not
     * be closed or the temporary directory could not be removed. */
    *status = cli_merge_cleanup_status(*status, failure);
}

static cl_error_t cli_scanhtml(cli_ctx *ctx)
{
    cl_error_t status = CL_SUCCESS;
    bool normalization_ok;
    bool tempdir_created = false;
    char *tempname       = NULL;
    char fullname[1024];
    int fd            = -1;
    fmap_t *map       = ctx->fmap;
    uint64_t curr_len = map->len;
    uint64_t temporary_reserved = 0;
    bool normalization_read_error = false;

    cli_dbgmsg("in cli_scanhtml()\n");

    status = cli_checktimelimit(ctx);
    if (status != CL_SUCCESS) {
        cli_mark_scan_incomplete(ctx, "HTML inspection reached the configured time limit");
        goto done;
    }

    /* CL_ENGINE_MAX_HTMLNORMALIZE */
    if (curr_len > ctx->engine->maxhtmlnormalize) {
        cli_dbgmsg("cli_scanhtml: exiting (file larger than MaxHTMLNormalize)\n");
        cli_mark_scan_incomplete(ctx, "HTML normalization skipped because the input exceeds MaxHTMLNormalize");
        status = CL_EPARSE;
        goto done;
    }

    if (NULL == (tempname = cli_gentemp_with_prefix(ctx->this_layer_tmpdir, "html-tmp"))) {
        cli_mark_scan_incomplete(ctx, "HTML normalization temporary directory could not be created");
        status = CL_EMEM;
        goto done;
    }

    if (mkdir(tempname, 0700)) {
        cli_errmsg("cli_scanhtml: Can't create temporary directory %s\n", tempname);
        cli_mark_scan_incomplete(ctx, "HTML normalization temporary directory could not be opened");
        status = CL_ETMPDIR;
        goto done;
    }
    tempdir_created = true;

    cli_dbgmsg("cli_scanhtml: using tempdir %s\n", tempname);

    /* Output JSON Summary Information */
    if (SCAN_STORE_HTML_URIS && SCAN_COLLECT_METADATA && (ctx->this_layer_metadata_json != NULL)) {
        tag_arguments_t hrefs = {0};
        hrefs.scanContents    = 1;
        form_data_t form_data = {0};
        cl_error_t url_status;
        normalization_ok = html_normalise_map_form_data_with_quota_status(ctx, map, tempname, &hrefs, ctx->dconf,
                                                                          &form_data, &temporary_reserved,
                                                                          &normalization_read_error);
        url_status = save_urls(ctx, &hrefs, &form_data);
        status     = cli_merge_scan_status(status, url_status);
        html_tag_arg_free(&hrefs);
        html_form_data_tag_free(&form_data);
    } else {
        normalization_ok = html_normalise_map_form_data_with_quota_status(ctx, map, tempname, NULL, ctx->dconf,
                                                                          NULL, &temporary_reserved,
                                                                          &normalization_read_error);
    }

    if (!normalization_ok) {
        if (!ctx->scan_timed_out)
            cli_mark_scan_incomplete(ctx, "HTML normalization did not complete");
        status = normalization_read_error ? CL_EREAD
                                     : ctx->scan_timed_out ? CL_ETIMEOUT
                                     : (ctx->limit_exceeded &&
                                        ctx->limit_exceeded_result != CL_SUCCESS &&
                                        ctx->limit_exceeded_result != CL_VERIFIED)
                                            ? ctx->limit_exceeded_result
                                            : CL_EPARSE;
        goto done;
    }

    /* A failed HTML normalization must not be scanned as a complete layer. */
    if (ctx->scan_incomplete) {
        /* Preserve a stronger parser or operational status from normalization. */
        if (status == CL_SUCCESS || status == CL_CLEAN)
            status = CL_EPARSE;
        goto done;
    }

    status = cli_checktimelimit(ctx);
    if (status != CL_SUCCESS) {
        cli_mark_scan_incomplete(ctx, "HTML inspection reached the configured time limit");
        goto done;
    }

    snprintf(fullname, 1024, "%s" PATHSEP "nocomment.html", tempname);
    fd = open(fullname, O_RDONLY | O_BINARY);
    if (fd < 0) {
        int open_errno = errno;

        cli_mark_scan_incomplete(ctx, "HTML normalized no-comment output could not be opened");
        status = (open_errno == EACCES) ? CL_EACCES : CL_EOPEN;
        goto done;
    }
    if (fd >= 0) {
        // nocomment.html file exists, so lets scan it.

        status = cli_scan_desc(fd, ctx, CL_TYPE_HTML, false, NULL, AC_SCAN_VIR, NULL, "no-comment", fullname, LAYER_ATTRIBUTES_NORMALIZED);
        if (CL_SUCCESS != status) {
            goto done;
        }

        if (close(fd) != 0) {
            cli_scanhtml_note_cleanup_failure(ctx, &status, CL_EWRITE,
                                              "HTML normalized no-comment output could not be closed");
            fd = -1;
            goto done;
        }
        fd = -1;
    }

    /* CL_ENGINE_MAX_HTMLNOTAGS */
    snprintf(fullname, 1024, "%s" PATHSEP "notags.html", tempname);

    fd = open(fullname, O_RDONLY | O_BINARY);
    if (fd < 0) {
        int open_errno = errno;

        cli_mark_scan_incomplete(ctx, "HTML normalized no-tags output could not be opened");
        status         = (open_errno == EACCES) ? CL_EACCES : CL_EOPEN;
        goto done;
    }
    {
        struct stat no_tags_stat;

        if (fstat(fd, &no_tags_stat) != 0 || no_tags_stat.st_size < 0) {
            cli_mark_scan_incomplete(ctx, "HTML normalized no-tags output could not be sized");
            status = CL_EREAD;
            goto done;
        }

        /* The no-tags representation is a required normalized view. Do not
         * silently omit it: doing so would allow signatures that only match
         * the normalized content to return a false clean result. Measure the
         * generated view itself rather than using the input length as a
         * conservative proxy. */
        if ((uint64_t)no_tags_stat.st_size > ctx->engine->maxhtmlnotags) {
            cli_dbgmsg("cli_scanhtml: normalized no-tags view exceeds MaxHTMLNoTags\n");
            cli_mark_scan_incomplete(ctx, "HTML no-tags normalization exceeds MaxHTMLNoTags");
            status = CL_EPARSE;
            goto done;
        }

        // notags.html file exists, so lets scan it.
        status = cli_scan_desc(fd, ctx, CL_TYPE_HTML, false, NULL, AC_SCAN_VIR, NULL, "no-tags", fullname, LAYER_ATTRIBUTES_NORMALIZED);
        if (CL_SUCCESS != status) {
            goto done;
        }

        if (close(fd) != 0) {
            cli_scanhtml_note_cleanup_failure(ctx, &status, CL_EWRITE,
                                              "HTML normalized no-tags output could not be closed");
            fd = -1;
            goto done;
        }
        fd = -1;
    }

    snprintf(fullname, 1024, "%s" PATHSEP "javascript", tempname);
    fd = open(fullname, O_RDONLY | O_BINARY);
    if (fd < 0 && errno != ENOENT) {
        int open_errno = errno;

        cli_mark_scan_incomplete(ctx, "HTML normalized JavaScript output could not be opened");
        status = (open_errno == EACCES) ? CL_EACCES : CL_EOPEN;
        goto done;
    }
    if (fd >= 0) {
        // javascript file exists, so lets scan it (twice, as different types).

        status = cli_scan_desc(fd, ctx, CL_TYPE_HTML, false, NULL, AC_SCAN_VIR, NULL, "javascript-as-html", fullname, LAYER_ATTRIBUTES_NORMALIZED);
        if (CL_SUCCESS != status) {
            goto done;
        }

        status = cli_scan_desc(fd, ctx, CL_TYPE_TEXT_ASCII, false, NULL, AC_SCAN_VIR, NULL, "javascript-as-text-ascii", fullname, LAYER_ATTRIBUTES_NORMALIZED);
        if (CL_SUCCESS != status) {
            goto done;
        }

        if (close(fd) != 0) {
            cli_scanhtml_note_cleanup_failure(ctx, &status, CL_EWRITE,
                                              "HTML normalized JavaScript output could not be closed");
            fd = -1;
            goto done;
        }
        fd = -1;
    }

    snprintf(fullname, 1024, "%s" PATHSEP "rfc2397", tempname);

    status = cli_magic_scan_dir(fullname, ctx, LAYER_ATTRIBUTES_NORMALIZED);
    if (CL_EOPEN == status) {
        /* If the directory doesn't exist, that's fine */
        status = CL_SUCCESS;
    } else {
        goto done;
    }

done:
    if (fd >= 0) {
        if (close(fd) != 0)
            cli_scanhtml_note_cleanup_failure(ctx, &status, CL_EWRITE,
                                              "HTML normalized output could not be closed");
        fd = -1;
    }
    if (NULL != tempname) {
        if (!ctx->engine->keeptmp && tempdir_created) {
            if (cli_rmdirs(tempname) != 0)
                cli_scanhtml_note_cleanup_failure(ctx, &status, CL_EUNLINK,
                                                  "HTML normalization temporary directory could not be removed");
        }
        free(tempname);
    }

    if (temporary_reserved)
        cli_scan_release_temporary(ctx, temporary_reserved);

    return status;
}

#define SCRIPT_UTF16_INPUT_CHUNK  4096U
#define SCRIPT_UTF16_OUTPUT_CHUNK ((SCRIPT_UTF16_INPUT_CHUNK / 2U) * 3U + 4U)

struct script_utf8_validation_state {
    uint32_t codepoint;
    uint32_t minimum;
    uint8_t remaining;
};

static cl_error_t script_validate_utf8_chunk(
    const unsigned char *input,
    size_t input_len,
    bool final,
    struct script_utf8_validation_state *state)
{
    size_t i;

    if (NULL == input || NULL == state)
        return CL_ENULLARG;

    for (i = 0; i < input_len; i++) {
        uint8_t byte = input[i];

        if (state->remaining == 0) {
            if (byte <= 0x7fU)
                continue;
            if (byte >= 0xc2U && byte <= 0xdfU) {
                state->codepoint = byte & 0x1fU;
                state->minimum   = 0x80U;
                state->remaining = 1;
            } else if (byte >= 0xe0U && byte <= 0xefU) {
                state->codepoint = byte & 0x0fU;
                state->minimum   = 0x800U;
                state->remaining = 2;
            } else if (byte >= 0xf0U && byte <= 0xf4U) {
                state->codepoint = byte & 0x07U;
                state->minimum   = 0x10000U;
                state->remaining = 3;
            } else {
                return CL_EPARSE;
            }
            continue;
        }

        if ((byte & 0xc0U) != 0x80U)
            return CL_EPARSE;

        state->codepoint = (state->codepoint << 6) | (byte & 0x3fU);
        state->remaining--;
        if (state->remaining == 0 &&
            (state->codepoint < state->minimum ||
             state->codepoint > 0x10ffffU ||
             (state->codepoint >= 0xd800U && state->codepoint <= 0xdfffU))) {
            return CL_EPARSE;
        }
    }

    return (final && state->remaining != 0) ? CL_EPARSE : CL_SUCCESS;
}

static cl_error_t text_emit_utf8(uint32_t codepoint, unsigned char *output,
                                 size_t output_size, size_t *written)
{
    size_t needed;

    if (codepoint <= 0x7fU)
        needed = 1;
    else if (codepoint <= 0x7ffU)
        needed = 2;
    else if (codepoint <= 0xffffU)
        needed = 3;
    else
        needed = 4;

    if (*written > output_size || needed > output_size - *written)
        return CL_ERESOURCE;

    if (needed == 1) {
        output[(*written)++] = (unsigned char)codepoint;
    } else if (needed == 2) {
        output[(*written)++] = (unsigned char)(0xc0U | (codepoint >> 6));
        output[(*written)++] = (unsigned char)(0x80U | (codepoint & 0x3fU));
    } else if (needed == 3) {
        output[(*written)++] = (unsigned char)(0xe0U | (codepoint >> 12));
        output[(*written)++] = (unsigned char)(0x80U | ((codepoint >> 6) & 0x3fU));
        output[(*written)++] = (unsigned char)(0x80U | (codepoint & 0x3fU));
    } else {
        output[(*written)++] = (unsigned char)(0xf0U | (codepoint >> 18));
        output[(*written)++] = (unsigned char)(0x80U | ((codepoint >> 12) & 0x3fU));
        output[(*written)++] = (unsigned char)(0x80U | ((codepoint >> 6) & 0x3fU));
        output[(*written)++] = (unsigned char)(0x80U | (codepoint & 0x3fU));
    }

    return CL_SUCCESS;
}

static cl_error_t text_decode_utf16_chunk(
    const unsigned char *input,
    size_t input_len,
    bool little_endian,
    bool final,
    bool *stream_start,
    uint16_t *pending_high,
    unsigned char *output,
    size_t output_size,
    size_t *written)
{
    size_t i;

    if (NULL == input || NULL == stream_start || NULL == pending_high ||
        NULL == output || NULL == written || (input_len & 1U)) {
        return CL_ENULLARG;
    }

    *written = 0;
    for (i = 0; i < input_len; i += 2) {
        uint16_t unit = little_endian
                            ? (uint16_t)((uint16_t)input[i] | ((uint16_t)input[i + 1] << 8))
                            : (uint16_t)(((uint16_t)input[i] << 8) | (uint16_t)input[i + 1]);
        uint32_t codepoint;
        cl_error_t status;

        if (*stream_start) {
            *stream_start = false;
            if (unit == 0xfeffU)
                continue;
            if (unit == 0xfffeU)
                return CL_EPARSE;
        }

        if (*pending_high != 0) {
            if (unit < 0xdc00U || unit > 0xdfffU)
                return CL_EPARSE;
            codepoint = 0x10000U +
                        (((uint32_t)*pending_high - 0xd800U) << 10) +
                        ((uint32_t)unit - 0xdc00U);
            *pending_high = 0;
        } else if (unit >= 0xd800U && unit <= 0xdbffU) {
            *pending_high = unit;
            continue;
        } else if (unit >= 0xdc00U && unit <= 0xdfffU) {
            return CL_EPARSE;
        } else {
            codepoint = unit;
        }

        status = text_emit_utf8(codepoint, output, output_size, written);
        if (status != CL_SUCCESS)
            return status;
    }

    return (final && *pending_high != 0) ? CL_EPARSE : CL_SUCCESS;
}

/* A RAM-resident ZIP member must not coexist with a second full-size tmpfs
 * copy merely to scan its normalized text. Each entry describes one output
 * buffer flush from the existing normalizer, including its reset boundary.
 * Replaying exactly that source interval reproduces the same bytes without
 * changing the original member (which ZIP verifies again after child scan). */
struct script_virtual_chunk {
    size_t output_start;
    size_t output_len;
    size_t source_start;
    size_t source_end;
    int space_written;
    bool utf16_start;
    uint16_t pending_high;
};

struct script_virtual_view {
    fmap_t *source;
    const void *source_identity;
    size_t source_bytes;
    struct script_virtual_chunk *chunks;
    size_t count;
    size_t capacity;
    size_t output_len;
    bool is_utf16;
    bool little_endian;
    uint64_t owner_object_id;
    size_t owner_recursion_level;
    uint64_t replay_calls;
    uint64_t replay_requested_bytes;
    uint64_t replay_source_bytes;
    uint64_t replay_chunks;
};

/* These events describe the derived view and its index, not a second resident
 * output file. Keep the original raw owner identity across normalized-layer
 * push/pop so measurements cannot be attributed to the wrong object. */
static void script_virtual_lifetime_event(const char *event, const struct script_virtual_view *view)
{
#if defined(C_LINUX)
    struct timespec stamp;

    if (clock_gettime(CLOCK_MONOTONIC, &stamp) != 0)
        return;
    cli_dbgmsg("cli_scanscript: RAM_VIRTUAL_EVENT event=%s monotonic_ns=" STDu64
               " view=%p source_map=%p owner_object_id=" STDu64
               " owner_recursion_level=%zu source_bytes=%zu output_bytes=%zu index_bytes=%zu\n",
               event, (uint64_t)stamp.tv_sec * 1000000000u + (uint64_t)stamp.tv_nsec,
               (const void *)view, view->source_identity, view->owner_object_id,
               view->owner_recursion_level, view->source_bytes, view->output_len,
               view->capacity * sizeof(*view->chunks));
#else
    (void)event;
    (void)view;
#endif
}

/* The owned fmap publishes a private raw-source slice before replay. Keep the
 * original event identity stable; it identifies the indexed raw object, not
 * the private alias used to keep its backing descriptor alive. */
#if defined(C_LINUX)
static void script_virtual_bind_source(void *context, fmap_t *source)
{
    struct script_virtual_view *view = context;
    view->source = source;
    cli_dbgmsg("cli_scanscript: RAM_VIRTUAL_SOURCE_LEASE view=%p source_map=%p private_map=%p source_bytes=%zu\n",
               (void *)view, view->source_identity, (void *)source, source->len);
}
#endif

static cl_error_t script_virtual_release(void *context)
{
    struct script_virtual_view *view = context;
    cli_dbgmsg("RAM_REPLAY_METRICS final=1 calls=" STDu64 " requested=" STDu64 " source=" STDu64 " chunks=" STDu64 "\n",
               __atomic_load_n(&view->replay_calls, __ATOMIC_RELAXED),
               __atomic_load_n(&view->replay_requested_bytes, __ATOMIC_RELAXED),
               __atomic_load_n(&view->replay_source_bytes, __ATOMIC_RELAXED),
               __atomic_load_n(&view->replay_chunks, __ATOMIC_RELAXED));
    script_virtual_lifetime_event("released", view);
    free(view->chunks);
    free(view);
    return CL_SUCCESS;
}

static cl_error_t script_virtual_append(struct script_virtual_view *view,
                                        size_t source_start, size_t source_end,
                                        size_t output_len, int space_written,
                                        bool utf16_start, uint16_t pending_high)
{
    struct script_virtual_chunk *grown;
    size_t capacity;

    if (!output_len)
        return CL_SUCCESS;
    if (source_end < source_start || output_len > SCANBUFF ||
        output_len > SIZE_MAX - view->output_len)
        return CL_ERESOURCE;
    if (view->count == view->capacity) {
        capacity = view->capacity ? view->capacity * 2 : 64;
        /* Bound replay metadata independently of the input's logical size.
         * Refuse rather than silently skipping normalized matching. */
        if (capacity < view->capacity || capacity > SIZE_MAX / sizeof(*grown) ||
            capacity > ((size_t)64 * 1024 * 1024) / sizeof(*grown))
            return CL_ERESOURCE;
        grown = realloc(view->chunks, capacity * sizeof(*grown));
        if (!grown)
            return CL_EMEM;
        view->chunks = grown;
        view->capacity = capacity;
    }
    view->chunks[view->count].output_start = view->output_len;
    view->chunks[view->count].output_len = output_len;
    view->chunks[view->count].source_start = source_start;
    view->chunks[view->count].source_end = source_end;
    view->chunks[view->count].space_written = space_written;
    view->chunks[view->count].utf16_start = utf16_start;
    view->chunks[view->count].pending_high = pending_high;
    view->count++;
    view->output_len += output_len;
    return CL_SUCCESS;
}

/* This callback may run on a pager thread. Use per-call scratch, not shared
 * mutable normalization state. No disk staging or output-sized allocation. */
static off_t script_virtual_pread(void *handle, void *dest, size_t count, off_t offset)
{
    struct script_virtual_view *view = handle;
    unsigned char *scratch = NULL;
    unsigned char utf16_decoded[SCRIPT_UTF16_OUTPUT_CHUNK];
    size_t at, copied = 0;
    uint64_t call_number, replayed = 0;

    if (!view || !dest || offset < 0 || (uint64_t)offset > SIZE_MAX ||
        (size_t)offset > view->output_len || count > view->output_len - (size_t)offset) {
        errno = EINVAL;
        return -1;
    }
    call_number = __atomic_add_fetch(&view->replay_calls, 1, __ATOMIC_RELAXED);
    __atomic_add_fetch(&view->replay_requested_bytes, count, __ATOMIC_RELAXED);
    if (offset == 0)
        cli_dbgmsg("cli_scanscript: virtual pread first window bytes=%zu\n", count);
    scratch = malloc(SCANBUFF);
    if (!scratch) {
        errno = ENOMEM;
        return -1;
    }
    at = (size_t)offset;
    while (copied < count) {
        struct text_norm_state state;
        const struct script_virtual_chunk *chunk;
        size_t low = 0, high = view->count, source_at, within, take;
        bool utf16_start;
        uint16_t pending_high;

        while (low < high) {
            size_t mid = low + (high - low) / 2;
            if (view->chunks[mid].output_start <= at)
                low = mid + 1;
            else
                high = mid;
        }
        if (low == 0) {
            errno = EIO;
            goto fail;
        }
        chunk = &view->chunks[low - 1];
        __atomic_add_fetch(&view->replay_chunks, 1, __ATOMIC_RELAXED);
        if (at - chunk->output_start >= chunk->output_len) {
            errno = EIO;
            goto fail;
        }
        text_normalize_init(&state, scratch, SCANBUFF);
        state.space_written = chunk->space_written;
        utf16_start = chunk->utf16_start;
        pending_high = chunk->pending_high;
        for (source_at = chunk->source_start; source_at < chunk->source_end;) {
            size_t len = MIN(view->is_utf16 ? (size_t)SCRIPT_UTF16_INPUT_CHUNK : view->source->pgsz,
                             chunk->source_end - source_at);
            size_t normalized_len = len;
            const unsigned char *input = fmap_need_off_once(view->source, source_at, len);
            if (!input) {
                errno = EIO;
                goto fail;
            }
            if (view->is_utf16) {
                if (text_decode_utf16_chunk(input, len, view->little_endian,
                                            source_at + len == view->source->len,
                                            &utf16_start, &pending_high, utf16_decoded,
                                            sizeof(utf16_decoded), &normalized_len) != CL_SUCCESS) {
                    errno = EIO;
                    goto fail;
                }
                input = utf16_decoded;
            }
            if (text_normalize_buffer(&state, input, normalized_len) != normalized_len) {
                errno = EIO;
                goto fail;
            }
            source_at += len;
            replayed += len;
        }
        if (state.out_pos != chunk->output_len) {
            errno = EIO;
            goto fail;
        }
        within = at - chunk->output_start;
        take = MIN(count - copied, chunk->output_len - within);
        memcpy((unsigned char *)dest + copied, scratch + within, take);
        copied += take;
        at += take;
    }
    free(scratch);
    __atomic_add_fetch(&view->replay_source_bytes, replayed, __ATOMIC_RELAXED);
    if ((call_number & 1023U) == 0)
        cli_dbgmsg("RAM_REPLAY_METRICS final=0 calls=" STDu64 " requested=" STDu64 " source=" STDu64 " chunks=" STDu64 "\n",
                   __atomic_load_n(&view->replay_calls, __ATOMIC_RELAXED),
                   __atomic_load_n(&view->replay_requested_bytes, __ATOMIC_RELAXED),
                   __atomic_load_n(&view->replay_source_bytes, __ATOMIC_RELAXED),
                   __atomic_load_n(&view->replay_chunks, __ATOMIC_RELAXED));
    return (off_t)copied;

fail:
    free(scratch);
    __atomic_add_fetch(&view->replay_source_bytes, replayed, __ATOMIC_RELAXED);
    return -1;
}


/* This is a positive certificate for one compiled caller/context. An unknown
 * application callback is not made safe by returning success or closing an fd. */
static bool cli_ram_consumed_profile_allows_final_readers(const cli_ctx *ctx)
{
    const struct cli_consumed_ram_profile *p = ctx->consumed_ram_profile;
    const struct cl_engine *e = ctx->engine;
    if (!p || p->version != CLI_CONSUMED_RAM_PROFILE_VERSION ||
        p->fixed_engine != e || p->callback_context != ctx->cb_ctx ||
        !p->no_original_postwork)
        return false;
    if (e->cb_scan_pre_hash || e->cb_scan_pre_scan || e->cb_scan_post_scan ||
        e->cb_scan_alert || e->cb_scan_file_type || e->cb_file_inspection ||
        e->cb_pre_scan || e->cb_hash || e->cb_vba || e->cb_file_props ||
        e->cb_stats_add_sample)
        return false;
    return (!e->cb_virus_found || e->cb_virus_found == p->cb_virus_found) &&
           (!e->cb_meta || e->cb_meta == p->cb_meta) &&
           (!e->cb_pre_cache || e->cb_pre_cache == p->cb_pre_cache) &&
           (!e->cb_post_scan || e->cb_post_scan == p->cb_post_scan);
}

bool cli_ram_stored_view_required(const cli_ctx *ctx)
{
    return ctx && ctx->consumed_ram_profile &&
           ctx->consumed_ram_profile->stored_policy == CLI_RAM_STORED_REQUIRE_VIEW;
}

/* ZIP ownership is deliberately limited to the canonical top-level archive.
 * A member can be promoted only through its exact tracked custody edge. */
bool cli_consumed_zip_member_eligible(const cli_ctx *ctx)
{
    fmap_t *parent;
    if (!ctx || !ctx->engine || !ctx->recursion_stack ||
        ctx->recursion_stack_size == 0 || ctx->recursion_level != 0 ||
        ctx->scan_incomplete || ctx->scan_timed_out || ctx->abort_scan ||
        ctx->engine->keeptmp || !cli_ram_consumed_profile_allows_final_readers(ctx))
        return false;
    parent = ctx->fmap;
    return fmap_has_consumed_ram(parent) && parent->aging_owner == parent &&
           parent->offset == 0 && parent->nested_offset == 0 &&
           parent->real_len == parent->len &&
           ctx->recursion_stack[0].fmap == parent &&
           ctx->recursion_stack[0].type == CL_TYPE_ZIP &&
           ctx->recursion_stack[0].attributes == LAYER_ATTRIBUTES_NONE;
}

static bool cli_ram_is_owned_zip_member(const cli_ctx *ctx)
{
    const cli_scan_layer_t *parent;
    if (ctx->recursion_level != 1 || ctx->recursion_stack_size <= 1)
        return false;
    parent = &ctx->recursion_stack[0];
    return parent->type == CL_TYPE_ZIP && parent->attributes == LAYER_ATTRIBUTES_NONE &&
           fmap_consumed_ram_is_tracked_child(parent->fmap, ctx->fmap);
}

static bool cli_ram_ascii_final_reader_certificate(cli_ctx *ctx, cli_file_t type,
                                                    cli_file_t dettype,
                                                    bool matching_complete,
                                                    cl_error_t status,
                                                    cl_error_t raw_status)
{
    const char *virtual_mode = getenv("CLAMAV_RAM_VIRTUAL_SCRIPT");
    fmap_t *m = ctx->fmap;
    /* Required terminal observations retain the original root; entering
     * final use would release its pin and is therefore forbidden. Keep the
     * original in custody and use the checked normalized-child route. */
    if (cli_ram_stored_view_required(ctx) ||
        (ctx->consumed_ram_profile && ctx->consumed_ram_profile->terminal_residency_required) ||
        type != CL_TYPE_TEXT_ASCII || !matching_complete ||
        status != CL_SUCCESS || raw_status != CL_SUCCESS ||
        ctx->scan_incomplete || ctx->scan_timed_out || ctx->abort_scan ||
        !ctx->recursion_stack || ctx->recursion_stack_size == 0 ||
        ctx->recursion_level >= ctx->recursion_stack_size ||
        ctx->recursion_stack[ctx->recursion_level].fmap != m ||
        ctx->recursion_stack[ctx->recursion_level].attributes != LAYER_ATTRIBUTES_NONE ||
        (ctx->recursion_level != 0 && !cli_ram_is_owned_zip_member(ctx)) ||
        !fmap_has_consumed_ram(m) || m->aging_owner != m || m->offset != 0 ||
        m->nested_offset != 0 || m->real_len != m->len ||
        !(ctx->engine->dboptions & CL_DB_COMPILED) || ctx->engine->keeptmp ||
        (virtual_mode && strcmp(virtual_mode, "1") == 0) ||
        !cli_ram_consumed_profile_allows_final_readers(ctx))
        return false;
    /* This exact reachable later reader must remain enabled and unreachable;
     * a future normalizer verdict must never be part of the exclusion proof. */
    if ((dettype == CL_TYPE_MAIL || cli_recursion_stack_get_type(ctx, -1) == CL_TYPE_MAIL) &&
        (ctx->options->parse & CL_SCAN_PARSE_MAIL) && (ctx->dconf->mail & MAIL_CONF_MBOX))
        return false;
    if ((ctx->options->general & CL_SCAN_GENERAL_COLLECT_METADATA) &&
        ctx->metadata_json && ctx->engine->hooks_cnt[BC_PRECLASS - _BC_START_HOOKS] != 0)
        return false;
    /* Seal/transition perform the definitive canonical-root, sole-reference,
     * no-pager and no-locked-page checks before relinquishing the whole pin. */
    return true;
}

static cl_error_t cli_ram_normalized_commit(cli_ctx *ctx, fmap_t *source,
                                             size_t consumed, size_t *retired)
{
    size_t end;
    cl_error_t result;
    if (!source->pgsz)
        return CL_EARG;
    end = consumed - consumed % source->pgsz;
    if (end <= *retired)
        return CL_SUCCESS;
    result = fmap_consumed_ram_retire_prefix(source, *retired, end - *retired, true);
    if (result != CL_SUCCESS) {
        cli_mark_scan_incomplete(ctx, "RAM normalizer final-use prefix could not be retired safely");
        return result;
    }
    *retired = end;
    cli_dbgmsg("RAM_RECLAIM_EVENT event=retired source_bytes=%zu retired_prefix=%zu\n",
               source->len, *retired);
    return CL_SUCCESS;
}

static cl_error_t cli_scanscript(cli_ctx *ctx, cli_file_t input_type, bool consume_source)
{
    cl_error_t ret = CL_SUCCESS;
    const unsigned char *buff;
    const unsigned char *normalize_input;
    unsigned char *normalized = NULL;
    unsigned char utf16_decoded[SCRIPT_UTF16_OUTPUT_CHUNK];
    struct text_norm_state state;
    struct script_utf8_validation_state utf8_state;
    char *tmpname = NULL;
    int ofd       = -1;
    cl_fmap_t *new_map = NULL;
    fmap_t *map;
    size_t at = 0;
    size_t normalize_len;
    uint16_t pending_high = 0;
    bool utf16_start      = true;
    bool is_utf16;
    bool little_endian;
    uint64_t curr_len;
    uint64_t temporary_reserved = 0;
    struct script_virtual_view *virtual_view = NULL;
    size_t virtual_source_start = 0;
    int virtual_source_space_written = 0;
    bool virtual_source_utf16_start = true;
    uint16_t virtual_source_pending_high = 0;
    bool virtual_script = false;
    bool virtual_view_retained = false;
    bool resident_output = false, temporary_unlinked = false, child_tracked = false;
    bool normalized_cleanup_pending = false;
    fmap_t *cleanup_root = NULL;
    EVP_MD_CTX *normalized_hash = NULL;
    unsigned char normalized_digest[32];
    size_t retired_prefix = 0;
    struct fmap_history_derivation history_ticket;
    bool history_expected = false, history_ticket_valid = false, history_bound = false;

    if (!ctx || !ctx->engine || !ctx->engine->root)
        return CL_ENULLARG;
    if (!ctx->fmap) {
        cli_mark_scan_incomplete(ctx, "Script normalization input map is unavailable");
        return CL_EPARSE;
    }

    is_utf16     = input_type == CL_TYPE_TEXT_UTF16LE || input_type == CL_TYPE_TEXT_UTF16BE;
    little_endian = input_type == CL_TYPE_TEXT_UTF16LE;
    /* Explicit experimental opt-in. Checkpoint UTF-16 decoder state at each
     * virtual chunk so replay does not create a second resident copy. */
    virtual_script = getenv("CLAMAV_RAM_VIRTUAL_SCRIPT") != NULL &&
                     strcmp(getenv("CLAMAV_RAM_VIRTUAL_SCRIPT"), "1") == 0;
    memset(&utf8_state, 0, sizeof(utf8_state));

    map             = ctx->fmap;
    curr_len        = map->len;
    if (fmap_has_consumed_ram(map) && map->aging_owner == map)
        cleanup_root = map; /* A tracked owning member owns its normalization. */
    else if (ctx->recursion_stack && ctx->recursion_level < ctx->recursion_stack_size) {
        size_t level = (size_t)ctx->recursion_level + 1;
        /* An ordinary extracted stream can sit below an owned archive member.
         * Attach its normalized output to the nearest owning ancestor, whose
         * lifetime contains this scan. The root may already own that member;
         * attaching there would collide with its live child. Exact chain and
         * checked-close validation still apply; no source pages are retired
         * merely because this ancestor provides cleanup ownership. */
        while (level > 0) {
            fmap_t *ancestor = ctx->recursion_stack[--level].fmap;
            if (fmap_has_consumed_ram(ancestor)) {
                cleanup_root = ancestor->aging_owner;
                break;
            }
        }
    }
    if (cleanup_root && (!fmap_has_consumed_ram(cleanup_root) || cleanup_root->aging_owner != cleanup_root)) {
        cli_mark_scan_incomplete(ctx, "RAM normalized cleanup root ownership is invalid");
        return CL_EREAD;
    }
    resident_output = cleanup_root != NULL && cli_ram_consumed_profile_allows_final_readers(ctx);
    history_expected = fmap_consumed_history_requested(map) ||
                       fmap_consumed_history_requested(cleanup_root);
    if (cleanup_root && ctx->consumed_ram_profile && !resident_output) {
        cli_mark_scan_incomplete(ctx, "RAM normalization has an uncertified caller or original-byte callback");
        return CL_ERESOURCE;
    }
    if (resident_output && ctx->engine->keeptmp) {
        cli_mark_scan_incomplete(ctx, "RAM normalized ownership cannot preserve a named keep-temp alias");
        return CL_ERESOURCE;
    }
#if !defined(C_LINUX)
    if (resident_output && virtual_script) {
        cli_mark_scan_incomplete(ctx, "RAM replay normalization is unsupported on this platform");
        return CL_ERESOURCE;
    }
#endif
    if (resident_output && virtual_script &&
        (consume_source || !fmap_has_consumed_ram(map) || history_expected)) {
        cli_mark_scan_incomplete(ctx, "RAM replay normalization requires a retained consumed source without history derivation");
        return CL_ERESOURCE;
    }
    if (virtual_script) {
        virtual_view = calloc(1, sizeof(*virtual_view));
        if (!virtual_view) {
            cli_mark_scan_incomplete(ctx, "Script virtual normalization index could not be allocated");
            return CL_EMEM;
        }
        virtual_view->source = map;
        virtual_view->source_identity = map;
        virtual_view->source_bytes = map->len;
        virtual_view->is_utf16 = is_utf16;
        virtual_view->little_endian = little_endian;
        virtual_view->owner_object_id = UINT64_MAX;
        if (ctx->recursion_stack && ctx->recursion_level < ctx->recursion_stack_size)
            virtual_view->owner_object_id = ctx->recursion_stack[ctx->recursion_level].object_id;
        virtual_view->owner_recursion_level = ctx->recursion_level;
        script_virtual_lifetime_event("created", virtual_view);
    }

    cli_dbgmsg("in cli_scanscript()\n");

    ret = cli_checktimelimit(ctx);
    if (ret != CL_SUCCESS) {
        cli_mark_scan_incomplete(ctx, "Script normalization reached the configured time limit");
        goto done;
    }

    /* CL_ENGINE_MAX_SCRIPTNORMALIZE */
    if (curr_len > ctx->engine->maxscriptnormalize) {
        cli_dbgmsg("cli_scanscript: exiting (file larger than MaxScriptSize)\n");
        cli_mark_scan_incomplete(ctx, "script normalization skipped because the input exceeds MaxScriptNormalize");
        ret = CL_EPARSE;
        goto done;
    }

    if (is_utf16 && (curr_len & 1U)) {
        cli_mark_scan_incomplete(ctx, "UTF-16 script input has an incomplete code unit");
        ret = CL_EPARSE;
        goto done;
    }

    if (!(normalized = malloc(SCANBUFF))) {
        cli_dbgmsg("cli_scanscript: Unable to malloc %u bytes\n", SCANBUFF);
        cli_mark_scan_incomplete(ctx, "Script normalization buffer could not be allocated");
        ret = CL_EMEM;
        goto done;
    }
    text_normalize_init(&state, normalized, SCANBUFF);

    /* The default remains file-backed. The explicit virtual-view opt-in uses
     * a callback-backed fmap with native-width offsets for the same full-map
     * matcher, PCRE, and logical evaluation. */
    if (!virtual_script && (ret = cli_gentempfd(ctx->this_layer_tmpdir, &tmpname, &ofd))) {
        cli_dbgmsg("cli_scanscript: Can't generate temporary file/descriptor\n");
        cli_mark_scan_incomplete(ctx, "Script normalized output could not be created");
        goto done;
    }
    if (ctx->engine->keeptmp)
        cli_dbgmsg("cli_scanscript: saving normalized file to %s\n", tmpname);


    if (resident_output && !virtual_script) {
#ifdef C_LINUX
        struct statfs fs;
        /* Sink is private tmpfs BEFORE any irreversible source transition. */
        if (fstatfs(ofd, &fs) != 0 || fs.f_type != 0x01021994 || fchmod(ofd, 0600) != 0) {
            cli_mark_scan_incomplete(ctx, "RAM normalized output requires private tmpfs backing");
            ret = CL_ERESOURCE;
            goto done;
        }
        normalized_hash = EVP_MD_CTX_new();
        if (!normalized_hash || EVP_DigestInit_ex(normalized_hash, EVP_sha256(), NULL) != 1) {
            cli_mark_scan_incomplete(ctx, "RAM normalized identity hash could not be initialized");
            ret = CL_ERESOURCE;
            goto done;
        }
#else
        cli_mark_scan_incomplete(ctx, "RAM normalized output is unsupported on this platform");
        ret = CL_ERESOURCE;
        goto done;
#endif
    }
    if (resident_output && virtual_script) {
        normalized_hash = EVP_MD_CTX_new();
        if (!normalized_hash || EVP_DigestInit_ex(normalized_hash, EVP_sha256(), NULL) != 1) {
            cli_mark_scan_incomplete(ctx, "RAM virtual normalized hash could not be initialized");
            ret = CL_ERESOURCE;
            goto done;
        }
    }
    if (history_expected) {
        history_ticket_valid = resident_output &&
            fmap_consumed_history_prepare(map, cleanup_root, &history_ticket);
        if (!history_ticket_valid)
            fmap_consumed_history_invalidate();
    }
    /* History is NOT the authority for this existing final-reader transition. */
    if (consume_source) {
        ret = fmap_seal_consumed_ram_original_hashes(map);
        if (ret == CL_SUCCESS)
            ret = fmap_consumed_ram_enter_final_use(map, true);
        if (ret != CL_SUCCESS) {
            cli_mark_scan_incomplete(ctx, "RAM original-source final-reader transition was refused");
            goto done;
        }
        cli_dbgmsg("RAM_RECLAIM_EVENT event=begin source_bytes=%zu\n", map->len);
    }

    while (1) {
        size_t len;
        bool final;
        bool utf16_start_before = utf16_start;
        uint16_t pending_high_before = pending_high;

        ret = cli_checktimelimit(ctx);
        if (ret != CL_SUCCESS) {
            cli_mark_scan_incomplete(ctx, "Script normalization reached the configured time limit");
            goto done;
        }

        if (is_utf16)
            len = MIN(map->len - at, (size_t)SCRIPT_UTF16_INPUT_CHUNK);
        else
            len = MIN(map->pgsz, map->len - at);
        buff = fmap_need_off_once(map, at, len);
        if (len && !buff) {
            cli_mark_scan_incomplete(ctx, "Script normalization could not read the complete input map");
            ret = (at < map->len) ? CL_EREAD : CL_EPARSE;
            goto done;
        }

        final           = len == map->len - at;
        normalize_input = buff;
        normalize_len   = len;

        if (len && is_utf16) {
            ret = text_decode_utf16_chunk(
                buff, len, little_endian, final, &utf16_start, &pending_high,
                utf16_decoded, sizeof(utf16_decoded), &normalize_len);
            if (ret != CL_SUCCESS) {
                cli_mark_scan_incomplete(
                    ctx,
                    ret == CL_ERESOURCE
                        ? "UTF-16 script expansion exceeded its bounded conversion window"
                        : "UTF-16 script input contains an invalid surrogate or byte-order sequence");
                goto done;
            }
            normalize_input = utf16_decoded;
        } else if (len && input_type == CL_TYPE_TEXT_UTF8) {
            ret = script_validate_utf8_chunk(buff, len, final, &utf8_state);
            if (ret != CL_SUCCESS) {
                cli_mark_scan_incomplete(ctx, "UTF-8 script input contains an invalid byte sequence");
                goto done;
            }
        }

        if (!buff || !len || normalize_len > state.out_len - state.out_pos) {
            size_t written = state.out_pos;

            if (written) {
                if (virtual_script) {
                    ret = script_virtual_append(virtual_view, virtual_source_start, at,
                                                written, virtual_source_space_written,
                                                virtual_source_utf16_start,
                                                virtual_source_pending_high);
                    if (ret != CL_SUCCESS) {
                        cli_mark_scan_incomplete(ctx, "Script virtual normalization index could not be completed");
                        goto done;
                    }
                    virtual_source_start = at;
                    virtual_source_space_written = 0;
                    virtual_source_utf16_start = utf16_start_before;
                    virtual_source_pending_high = pending_high_before;
                } else {
                    if (cli_reserve_temp_output(
                            ctx, &temporary_reserved, (uint64_t)written,
                            "Script normalized output exceeds temporary storage limits") != CL_SUCCESS) {
                        ret = CL_ERESOURCE;
                        goto done;
                    }
                    if ((ret = cli_write_temp_output(ctx, ofd, state.out, written,
                                                     "Script normalized output reached the configured time limit",
                                                     "Script normalized output could not be written completely")) != CL_SUCCESS) {
                        cli_errmsg("cli_scanscript: can't write to file %s\n", tmpname);
                        goto done;
                    }
                }
                if (resident_output &&
                    EVP_DigestUpdate(normalized_hash, state.out, written) != 1) {
                    cli_mark_scan_incomplete(ctx, "RAM normalized identity hash update failed");
                    ret = CL_ERESOURCE;
                    goto done;
                }
                if (consume_source) {
                    ret = cli_ram_normalized_commit(ctx, map, at, &retired_prefix);
                    if (ret != CL_SUCCESS)
                        goto done;
                }
                text_normalize_reset(&state);
            }
        }

        if (!len)
            break;
        if (text_normalize_buffer(&state, normalize_input, normalize_len) != normalize_len) {
            cli_dbgmsg("cli_scanscript: short read during normalizing\n");
            cli_mark_scan_incomplete(ctx, "Script normalization did not consume the complete input map");
            ret = CL_EPARSE;
            goto done;
        }
        at += len;
        if (consume_source && state.out_pos == 0) {
            buff = NULL;
            normalize_input = NULL;
            ret = cli_ram_normalized_commit(ctx, map, at, &retired_prefix);
            if (ret != CL_SUCCESS)
                goto done;
        }
        /* A long ignored/whitespace run can generate almost no output.
         * Bound replay work by source span as well as output span without
         * changing the normalizer's whitespace state at this index boundary. */
        if (virtual_script && at - virtual_source_start >= SCANBUFF) {
            ret = script_virtual_append(virtual_view, virtual_source_start, at,
                                        state.out_pos, virtual_source_space_written,
                                        virtual_source_utf16_start,
                                        virtual_source_pending_high);
            if (ret != CL_SUCCESS) {
                cli_mark_scan_incomplete(ctx, "Script virtual normalization index could not be completed");
                goto done;
            }
            if (resident_output && state.out_pos &&
                EVP_DigestUpdate(normalized_hash, state.out, state.out_pos) != 1) {
                cli_mark_scan_incomplete(ctx, "RAM virtual normalized hash update failed");
                ret = CL_ERESOURCE;
                goto done;
            }
            virtual_source_start = at;
            /* A full output buffer is a native flush, which resets the
             * whitespace flag before the next input window. */
            virtual_source_space_written = state.out_pos == SCANBUFF ? 0 : state.space_written;
            virtual_source_utf16_start = utf16_start;
            virtual_source_pending_high = pending_high;
            state.out_pos = 0;
            state.space_written = virtual_source_space_written;
        }
    }

    {
        int empty = 0;

        if (virtual_script) {
            script_virtual_lifetime_event("indexed", virtual_view);
            cli_dbgmsg("cli_scanscript: virtual normalized view bytes=%zu chunks=%zu index_bytes=%zu\n",
                       virtual_view->output_len, virtual_view->count,
                       virtual_view->capacity * sizeof(*virtual_view->chunks));
            if (virtual_view->output_len) {
#if defined(C_LINUX)
                if (resident_output && fmap_has_consumed_ram(map)) {
                    if (fmap_verify_consumed_replay_source(map) != CL_SUCCESS) {
                        cli_mark_scan_incomplete(ctx, "RAM source witnesses failed before replay child scan");
                        ret = CL_EREAD;
                        goto done;
                    }
                    new_map = fmap_open_owned_consumed_replay(virtual_view, virtual_view->output_len,
                                                              script_virtual_pread,
                                                              script_virtual_bind_source,
                                                              script_virtual_release, map);
                } else if (map->handle_is_fd)
                    new_map = fmap_open_owned_handle(virtual_view, virtual_view->output_len,
                                                     script_virtual_pread,
                                                     script_virtual_bind_source,
                                                     script_virtual_release, map);
                else
#endif
                    new_map = cl_fmap_open_handle(virtual_view, 0, virtual_view->output_len,
                                                  script_virtual_pread, 1);
                /* A failed fd-source lease must not silently fall back to an
                 * unowned callback and conceal stale-source/ownership errors. */
            } else
                empty = 1;
        } else if (resident_output) {
            STATBUF sb;
            unsigned int digest_length = 0;
            if (FSTAT(ofd, &sb) != 0 || sb.st_size < 0 || (uint64_t)sb.st_size > SIZE_MAX ||
                EVP_DigestFinal_ex(normalized_hash, normalized_digest, &digest_length) != 1 || digest_length != 32) {
                cli_mark_scan_incomplete(ctx, "RAM normalized identity could not be finalized");
                ret = CL_ERESOURCE;
                goto done;
            }
            if (consume_source && fmap_verify_consumed_ram_remaining(map) != CL_SUCCESS) {
                cli_mark_scan_incomplete(ctx, "RAM source remaining witnesses failed before normalized child scan");
                ret = CL_EREAD;
                goto done;
            }
            if (sb.st_size == 0) {
                empty = 1;
            } else {
                if (cli_unlink(tmpname) != 0) {
                    cli_mark_scan_incomplete(ctx, "RAM normalized source could not be made private");
                    ret = CL_EUNLINK;
                    goto done;
                }
                temporary_unlinked = true;
                /* Constructor transfers into parent-owned custody before any
                 * child consumer can start. A failed fmap allocation leaves
                 * any admitted raw owner reachable through that parent. */
                new_map = fmap_consumed_ram_create_child(cleanup_root, &ofd,
                    (uint64_t)sb.st_size, normalized_digest,
                    (size_t)1024 * 1024 * 1024, &ret);
                if (!new_map) {
                    cli_mark_scan_incomplete(ctx, "RAM normalized child failed complete residency/identity or custody admission");
                    ctx->abort_scan = true;
                    normalized_cleanup_pending = ofd < 0; /* Parent owns any admitted raw owner. */
                    goto done;
                }
                child_tracked = true; /* Always borrowed from cleanup_root. */
                /* Preserve the old normalized fmap path as metadata only. */
                new_map->path = strdup(tmpname);
                if (!new_map->path) {
                    cli_mark_scan_incomplete(ctx, "RAM normalized path metadata could not be preserved");
                    ret = CL_EMEM;
                    goto done;
                }
                {
                    char digest_hex[65];
                    size_t index;
                    for (index = 0; index < 32; ++index)
                        snprintf(digest_hex + 2 * index, 3, "%02x", normalized_digest[index]);
                    cli_dbgmsg("RAM_RECLAIM_EVENT event=normalized-resident bytes=" STDu64 " source_retired=%zu sha256=%s\n",
                               (uint64_t)sb.st_size, retired_prefix, digest_hex);
                }
            }
        } else {
            new_map = fmap_check_empty(ofd, 0, 0, &empty, NULL, tmpname);
        }
        if ((NULL == new_map) && empty) {
            static const unsigned char empty_data = 0;
            new_map = fmap_open_memory(&empty_data, 0, NULL);
        }
        if (NULL == new_map) {
            cli_dbgmsg("cli_scanscript: could not map file %s\n", tmpname);
            cli_mark_scan_incomplete(ctx, "Script normalized output could not be mapped for scanning");
            ret = CL_EPARSE;
            goto done;
        }
        if (resident_output && virtual_script && virtual_view->output_len) {
            unsigned int digest_length = 0;
            if (EVP_DigestFinal_ex(normalized_hash, normalized_digest, &digest_length) != 1 ||
                digest_length != sizeof(normalized_digest) ||
                fmap_set_hash(new_map, normalized_digest, CLI_HASH_SHA2_256) != CL_SUCCESS) {
                cli_mark_scan_incomplete(ctx, "RAM virtual normalized hash could not be finalized");
                ret = CL_ERESOURCE;
                goto done;
            }
        }
        if (virtual_script)
            cli_dbgmsg("cli_scanscript: virtual fmap opened bytes=%zu\n", new_map->len);
    }

    if (history_expected) {
        history_bound = history_ticket_valid &&
            fmap_consumed_history_bind(new_map, FMAP_HISTORY_NORMALIZED,
                                        &history_ticket, normalized_digest);
        if (!history_bound)
            fmap_consumed_history_invalidate();
    }
    ret = cli_recursion_stack_push(ctx, new_map, CL_TYPE_TEXT_ASCII, true, LAYER_ATTRIBUTES_NORMALIZED);
    if (CL_SUCCESS != ret) {
        cli_dbgmsg("Failed to scan normalized fmap.\n");
        goto done;
    }
    if (virtual_script)
        cli_dbgmsg("cli_scanscript: virtual layer pushed\n");

    if (virtual_script)
        script_virtual_lifetime_event("scan-begin", virtual_view);
    r24_source_history_context(ctx); /* actual successful normalized push */
    ret = cli_scan_fmap(ctx, CL_TYPE_TEXT_ASCII, false, NULL, AC_SCAN_VIR, NULL);
    if (virtual_script)
        script_virtual_lifetime_event("scan-end", virtual_view);
    (void)cli_recursion_stack_pop(ctx); /* Restore the parent fmap */
    if (CL_SUCCESS != ret) {
        goto done;
    }

done:
    if (history_expected && !history_bound)
        fmap_consumed_history_invalidate();
    if (new_map && fmap_has_consumed_ram(new_map)) {
        cl_error_t closed;
        if (child_tracked)
            closed = fmap_consumed_ram_close_tracked_child(cleanup_root, &new_map);
        else
            closed = fmap_close_consumed_ram(&new_map);
        if (closed != CL_SUCCESS || new_map != NULL) {
            cli_mark_scan_incomplete(ctx, "RAM normalized child required teardown failed or remains pending");
            ctx->abort_scan = true; /* Never start another child while cleanup is pending. */
            normalized_cleanup_pending = new_map != NULL;
            ret = cli_merge_cleanup_status(ret, closed != CL_SUCCESS ? closed : CL_ERESOURCE);
        }
        /* Any retained borrowed child remains owned by cleanup_root. */
    } else if (NULL != new_map && fmap_has_owned_source(new_map)) {
        cl_error_t close_status = fmap_close_owned_handle(&new_map);
        if (new_map != NULL) {
            virtual_view_retained = true;
            if (resident_output && virtual_script && fmap_has_consumed_ram(map)) {
                cl_error_t adopted = fmap_consumed_ram_retain_pending_replay(map->aging_owner, &new_map);
                ctx->abort_scan = true;
                if (adopted != CL_SUCCESS || new_map != NULL) {
                    /* An unowned live callback may not be allowed to escape.
                     * Quarantine rather than claim successful cleanup. */
                    close_status = fmap_consumed_worker_quarantine(FMAP_Q_RETAINED_CUSTODY);
                }
            }
        } else {
            /* Successful destruction invoked script_virtual_release. */
            virtual_view = NULL;
        }
        if (close_status != CL_SUCCESS) {
            cli_mark_scan_incomplete(ctx, "Script virtual source lease cleanup failed");
            ret = cli_merge_cleanup_status(ret, close_status);
        }
    } else if (NULL != new_map) {
        if (virtual_script && new_map->pcre_pager != NULL &&
            fmap_pcre_subject_pager_end(new_map) != CL_SUCCESS &&
            new_map->pcre_pager != NULL) {
            /* fmap_free retains a map whose pager thread cannot be joined.
             * Its callback owner must outlive that retained map. */
            virtual_view_retained = true;
            cli_mark_scan_incomplete(ctx, "Script virtual normalization pager could not be joined");
            ret = cli_merge_cleanup_status(ret, CL_EUNPACK);
        }
        fmap_free(new_map);
    }
    if (virtual_view && !virtual_view_retained) {
        (void)script_virtual_release(virtual_view);
    } else if (virtual_view_retained) {
        script_virtual_lifetime_event("retained", virtual_view);
    }

    EVP_MD_CTX_free(normalized_hash);

    if (NULL != normalized) {
        free(normalized);
    }

    if (ofd != -1) {
        if (close(ofd) != 0) {
            cli_mark_scan_incomplete(ctx, "Script normalized output could not be closed");
            ret = cli_merge_cleanup_status(ret, CL_EWRITE);
        }
        ofd = -1;
    }

    if (tmpname != NULL) {
        if (!ctx->engine->keeptmp && !temporary_unlinked) {
            if (cli_unlink(tmpname) != 0) {
                cli_mark_scan_incomplete(ctx, "Script normalized output could not be removed");
                ret = cli_merge_cleanup_status(ret, CL_EUNLINK);
            }
        }
        free(tmpname);
    }

    if (temporary_reserved && !normalized_cleanup_pending)
        cli_scan_release_temporary(ctx, temporary_reserved);

    return ret;
}

static cl_error_t cli_scanhtml_utf16(cli_ctx *ctx)
{
    cl_error_t status = CL_ERROR;
    char *tempname    = NULL;
    unsigned char decoded[SCRIPT_UTF16_OUTPUT_CHUNK];
    const unsigned char *buff;
    int fd = -1;
    size_t bytes;
    size_t decoded_len;
    size_t at       = 0;
    fmap_t *new_map = NULL;
    uint64_t temporary_reserved = 0;
    uint16_t pending_high       = 0;
    bool stream_start           = true;
    bool little_endian;
    bool final;

    cli_dbgmsg("in cli_scanhtml_utf16()\n");

    status = cli_checktimelimit(ctx);
    if (status != CL_SUCCESS) {
        cli_mark_scan_incomplete(ctx, "UTF-16 HTML inspection reached the configured time limit");
        goto done;
    }

    if (ctx->fmap->len & 1U) {
        cli_mark_scan_incomplete(ctx, "UTF-16 HTML input has an incomplete code unit");
        status = CL_EPARSE;
        goto done;
    }

    if (ctx->fmap->len < 2U) {
        cli_mark_scan_incomplete(ctx, "UTF-16 HTML input has no complete code unit");
        status = CL_EPARSE;
        goto done;
    }

    buff = fmap_need_off_once(ctx->fmap, 0, 2U);
    if (NULL == buff) {
        cli_mark_scan_incomplete(ctx, "UTF-16 HTML byte order could not be read completely");
        status = CL_EREAD;
        goto done;
    }
    if (buff[0] == 0xffU && buff[1] == 0xfeU) {
        little_endian = true;
    } else if (buff[0] == 0xfeU && buff[1] == 0xffU) {
        little_endian = false;
    } else if (buff[0] != 0 && buff[1] == 0) {
        little_endian = true;
    } else if (buff[0] == 0 && buff[1] != 0) {
        little_endian = false;
    } else {
        cli_mark_scan_incomplete(ctx, "UTF-16 HTML byte order could not be determined");
        status = CL_EPARSE;
        goto done;
    }

    status = cli_checktimelimit(ctx);
    if (status != CL_SUCCESS) {
        cli_mark_scan_incomplete(ctx, "UTF-16 HTML temporary admission reached the configured time limit");
        goto done;
    }
    if (!(tempname = cli_gentemp_with_prefix(ctx->this_layer_tmpdir, "html-utf16-tmp"))) {
        cli_mark_scan_incomplete(ctx, "UTF-16 HTML temporary file could not be created");
        status = CL_EMEM;
        goto done;
    }

    if ((fd = open(tempname, O_RDWR | O_CREAT | O_TRUNC | O_BINARY, S_IRUSR | S_IWUSR)) < 0) {
        cli_errmsg("cli_scanhtml_utf16: Can't create file %s\n", tempname);
        cli_mark_scan_incomplete(ctx, "UTF-16 HTML temporary file could not be opened");
        status = CL_EOPEN;
        goto done;
    }

    cli_dbgmsg("cli_scanhtml_utf16: using tempfile %s\n", tempname);

    while (at < ctx->fmap->len) {
        status = cli_checktimelimit(ctx);
        if (status != CL_SUCCESS) {
            cli_mark_scan_incomplete(ctx, "UTF-16 HTML inspection reached the configured time limit");
            goto done;
        }

        bytes = MIN(ctx->fmap->len - at, (size_t)SCRIPT_UTF16_INPUT_CHUNK);
        if (bytes == 0) {
            cli_mark_scan_incomplete(ctx, "UTF-16 HTML reader made no progress");
            status = CL_EPARSE;
            goto done;
        }
        if (!(buff = fmap_need_off_once(ctx->fmap, at, bytes))) {
            cli_mark_scan_incomplete(ctx, "UTF-16 HTML input could not be read completely");
            status = CL_EREAD;
            goto done;
        }

        final  = bytes == ctx->fmap->len - at;
        status = text_decode_utf16_chunk(
            buff, bytes, little_endian, final, &stream_start, &pending_high,
            decoded, sizeof(decoded), &decoded_len);
        if (status != CL_SUCCESS) {
            cli_mark_scan_incomplete(
                ctx,
                status == CL_ERESOURCE
                    ? "UTF-16 HTML expansion exceeded its bounded conversion window"
                    : "UTF-16 HTML input contains an invalid surrogate or byte-order sequence");
            goto done;
        }

        status = cli_reserve_temp_output(
            ctx, &temporary_reserved, (uint64_t)decoded_len,
            "UTF-16 HTML decoded output exceeds temporary storage limits");
        if (status != CL_SUCCESS)
            goto done;

        if ((status = cli_write_temp_output(ctx, fd, decoded, decoded_len,
                                            "UTF-16 HTML normalized output reached the configured time limit",
                                            "UTF-16 HTML normalized output could not be written completely")) != CL_SUCCESS) {
            cli_errmsg("cli_scanhtml_utf16: Can't write file %s completely\n", tempname);
            goto done;
        }
        at += bytes;
    }

    new_map = fmap_new(fd, 0, 0, NULL, tempname);
    if (NULL == new_map) {
        cli_errmsg("cli_scanhtml_utf16: failed to create fmap for ascii HTML file decoded from utf16: %s\n.", tempname);
        cli_mark_scan_incomplete(ctx, "UTF-16 HTML normalized output could not be mapped");
        status = CL_EMEM;
        goto done;
    }

    /* Perform exp_eval with child fmap */
    status = cli_recursion_stack_push(ctx, new_map, CL_TYPE_HTML, true, LAYER_ATTRIBUTES_NORMALIZED);
    if (CL_SUCCESS != status) {
        cli_dbgmsg("Failed to scan fmap.\n");
        goto done;
    }

    status = cli_scanhtml(ctx);

    (void)cli_recursion_stack_pop(ctx); /* Restore the parent fmap */

    if (CL_SUCCESS != status) {
        if (status != CL_VIRUS && status != CL_VERIFIED)
            cli_mark_scan_incomplete(ctx, "UTF-16 HTML normalized child scan did not complete");
        goto done;
    }

done:
    if (NULL != new_map) {
        fmap_free(new_map);
    }
    if (-1 != fd) {
        if (close(fd) != 0) {
            cli_mark_scan_incomplete(ctx, "UTF-16 HTML temporary file could not be closed");
            status = cli_merge_cleanup_status(status, CL_EWRITE);
        }
    }

    if (NULL != tempname) {
        if (!ctx->engine->keeptmp) {
            if (cli_unlink(tempname) != 0) {
                cli_mark_scan_incomplete(ctx, "UTF-16 HTML temporary file could not be removed");
                status = cli_merge_cleanup_status(status, CL_EUNLINK);
            }
        } else {
            cli_dbgmsg("cli_scanhtml_utf16: Decoded HTML data saved in %s\n", tempname);
        }

        free(tempname);
    }

    if (temporary_reserved)
        cli_scan_release_temporary(ctx, temporary_reserved);

    return status;
}

static cl_error_t cli_ole2_scan_tempdir(
    cli_ctx *ctx,
    const char *dir,
    struct uniq *files,
    int has_vba,
    int has_xlm,
    int has_image)
{
    cl_error_t status = CL_SUCCESS;
    cl_error_t deferred_failure = CL_SUCCESS;
    DIR *dd           = NULL;
    int has_macros    = 0;

    struct dirent *dent;
    STATBUF statbuf;
    char *subdirectory = NULL;

    cli_dbgmsg("cli_ole2_scan_tempdir: %s\n", dir);

    /* Output JSON Summary Information */
    if (SCAN_COLLECT_METADATA && (ctx->this_layer_metadata_json != NULL)) {
        deferred_failure = cli_ole2_tempdir_scan_summary(dir, ctx, files);
    }

    status = cli_ole2_tempdir_scan_embedded_ole10(dir, ctx, files);
    if (CL_SUCCESS != status) {
        goto done;
    }

    if (has_vba) {
        status = cli_ole2_tempdir_scan_vba(dir, ctx, files, &has_macros);
        if (CL_SUCCESS != status) {
            goto done;
        }

        status = cli_ole2_tempdir_scan_vba_new(dir, ctx, files, &has_macros);
        if (CL_SUCCESS != status) {
            goto done;
        }
    }

    if (has_xlm) {
        if (SCAN_HEURISTIC_MACROS) {
            status = cli_append_potentially_unwanted(ctx, "Heuristics.OLE2.ContainsMacros.XLM");
            if (CL_SUCCESS != status) {
                goto done;
            }
        }
    }

    if (has_xlm || has_image) {
        /* TODO: Consider moving image extraction to handler_enum and
         * removing the has_image and found_image stuff. */
        status = cli_ole2_tempdir_scan_for_xlm_and_images(dir, ctx, files);
        if (CL_SUCCESS != status) {
            goto done;
        }
    }

    if (has_xlm || has_vba) {
        status = cli_magic_scan_dir(dir, ctx, LAYER_ATTRIBUTES_NONE);
        if (CL_SUCCESS != status) {
            goto done;
        }
    }

    /* ACAB: since we now hash filenames and handle collisions we
     * could avoid recursion by removing the block below and by
     * flattening the paths in ole2_walk_property_tree (case 1) */

    if ((dd = opendir(dir)) != NULL) {
        while (1) {
            errno = 0;
            dent  = readdir(dd);
            if (dent == NULL)
                break;
            if (dent->d_ino) {
                if (strcmp(dent->d_name, ".") && strcmp(dent->d_name, "..")) {
                    /* build the full name */
                    subdirectory = malloc(strlen(dir) + strlen(dent->d_name) + 2);
                    if (!subdirectory) {
                        cli_dbgmsg("cli_ole2_tempdir_scan_vba: Unable to allocate memory for subdirectory path\n");
                        status = CL_EMEM;
                        break;
                    }
                    sprintf(subdirectory, "%s" PATHSEP "%s", dir, dent->d_name);

                    /* stat the file */
                    if (LSTAT(subdirectory, &statbuf) == -1) {
                        cli_mark_scan_incomplete(ctx, "OLE2 temporary directory entry could not be inspected");
                        status = CL_ESTAT;
                        goto done;
                    }
                    if (S_ISDIR(statbuf.st_mode) && !S_ISLNK(statbuf.st_mode)) {
                        /*
                         * Process subdirectory
                         */
                        status = cli_ole2_scan_tempdir(
                            ctx,
                            subdirectory,
                            files,
                            has_vba,
                            has_xlm,
                            has_image);
                        if (CL_SUCCESS != status) {
                            goto done;
                        }
                    }
                    free(subdirectory);
                    subdirectory = NULL;
                }
            }
        }
        if (errno != 0) {
            cli_mark_scan_incomplete(ctx, "OLE2 temporary directory enumeration ended early");
            status = CL_EREAD;
            goto done;
        }
    } else {
        cli_dbgmsg("VBADir: Can't open directory %s.\n", dir);
        cli_mark_scan_incomplete(ctx, "OLE2 temporary directory could not be opened");
        status = CL_EOPEN;
        goto done;
    }

done:
    if (status == CL_SUCCESS && deferred_failure != CL_SUCCESS)
        status = deferred_failure;

    if (NULL != dd) {
        if (closedir(dd) != 0) {
            cli_mark_scan_incomplete(ctx, "OLE2 temporary directory could not be closed");
            status = cli_merge_cleanup_status(status, CL_EREAD);
        }
    }
    if (NULL != subdirectory) {
        free(subdirectory);
    }

    return status;
}

static cl_error_t cli_cleanup_scan_tempdir(cli_ctx *ctx, char *dir, cl_error_t status, const char *reason)
{
    if (ctx == NULL || dir == NULL || ctx->engine == NULL || ctx->engine->keeptmp)
        return status;

    if (cli_rmdirs(dir) != 0) {
        cli_mark_scan_incomplete(ctx, reason);
        status = cli_merge_cleanup_status(status, CL_EUNLINK);
    }

    return status;
}

static cl_error_t cli_scanole2(cli_ctx *ctx)
{
    char *dir          = NULL;
    cl_error_t ret     = CL_SUCCESS;
    struct uniq *files = NULL;
    int has_vba        = 0;
    int has_xlm        = 0;
    int has_image      = 0;

    cli_dbgmsg("in cli_scanole2()\n");

    /* generate the temporary directory */
    if (NULL == (dir = cli_gentemp_with_prefix(ctx->this_layer_tmpdir, "ole2-tmp"))) {
        cli_mark_scan_incomplete(ctx, "OLE2 temporary directory could not be allocated");
        ret = CL_EMEM;
        goto done;
    }

    if (mkdir(dir, 0700)) {
        cli_dbgmsg("OLE2: Can't create temporary directory %s\n", dir);
        cli_mark_scan_incomplete(ctx, "OLE2 temporary directory could not be created");
        free(dir);
        dir = NULL;
        ret = CL_ETMPDIR;
        goto done;
    }

    ret = cli_ole2_extract(dir, ctx, &files, &has_vba, &has_xlm, &has_image);
    if (CL_SUCCESS != ret) {
        goto done;
    }

    if (files) {
        /*
         * Files containing the document summary, any VBA or XLM macros, or
         * images were previously extracted from an ole2 file.
         * This happens if cli_ole2_extract() executes the handler_writer()
         * because XLM, VBA, or images were found.
         * So now we need to process them.
         *
         * TODO: consider maybe processes all that stuff in memory instead of
         * writing everything to temp files?
         */
        ret = cli_ole2_scan_tempdir(
            ctx,
            dir,
            files,
            has_vba,
            has_xlm,
            has_image);
    }

done:
    if (files) {
        uniq_free(files);
    }

    if (NULL != dir) {
        ret = cli_cleanup_scan_tempdir(ctx, dir, ret, "OLE2 temporary directory could not be removed");
        free(dir);
    }

    return ret;
}

static cl_error_t cli_scantar(cli_ctx *ctx, unsigned int posix)
{
    char *dir;
    cl_error_t ret = CL_SUCCESS;

    cli_dbgmsg("in cli_scantar()\n");

    /* generate temporary directory */
    if (!(dir = cli_gentemp_with_prefix(ctx->this_layer_tmpdir, "tar-tmp"))) {
        cli_mark_scan_incomplete(ctx, "TAR temporary directory could not be allocated");
        return CL_EMEM;
    }

    if (mkdir(dir, 0700)) {
        cli_errmsg("Tar: Can't create temporary directory %s\n", dir);
        cli_mark_scan_incomplete(ctx, "TAR temporary directory could not be created");
        free(dir);
        return CL_ETMPDIR;
    }

    ret = cli_untar(dir, posix, ctx);

    ret = cli_cleanup_scan_tempdir(ctx, dir, ret, "TAR temporary directory could not be removed");

    free(dir);
    return ret;
}

static cl_error_t cli_scanscrenc(cli_ctx *ctx)
{
    char *tempname;
    cl_error_t ret = CL_SUCCESS;
    uint64_t temporary_reserved = 0;
    bool read_error = false;

    cli_dbgmsg("in cli_scanscrenc()\n");

    if (!(tempname = cli_gentemp_with_prefix(ctx->this_layer_tmpdir, "screnc-tmp"))) {
        cli_mark_scan_incomplete(ctx, "HTML script-encoded temporary directory could not be allocated");
        return CL_EMEM;
    }

    if (mkdir(tempname, 0700)) {
        cli_dbgmsg("CHM: Can't create temporary directory %s\n", tempname);
        cli_mark_scan_incomplete(ctx, "HTML script-encoded temporary directory could not be created");
        free(tempname);
        return CL_ETMPDIR;
    }

    if (!html_screnc_decode_ctx_status(ctx, ctx->fmap, tempname, &temporary_reserved, &read_error)) {
        if (!ctx->scan_timed_out)
            cli_mark_scan_incomplete(ctx, "HTML script-encoded content could not be decoded completely");
        if (read_error)
            ret = CL_EREAD;
        else if (ctx->scan_timed_out)
            ret = CL_ETIMEOUT;
        else if (ctx->limit_exceeded &&
                 ctx->limit_exceeded_result != CL_SUCCESS &&
                 ctx->limit_exceeded_result != CL_VERIFIED)
            ret = ctx->limit_exceeded_result;
        else
            ret = CL_EPARSE;
    } else {
        cli_scan_release_temporary(ctx, temporary_reserved);
        temporary_reserved = 0;
        ret = cli_magic_scan_dir(tempname, ctx, LAYER_ATTRIBUTES_NONE);
    }

    if (temporary_reserved)
        cli_scan_release_temporary(ctx, temporary_reserved);

    ret = cli_cleanup_scan_tempdir(ctx, tempname, ret, "HTML script-encoded temporary directory could not be removed");

    free(tempname);
    return ret;
}

static cl_error_t cli_scanriff(cli_ctx *ctx)
{
    cl_error_t ret = CL_SUCCESS;
    int check;

    check = cli_check_riff_exploit(ctx);
    if (check == CL_EPARSE || check == CL_EREAD || check == CL_ETIMEOUT)
        return check;

    if (check == 2)
        ret = cli_append_potentially_unwanted(ctx, "Heuristics.Exploit.W32.MS05-002");

    return ret;
}

static cl_error_t cli_scancryptff(cli_ctx *ctx)
{
    cl_error_t ret = CL_SUCCESS;
    int ndesc;
    unsigned int i;
    const unsigned char *src;
    unsigned char *dest = NULL;
    char *tempfile;
    size_t pos;
    size_t bread;
    uint64_t outsize            = 0;
    uint64_t temporary_reserved = 0;

    /* Skip the CryptFF file header */
    pos = 0x10;

    ret = cli_checktimelimit(ctx);
    if (ret != CL_SUCCESS) {
        cli_mark_scan_incomplete(ctx, "CryptFF inspection reached the configured time limit");
        return ret;
    }

    if (ctx->fmap->len < pos) {
        cli_mark_scan_incomplete(ctx, "CryptFF file header is truncated");
        return CL_EPARSE;
    }

    if ((dest = (unsigned char *)malloc(FILEBUFF)) == NULL) {
        cli_dbgmsg("CryptFF: Can't allocate memory\n");
        cli_mark_scan_incomplete(ctx, "CryptFF decryption buffer could not be allocated");
        return CL_EMEM;
    }

    if (!(tempfile = cli_gentemp_with_prefix(ctx->this_layer_tmpdir, "cryptff"))) {
        cli_mark_scan_incomplete(ctx, "CryptFF temporary output could not be created");
        free(dest);
        return CL_EMEM;
    }

    if ((ndesc = open(tempfile, O_RDWR | O_CREAT | O_TRUNC | O_BINARY, S_IRUSR | S_IWUSR)) < 0) {
        cli_errmsg("CryptFF: Can't create file %s\n", tempfile);
        cli_mark_scan_incomplete(ctx, "CryptFF temporary output could not be opened");
        free(dest);
        free(tempfile);
        return CL_ECREAT;
    }

    while (pos < ctx->fmap->len) {
        ret = cli_checktimelimit(ctx);
        if (ret != CL_SUCCESS) {
            cli_mark_scan_incomplete(ctx, "CryptFF inspection reached the configured time limit");
            break;
        }

        src = fmap_need_off_once_len(ctx->fmap, pos, FILEBUFF, &bread);
        if (!src || !bread) {
            cli_dbgmsg("CryptFF: Can't read source at offset %zu\n", pos);
            cli_mark_scan_incomplete(ctx, "CryptFF source map ended before decryption completed");
            ret = CL_EREAD;
            break;
        }

        for (i = 0; i < bread; i++)
            dest[i] = src[i] ^ (unsigned char)0xff;
        if (outsize > UINT64_MAX - (uint64_t)bread) {
            cli_mark_scan_incomplete(ctx, "CryptFF output size overflowed");
            ret = CL_EPARSE;
            break;
        }
        if ((ret = cli_checklimits("CryptFF", ctx, outsize + (uint64_t)bread, 0, 0)) != CL_SUCCESS)
            break;
        if ((ret = cli_reserve_temp_output(ctx, &temporary_reserved, (uint64_t)bread,
                                           "CryptFF temporary output exceeds temporary storage limits")) != CL_SUCCESS)
            break;
        if ((ret = cli_write_temp_output(ctx, ndesc, dest, bread,
                                         "CryptFF temporary output reached the configured time limit",
                                         "CryptFF temporary output could not be written completely")) != CL_SUCCESS) {
            cli_dbgmsg("CryptFF: Can't write to descriptor %d\n", ndesc);
            break;
        }

        outsize += (uint64_t)bread;
        pos += bread;
    }

    free(dest);

    if (ret != CL_SUCCESS) {
        ret = cli_cleanup_compressed_temp(ctx, &ndesc, tempfile, ret,
                                          temporary_reserved,
                                          "CryptFF temporary output could not be closed",
                                          "CryptFF temporary output could not be removed");
        free(tempfile);
        return ret;
    }

    cli_dbgmsg("CryptFF: Scanning decrypted data\n");

    ret = cli_magic_scan_desc_type_reserved(ndesc, tempfile, ctx, CL_TYPE_ANY, NULL, LAYER_ATTRIBUTES_NONE);
    if (ctx->engine->keeptmp)
        cli_dbgmsg("CryptFF: Decompressed data saved in %s\n", tempfile);
    ret = cli_cleanup_compressed_temp(ctx, &ndesc, tempfile, ret,
                                      temporary_reserved,
                                      "CryptFF temporary output could not be closed",
                                      "CryptFF temporary output could not be removed");
    free(tempfile);
    return ret;
}

static cl_error_t cli_scanpdf(cli_ctx *ctx, off_t offset)
{
    cl_error_t ret;
    char *dir = cli_gentemp_with_prefix(ctx->this_layer_tmpdir, "pdf-tmp");

    if (!dir) {
        cli_mark_scan_incomplete(ctx, "PDF temporary directory could not be allocated");
        return CL_EMEM;
    }

    if (mkdir(dir, 0700)) {
        cli_dbgmsg("Can't create temporary directory for PDF file %s\n", dir);
        cli_mark_scan_incomplete(ctx, "PDF temporary directory could not be created");
        free(dir);
        return CL_ETMPDIR;
    }

    ret = cli_pdf(dir, ctx, offset);

    ret = cli_cleanup_scan_tempdir(ctx, dir, ret, "PDF temporary directory could not be removed");

    free(dir);
    return ret;
}

static cl_error_t cli_scantnef(cli_ctx *ctx)
{
    cl_error_t ret;
    char *dir = cli_gentemp_with_prefix(ctx->this_layer_tmpdir, "tnef-tmp");

    if (!dir) {
        cli_mark_scan_incomplete(ctx, "TNEF temporary directory could not be allocated");
        return CL_EMEM;
    }

    if (mkdir(dir, 0700)) {
        cli_dbgmsg("Can't create temporary directory for tnef file %s\n", dir);
        cli_mark_scan_incomplete(ctx, "TNEF temporary directory could not be created");
        free(dir);
        return CL_ETMPDIR;
    }

    ret = cli_tnef(dir, ctx);

    if (ret == CL_SUCCESS)
        ret = cli_magic_scan_dir(dir, ctx, LAYER_ATTRIBUTES_NONE);

    ret = cli_cleanup_scan_tempdir(ctx, dir, ret, "TNEF temporary directory could not be removed");

    free(dir);
    return ret;
}

static cl_error_t cli_scanuuencoded(cli_ctx *ctx)
{
    cl_error_t ret;
    char *dir = cli_gentemp_with_prefix(ctx->this_layer_tmpdir, "uuencoded-tmp");

    if (!dir) {
        cli_mark_scan_incomplete(ctx, "UUEncode temporary directory could not be allocated");
        return CL_EMEM;
    }

    if (mkdir(dir, 0700)) {
        cli_dbgmsg("Can't create temporary directory for uuencoded file %s\n", dir);
        cli_mark_scan_incomplete(ctx, "UUEncode temporary directory could not be created");
        free(dir);
        return CL_ETMPDIR;
    }

    ret = cli_uuencode(ctx, dir, ctx->fmap);

    if (ret == CL_EPARSE)
        cli_mark_scan_incomplete(ctx, "UUencoded attachment was not terminated or decoded completely");

    if (ret == CL_SUCCESS)
        ret = cli_magic_scan_dir(dir, ctx, LAYER_ATTRIBUTES_NONE);

    ret = cli_cleanup_scan_tempdir(ctx, dir, ret, "UUEncode temporary directory could not be removed");

    free(dir);
    return ret;
}

static cl_error_t cli_scanmail(cli_ctx *ctx)
{
    char *dir               = NULL;
    char *spool_dir         = NULL;
    char *parent_tmpdir     = ctx->this_layer_tmpdir;
    char *layer_tmpdir      = NULL;
    uint32_t mail_layer     = ctx->recursion_level;
    bool spool_dir_created  = false;
    bool layer_tmpdir_rebound = false;
    cl_error_t ret;

    cli_dbgmsg("Starting cli_scanmail()\n");

    /* generate the temporary directory */
    if (NULL == (dir = cli_gentemp_with_prefix(ctx->this_layer_tmpdir, "mail-tmp"))) {
        cli_mark_scan_incomplete(ctx, "mail temporary directory could not be allocated");
        ret = CL_EMEM;
        goto done;
    }

    if (mkdir(dir, 0700)) {
        cli_dbgmsg("Mail: Can't create temporary directory %s\n", dir);
        cli_mark_scan_incomplete(ctx, "mail temporary directory could not be created");
        ret = CL_ETMPDIR;
        goto done;
    }

    /*
     * Extract the attachments into the temporary directory
     */
    /* MIME body spools use this_layer_tmpdir. Give them their own sibling
     * directory: the parser scans them before returning, while the mail
     * attachment directory still needs its separate scan below. */
    spool_dir = cli_gentemp_with_prefix(parent_tmpdir, "mail-spool");
    if (spool_dir == NULL) {
        cli_mark_scan_incomplete(ctx, "mail body spool directory could not be allocated");
        ret = CL_EMEM;
        goto done;
    }
    if (mkdir(spool_dir, 0700)) {
        cli_mark_scan_incomplete(ctx, "mail body spool directory could not be created");
        ret = CL_ETMPDIR;
        goto done;
    }
    spool_dir_created      = true;
    /* A nested MIME part scan restores this_layer_tmpdir from its parent
     * recursion-stack entry. Rebind that entry for the whole mail parse so
     * later body parts cannot spill back into the original layer directory. */
    if (ctx->engine->engine_options & ENGINE_OPTIONS_TMPDIR_RECURSION) {
        if (ctx->recursion_stack == NULL || mail_layer >= ctx->recursion_stack_size) {
            cli_mark_scan_incomplete(ctx, "mail body spool layer is unavailable");
            ret = CL_ERESOURCE;
            goto done;
        }
        layer_tmpdir = ctx->recursion_stack[mail_layer].tmpdir;
        ctx->recursion_stack[mail_layer].tmpdir = spool_dir;
        layer_tmpdir_rebound = true;
    }
    ctx->this_layer_tmpdir = spool_dir;
    ret = cli_mbox(dir, ctx);
    if (layer_tmpdir_rebound) {
        ctx->recursion_stack[mail_layer].tmpdir = layer_tmpdir;
        layer_tmpdir_rebound = false;
    }
    ctx->this_layer_tmpdir = parent_tmpdir;
    ret = cli_cleanup_scan_tempdir(ctx, spool_dir, ret,
                                   "mail body spool directory could not be removed");
    spool_dir_created = false;
    free(spool_dir);
    spool_dir = NULL;
    if (CL_SUCCESS != ret) {
        goto done;
    }

    ret = cli_magic_scan_dir(dir, ctx, LAYER_ATTRIBUTES_NONE);
    if (CL_SUCCESS != ret) {
        goto done;
    }

done:
    if (layer_tmpdir_rebound)
        ctx->recursion_stack[mail_layer].tmpdir = layer_tmpdir;
    ctx->this_layer_tmpdir = parent_tmpdir;
    if (spool_dir != NULL) {
        if (spool_dir_created)
            ret = cli_cleanup_scan_tempdir(ctx, spool_dir, ret,
                                           "mail body spool directory could not be removed");
        free(spool_dir);
    }
    if (NULL != dir) {
        ret = cli_cleanup_scan_tempdir(ctx, dir, ret, "mail temporary directory could not be removed");

        free(dir);
    }

    return ret;
}

static cl_error_t structured_reconcile_status(cli_ctx *ctx, cl_error_t status)
{
    if (ctx != NULL && (status == CL_SUCCESS || status == CL_CLEAN) && ctx->scan_incomplete) {
        /* A pre-existing incomplete result still makes the current layer non-cacheable. */
        emax_reached(ctx);
        return CL_EPARSE;
    }

    return status;
}

cl_error_t cli_scan_structured(cli_ctx *ctx)
{
    cl_error_t status;
    char buf[8192];
    size_t result          = 0;
    uint64_t cc_count  = 0;
    uint64_t ssn_count = 0;
    bool done              = false;
    fmap_t *map;
    size_t pos = 0;
    int (*ccfunc)(const unsigned char *buffer, size_t length, int cc_only);
    int (*ssnfunc)(const unsigned char *buffer, size_t length);

    if (ctx == NULL)
        return CL_ENULLARG;
    if (ctx->fmap == NULL) {
        cli_mark_scan_incomplete(ctx, "Structured data detector input map is unavailable");
        return CL_EPARSE;
    }
    if (ctx->engine == NULL)
        return CL_ENULLARG;
    if (ctx->options == NULL)
        return CL_ENULLARG;

    status = cli_checktimelimit(ctx);
    if (status != CL_SUCCESS) {
        cli_mark_scan_incomplete(ctx, "Structured data detector reached the configured time limit");
        return status;
    }

    map = ctx->fmap;

    if (ctx->engine->min_cc_count == 1)
        ccfunc = dlp_has_cc;
    else
        ccfunc = dlp_get_cc_count;

    switch (SCAN_HEURISTIC_STRUCTURED_SSN_NORMAL | SCAN_HEURISTIC_STRUCTURED_SSN_STRIPPED) {
        case (CL_SCAN_HEURISTIC_STRUCTURED_SSN_NORMAL | CL_SCAN_HEURISTIC_STRUCTURED_SSN_STRIPPED):
            if (ctx->engine->min_ssn_count == 1)
                ssnfunc = dlp_has_ssn;
            else
                ssnfunc = dlp_get_ssn_count;
            break;

        case CL_SCAN_HEURISTIC_STRUCTURED_SSN_NORMAL:
            if (ctx->engine->min_ssn_count == 1)
                ssnfunc = dlp_has_normal_ssn;
            else
                ssnfunc = dlp_get_normal_ssn_count;
            break;

        case CL_SCAN_HEURISTIC_STRUCTURED_SSN_STRIPPED:
            if (ctx->engine->min_ssn_count == 1)
                ssnfunc = dlp_has_stripped_ssn;
            else
                ssnfunc = dlp_get_stripped_ssn_count;
            break;

        default:
            ssnfunc = NULL;
    }

    while (!done) {
        status = cli_checktimelimit(ctx);
        if (status != CL_SUCCESS) {
            cli_mark_scan_incomplete(ctx, "Structured data detector reached the configured time limit");
            return status;
        }

        result = fmap_readn(map, buf, pos, sizeof(buf) - 1);
        if (result == (size_t)-1) {
            bool request_in_range = pos <= map->len &&
                                    sizeof(buf) - 1 <= map->len - pos;

            cli_mark_scan_incomplete(ctx, "Structured data detector input could not be read completely");
            return request_in_range ? CL_EREAD : CL_EPARSE;
        }
        if (result == 0)
            break;

        pos += result;
        {
            int cc_found = ccfunc((const unsigned char *)buf, result,
                                   (ctx->options->heuristic & CL_SCAN_HEURISTIC_STRUCTURED_CC) ? 1 : 0);
            if (cc_found > 0) {
                uint64_t add = (uint64_t)cc_found;
                cc_count    = add > UINT64_MAX - cc_count ? UINT64_MAX : cc_count + add;
            }
        }
        if (cc_count >= ctx->engine->min_cc_count) {
            done = true;
        }

        if (ssnfunc) {
            int ssn_found = ssnfunc((const unsigned char *)buf, result);
            if (ssn_found > 0) {
                uint64_t add = (uint64_t)ssn_found;
                ssn_count    = add > UINT64_MAX - ssn_count ? UINT64_MAX : ssn_count + add;
            }
            if (ssn_count >= ctx->engine->min_ssn_count) {
                done = true;
            }
        }
    }

    if (result == (size_t)-1) {
        cli_mark_scan_incomplete(ctx, "Structured data detector input could not be read completely");
        return CL_EREAD;
    }

    if (cc_count != 0 && cc_count >= ctx->engine->min_cc_count) {
        cl_error_t append_ret;

        cli_dbgmsg("cli_scan_structured: %llu credit card numbers detected\n", (unsigned long long)cc_count);
        append_ret = cli_append_potentially_unwanted(ctx, "Heuristics.Structured.CreditCardNumber");
        if (append_ret != CL_SUCCESS) {
            if (append_ret != CL_VIRUS && append_ret != CL_VERIFIED && append_ret != CL_BREAK) {
                cli_mark_scan_incomplete(ctx, "Structured credit-card alert could not be recorded");
            }
            return append_ret;
        }
    }

    if (ssn_count != 0 && ssn_count >= ctx->engine->min_ssn_count) {
        cl_error_t append_ret;

        cli_dbgmsg("cli_scan_structured: %llu social security numbers detected\n", (unsigned long long)ssn_count);
        append_ret = cli_append_potentially_unwanted(ctx, "Heuristics.Structured.SSN");
        if (append_ret != CL_SUCCESS) {
            if (append_ret != CL_VIRUS && append_ret != CL_VERIFIED && append_ret != CL_BREAK) {
                cli_mark_scan_incomplete(ctx, "Structured SSN alert could not be recorded");
            }
            return append_ret;
        }
    }

    return structured_reconcile_status(ctx, CL_SUCCESS);
}

#if defined(_WIN32) || defined(C_LINUX) || defined(C_DARWIN)
#define PERF_MEASURE
#endif

#ifdef PERF_MEASURE

static struct
{
    enum perfev id;
    const char *name;
    enum ev_type type;
} perf_events[] = {
    {PERFT_SCAN, "full scan", ev_time},
    {PERFT_PRECB, "prescan cb", ev_time},
    {PERFT_POSTCB, "postscan cb", ev_time},
    {PERFT_CACHE, "cache", ev_time},
    {PERFT_FT, "filetype", ev_time},
    {PERFT_CONTAINER, "container", ev_time},
    {PERFT_SCRIPT, "script", ev_time},
    {PERFT_PE, "pe", ev_time},
    {PERFT_RAW, "raw", ev_time},
    {PERFT_RAWTYPENO, "raw container", ev_time},
    {PERFT_MAP, "map", ev_time},
    {PERFT_BYTECODE, "bytecode", ev_time},
    {PERFT_KTIME, "kernel", ev_int},
    {PERFT_UTIME, "user", ev_int}};

static void get_thread_times(uint64_t *kt, uint64_t *ut)
{
#ifdef _WIN32
    FILETIME c, e, k, u;
    ULARGE_INTEGER kl, ul;
    if (!GetThreadTimes(GetCurrentThread(), &c, &e, &k, &u)) {
        *kt = *ut = 0;
        return;
    }
    kl.LowPart  = k.dwLowDateTime;
    kl.HighPart = k.dwHighDateTime;
    ul.LowPart  = u.dwLowDateTime;
    ul.HighPart = u.dwHighDateTime;
    *kt         = kl.QuadPart / 10;
    *ut         = ul.QuadPart / 10;
#else
    struct tms tbuf;
    if (times(&tbuf) != ((clock_t)-1)) {
        clock_t tck = sysconf(_SC_CLK_TCK);
        *kt         = ((uint64_t)1000000) * tbuf.tms_stime / tck;
        *ut         = ((uint64_t)1000000) * tbuf.tms_utime / tck;
    } else {
        *kt = *ut = 0;
    }
#endif
}

static inline void perf_init(cli_ctx *ctx)
{
    uint64_t kt, ut;
    unsigned i;

    if (!SCAN_DEV_COLLECT_PERF_INFO)
        return;

    ctx->perf = cli_events_new(PERFT_LAST);
    for (i = 0; i < sizeof(perf_events) / sizeof(perf_events[0]); i++) {
        if (cli_event_define(ctx->perf, perf_events[i].id, perf_events[i].name,
                             perf_events[i].type, multiple_sum) == -1)
            continue;
    }
    cli_event_time_start(ctx->perf, PERFT_SCAN);
    get_thread_times(&kt, &ut);
    cli_event_int(ctx->perf, PERFT_KTIME, -kt);
    cli_event_int(ctx->perf, PERFT_UTIME, -ut);
}

static inline void perf_done(cli_ctx *ctx)
{
    char timestr[512];
    char *p;
    unsigned i;
    uint64_t kt, ut;
    char *pend;
    cli_events_t *perf = ctx->perf;

    if (!perf)
        return;

    p     = timestr;
    pend  = timestr + sizeof(timestr) - 1;
    *pend = 0;

    cli_event_time_stop(perf, PERFT_SCAN);
    get_thread_times(&kt, &ut);
    cli_event_int(perf, PERFT_KTIME, kt);
    cli_event_int(perf, PERFT_UTIME, ut);

    for (i = 0; i < sizeof(perf_events) / sizeof(perf_events[0]); i++) {
        union ev_val val;
        unsigned count;

        cli_event_get(perf, perf_events[i].id, &val, &count);
        if (p < pend)
            p += snprintf(p, pend - p, "%s: %d.%03ums, ", perf_events[i].name,
                          (signed)(val.v_int / 1000),
                          (unsigned)(val.v_int % 1000));
    }
    *p = 0;
    cli_infomsg(ctx, "performance: %s\n", timestr);

    cli_events_free(perf);
    ctx->perf = NULL;
}

static inline void perf_start(cli_ctx *ctx, int id)
{
    cli_event_time_start(ctx->perf, id);
}

static inline void perf_stop(cli_ctx *ctx, int id)
{
    cli_event_time_stop(ctx->perf, id);
}

static inline void perf_nested_start(cli_ctx *ctx, int id, int nestedid)
{
    cli_event_time_nested_start(ctx->perf, id, nestedid);
}

static inline void perf_nested_stop(cli_ctx *ctx, int id, int nestedid)
{
    cli_event_time_nested_stop(ctx->perf, id, nestedid);
}

#else
static inline void perf_init(cli_ctx *ctx)
{
    UNUSEDPARAM(ctx);
}
static inline void perf_start(cli_ctx *ctx, int id)
{
    UNUSEDPARAM(ctx);
    UNUSEDPARAM(id);
}
static inline void perf_stop(cli_ctx *ctx, int id)
{
    UNUSEDPARAM(ctx);
    UNUSEDPARAM(id);
}
static inline void perf_nested_start(cli_ctx *ctx, int id, int nestedid)
{
    UNUSEDPARAM(ctx);
    UNUSEDPARAM(id);
    UNUSEDPARAM(nestedid);
}
static inline void perf_nested_stop(cli_ctx *ctx, int id, int nestedid)
{
    UNUSEDPARAM(ctx);
    UNUSEDPARAM(id);
    UNUSEDPARAM(nestedid);
}
static inline void perf_done(cli_ctx *ctx)
{
    UNUSEDPARAM(ctx);
}
#endif

/* RAR4 SFX type matching proves only the seven-byte archive signature.  Read
 * the fixed main-header prefix before admitting an embedded RAR layer so that
 * a coincidental signature in an executable payload cannot become a parser
 * failure for the containing file. */
cl_error_t cli_rar_sfx_header_check(cli_ctx *ctx, size_t offset)
{
    static const unsigned char rar_signature[] = {0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x00};
    unsigned char header[14];
    uint16_t header_type;
    uint16_t header_size;
    uint64_t remaining;

    if (ctx == NULL)
        return CL_ENULLARG;
    if (ctx->fmap == NULL) {
        cli_mark_scan_incomplete(ctx, "RAR SFX header input map is unavailable");
        return CL_EPARSE;
    }

    remaining = (offset <= ctx->fmap->len) ? (uint64_t)(ctx->fmap->len - offset) : 0;
    if (remaining < sizeof(header))
        return CL_EFORMAT;
    if (fmap_readn(ctx->fmap, header, offset, sizeof(header)) != sizeof(header)) {
        cli_mark_scan_incomplete(ctx, "RAR SFX header could not be read completely");
        return CL_EREAD;
    }

    if (memcmp(header, rar_signature, sizeof(rar_signature)) != 0)
        return CL_EFORMAT;

    header_type = cli_readint16(header + 9);
    header_size = cli_readint16(header + 12);

    /* 0x73 is the RAR4 main archive header.  A different block type means
     * the signature was found in unrelated data, not that a RAR layer exists. */
    if (header_type != 0x73)
        return CL_EFORMAT;

    if (header_size < 7 || (uint64_t)header_size > remaining - 7)
        return CL_EPARSE;

    return cli_rar_reconcile_status(ctx, CL_SUCCESS);
}

/* scanraw() mode that performs file-type recognition without repeating the
 * outer virus-signature pass already completed for SDB-enabled engines. */
#define SCANRAW_TYPE_RECOGNITION_ONLY 2

/**
 * @brief Perform raw scan of current fmap.
 *
 * @param ctx           Current scan context.
 * @param type          File type
 * @param typercg       Enable type recognition (file typing scan results).
 *                      If 0, will be a regular ac-mode scan.
 * @param[out] dettype  If typercg enabled and scan detects HTML or MAIL types,
 *                      will output HTML or MAIL types after performing HTML/MAIL scans
 * @return cl_error_t
 */
static cl_error_t scanraw(cli_ctx *ctx, cli_file_t type, uint8_t typercg, cli_file_t *dettype)
{
    cl_error_t ret = CL_SUCCESS, nret = CL_SUCCESS;
    bool invalid_embedded_match = false;
    struct cli_matched_type *ftoffset = NULL, *fpt;
    unsigned int acmode               = AC_SCAN_VIR;

    cli_file_t found_type;

    if ((typercg) &&
        // Omit embedded files or file types already identified via this process.
        (!(ctx->recursion_stack[ctx->recursion_level].attributes & LAYER_ATTRIBUTES_EMBEDDED)) &&
        // Omit GZ files because they can contain portions of original files like zip file entries that cause invalid extractions and lots of warnings. Decompress first, then scan!
        (type != CL_TYPE_GZ) &&
        // We should also omit bzips, but DMG's may be detected in bzips.
        //(type != CL_TYPE_BZ) &&
        // Omit CPIO_OLD files because it's an image format that we can extract and scan manually.
        (type != CL_TYPE_CPIO_OLD) &&
        // Omit ZIP files because it'll detect each zip file entry as SFXZIP, which is a waste. We'll extract it and then scan.
        (type != CL_TYPE_ZIP) &&
        // Omit OOXML because they are ZIP-based and file-type scanning will double-extract their contents.
        (type != CL_TYPE_OOXML_WORD) &&
        (type != CL_TYPE_OOXML_PPT) &&
        (type != CL_TYPE_OOXML_XL) &&
        (type != CL_TYPE_OOXML_HWP) &&
        // Omit OLD TAR files because it's a raw archive format that we can extract and scan manually.
        (type != CL_TYPE_OLD_TAR) &&
        // Omit POSIX TAR files because it's a raw archive format that we can extract and scan manually.
        (type != CL_TYPE_POSIX_TAR) &&
        // Omit TNEF files because TNEF message attachments are raw / not compressed. Document and ZIP attachments would be likely to have double-extraction issues.
        (type != CL_TYPE_TNEF)) {
        /*
         * Enable file type recognition scan mode if requested, except for some problematic types (above).
         * Recognition-only passes are used for non-embedded layers after an
         * SDB scan. Embedded layers must stay virus-only: allowing their
         * recognition results to dispatch children would recurse through
         * every false-positive embedded signature in the child buffer.
         */
        acmode = (typercg == SCANRAW_TYPE_RECOGNITION_ONLY)
                     ? AC_SCAN_FT
                     : AC_SCAN_VIR | AC_SCAN_FT;
    } else {
        cli_dbgmsg("scanraw: embedded type recognition disabled or not applicable for type %s %s\n",
                   cli_ftname(type),
                   (ctx->recursion_stack[ctx->recursion_level].attributes & LAYER_ATTRIBUTES_EMBEDDED) ? "(embedded layer)" : "");
    }

    perf_start(ctx, PERFT_RAW);
    ret = cli_scan_fmap(ctx, (type == CL_TYPE_TEXT_ASCII || type == CL_TYPE_IGNORED) ? CL_TYPE_ANY : type, false, &ftoffset, acmode, NULL); /* Keep raw matching available for classifier-only ignored types. */
    perf_stop(ctx, PERFT_RAW);

    // In allmatch-mode, ret will never be CL_VIRUS, so ret may be used exclusively for file type detection and for terminal errors.
    // When not in allmatch-mode, it's more important to return right away if ret is CL_VIRUS, so we don't care if file type matches were found.
    if (ret >= CL_TYPENO) {
        size_t last_offset = 0;

        // Matched 1+ file type signatures. Handle them.
        found_type = (cli_file_t)ret;

        perf_nested_start(ctx, PERFT_RAWTYPENO, PERFT_SCAN);

        /* More than one recognized embedded layer can be dispatched during a
         * single raw pass. Keep the aggregate status monotonic so a later
         * clean child cannot hide an earlier detection or parser failure. */
        fpt = ftoffset;

        while (fpt) {
            ret = cli_checktimelimit(ctx);
            if (ret != CL_SUCCESS) {
                cli_mark_scan_incomplete(ctx, "raw embedded-type dispatch reached the configured time limit");
                nret = cli_merge_scan_status(nret, ret);
                break;
            }

            /* Matcher offsets are internal coordinates, but every embedded
             * handoff below subtracts them from the current fmap length. Do
             * not let a malformed or unrepresentable match become a wrapped
             * child range or a confirmed parser layer. */
            if (fpt->offset < 0 || (uint64_t)fpt->offset >= (uint64_t)ctx->fmap->len) {
                cli_mark_scan_incomplete(ctx, "raw embedded-type match offset is outside the input map");
                nret = cli_merge_scan_status(nret, CL_EPARSE);
                invalid_embedded_match = true;
                break;
            }

            if ((fpt->offset > 0) &&
                // Only handle each offset once to prevent duplicate processing like if two signatures are found at the same offset.
                ((size_t)fpt->offset > last_offset)) {

                bool type_has_been_handled = true;

                last_offset = (size_t)fpt->offset;

                /*
                 * First, use "embedded type recognition" to identify a file's actual type.
                 * (a.k.a. not embedded files, but file type detection corrections)
                 *
                 * Do this at all fmap layers. Though we should only reassign the types
                 * if the current type makes sense for the reassignment.
                 */
                switch (fpt->type) {
                    case CL_TYPE_MHTML:
                        if (SCAN_PARSE_MAIL && (DCONF_MAIL & MAIL_CONF_MBOX)) {
                            if ((ctx->recursion_stack[ctx->recursion_level].type >= CL_TYPE_TEXT_ASCII) &&
                                (ctx->recursion_stack[ctx->recursion_level].type <= CL_TYPE_BINARY_DATA)) {
                                // HTML files may contain special characters and could be
                                // misidentified as BINARY_DATA by cli_compare_ftm_file()

                                // Reassign type of current layer based on what we discovered
                                if (CL_SUCCESS != (ret = cli_recursion_stack_change_type(ctx, fpt->type, true))) {
                                    cli_dbgmsg("Call to cli_recursion_stack_change_type() returned %s \n", cl_strerror(ret));
                                    cli_mark_scan_incomplete(ctx, "MHTML type correction could not be recorded");
                                    nret = cli_merge_scan_status(nret, ret);
                                    type_has_been_handled = false;
                                } else {
                                    cli_dbgmsg("MHTML signature found at " STDu64 "\n", (uint64_t)fpt->offset);
                                    ret  = cli_scanmail(ctx);
                                    nret = cli_merge_scan_status(nret, ret);
                                }
                            }
                        }
                        break;

                    case CL_TYPE_XDP:
                        if (SCAN_PARSE_PDF && (DCONF_DOC & DOC_CONF_PDF)) {
                            if ((ctx->recursion_stack[ctx->recursion_level].type >= CL_TYPE_TEXT_ASCII) &&
                                (ctx->recursion_stack[ctx->recursion_level].type <= CL_TYPE_BINARY_DATA)) {
                                // XML files may contain special characters and could be
                                // misidentified as BINARY_DATA by cli_compare_ftm_file()

                                // Reassign type of current layer based on what we discovered
                                if (CL_SUCCESS != (ret = cli_recursion_stack_change_type(ctx, fpt->type, true))) {
                                    cli_dbgmsg("Call to cli_recursion_stack_change_type() returned %s \n", cl_strerror(ret));
                                    cli_mark_scan_incomplete(ctx, "XDP type correction could not be recorded");
                                    nret = cli_merge_scan_status(nret, ret);
                                    type_has_been_handled = false;
                                } else {
                                    cli_dbgmsg("XDP signature found at " STDu64 "\n", (uint64_t)fpt->offset);
                                    ret  = cli_scanxdp(ctx);
                                    nret = cli_merge_scan_status(nret, ret);
                                }
                            }
                        }
                        break;

                    case CL_TYPE_XML_WORD:
                        if (SCAN_PARSE_XMLDOCS && (DCONF_DOC & DOC_CONF_MSXML)) {
                            if ((ctx->recursion_stack[ctx->recursion_level].type >= CL_TYPE_TEXT_ASCII) &&
                                (ctx->recursion_stack[ctx->recursion_level].type <= CL_TYPE_BINARY_DATA)) {
                                // XML files may contain special characters and could be
                                // misidentified as BINARY_DATA by cli_compare_ftm_file()

                                // Reassign type of current layer based on what we discovered
                                if (CL_SUCCESS != (ret = cli_recursion_stack_change_type(ctx, fpt->type, true))) {
                                    cli_dbgmsg("Call to cli_recursion_stack_change_type() returned %s \n", cl_strerror(ret));
                                    cli_mark_scan_incomplete(ctx, "XML-WORD type correction could not be recorded");
                                    nret = cli_merge_scan_status(nret, ret);
                                    type_has_been_handled = false;
                                } else {
                                    cli_dbgmsg("XML-WORD signature found at " STDu64 "\n", (uint64_t)fpt->offset);
                                    ret  = cli_scanmsxml(ctx);
                                    nret = cli_merge_scan_status(nret, ret);
                                }
                            }
                        }
                        break;
                    case CL_TYPE_XML_XL:
                        if (SCAN_PARSE_XMLDOCS && (DCONF_DOC & DOC_CONF_MSXML)) {
                            if ((ctx->recursion_stack[ctx->recursion_level].type >= CL_TYPE_TEXT_ASCII) &&
                                (ctx->recursion_stack[ctx->recursion_level].type <= CL_TYPE_BINARY_DATA)) {
                                // XML files may contain special characters and could be
                                // misidentified as BINARY_DATA by cli_compare_ftm_file()

                                // Reassign type of current layer based on what we discovered
                                if (CL_SUCCESS != (ret = cli_recursion_stack_change_type(ctx, fpt->type, true))) {
                                    cli_dbgmsg("Call to cli_recursion_stack_change_type() returned %s \n", cl_strerror(ret));
                                    cli_mark_scan_incomplete(ctx, "XML-XL type correction could not be recorded");
                                    nret = cli_merge_scan_status(nret, ret);
                                    type_has_been_handled = false;
                                } else {
                                    cli_dbgmsg("XML-XL signature found at " STDu64 "\n", (uint64_t)fpt->offset);
                                    ret  = cli_scanmsxml(ctx);
                                    nret = cli_merge_scan_status(nret, ret);
                                }
                            }
                        }
                        break;
                    case CL_TYPE_XML_HWP:
                        if (SCAN_PARSE_XMLDOCS && (DCONF_DOC & DOC_CONF_HWP)) {
                            if ((ctx->recursion_stack[ctx->recursion_level].type >= CL_TYPE_TEXT_ASCII) &&
                                (ctx->recursion_stack[ctx->recursion_level].type <= CL_TYPE_BINARY_DATA)) {
                                // XML files may contain special characters and could be
                                // misidentified as BINARY_DATA by cli_compare_ftm_file()

                                // Reassign type of current layer based on what we discovered
                                if (CL_SUCCESS != (ret = cli_recursion_stack_change_type(ctx, fpt->type, true))) {
                                    cli_dbgmsg("Call to cli_recursion_stack_change_type() returned %s \n", cl_strerror(ret));
                                    cli_mark_scan_incomplete(ctx, "XML-HWP type correction could not be recorded");
                                    nret = cli_merge_scan_status(nret, ret);
                                    type_has_been_handled = false;
                                } else {
                                    cli_dbgmsg("XML-HWP signature found at " STDu64 "\n", (uint64_t)fpt->offset);
                                    ret  = cli_scanhwpml(ctx);
                                    nret = cli_merge_scan_status(nret, ret);
                                }
                            }
                        }
                        break;

                    case CL_TYPE_DMG:
                        if (SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_DMG)) {
                            // TODO: determine all types that DMG may start with
                            // if ((ctx->recursion_stack[ctx->recursion_level].type == CL_TYPE_BZIP2) || ...))
                            {
                                // Reassign type of current layer based on what we discovered
                                if (CL_SUCCESS != (ret = cli_recursion_stack_change_type(ctx, fpt->type, true))) {
                                    cli_dbgmsg("Call to cli_recursion_stack_change_type() returned %s \n", cl_strerror(ret));
                                    cli_mark_scan_incomplete(ctx, "DMG type correction could not be recorded");
                                    nret = cli_merge_scan_status(nret, ret);
                                    type_has_been_handled = false;
                                } else {
                                    cli_dbgmsg("DMG signature found at " STDu64 "\n", (uint64_t)fpt->offset);
                                    nret = cli_merge_scan_status(nret, cli_scandmg(ctx));
                                }
                            }
                        }
                        break;

                    case CL_TYPE_ISO9660:
                        if (SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_ISO9660)) {
                            // TODO: determine all types that ISO9660 may start with
                            // if ((ctx->recursion_stack[ctx->recursion_level].type == CL_TYPE_ANY) || ...))
                            {
                                // Reassign type of current layer based on what we discovered
                                if (CL_SUCCESS != (ret = cli_recursion_stack_change_type(ctx, fpt->type, true))) {
                                    cli_dbgmsg("Call to cli_recursion_stack_change_type() returned %s \n", cl_strerror(ret));
                                    cli_mark_scan_incomplete(ctx, "ISO type correction could not be recorded");
                                    nret = cli_merge_scan_status(nret, ret);
                                    type_has_been_handled = false;
                                } else {
                                    cli_dbgmsg("ISO signature found at " STDu64 "\n", (uint64_t)fpt->offset);
                                    nret = cli_merge_scan_status(nret, cli_scaniso(ctx, fpt->offset));
                                }
                            }
                        }
                        break;

                    case CL_TYPE_UDF:
                        if (SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_UDF)) {
                            {
                                // Reassign type of current layer based on what we discovered
                                if (CL_SUCCESS != (ret = cli_recursion_stack_change_type(ctx, fpt->type, true))) {
                                    cli_dbgmsg("Call to cli_recursion_stack_change_type() returned %s \n", cl_strerror(ret));
                                    cli_mark_scan_incomplete(ctx, "UDF type correction could not be recorded");
                                    nret = cli_merge_scan_status(nret, ret);
                                    type_has_been_handled = false;
                                } else {
                                    cli_dbgmsg("UDF signature found at " STDu64 "\n", (uint64_t)fpt->offset);
                                    nret = cli_merge_scan_status(nret, cli_scanudf(ctx, fpt->offset));
                                }
                            }
                        }
                        break;

                    case CL_TYPE_MBR:
                        if (SCAN_PARSE_ARCHIVE) {
                            // TODO: determine all types that GPT or MBR may start with
                            // if ((ctx->recursion_stack[ctx->recursion_level].type == CL_TYPE_???) ||  ...))
                            {
                                // First check if actually a GPT, not MBR.
                                cl_error_t iret = cli_mbr_check2(ctx, 0);

                                if ((iret == (cl_error_t)CL_TYPE_GPT) && (DCONF_ARCH & ARCH_CONF_GPT)) {
                                    // Reassign type of current layer based on what we discovered
                                    if (CL_SUCCESS != (ret = cli_recursion_stack_change_type(ctx, CL_TYPE_GPT, true))) {
                                        cli_dbgmsg("Call to cli_recursion_stack_change_type() returned %s \n", cl_strerror(ret));
                                        cli_mark_scan_incomplete(ctx, "GPT type correction could not be recorded");
                                        nret = cli_merge_scan_status(nret, ret);
                                        type_has_been_handled = false;
                                    } else {
                                        cli_dbgmsg("Recognized GUID Partition Table file\n");
                                        cli_dbgmsg("GPT signature found at " STDu64 "\n", (uint64_t)fpt->offset);
                                        nret = cli_merge_scan_status(nret, cli_scangpt(ctx, 0));
                                    }
                                } else if ((iret == CL_SUCCESS) && (DCONF_ARCH & ARCH_CONF_MBR)) {
                                    // Reassign type of current layer based on what we discovered
                                    if (CL_SUCCESS != (ret = cli_recursion_stack_change_type(ctx, CL_TYPE_MBR, true))) {
                                        cli_dbgmsg("Call to cli_recursion_stack_change_type() returned %s \n", cl_strerror(ret));
                                        cli_mark_scan_incomplete(ctx, "MBR type correction could not be recorded");
                                        nret = cli_merge_scan_status(nret, ret);
                                        type_has_been_handled = false;
                                    } else {
                                        cli_dbgmsg("MBR signature found at " STDu64 "\n", (uint64_t)fpt->offset);
                                        nret = cli_merge_scan_status(nret, cli_scanmbr(ctx, 0));
                                    }
                                } else if (iret != CL_EFORMAT && iret != CL_SUCCESS &&
                                           iret != (cl_error_t)CL_TYPE_GPT) {
                                    /* A malformed MBR candidate is only a
                                     * rejected weak match.  Operational
                                     * failures, however, mean that the
                                     * candidate could not be confirmed and
                                     * must remain visible to the containing
                                     * scan instead of falling through as a
                                     * clean raw-only result. */
                                    cli_mark_scan_incomplete(ctx,
                                                             "MBR/GPT type confirmation could not complete");
                                    nret = cli_merge_scan_status(nret, iret);
                                }
                            }
                        }
                        break;

                    default:
                        type_has_been_handled = false;
                }

                if ((CL_EMEM == nret) || ctx->abort_scan) {
                    break;
                }

                /*
                 * Next, check for actual embedded files.
                 */
                if (false == type_has_been_handled) {
                    cli_dbgmsg("%s signature found at " STDu64 "\n", cli_ftname(fpt->type), (uint64_t)fpt->offset);

                    type_has_been_handled = true;

                    switch (fpt->type) {
                        case CL_TYPE_RARSFX:
                            if ((SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_RAR)) &&
                                (type != CL_TYPE_RAR)) {
                                ret = cli_rar_sfx_header_check(ctx, fpt->offset);
                                if (ret == CL_EFORMAT) {
                                    cli_dbgmsg("RAR SFX candidate rejected before layer admission\n");
                                    break;
                                }
                                if (ret != CL_SUCCESS) {
                                    cli_mark_scan_incomplete(ctx,
                                                             ret == CL_EREAD
                                                                 ? "RAR SFX main header could not be read completely"
                                                                 : "RAR SFX main header is malformed or truncated");
                                    nret = cli_merge_scan_status(nret, ret);
                                    break;
                                }
                                if (!have_rar) {
                                    cli_mark_scan_incomplete(ctx, "RAR parser backend is unavailable for embedded SFX");
                                    nret = cli_merge_scan_status(nret, CL_EPARSE);
                                    break;
                                }
                                nret = cli_merge_scan_status(nret, cli_magic_scan_nested_fmap_type(
                                    ctx->fmap,
                                    fpt->offset,
                                    ctx->fmap->len - fpt->offset,
                                    ctx,
                                    CL_TYPE_RAR,
                                    NULL,
                                    LAYER_ATTRIBUTES_EMBEDDED));
                            }
                            break;

                        case CL_TYPE_EGGSFX:
                            if ((SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_EGG)) &&
                                (type != CL_TYPE_EGG)) {
                                ret = cli_egg_sfx_header_check(ctx, fpt->offset);
                                if (ret == CL_EFORMAT) {
                                    cli_dbgmsg("EGG SFX candidate rejected before layer admission\n");
                                    break;
                                }
                                if (ret != CL_SUCCESS) {
                                    if (ret == CL_EREAD)
                                        cli_mark_scan_incomplete(ctx, "EGG SFX header could not be read completely");
                                    else
                                        cli_mark_scan_incomplete(ctx, "EGG SFX header is malformed or unsupported");
                                    nret = cli_merge_scan_status(nret, ret);
                                    break;
                                }
                                nret = cli_merge_scan_status(nret, cli_magic_scan_nested_fmap_type(
                                    ctx->fmap,
                                    fpt->offset,
                                    ctx->fmap->len - fpt->offset,
                                    ctx,
                                    CL_TYPE_EGG,
                                    NULL,
                                    LAYER_ATTRIBUTES_EMBEDDED));
                            }
                            break;

                        case CL_TYPE_ZIPSFX:
                            if ((SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_ZIP)) &&
                                (type != CL_TYPE_ZIP) &&
                                /* OOXML are ZIP-based. */
                                (type != CL_TYPE_OOXML_WORD) &&
                                (type != CL_TYPE_OOXML_PPT) &&
                                (type != CL_TYPE_OOXML_XL) &&
                                (type != CL_TYPE_OOXML_HWP)) {
                                // Header validity check to prevent false positives from being scanned.
                                size_t zip_size = 0;
                                bool zip_has_central_directory = false;
                                uint32_t zip_attributes        = LAYER_ATTRIBUTES_EMBEDDED;

                                ret = cli_unzip_single_header_check(ctx, fpt->offset, &zip_size,
                                                                    &zip_has_central_directory);
                                if (ret == CL_EFORMAT) {
                                    cli_dbgmsg("ZIP SFX candidate rejected before layer admission\n");
                                    break;
                                }
                                if (ret != CL_SUCCESS) {
                                    cli_mark_scan_incomplete(ctx, "ZIP SFX header is malformed or could not be read completely");
                                    nret = cli_merge_scan_status(nret, ret);
                                    cli_dbgmsg("ZIP single header check failed: %s (%d)\n", cl_strerror(ret), ret);
                                    break;
                                }

                                if (zip_has_central_directory)
                                    zip_attributes |= LAYER_ATTRIBUTES_ZIP_CENTRAL;

                                // Increment last_offset to ignore any file type matches that occured within this legitimate archive.
                                last_offset += zip_size - 1; // Note: size is definitely > 0 because header_check succeeded.

                                nret = cli_merge_scan_status(nret, cli_magic_scan_nested_fmap_type(
                                    ctx->fmap,
                                    fpt->offset,
                                    zip_size,
                                    ctx,
                                    CL_TYPE_ZIP,
                                    NULL,
                                    zip_attributes));
                            }
                            break;

                        case CL_TYPE_CABSFX:
                            if ((SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_CAB)) &&
                                (type != CL_TYPE_MSCAB)) {
                                // Header validity check to prevent false positives from being scanned.
                                size_t cab_size = 0;
                                ret             = cli_mscab_header_check(ctx, fpt->offset, &cab_size);
                                if (ret == CL_EFORMAT) {
                                    cli_dbgmsg("CAB SFX candidate rejected before layer admission\n");
                                    break;
                                }
                                if (ret != CL_SUCCESS) {
                                    cli_mark_scan_incomplete(ctx, "CAB SFX header is malformed or could not be read completely");
                                    nret = cli_merge_scan_status(nret, ret);
                                    cli_dbgmsg("CAB header check failed: %s (%d)\n", cl_strerror(ret), ret);
                                    break;
                                }

                                // Increment last_offset to ignore any file type matches that occured within this legitimate archive.
                                last_offset += cab_size - 1; // Note: size is definitely > 0 because header_check succeeded.

                                nret = cli_merge_scan_status(nret, cli_magic_scan_nested_fmap_type(
                                    ctx->fmap,
                                    fpt->offset,
                                    cab_size,
                                    ctx,
                                    CL_TYPE_MSCAB,
                                    NULL,
                                    LAYER_ATTRIBUTES_EMBEDDED));
                            }
                            break;

                        case CL_TYPE_ARJSFX:
                            if ((SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_ARJ)) &&
                                (type != CL_TYPE_ARJ)) {
                                // Header validity check to prevent false positives from being scanned.
                                size_t arj_size = 0;

                                ret = cli_unarj_sfx_header_check(ctx, fpt->offset);
                                if (ret == CL_EFORMAT) {
                                    cli_dbgmsg("ARJ SFX candidate rejected before confirmation\n");
                                    break;
                                }
                                if (ret != CL_SUCCESS) {
                                    cli_mark_scan_incomplete(ctx, "ARJ SFX header is malformed or could not be read completely");
                                    nret = cli_merge_scan_status(nret, ret);
                                    cli_dbgmsg("ARJ SFX pre-admission check failed: %s (%d)\n", cl_strerror(ret), ret);
                                    break;
                                }

                                ret = cli_unarj_header_check(ctx, fpt->offset, &arj_size);
                                if (ret == CL_EFORMAT) {
                                    cli_dbgmsg("ARJ SFX candidate rejected before layer admission\n");
                                    break;
                                }
                                if (ret != CL_SUCCESS) {
                                    cli_mark_scan_incomplete(ctx, "ARJ SFX header is malformed or could not be read completely");
                                    nret = cli_merge_scan_status(nret, ret);
                                    cli_dbgmsg("ARJ header check failed: %s (%d)\n", cl_strerror(ret), ret);
                                    break;
                                }

                                // Increment last_offset to ignore any file type matches that occured within this legitimate archive.
                                last_offset += arj_size - 1; // Note: size is definitely > 0 because header_check succeeded.

                                nret = cli_merge_scan_status(nret, cli_magic_scan_nested_fmap_type(
                                    ctx->fmap,
                                    fpt->offset,
                                    arj_size,
                                    ctx,
                                    CL_TYPE_ARJ,
                                    NULL,
                                    LAYER_ATTRIBUTES_EMBEDDED));
                            }
                            break;

                        case CL_TYPE_7ZSFX:
                            if ((SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_7Z)) &&
                                (type != CL_TYPE_7Z)) {
                                ret = cli_7z_header_check(ctx, fpt->offset);
                                if (ret == CL_EFORMAT) {
                                    cli_dbgmsg("7-Zip SFX candidate rejected before layer admission\n");
                                    break;
                                }
                                if (ret != CL_SUCCESS) {
                                    cli_mark_scan_incomplete(ctx,
                                                             ret == CL_EREAD
                                                                 ? "7-Zip SFX start header could not be read completely"
                                                                 : "7-Zip SFX start header is malformed or unsupported");
                                    nret = cli_merge_scan_status(nret, ret);
                                    break;
                                }
                                nret = cli_merge_scan_status(nret, cli_magic_scan_nested_fmap_type(
                                    ctx->fmap,
                                    fpt->offset,
                                    ctx->fmap->len - fpt->offset,
                                    ctx,
                                    CL_TYPE_7Z,
                                    NULL,
                                    LAYER_ATTRIBUTES_EMBEDDED));
                            }
                            break;

                        case CL_TYPE_NULSFT:
                            // The parser header begins four bytes before the NSIS marker.
                            if ((SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_NSIS)) &&
                                (type == CL_TYPE_MSEXE && fpt->offset >= 4)) {
                                off_t archive_offset = fpt->offset - 4;
                                ret                  = cli_nulsft_header_check(ctx, archive_offset);
                                if (ret == CL_EFORMAT) {
                                    cli_dbgmsg("NSIS SFX candidate rejected before layer admission\n");
                                    break;
                                }
                                if (ret != CL_SUCCESS) {
                                    cli_mark_scan_incomplete(ctx, "NSIS SFX header is malformed or unsupported");
                                    nret = cli_merge_scan_status(nret, ret);
                                    break;
                                }
                                nret = cli_merge_scan_status(nret, cli_magic_scan_nested_fmap_type(
                                    ctx->fmap,
                                    (size_t)archive_offset,
                                    ctx->fmap->len - (size_t)archive_offset,
                                    ctx,
                                    CL_TYPE_NULSFT,
                                    NULL,
                                    LAYER_ATTRIBUTES_EMBEDDED));
                            }
                            break;

                        case CL_TYPE_AUTOIT:
                            if ((SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_AUTOIT)) &&
                                (type == CL_TYPE_MSEXE)) {
                                ret = cli_autoit_header_check(ctx, fpt->offset);
                                if (ret == CL_EFORMAT) {
                                    cli_dbgmsg("AutoIt SFX candidate rejected before layer admission\n");
                                    break;
                                }
                                if (ret != CL_SUCCESS) {
                                    cli_mark_scan_incomplete(ctx, "AutoIt SFX header is malformed or unsupported");
                                    nret = cli_merge_scan_status(nret, ret);
                                    break;
                                }
                                nret = cli_merge_scan_status(nret, cli_magic_scan_nested_fmap_type(
                                    ctx->fmap,
                                    fpt->offset,
                                    ctx->fmap->len - fpt->offset,
                                    ctx,
                                    CL_TYPE_AUTOIT,
                                    NULL,
                                    LAYER_ATTRIBUTES_EMBEDDED));
                            }
                            break;

                        case CL_TYPE_ISHIELD_MSI:
                            if ((SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_ISHIELD)) &&
                                (type == CL_TYPE_MSEXE)) {
                                ret = cli_ishield_msi_header_check(ctx, fpt->offset);
                                if (ret == CL_EFORMAT) {
                                    cli_dbgmsg("InstallShield MSI SFX candidate rejected before layer admission\n");
                                    break;
                                }
                                if (ret != CL_SUCCESS) {
                                    cli_mark_scan_incomplete(ctx, "InstallShield MSI SFX header is malformed or unsupported");
                                    nret = cli_merge_scan_status(nret, ret);
                                    break;
                                }
                                nret = cli_merge_scan_status(nret, cli_magic_scan_nested_fmap_type(
                                    ctx->fmap,
                                    fpt->offset,
                                    ctx->fmap->len - fpt->offset,
                                    ctx,
                                    CL_TYPE_ISHIELD_MSI,
                                    NULL,
                                    LAYER_ATTRIBUTES_EMBEDDED));
                            }
                            break;

                        case CL_TYPE_PDF:
                            if ((SCAN_PARSE_PDF && (DCONF_DOC & DOC_CONF_PDF)) &&
                                (type != CL_TYPE_PDF)) {
                                ret = cli_pdf_embedded_header_check(ctx, fpt->offset);
                                if (ret == CL_EFORMAT) {
                                    cli_dbgmsg("embedded PDF candidate rejected before layer admission\n");
                                    break;
                                }
                                if (ret != CL_SUCCESS) {
                                    cli_mark_scan_incomplete(ctx, "embedded PDF header is malformed or unsupported");
                                    nret = cli_merge_scan_status(nret, ret);
                                    break;
                                }
                                nret = cli_merge_scan_status(nret, cli_magic_scan_nested_fmap_type(
                                    ctx->fmap,
                                    fpt->offset,
                                    ctx->fmap->len - fpt->offset,
                                    ctx,
                                    CL_TYPE_PDF,
                                    NULL,
                                    LAYER_ATTRIBUTES_EMBEDDED));
                            }
                            break;

                        case CL_TYPE_MSEXE:
                            if (SCAN_PARSE_PE && ctx->dconf->pe &&
                                (type == CL_TYPE_MSEXE || type == CL_TYPE_ZIP || type == CL_TYPE_MSOLE2)) {
                                struct cli_exe_info peinfo;
                                fmap_t *parent_map     = ctx->fmap;
                                fmap_t *pe_header_map  = NULL;
                                uint32_t header_offset = 0;

                                if ((uint64_t)(ctx->fmap->len - fpt->offset) > ctx->engine->maxembeddedpe) {
                                    cli_dbgmsg("scanraw: MaxEmbeddedPE exceeded\n");
                                    cli_mark_scan_incomplete(ctx, "embedded PE exceeds MaxEmbeddedPE and was not inspected");
                                    nret = cli_merge_scan_status(nret, CL_ERESOURCE);
                                    break;
                                }

                                if ((uint64_t)fpt->offset > UINT32_MAX) {
                                    /*
                                     * The PE metadata bridge still carries a 32-bit
                                     * embedded offset. Root the header-only check in a
                                     * bounded child fmap so that the bridge sees offset
                                     * zero while the containing scan retains native-width
                                     * coordinates.
                                     */
                                    pe_header_map = fmap_duplicate(parent_map,
                                                                   fpt->offset,
                                                                   parent_map->len - fpt->offset,
                                                                   "embedded-pe-header");
                                    if (NULL == pe_header_map) {
                                        cli_dbgmsg("scanraw: embedded PE header fmap could not be duplicated at " STDu64 "\n",
                                                    (uint64_t)fpt->offset);
                                        cli_mark_scan_incomplete(ctx, "embedded PE header fmap could not be duplicated");
                                        nret = cli_merge_scan_status(nret, CL_EMAP);
                                        break;
                                    }

                                    ctx->fmap = pe_header_map;
                                    header_offset = 0;
                                } else {
                                    header_offset = (uint32_t)fpt->offset;
                                }
                                cli_exe_info_init(&peinfo, header_offset);

                                // Header validity check to prevent false positives from being scanned.
                                ret = cli_peheader(ctx, &peinfo, CLI_PEHEADER_OPT_NONE);

                                // peinfo memory may have been allocated and must be freed even if it failed.
                                cli_exe_info_destroy(&peinfo);

                                if (NULL != pe_header_map) {
                                    if (pe_header_map->dont_cache_flag)
                                        parent_map->dont_cache_flag = true;
                                    ctx->fmap = parent_map;
                                    free_duplicate_fmap(pe_header_map);
                                }

                                if (CL_SUCCESS != ret) {
                                    if (ret != CL_ERROR) {
                                        cli_mark_scan_incomplete(ctx, "embedded PE header could not be inspected completely");
                                        nret = cli_merge_scan_status(nret, ret);
                                    }
                                    cli_dbgmsg("Header check for MSEXE detection failed, probably not actually an embedded PE file.\n");
                                    break;
                                }

                                cli_dbgmsg("*** Detected embedded PE file at " STDu64 " ***\n", (uint64_t)fpt->offset);

                                // Setting ctx->corrupted_input will prevent the PE parser from reporting "broken executable" for unpacked/reconstructed files that may not be 100% to spec.
                                // In here we're just carrying the corrupted_input flag from parent to child, in case the parent's flag was set.
                                unsigned int corrupted_input = ctx->corrupted_input;

                                ctx->corrupted_input = 1;

                                nret = cli_merge_scan_status(nret, cli_magic_scan_nested_fmap_type(
                                    ctx->fmap,
                                    fpt->offset,
                                    // Sadly, there is no way from the PE header to determine the length of the PE file.
                                    // So we just pass the remaining length of the fmap.
                                    ctx->fmap->len - fpt->offset,
                                    ctx,
                                    CL_TYPE_MSEXE,
                                    NULL,
                                    LAYER_ATTRIBUTES_EMBEDDED));

                                ctx->corrupted_input = corrupted_input;
                            }
                            break;

                        default:
                            type_has_been_handled = false;
                            cli_dbgmsg("scanraw: Type %u not handled in fpt loop\n", fpt->type);
                    }

                } // end check for embedded files

            } // end if (fpt->offset > 0)

            if ((nret == CL_EMEM) ||
                (ctx->abort_scan)) {
                break;
            }

            fpt = fpt->next;
        } // end while (fpt) loop

        if (!((nret == CL_EMEM) || (ctx->abort_scan) || invalid_embedded_match)) {
            /*
             * Now run the other file type parsers that may rely on file type
             * recognition to determine the actual file type.
             */
            switch (found_type) {
                case CL_TYPE_HTML:
                    if (cli_recursion_stack_get_type(ctx, -2) == CL_TYPE_AUTOIT) {
                        /* bb#11196 - autoit script file misclassified as HTML */
                        ret = (cl_error_t)CL_TYPE_TEXT_ASCII;
                    } else if (SCAN_PARSE_HTML &&
                               (type == CL_TYPE_TEXT_ASCII ||
                                type == CL_TYPE_GIF) && /* Scan GIFs for embedded HTML/Javascript */
                               (DCONF_DOC & DOC_CONF_HTML)) {
                        *dettype = CL_TYPE_HTML;
                        if (CL_SUCCESS != (ret = cli_recursion_stack_change_type(ctx, CL_TYPE_HTML, true))) {
                            cli_dbgmsg("Call to cli_recursion_stack_change_type() returned %s \n", cl_strerror(ret));
                            cli_mark_scan_incomplete(ctx, "HTML type correction could not be recorded");
                            nret = cli_merge_scan_status(nret, ret);
                        } else {
                            nret = cli_merge_scan_status(nret, cli_scanhtml(ctx));
                        }
                    }
                    break;

                case CL_TYPE_MAIL:
                    if (SCAN_PARSE_MAIL && type == CL_TYPE_TEXT_ASCII && (DCONF_MAIL & MAIL_CONF_MBOX)) {
                        *dettype = CL_TYPE_MAIL;
                        if (CL_SUCCESS != (ret = cli_recursion_stack_change_type(ctx, CL_TYPE_MAIL, true))) {
                            cli_dbgmsg("Call to cli_recursion_stack_change_type() returned %s \n", cl_strerror(ret));
                            cli_mark_scan_incomplete(ctx, "mail type correction could not be recorded");
                            nret = cli_merge_scan_status(nret, ret);
                        } else {
                            nret = cli_merge_scan_status(nret, cli_scanmail(ctx));
                        }
                    }
                    break;

                default:
                    break;
            }
        }

        perf_nested_stop(ctx, PERFT_RAWTYPENO, PERFT_SCAN);
        ret = nret;
    } // end if (ret >= CL_TYPENO)

    while (ftoffset) {
        fpt      = ftoffset;
        ftoffset = ftoffset->next;
        free(fpt);
    }

    return ret;
}

void emax_reached(cli_ctx *ctx)
{
    uint32_t stack_index;

    if (NULL == ctx) {
        return;
    }

    /* Some parser entry points and focused tests operate with only ctx->fmap
     * populated. Preserve the no-clean-cache invariant in those contexts too;
     * recursion-stack traversal below remains necessary for every parent. */
    if (NULL != ctx->fmap)
        ctx->fmap->dont_cache_flag = true;

    if (NULL == ctx->recursion_stack || ctx->recursion_stack_size == 0)
        return;

    /* Failure reporting may be entered specifically because recursion_level
     * is invalid. Mark every real parent without indexing that invalid level. */
    stack_index = ctx->recursion_level;
    if (stack_index >= ctx->recursion_stack_size)
        stack_index = ctx->recursion_stack_size - 1;

    for (;;) {
        fmap_t *map = ctx->recursion_stack[stack_index].fmap;

        if (NULL != map) {
            map->dont_cache_flag = true;
        }

        if (stack_index == 0)
            break;
        stack_index--;
    }

    cli_dbgmsg("emax_reached: marked parents as non cacheable\n");
}

void cli_mark_scan_incomplete(cli_ctx *ctx, const char *reason)
{
    if (NULL == ctx)
        return;

    /* Keep the report useful when several required paths are skipped during
     * one scan. Saturation avoids turning repeated failure reporting into a
     * wrapped clean-looking metric. */
    if (ctx->skipped_operations != UINT64_MAX)
        ctx->skipped_operations++;

    /* A missed detector in a child also makes every containing layer unsafe
     * to cache as clean. Repeat this even when another skip already set the
     * sticky state, because additional layers may since have been entered. */
    emax_reached(ctx);

    if (ctx->scan_incomplete)
        return;

    ctx->scan_incomplete        = true;
    ctx->scan_incomplete_reason = reason;
    cli_warnmsg("Scan incomplete: %s\n", reason ? reason : "required inspection path was unavailable");
}

void cli_mark_scan_incomplete_specific(cli_ctx *ctx, const char *reason)
{
    if (ctx == NULL)
        return;

    if (ctx->scan_incomplete && ctx->scan_incomplete_reason != NULL &&
        reason != NULL &&
        strcmp(ctx->scan_incomplete_reason, "Heuristics.Limits.Exceeded.MaxScanTime") == 0)
        ctx->scan_incomplete_reason = reason;

    cli_mark_scan_incomplete(ctx, reason);
}

#define LINESTR(x) #x
#define LINESTR2(x) LINESTR(x)
#define __AT__ " at line " LINESTR2(__LINE__)

/**
 * @brief Provide the following to the calling application for each embedded file:
 *  - name of parent file
 *  - size of parent file
 *  - name of current file
 *  - size of current file
 *  - pointer to the current file data
 *
 * @param cb
 * @param ctx
 * @param filetype
 * @return cl_error_t
 */
static cl_error_t dispatch_file_inspection_callback(clcb_file_inspection cb, cli_ctx *ctx, const char *filetype)
{
    cl_error_t status = CL_SUCCESS;
    cl_error_t append_ret;

    int fd              = -1;
    uint32_t fmap_index = ctx->recursion_level; /* index of current file */

    cl_fmap_t *fmap         = NULL;
    const char *file_name   = NULL;
    size_t file_size        = 0;
    const char *file_buffer = NULL;
    const char **ancestors  = NULL;

    size_t parent_file_size = 0;

    if (NULL == cb) {
        // Callback is not set.
        goto done;
    }

    fmap = ctx->recursion_stack[fmap_index].fmap;
    fd   = fmap_fd(fmap);

    CLI_MAX_CALLOC_OR_GOTO_DONE(ancestors, ctx->recursion_level + 1, sizeof(char *), status = CL_EMEM);

    file_name = fmap->name;
    file_size = fmap->len;

    /* This deprecated ABI promises one contiguous pointer for the complete
     * layer. Do not turn a 32 GiB scan into an equally large materialization.
     * The replacement scan-layer callback can inspect an fmap in bounded
     * ranges, so fail visibly here and direct applications to that API. */
    if (file_size > CLI_MAX_ALLOCATION) {
        cli_mark_scan_incomplete(ctx, "legacy file-inspection callback requires an oversized contiguous buffer");
        /* The deprecated callback cannot inspect this layer, but its
         * materialization failure is not a reason to suppress the mandatory
         * outer raw matcher. Keep the sticky incomplete state as the final
         * non-detecting result while allowing raw signatures to detect. */
        status = CL_SUCCESS;
        goto done;
    }

    file_buffer = fmap_need_off_once_len(fmap, 0, file_size, &file_size);
    if (NULL == file_buffer || file_size != fmap->len) {
        cli_mark_scan_incomplete(ctx, "legacy file-inspection callback could not materialize the complete layer");
        /* As above, raw matching remains authoritative for detections even
         * though the legacy contiguous callback path was incomplete. */
        status = CL_SUCCESS;
        goto done;
    }

    while (fmap_index > 0) {
        cl_fmap_t *previous_fmap;

        fmap_index -= 1;
        previous_fmap = ctx->recursion_stack[fmap_index].fmap;

        if (ctx->recursion_level > 0 && (fmap_index == ctx->recursion_level - 1)) {
            parent_file_size = previous_fmap->len;
        }

        ancestors[fmap_index] = previous_fmap->name;
    }

    perf_start(ctx, PERFT_INSPECT);
    status = cb(fd, filetype, ancestors, parent_file_size, file_name, file_size, file_buffer,
                ctx->recursion_level, ctx->recursion_stack[ctx->recursion_level].attributes, ctx->cb_ctx);
    perf_stop(ctx, PERFT_INSPECT);

    switch (status) {
        case CL_BREAK: {
            cl_error_t trust_ret;

            cli_dbgmsg("dispatch_file_inspection_callback: file trusted by callback\n");

            // Remove any evidence for this layer and set the verdict to trusted.
            trust_ret = cli_trust_this_layer(ctx, "legacy file-inspection application callback");
            if (CL_SUCCESS != trust_ret) {
                cli_mark_scan_incomplete(ctx, "file-inspection callback trust update failed");
                status = trust_ret;
            }

            break;
        }
        case CL_VIRUS:
            cli_dbgmsg("dispatch_file_inspection_callback: file blocked by callback\n");
            append_ret = cli_append_virus(ctx, "Detected.By.Callback.Inspection");
            if (append_ret != CL_SUCCESS) {
                if (append_ret != CL_VIRUS && append_ret != CL_VERIFIED && append_ret != CL_BREAK) {
                    cli_mark_scan_incomplete(ctx, "file-inspection callback alert could not be recorded");
                }
                status = append_ret;
            }
            break;
        case CL_SUCCESS:
            // No action requested by callback. Keep scanning.
            break;
        default:
            cli_mark_scan_incomplete(ctx, "file-inspection callback returned an unexpected status");
            cli_warnmsg("dispatch_file_inspection_callback: preserving callback return code %d\n", status);
    }

done:

    CLI_FREE_AND_SET_NULL(ancestors);
    return status;
}

static cl_error_t dispatch_prescan_callback(clcb_pre_scan cb, cli_ctx *ctx, const char *filetype, bool pre_cache)
{
    cl_error_t status = CL_SUCCESS;
    cl_error_t append_ret;

    if (cb) {
        perf_start(ctx, PERFT_PRECB);
        status = cb(fmap_fd(ctx->fmap), filetype, ctx->cb_ctx);
        perf_stop(ctx, PERFT_PRECB);

        switch (status) {
            case CL_BREAK: {
                const char *source = pre_cache ? "legacy pre-cache application callback"
                                               : "legacy pre-scan application callback";

                cli_dbgmsg("dispatch_prescan_callback: file allowed by callback\n");

                // Remove any evidence for this layer and set the verdict to trusted.
                {
                    cl_error_t trust_ret = cli_trust_this_layer(ctx, source);

                    if (CL_SUCCESS != trust_ret) {
                        cli_mark_scan_incomplete(ctx, "pre-scan callback trust update failed");
                        status = trust_ret;
                    } else {
                        status = CL_VERIFIED;
                    }
                }
            } break;
            case CL_VIRUS: {
                const char *alert_name = pre_cache ? "Detected.By.Callback.PreCache"
                                                   : "Detected.By.Callback.PreScan";

                cli_dbgmsg("dispatch_prescan_callback: file blocked by callback\n");

                append_ret = cli_append_virus(ctx, alert_name);
                if (append_ret != CL_SUCCESS) {
                    if (append_ret != CL_VIRUS && append_ret != CL_VERIFIED && append_ret != CL_BREAK) {
                        cli_mark_scan_incomplete(ctx, "pre-scan callback alert could not be recorded");
                    }
                    status = append_ret;
                }
            } break;
            case CL_SUCCESS:
                // No action requested by callback. Keep scanning.
                break;
            default:
                cli_mark_scan_incomplete(ctx, "pre-scan callback returned an unexpected status");
                cli_warnmsg("dispatch_prescan_callback: preserving callback return code %d\n", status);
        }
    }

    return status;
}

static cl_error_t calculate_fuzzy_image_hash(cli_ctx *ctx, cli_file_t type)
{
    cl_error_t status          = CL_EPARSE;
    cl_error_t metadata_status = CL_SUCCESS;
    image_fuzzy_hash_t hash    = {0};
    json_object *header        = NULL;

    FFIError *fuzzy_hash_calc_error = NULL;

    if (SCAN_COLLECT_METADATA && (NULL != ctx->this_layer_metadata_json)) {
        if (NULL == (header = cli_jsonobj(ctx->this_layer_metadata_json, "ImageFuzzyHash"))) {
            cli_errmsg("Failed to allocate ImageFuzzyHash JSON object\n");
            cli_mark_scan_incomplete(ctx, "image fuzzy hash metadata could not be allocated");
            status = CL_EMEM;
            goto done;
        }
    }

    status = fuzzy_hash_calculate_image_fmap(ctx->fmap, ctx, hash.hash, 8, &fuzzy_hash_calc_error);
    if (status != CL_SUCCESS) {
        cli_dbgmsg("Failed to calculate image fuzzy hash for %s: %s\n",
                   cli_ftname(type),
                   ffierror_fmt(fuzzy_hash_calc_error));
        cli_mark_scan_incomplete(ctx, "image fuzzy hash calculation did not complete");

        if (SCAN_COLLECT_METADATA && (NULL != header)) {
            cl_error_t json_status = cli_jsonstr(header, "Error", ffierror_fmt(fuzzy_hash_calc_error));
            if (json_status != CL_SUCCESS) {
                cli_mark_scan_incomplete(ctx, "image fuzzy hash metadata JSON could not be recorded");
                metadata_status = cli_merge_scan_status(metadata_status, json_status);
            }
        }

        goto done;
    }

    if (SCAN_COLLECT_METADATA && (NULL != header)) {
        char hashstr[17];
        snprintf(hashstr, 17, "%02x%02x%02x%02x%02x%02x%02x%02x",
                 hash.hash[0], hash.hash[1], hash.hash[2], hash.hash[3],
                 hash.hash[4], hash.hash[5], hash.hash[6], hash.hash[7]);
        {
            cl_error_t json_status = cli_jsonstr(header, "Hash", hashstr);
            if (json_status != CL_SUCCESS) {
                cli_mark_scan_incomplete(ctx, "image fuzzy hash metadata JSON could not be recorded");
                metadata_status = cli_merge_scan_status(metadata_status, json_status);
            }
        }
    }

    if (metadata_status == CL_SUCCESS) {
        ctx->recursion_stack[ctx->recursion_level].image_fuzzy_hash            = hash;
        ctx->recursion_stack[ctx->recursion_level].calculated_image_fuzzy_hash = true;

        status = CL_SUCCESS;
    }

done:
    if (NULL != fuzzy_hash_calc_error) {
        ffierror_free(fuzzy_hash_calc_error);
    }
    return cli_merge_scan_status(status, metadata_status);
}

/**
 * @brief A unified list of reasons why a scan result inside the magic_scan function
 *        should goto done instead of continuing to parse/scan this layer.
 *
 * These are not reasons why the scan should abort entirely. For that, just check ctx->abort_scan.
 *
 * @param ctx        The scan context.
 * @param result_in  The result to compare.
 * @param result_out The result that magic_scan should return.
 * @return true      We found a reason to goto done.
 * @return false     The scan must go on.
 */
static bool configured_limit_alert_is_visible(const cli_ctx *ctx)
{
    static const char prefix[]         = "Heuristics.Limits.Exceeded.";
    static const IndicatorType types[] = {
        IndicatorType_Strong,
        IndicatorType_PotentiallyUnwanted,
    };
    cl_verdict_t verdict;
    size_t type_index;

    if ((NULL == ctx) ||
        !ctx->limit_exceeded ||
        (NULL == ctx->options) ||
        !(ctx->options->heuristic & CL_SCAN_HEURISTIC_EXCEEDS_MAX) ||
        (NULL == ctx->recursion_stack) ||
        (ctx->recursion_level >= ctx->recursion_stack_size)) {
        return false;
    }

    /* A child limit indicator may already have been copied into the parent's
     * evidence before the parent verdict is refreshed. Match the actual limit
     * name so an unrelated PUA cannot hide an incomplete scan whose limit
     * alert was filtered by an application callback. */
    if (NULL != ctx->this_layer_evidence) {
        for (type_index = 0; type_index < sizeof(types) / sizeof(types[0]); type_index++) {
            size_t indicator_index;
            size_t count = evidence_num_indicators_type(ctx->this_layer_evidence, types[type_index]);

            for (indicator_index = 0; indicator_index < count; indicator_index++) {
                const char *name = evidence_get_indicator(
                    ctx->this_layer_evidence,
                    types[type_index],
                    indicator_index,
                    NULL,
                    NULL);

                if ((NULL != name) && (0 == strncmp(name, prefix, sizeof(prefix) - 1))) {
                    return true;
                }
            }
        }

        return false;
    }

    /* Focused policy users may provide a finalized verdict without retaining
     * an evidence object. Real scans take the evidence path above. */
    verdict = ctx->recursion_stack[ctx->recursion_level].verdict;
    return (CL_VERDICT_STRONG_INDICATOR == verdict) ||
           (CL_VERDICT_POTENTIALLY_UNWANTED == verdict);
}

static bool cli_parser_result_allows_raw_fallback(cl_error_t result)
{
    switch (result) {
        case CL_SUCCESS:
        case CL_ERROR:
        case CL_EOPEN:
        case CL_ECREAT:
        case CL_EACCES:
        case CL_EMAP:
        case CL_EFORMAT:
        case CL_EPARSE:
        case CL_EREAD:
        case CL_EUNPACK:
        case CL_EMAXREC:
        case CL_EMAXSIZE:
        case CL_EMAXFILES:
            return true;
        default:
            return false;
    }
}

bool cli_scan_status_is_critical(cl_error_t status)
{
    switch (status) {
        case CL_VIRUS:
        case CL_ETIMEOUT:
        case CL_EUNLINK:
        case CL_ESTAT:
        case CL_ESEEK:
        case CL_EWRITE:
        case CL_EDUP:
        case CL_ETMPFILE:
        case CL_ETMPDIR:
        case CL_ERESOURCE:
        case CL_EMEM:
            return true;
        default:
            return false;
    }
}

/* Sequential parser passes must not replace a specific earlier parser error
 * with a later clean result. A later detection or critical resource failure
 * remains stronger than an earlier format/read error. */
cl_error_t cli_merge_scan_status(cl_error_t prior, cl_error_t current)
{
    if (prior == CL_VIRUS || current == CL_VIRUS)
        return CL_VIRUS;

    if (cli_scan_status_is_critical(current))
        return current;
    if (cli_scan_status_is_critical(prior))
        return prior;

    if (prior == CL_SUCCESS || prior == CL_VERIFIED || prior == CL_BREAK)
        return current;
    if (current == CL_SUCCESS || current == CL_VERIFIED || current == CL_BREAK)
        return prior;

    /* Preserve the first specific non-critical parser/decoder status. */
    return prior;
}

bool cli_scan_result_should_halt(cli_ctx *ctx, cl_error_t result_in, cl_error_t *result_out)
{
    bool halt_scan = false;

    if (NULL == ctx || NULL == result_out) {
        cli_dbgmsg("Invalid arguments for file scan result check.\n");
        halt_scan = true;
        goto done;
    }

    if (cli_scan_residency_guard(ctx) != CL_SUCCESS) {
        *result_out = result_in == CL_VIRUS ? CL_VIRUS : CL_ERESOURCE;
        if (ctx->recursion_stack && ctx->recursion_level < ctx->recursion_stack_size &&
            ctx->recursion_stack[ctx->recursion_level].verdict == CL_VERDICT_STRONG_INDICATOR)
            *result_out = CL_VIRUS;
        return true;
    }

    /* A strong detection remains the public result when only its required
     * metadata/report bookkeeping ran out of memory. The scan is still
     * incomplete and non-cacheable; CL_EMEM remains visible in the report's
     * incomplete reason. PUA-only outcomes retain the critical resource
     * status because they are not equivalent to a confirmed detection. */
    if (result_in == CL_EMEM && ctx->recursion_stack != NULL &&
        ctx->recursion_level < ctx->recursion_stack_size &&
        ctx->recursion_stack[ctx->recursion_level].verdict == CL_VERDICT_STRONG_INDICATOR) {
        halt_scan   = true;
        *result_out = CL_VIRUS;
        goto done;
    }

    /* Detections and critical I/O/resource failures retain precedence over
     * sticky policy state accumulated while unwinding the scan. */
    switch (result_in) {
        case CL_VIRUS:
        case CL_EUNLINK:
        case CL_ESTAT:
        case CL_ESEEK:
        case CL_EWRITE:
        case CL_EDUP:
        case CL_ETMPFILE:
        case CL_ETMPDIR:
        case CL_ERESOURCE:
        case CL_EMEM:
            cli_dbgmsg("Descriptor[%d]: halting after file scan because: %s\n", fmap_fd(ctx->fmap), cl_strerror(result_in));
            halt_scan   = true;
            *result_out = result_in;
            goto done;
        default:
            break;
    }

    /* A timeout is terminal even if an earlier parser also marked the scan
     * incomplete. Keep the more specific timeout result while unwinding. */
    if (ctx->scan_timed_out || result_in == CL_ETIMEOUT) {
        cli_dbgmsg("Descriptor[%d]: halting timed-out scan\n", fmap_fd(ctx->fmap));
        halt_scan   = true;
        *result_out = CL_ETIMEOUT;
        goto done;
    }

    /* Parser and decoder entry points historically returned these statuses
     * without always setting the shared sticky state themselves. Treating
     * them as advisory allowed a later raw pass to turn a confirmed,
     * partially inspected layer into a clean result. Preserve the specific
     * status while making the omission visible to the report and cache policy. */
    if (!ctx->scan_incomplete &&
        (result_in == CL_ERROR || result_in == CL_EOPEN || result_in == CL_ECREAT ||
         result_in == CL_EACCES || result_in == CL_EMAP || result_in == CL_EFORMAT ||
         result_in == CL_EPARSE || result_in == CL_EREAD || result_in == CL_EUNPACK)) {
        cli_mark_scan_incomplete(ctx,
                                 (result_in == CL_ERROR)
                                     ? "parser or decoder returned an unspecified error"
                                     : "parser or decoder returned an operational or incomplete error");
    }

    /* A recursion-limit skip applies only to the child that could not be
     * entered. While unwinding a nested layer, normalize that one result so
     * the parent container can continue scanning independent siblings. The
     * sticky incomplete state and exact limit cause remain attached to the
     * root scan, where they become CL_EMAXREC if no later detection wins. */
    if (ctx->scan_incomplete &&
        ctx->recursion_level > 0 &&
        ctx->limit_exceeded_result == CL_EMAXREC &&
        (result_in == CL_SUCCESS || result_in == CL_EMAXREC)) {
        cli_dbgmsg("Descriptor[%d]: continuing parent scan after nested recursion-limit skip\n", fmap_fd(ctx->fmap));
        *result_out = CL_SUCCESS;
        goto done;
    }

    /* AlertExceedsMax represents the incomplete scan as a detection. Preserve
     * that API contract only when the indicator actually remains visible; an
     * ignored/filtered alert still falls through to a fail-visible error. */
    if (ctx->scan_incomplete && configured_limit_alert_is_visible(ctx)) {
        cli_dbgmsg("Descriptor[%d]: halting after a detection-visible configured limit\n", fmap_fd(ctx->fmap));
        halt_scan   = true;
        *result_out = CL_SUCCESS;
        goto done;
    }

    /* A skipped required subsystem is not equivalent to a malformed optional
     * container. Preserve an observable non-clean result all the way to the
     * public scan API, unless a detection is already being reported. Retain a
     * specific configured-limit result while it is still available; use the
     * generic incomplete-scan error only after a parser has discarded it. */
    if (ctx->scan_incomplete && result_in != CL_VIRUS) {
        cli_dbgmsg("Descriptor[%d]: halting incomplete scan\n", fmap_fd(ctx->fmap));
        halt_scan = true;
        switch (result_in) {
            case CL_EMAXREC:
            case CL_EMAXSIZE:
            case CL_EMAXFILES:
                *result_out = result_in;
                break;
            case CL_EFORMAT:
            case CL_EPARSE:
            case CL_EREAD:
            case CL_EUNPACK:
            case CL_EARG:
            case CL_EOPEN:
            case CL_ECREAT:
            case CL_EACCES:
            case CL_EMAP:
            case CL_ERROR:
                *result_out = result_in;
                break;
            default:
                switch (ctx->limit_exceeded_result) {
                    case CL_EMAXREC:
                    case CL_EMAXSIZE:
                    case CL_EMAXFILES:
                        *result_out = ctx->limit_exceeded_result;
                        break;
                    default:
                        *result_out = CL_EPARSE;
                        break;
                }
                break;
        }
        goto done;
    }

    /* abort_scan is sticky because parsers may lose a terminal status while
     * unwinding. It is also used for an application-requested CL_BREAK and for
     * a non-allmatch detection. A timeout was handled above; other sticky
     * aborts stop this layer without being exposed as an error. */
    if (ctx->abort_scan && result_in != CL_VIRUS) {
        cli_dbgmsg("Descriptor[%d]: halting application-requested or completed scan\n", fmap_fd(ctx->fmap));
        halt_scan   = true;
        *result_out = CL_SUCCESS;
        goto done;
    }

    switch (result_in) {
        case CL_ETIMEOUT:
            cli_dbgmsg("Descriptor[%d]: halting after file scan because: %s\n", fmap_fd(ctx->fmap), cl_strerror(result_in));
            halt_scan   = true;
            *result_out = CL_ETIMEOUT;
            break;

        /*
         * Reasons to halt the scan but report a successful scan.
         */

        // If the file was determined to be trusted, then we can stop scanning this layer. (Ex: EXE with a valid Authenticode sig.)
        // Convert CL_VERIFIED to CL_SUCCESS because we don't want to propagate the CL_VERIFIED return code up to the caller.
        // If we didn't, a trusted file could cause a larger archive containing non-trustworthy files to be trusted.
        case CL_VERIFIED:
            cli_dbgmsg("Descriptor[%d]: halting after file scan because: %s\n", fmap_fd(ctx->fmap), cl_strerror(result_in));
            halt_scan   = true;
            *result_out = CL_SUCCESS;
            break;

        /*
         * All other results must not halt the scan.
         */

        // Nothing to do.
        case CL_SUCCESS:

        // A configured-limit skip is sticky scan_incomplete and was handled
        // above. These remain non-halting only for callers that use a MAX code
        // as an advisory result without having skipped required content.
        case CL_EMAXREC:
        case CL_EMAXSIZE:
        case CL_EMAXFILES:

        // Parser/decoder errors are made sticky above, then become fail-visible
        // here unless a stronger detection or terminal resource result won.
        case CL_EFORMAT:
        case CL_EPARSE:
        case CL_EREAD:
        case CL_EUNPACK:

        default:
            cli_dbgmsg("Descriptor[%d]: Continuing after file scan resulted with: %s\n",
                       fmap_fd(ctx->fmap), cl_strerror(result_in));
            *result_out = CL_SUCCESS;
    }

done:
    return halt_scan;
}

/**
 * @brief Log a long string without truncating it through cli_dbgmsg().
 *
 * @param string The string to log.
 */
static void debug_log_long_string(const char *string)
{
    const size_t chunk_size = 4096;
    size_t len;
    size_t offset;

    if (NULL == string) {
        goto done;
    }

    len = strlen(string);
    if (0 == len) {
        cli_dbgmsg("\n");
        goto done;
    }

    for (offset = 0; offset < len;) {
        const char *chunk   = string + offset;
        size_t remaining    = len - offset;
        size_t chunk_len    = (remaining < chunk_size) ? remaining : chunk_size;
        const char *newline = memchr(chunk, '\n', chunk_len);

        if (NULL != newline) {
            chunk_len = (size_t)(newline - chunk) + 1;
            cli_dbgmsg("%.*s", (int)chunk_len, chunk);
        } else {
            cli_dbgmsg("%.*s\n", (int)chunk_len, chunk);
        }

        offset += chunk_len;
    }

done:
    return;
}

/**
 * @brief Get the verdict for the current layer based on evidence.
 *
 * @param ctx The scan context.
 *
 * @return The current layer verdict.
 */
static cl_verdict_t get_layer_verdict_from_evidence(cli_ctx *ctx)
{
    cl_verdict_t verdict = CL_VERDICT_NOTHING_FOUND;

    if (ctx == NULL) {
        goto done;
    }

    if (CL_VERDICT_TRUSTED == ctx->recursion_stack[ctx->recursion_level].verdict) {
        verdict = CL_VERDICT_TRUSTED;
        goto done;
    }

    if (0 < evidence_num_indicators_type(ctx->this_layer_evidence, IndicatorType_Strong)) {
        verdict = CL_VERDICT_STRONG_INDICATOR;
    } else if (0 < evidence_num_indicators_type(ctx->this_layer_evidence, IndicatorType_PotentiallyUnwanted)) {
        verdict = CL_VERDICT_POTENTIALLY_UNWANTED;
    }

done:
    return verdict;
}

/**
 * @brief Update the verdict for the current layer based on evidence.
 *
 * @param ctx The scan context.
 */
static void update_layer_verdict_from_evidence(cli_ctx *ctx)
{
    if (ctx == NULL) {
        goto done;
    }

    /*
     * Trusted layers discard local evidence. Other layers derive their verdict
     * from the evidence collected while scanning.
     */
    if (CL_VERDICT_TRUSTED == ctx->recursion_stack[ctx->recursion_level].verdict) {
        if (NULL != ctx->recursion_stack[ctx->recursion_level].evidence) {
            evidence_free(ctx->recursion_stack[ctx->recursion_level].evidence);
            ctx->recursion_stack[ctx->recursion_level].evidence = NULL;
            ctx->this_layer_evidence                            = NULL;
        }
    } else {
        ctx->recursion_stack[ctx->recursion_level].verdict = get_layer_verdict_from_evidence(ctx);
    }

done:
    return;
}

/**
 * @brief Add the root file type metadata alias used by legacy metadata scans.
 *
 * @param ctx The scan context.
 *
 * @pre Caller has confirmed that root metadata collection is active for a
 *      valid root scan context.
 *
 * @return CL_SUCCESS on success, or an error code on failure.
 */
static cl_error_t set_root_file_type_metadata(cli_ctx *ctx)
{
    cl_error_t status = CL_SUCCESS;
    cl_error_t ret;
    json_object *jobj;
    json_object *root_file_type;

    if (json_object_object_get_ex(ctx->metadata_json, "RootFileType", &root_file_type)) {
        goto done;
    }

    if (json_object_object_get_ex(ctx->metadata_json, "FileType", &jobj)) {
        enum json_type type;
        const char *jstr;

        type = json_object_get_type(jobj);
        if (type == json_type_string) {
            jstr = json_object_get_string(jobj);
            ret  = cli_jsonstr(ctx->metadata_json, "RootFileType", jstr);
            if (ret != CL_SUCCESS) {
                cli_mark_scan_incomplete(ctx, "root file type metadata could not be recorded");
                status = ret;
                goto done;
            }
        }
    }

done:
    return status;
}

/**
 * @brief Run root-layer metadata preclass bytecode hooks.
 *
 * @param ctx The scan context.
 *
 * @pre Caller has confirmed that root metadata collection is active for a
 *      valid root scan context.
 *
 * @return CL_SUCCESS on success, or an error code on failure.
 */
static cl_error_t run_root_metadata_preclass_hook(cli_ctx *ctx)
{
    cl_error_t status         = CL_SUCCESS;
    struct cli_bc_ctx *bc_ctx = NULL;

    bc_ctx = cli_bytecode_context_alloc();
    if (NULL == bc_ctx) {
        cli_errmsg("cli_magic_scan: can't allocate memory for bc_ctx\n");
        cli_mark_scan_incomplete(ctx, "root metadata bytecode hook context could not be allocated");
        status = CL_EMEM;
        goto done;
    }

    cli_bytecode_context_setctx(bc_ctx, ctx);
    status = cli_bytecode_runhook(ctx, ctx->engine, bc_ctx, BC_PRECLASS, ctx->fmap);
    if (CL_BREAK == status) {
        status = CL_SUCCESS;
    }

done:
    if (NULL != bc_ctx) {
        cli_bytecode_context_destroy(bc_ctx);
    }

    return status;
}

/**
 * @brief Scan the serialized root metadata JSON for legacy preclass support.
 *
 * @param ctx The scan context.
 *
 * @pre Caller has confirmed that root metadata collection is active for a
 *      valid root scan context.
 *
 * @return CL_SUCCESS on success, or an error code on failure.
 */
static cl_error_t scan_root_metadata_json_preclass(cli_ctx *ctx)
{
    cl_error_t status = CL_SUCCESS;
    const char *jstring;
    struct cli_matcher *iroot;
    uint32_t saved_general;

    iroot = ctx->engine->root[13];
    if ((NULL == iroot) ||
        !(iroot->ac_lsigs || iroot->ac_patterns || iroot->pcre_metas)) {
        goto done;
    }

#ifdef JSON_C_TO_STRING_NOSLASHESCAPE
    jstring = json_object_to_json_string_ext(ctx->metadata_json, JSON_C_TO_STRING_PRETTY | JSON_C_TO_STRING_NOSLASHESCAPE);
#else
    jstring = json_object_to_json_string_ext(ctx->metadata_json, JSON_C_TO_STRING_PRETTY);
#endif
    if (NULL == jstring) {
        cli_errmsg("cli_magic_scan: no memory for json serialization.\n");
        cli_mark_scan_incomplete(ctx, "root metadata JSON could not be serialized");
        status = CL_EMEM;
        goto done;
    }

    cli_dbgmsg("cli_magic_scan: running deprecated preclass bytecodes for target type 13\n");
    saved_general = ctx->options->general;
    ctx->options->general &= ~CL_SCAN_GENERAL_COLLECT_METADATA;
    status                = cli_magic_scan_buff(jstring, strlen(jstring), ctx, NULL, LAYER_ATTRIBUTES_NONE);
    ctx->options->general = saved_general;

done:
    return status;
}

static bool scanners_hash_to_hex(const uint8_t *hash, size_t hash_len,
                                 char *output, size_t output_size)
{
    static const char hex_digits[] = "0123456789abcdef";
    size_t i;

    if (NULL == hash || NULL == output || 0 == output_size ||
        hash_len > (output_size - 1) / 2) {
        return false;
    }

    for (i = 0; i < hash_len; i++) {
        output[i * 2]     = hex_digits[(hash[i] >> 4) & 0x0f];
        output[i * 2 + 1] = hex_digits[hash[i] & 0x0f];
    }
    output[hash_len * 2] = '\0';
    return true;
}

/* A child's clean publication must not outrun required verification of its
 * consumed ancestors. Borrowed slices resolve only to their canonical owner;
 * the verifier deliberately refuses while any such headers remain retained.
 * Scan recursion is serialized; no reader/pointer certificate is inferred. */
static cl_error_t cli_verify_consumed_cache_roots_ordinary(cli_ctx *ctx)
{
    uint32_t level, prior;
    fmap_t *map, *root, *previous;
    fmap_t *current_root = NULL;
    cl_error_t result;
    /* Check the active map independently: external internal-API callers may
     * not have mirrored ctx->fmap into the current stack slot. */
    if (fmap_has_consumed_ram(ctx->fmap)) {
        current_root = ctx->fmap->aging_owner;
        if (!fmap_has_consumed_ram(current_root))
            return CL_EREAD;
        result = fmap_verify_consumed_ram_remaining(current_root);
        if (result != CL_SUCCESS)
            return result;
    }
    for (level = 0; level <= ctx->recursion_level; ++level) {
        map = ctx->recursion_stack[level].fmap;
        if (!fmap_has_consumed_ram(map))
            continue;
        root = map->aging_owner;
        if (!fmap_has_consumed_ram(root))
            return CL_EREAD;
        if (root == current_root)
            continue;
        /* Verify each shared root once at this publication boundary. */
        for (prior = 0; prior < level; ++prior) {
            previous = ctx->recursion_stack[prior].fmap;
            if (fmap_has_consumed_ram(previous) && previous->aging_owner == root)
                break;
        }
        if (prior != level)
            continue;
        result = fmap_verify_consumed_ram_remaining(root);
        if (result != CL_SUCCESS)
            return result;
    }
    return CL_SUCCESS;
}

/* Stack supplies the exact active outer-to-inner custody chain. Never treat
 * BUSY as success; the fmap API checks both directions of every actual edge. */
static cl_error_t cli_verify_consumed_cache_roots(cli_ctx *ctx)
{
    fmap_t **owners;
    fmap_t *map, *root;
    size_t count = 0, level, capacity;
    cl_error_t status;
    if (!ctx || !ctx->recursion_stack || ctx->recursion_level >= ctx->recursion_stack_size)
        return CL_EARG;
    capacity = (size_t)ctx->recursion_level + 2;
    if (capacity < ctx->recursion_level || capacity > SIZE_MAX / sizeof(*owners))
        return CL_ERESOURCE;
    /* Ordinary and single-owner calls retain their conservative verifier
     * without introducing a new allocation/failure into that path. */
    root = NULL;
    for (level = 0; level <= ctx->recursion_level; ++level) {
        map = ctx->recursion_stack[level].fmap;
        if (fmap_has_consumed_ram(map) && map->aging_owner != root) {
            root = map->aging_owner;
            ++count;
        }
    }
    if (fmap_has_consumed_ram(ctx->fmap) && ctx->fmap->aging_owner != root)
        ++count;
    if (count <= 1)
        return cli_verify_consumed_cache_roots_ordinary(ctx);
    count = 0;
    owners = cli_max_calloc(capacity, sizeof(*owners));
    if (!owners)
        return CL_EMEM;
    for (level = 0; level <= ctx->recursion_level; ++level) {
        map = ctx->recursion_stack[level].fmap;
        if (!fmap_has_consumed_ram(map))
            continue;
        root = map->aging_owner;
        if (!fmap_has_consumed_ram(root)) {
            free(owners);
            return CL_EREAD;
        }
        if (!count || owners[count - 1] != root)
            owners[count++] = root;
    }
    if (fmap_has_consumed_ram(ctx->fmap)) {
        root = ctx->fmap->aging_owner;
        if (!count || owners[count - 1] != root)
            owners[count++] = root;
    }
    status = count > 1 ? fmap_verify_consumed_ram_active_chain(owners, count) :
                        cli_verify_consumed_cache_roots_ordinary(ctx);
    free(owners);
    return status;
}

/* R20: postwork health, NOT raw byte availability or matcher completion.
 * Original metadata can reach this only after the R17 transaction; unknown
 * callback/configuration scope must not run post-mutation application code. */
static bool cli_consumed_postwork_guard_failed(cli_ctx *ctx)
{
    struct fmap_original_transition original;
    cl_error_t status;
    if (fmap_original_ancestor_state(ctx->fmap) != FMAP_ORIGINAL_METADATA)
        return fmap_owned_read_guard_failed(ctx->fmap);
    if (!ctx->engine || !ctx->options || !ctx->report || !ctx->recursion_stack ||
        ctx->recursion_stack_size == 0 || ctx->recursion_level != 0 ||
        ctx->recursion_stack[0].fmap != ctx->fmap ||
        ctx->recursion_stack[0].type != CL_TYPE_ZIP ||
        ctx->recursion_stack[0].attributes != LAYER_ATTRIBUTES_NONE ||
        ctx->options->parse != 8191U ||
        (ctx->options->general & CL_SCAN_GENERAL_COLLECT_METADATA) ||
        ctx->engine->keeptmp || !cli_ram_consumed_profile_allows_final_readers(ctx) ||
        !cli_deferred_root_engine_programs_absent(ctx->engine)) {
        /* Existing dedicated worker containment only, never a generic host
         * abort or permission to invoke newly installed arbitrary callbacks. */
        (void)fmap_consumed_worker_quarantine(FMAP_Q_SCOPE_BREACH);
        return true;
    }
    status = fmap_original_transition_snapshot(ctx->fmap,
        &ctx->report->deferred_root_binding, &original);
    return status != CL_SUCCESS ||
        original.member_state != FMAP_TRANSITION_MEMBER_CLOSED_VERIFIED;
}

cl_error_t cli_magic_scan(cli_ctx *ctx, cli_file_t type)
{
    cl_error_t status = CL_SUCCESS;
    cl_error_t ret    = CL_SUCCESS;
    cl_error_t normalized_status = CL_SUCCESS;

    cl_error_t cache_check_result      = CL_VIRUS;
    cl_verdict_t verdict_at_this_level = CL_VERDICT_NOTHING_FOUND;

    bool cache_enabled              = true;
    bool defer_consumed_view_cache  = false;
    bool raw_scan_completed         = false;
    bool experimental_deferred_ram_zip = false;
    bool r6_selected = false;
    struct cli_deferred_zip_plan r6_plan;
    struct cli_deferred_root *r6_stage = NULL;
    cl_scan_report_t *r6_report = NULL;
    struct cli_deferred_flow r6_flow;
    cl_error_t r6_operation = CL_SUCCESS;
    cl_error_t r6_matcher = CL_SUCCESS;
    cli_file_t dettype              = CL_TYPE_ANY;
    uint8_t typercg                 = 1;
    bitset_t *old_hook_lsig_matches = NULL;
    const char *filetype;

    if (ctx == NULL)
        return CL_ENULLARG;

    if (!ctx->engine) {
        cli_errmsg("CRITICAL: engine == NULL\n");
        status = CL_ENULLARG;
        goto early_ret;
    }

    if (ctx->fmap == NULL) {
        cli_mark_scan_incomplete(ctx, "Scan input map is unavailable");
        status = CL_EPARSE;
        goto early_ret;
    }

    /* cli_magic_scan() is exported for library integrations, and its parser
     * dispatch reads the current layer before any parser-specific admission.
     * Do not let a caller with a valid engine/map but no usable recursion
     * state turn malformed scan state into an out-of-bounds dereference. */
    status = cli_magic_scan_validate_recursion_state(ctx, "cli_magic_scan");
    if (status != CL_SUCCESS) {
        goto early_ret;
    }

    /* This marker belongs to the current logical object. Do not let a
     * completed parent's full-subject PCRE release label a nested object's
     * later parser-dispatch sample. */
    ctx->largefile_pcre_subject_released = false;
    largefile_pcre_phase_dbg(ctx, "scan-start", ctx->fmap->len, false);

    status = cli_magic_scan_validate_options(ctx, "cli_magic_scan");
    if (status != CL_SUCCESS) {
        goto early_ret;
    }

    if (!(ctx->engine->dboptions & CL_DB_COMPILED)) {
        cli_errmsg("CRITICAL: engine not compiled\n");
        status = CL_EMALFDB;
        goto early_ret;
    }

    /* R6 capability refusal precedes limits/callbacks/raw work; no option or
     * rule is disabled to admit an otherwise unsafe engine/profile. */
    status=cli_deferred_zip_r6_select(ctx,&r6_selected);
    if (status!=CL_SUCCESS) {
        cli_mark_scan_incomplete(ctx,"R6 unsupported engine/profile/reader capability");
        goto early_ret;
    }

    /* Normalized and handler-retyped views inherit the current logical
     * object. Their bytes are charged by cli_scan_fmap() as matcher work;
     * only a real root or extracted/decompressed child consumes logical
     * MaxScanSize/MaxFiles accounting here. */
    if (ctx->recursion_stack[ctx->recursion_level].attributes &
        (LAYER_ATTRIBUTES_NORMALIZED | LAYER_ATTRIBUTES_RETYPED))
        status = cli_checktimelimit(ctx);
    else
        status = cli_updatelimits(ctx, ctx->fmap->len);
    if (status != CL_SUCCESS) {
        /* cli_updatelimits() marks configured-limit skips incomplete. Keep
         * its specific error (or the detection-visible AlertExceedsMax
         * compatibility result) instead of returning an uncacheable clean. */
        (void)cli_scan_result_should_halt(ctx, status, &status);
        cli_dbgmsg("cli_magic_scan: returning %d %s (no post, no cache)\n", status, __AT__);
        goto early_ret;
    }

    if (ctx->fmap->len == 0) {
        status = CL_SUCCESS;
        cli_dbgmsg("cli_magic_scan: Empty file has no bytes to match.\n");
        goto early_ret;
    }

    cli_scan_report_note_parser_operation(ctx->report);

    if (type == CL_TYPE_PART_ANY) {
        typercg = 0;
    }

    /*
     * Determine if caching is enabled.
     * The application may have specifically disabled caching. Also, if the application never loaded any signatures,
     * then the cache will be NULL and caching will also be disabled.
     */
    if ((ctx->engine->engine_options & ENGINE_OPTIONS_DISABLE_CACHE) ||
        (ctx->engine->cache == NULL)) {
        cache_enabled = false;
    }

    /* A borrowed Stored view cannot publish a clean cache entry while its
     * alias is live: the root verification barrier deliberately requires no
     * outstanding aliases. Do not weaken that barrier or interpret BUSY as
     * success. Scan the child normally without cache lookup/publication; its
     * caller checks CRC and closes the alias, then the root verifies remaining
     * witnesses after all descendants unwind and again at checked close. */
    if (cli_ram_stored_view_required(ctx) && fmap_has_consumed_ram(ctx->fmap) &&
        ctx->fmap != ctx->fmap->aging_owner) {
        struct fmap_consumed_view_observation view;
        if (!fmap_observe_consumed_view(ctx->fmap, 0, ctx->fmap->len, &view)) {
            cli_mark_scan_incomplete(ctx, "Stored view cache deferral lacks a stable pinned range");
            status = CL_EREAD;
            goto early_ret;
        }
        cache_enabled = false;
        defer_consumed_view_cache = true;
        ctx->fmap->dont_cache_flag = true;
        cli_dbgmsg("RAM_STORED_MEMBER event=cache_deferred root_offset=" STDu64
                   " bytes=" STDu64 " references=" STDu64 "\n",
                   view.root_offset, view.length, view.references);
    }

    /*
     * Perform file typing from the start of the file.
     */
    perf_start(ctx, PERFT_FT);
    if ((type == CL_TYPE_ANY) || type == CL_TYPE_PART_ANY) {
        type = cli_determine_fmap_type(ctx, type);
    }
    perf_stop(ctx, PERFT_FT);
    if (type == CL_TYPE_ERROR) {
        status = CL_EREAD;
        cli_mark_scan_incomplete(ctx, "file type detection could not read the input completely");
        cli_dbgmsg("cli_magic_scan: cli_determine_fmap_type returned CL_TYPE_ERROR\n");
        cli_dbgmsg("cli_magic_scan: returning %d %s (no post, no cache)\n", status, __AT__);
        goto early_ret;
    }

    /* Known-size budget admission is intentionally earlier than parser
     * configuration validation, while file typing is allowed to report a
     * real input-read failure first. Admissible, successfully classified
     * inputs still require a complete dynamic configuration before dispatch. */
    status = cli_magic_scan_validate_dconf(ctx, "cli_magic_scan");
    if (status != CL_SUCCESS) {
        goto early_ret;
    }

    filetype = cli_ftname(type);

    if (type == CL_TYPE_IGNORED) {
        cli_mark_scan_incomplete(ctx, "recognized ignored file type parser is unsupported");
        status = CL_EPARSE;
    }
    if ((type == CL_TYPE_RAR || type == CL_TYPE_RARSFX) && !have_rar) {
        cli_mark_scan_incomplete(ctx, "RAR parser backend is unavailable");
        status = CL_EPARSE;
    }

    /* set current layer to the type we found */
    ret = cli_recursion_stack_change_type(ctx, type, true /* ? */);
    if (CL_SUCCESS != ret) {
        cli_dbgmsg("cli_magic_scan: cli_recursion_stack_change_type returned %d\n", ret);
        // We must go to done here (and not early_ret), because `ret` needs to be tidied up before returning.
        status = ret;
        goto done;
    }

    if (r6_selected) {
        if (type!=CL_TYPE_ZIP) {
            cli_mark_scan_incomplete(ctx,"R6 supports only a canonical single Stored ZIP64 root");
            status=CL_ERESOURCE;goto done;
        }
        status=cli_deferred_zip_r6_plan(ctx,&r6_plan);
        if (status!=CL_SUCCESS) {
            cli_mark_scan_incomplete(ctx,"R6 single Stored ZIP64 metadata admission refused");
            goto done;
        }
    }

    /*
     * Run the pre_hash callback.
     */
    ret = cli_dispatch_scan_callback(ctx, CL_SCAN_CALLBACK_PRE_HASH);
    if (CL_SUCCESS != ret) {
        status = ret;
        goto done;
    }

    /*
     * Run the deprecated pre_cache callback.
     */
    ret = dispatch_prescan_callback(ctx->engine->cb_pre_cache, ctx, filetype, true /* pre_cache */);
    if (CL_SUCCESS != ret) {
        status = ret;
        goto done;
    }

    /*
     * Run the deprecated file_inspection callback.
     */
    ret = dispatch_file_inspection_callback(ctx->engine->cb_file_inspection, ctx, filetype);
    if (CL_SUCCESS != ret) {
        status = ret;
        goto done;
    }

    /*
     * Record the file hash(es) in the JSON metadata before we do the cache check.
     */
    if (SCAN_COLLECT_METADATA) {
        uint8_t *hash = NULL;
        char hash_string[SHA256_HASH_SIZE * 2 + 1];
        bool need_hash[CLI_HASH_AVAIL_TYPES] = {false};
        cli_hash_type_t hash_type;

        need_hash[CLI_HASH_SHA2_256] = true;
        if (SCAN_COLLECT_METADATA && SCAN_STORE_EXTRA_HASHES) {
            need_hash[CLI_HASH_MD5]  = true;
            need_hash[CLI_HASH_SHA1] = true;
        }

        /* Set fmap to need hash later if required.
         * This is an optimization so we can calculate all needed hashes in one pass. */
        for (hash_type = CLI_HASH_MD5; hash_type < CLI_HASH_AVAIL_TYPES; hash_type++) {
            if (need_hash[hash_type]) {
                ret = fmap_will_need_hash_later(ctx->fmap, hash_type);
                if (CL_SUCCESS != ret) {
                    cli_dbgmsg("cli_magic_scan: Failed to set fmap to need the %s hash later\n", cli_hash_name(hash_type));
                    status = ret;
                    goto done;
                }
            }
        }

        for (hash_type = CLI_HASH_MD5; hash_type < CLI_HASH_AVAIL_TYPES; hash_type++) {
            if (need_hash[hash_type]) {
                size_t hash_len = cli_hash_len(hash_type);

                /* If we need a hash, we will calculate it now */
                ret = fmap_get_hash_ctx(ctx->fmap, &hash, hash_type, ctx);
                if (CL_SUCCESS != ret || hash == NULL) {
                    cli_dbgmsg("cli_magic_scan: Failed to get a hash for the current fmap.\n");
                    cli_mark_scan_incomplete(ctx, "file metadata hash could not be calculated completely");
                    status = (CL_SUCCESS == ret) ? CL_EREAD : ret;
                    goto done;
                }

                /* Convert hash to string */
                if (!scanners_hash_to_hex(hash, hash_len, hash_string, sizeof(hash_string))) {
                    cli_errmsg("cli_magic_scan: invalid hash length for metadata JSON\n");
                    cli_mark_scan_incomplete(ctx, "file metadata hash could not be encoded");
                    status = CL_EREAD;
                    goto done;
                }

                ret = cli_jsonstr(ctx->this_layer_metadata_json, cli_hash_name(hash_type), hash_string);
                if (ret != CL_SUCCESS) {
                    cli_dbgmsg("cli_magic_scan: Failed to store the %s hash in the metadata JSON.\n", cli_hash_name(hash_type));
                    cli_mark_scan_incomplete(ctx, "file metadata hash could not be recorded");
                    status = ret;
                    goto done;
                }
            }
        }
    }

    /*
     * Check if we've already scanned this file before.
     */
    if (fmap_owned_read_guard_failed(ctx->fmap))
        cli_mark_scan_incomplete(ctx, "owned fmap read guard rejected a required read");
    if (cache_enabled) {
        perf_start(ctx, PERFT_CACHE);
        cache_check_result = clean_cache_check(ctx);
        perf_stop(ctx, PERFT_CACHE);
    }

    /* A prior required-path failure belongs to the whole scan context. Do not
     * let a clean-cache hit bypass the sticky incomplete result while an
     * enclosing layer is still being unwound. A timed-out context is equally
     * ineligible for a clean fast path. */
    if (cache_enabled && !ctx->scan_incomplete && !ctx->scan_timed_out &&
        (cache_check_result != CL_VIRUS)) {
        status = CL_SUCCESS;
        cli_dbgmsg("cli_magic_scan: returning %d %s (no post, no cache)\n", status, __AT__);
        // We can go to early_ret here, because we know status is CL_SUCCESS, and we obviously add to the cache.
        // This does mean, however, that we do not run the post-scan callback for layers that are cached.
        goto early_ret;
    }

    /* Save off the hook_lsig_matches */
    old_hook_lsig_matches  = ctx->hook_lsig_matches;
    ctx->hook_lsig_matches = NULL;

    /*
     * Run the pre_scan callback.
     */
    ret = cli_dispatch_scan_callback(ctx, CL_SCAN_CALLBACK_PRE_SCAN);
    if (CL_SUCCESS != ret) {
        status = ret;
        goto done;
    }

    /*
     * Run the deprecated pre_scan callback.
     */
    ret = dispatch_prescan_callback(ctx->engine->cb_pre_scan, ctx, filetype, false /* pre_cache */);
    if (CL_SUCCESS != ret) {
        status = ret;
        goto done;
    }

    // If none of the scan options are enabled, then we can skip parsing and just do a raw pattern match.
    // For this check, we don't care if the CL_SCAN_GENERAL_ALLMATCHES option is enabled, hence the `~`.
    if (!((ctx->options->general & ~CL_SCAN_GENERAL_ALLMATCHES) || (ctx->options->parse) || (ctx->options->heuristic) || (ctx->options->mail) || (ctx->options->dev))) {
        /* A recognized type may already have recorded a required parser
         * failure above. Raw-only mode still supplies malware matching, but
         * a clean raw pass must not erase that incomplete status. */
        ret = cli_scan_fmap(ctx, CL_TYPE_ANY, false, NULL, AC_SCAN_VIR, NULL);
        status = cli_merge_scan_status(status, ret);
        // It doesn't matter what was returned, always go to the end after this. Raw mode! No parsing files!
        goto done;
    }

    // We already saved the hook_lsig_matches (above)
    // The ctx one is NULL at present.
    ctx->hook_lsig_matches = cli_bitset_init();
    if (NULL == ctx->hook_lsig_matches) {
        status = CL_EMEM;
        goto done;
    }

    if (ctx->engine->sdb) {
        /*
         * If self protection mechanism enabled, do the scanraw() scan first
         * before extracting with a file type parser.
         */
        cli_dbgmsg("cli_magic_scan: Performing raw scan to pattern match\n");

        cli_ram_archive_trace("sdb-raw-begin", ctx->fmap, 0, ctx->fmap->len);
        ret = scanraw(ctx, type, 0, &dettype);
        cli_ram_archive_trace("sdb-raw-return", ctx->fmap, 0, ctx->fmap->len);

        // Evaluate the result from the scan to see if it end the scan of this layer early,
        // and to decid if we should propagate an error or not.
        if (cli_scan_result_should_halt(ctx, ret, &status)) {
            goto done;
        }
        raw_scan_completed = true;
    }

    /*
     * Run the file type parsers that we normally use before the outer raw
     * scan. The R13 deep-parse boundary is intentionally emitted later,
     * immediately before the post-raw parser dispatch, so it cannot be
     * mistaken for a parser phase that precedes full-subject PCRE.
     */
    perf_nested_start(ctx, PERFT_CONTAINER, PERFT_SCAN);
    switch (type) {
        case CL_TYPE_IGNORED:
            break;

        case CL_TYPE_HWP3:
            if (SCAN_PARSE_HWP3 && (DCONF_DOC & DOC_CONF_HWP))
                ret = cli_scanhwp3(ctx);
            break;

        case CL_TYPE_HWPOLE2:
            if (SCAN_PARSE_OLE2 && (DCONF_ARCH & ARCH_CONF_OLE2))
                ret = cli_scanhwpole2(ctx);
            break;

        case CL_TYPE_XML_WORD:
            if (SCAN_PARSE_XMLDOCS && (DCONF_DOC & DOC_CONF_MSXML))
                ret = cli_scanmsxml(ctx);
            break;

        case CL_TYPE_XML_XL:
            if (SCAN_PARSE_XMLDOCS && (DCONF_DOC & DOC_CONF_MSXML))
                ret = cli_scanmsxml(ctx);
            break;

        case CL_TYPE_XML_HWP:
            if (SCAN_PARSE_XMLDOCS && (DCONF_DOC & DOC_CONF_HWP))
                ret = cli_scanhwpml(ctx);
            break;

        case CL_TYPE_XDP:
            if (SCAN_PARSE_PDF && (DCONF_DOC & DOC_CONF_PDF))
                ret = cli_scanxdp(ctx);
            break;

        case CL_TYPE_RAR:
        case CL_TYPE_RARSFX:
            if (have_rar && SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_RAR))
                ret = cli_scanrar(ctx);
            break;

        case CL_TYPE_EGG:
        case CL_TYPE_EGGSFX:
            if (SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_EGG))
                ret = cli_scanegg(ctx);
            break;

        case CL_TYPE_ONENOTE:
            if (SCAN_PARSE_ONENOTE && (DCONF_DOC & DOC_CONF_ONENOTE))
                ret = scan_onenote(ctx);
            break;

        case CL_TYPE_ALZ:
            if (SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_ALZ)) {
                ret = cli_scanalz(ctx);
            }
            break;

        case CL_TYPE_LHA_LZH:
            if (SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_LHA_LZH))
                ret = scan_lha_lzh(ctx);
            break;

        case CL_TYPE_OOXML_WORD:
        case CL_TYPE_OOXML_PPT:
        case CL_TYPE_OOXML_XL:
        case CL_TYPE_OOXML_HWP:
        {
            cl_error_t ooxml_status = CL_SUCCESS;

            if (SCAN_PARSE_XMLDOCS && (DCONF_DOC & DOC_CONF_OOXML)) {
                if (SCAN_COLLECT_METADATA && (ctx->this_layer_metadata_json != NULL)) {
                    ooxml_status = cli_process_ooxml(ctx, type);
                    ret          = ooxml_status;

                    if (ret == CL_EMEM || ret == CL_ENULLARG) {
                        /* critical error */
                        break;
                    }
                    /*
                     * Non-critical returns are retained while the ZIP pass
                     * runs. cli_process_ooxml may return CL_ETIMEOUT,
                     * CL_EMAXSIZE, CL_EMAXFILES, CL_EPARSE, CL_EFORMAT,
                     * CL_BREAK, or CL_ESTAT here.
                     */
                }
            }

            /* Extract the OOXML contents */
            if (SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_ZIP)) {
                ret = cli_merge_scan_status(ooxml_status, cli_unzip(ctx));
            } else {
                ret = ooxml_status;
            }
            break;
        }

        case CL_TYPE_ZIP:
            if (SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_ZIP)) {
                uint32_t zip_attributes = ctx->recursion_stack[ctx->recursion_level].attributes;
                const char *parent_first = getenv("CLAMAV_EXPERIMENTAL_RAM_ZIP_PARENT_FIRST");
                const char *ram_zip = getenv("CLAMAV_RAM_RESIDENT_ZIP");

                /* Design experiment only: establish whether outer matching
                 * can precede materialization without losing detections.
                 * This does not establish final use, permit page retirement,
                 * or certify callback ordering. Keep SDB, nested, embedded
                 * and OOXML dispatch on their existing paths. */
                if (r6_selected) {
                    r6_report=ctx->report;
                    cli_ram_archive_trace("r6-root-collection-begin",ctx->fmap,0,ctx->fmap->len);
                    r6_operation=cli_deferred_root_collect(ctx,1024*1024,1024,&r6_matcher,&r6_stage);
                    cli_ram_archive_trace("r6-root-collection-return",ctx->fmap,0,ctx->fmap->len);
                    if (r6_operation!=CL_SUCCESS) {
                        cli_mark_scan_incomplete(ctx,"R6 root collection failed before child dispatch");
                        status=r6_operation;goto done;
                    }
                    /* Actual matcher TLS has ended BEFORE any child parser or
                     * callback. This wrapper only carries copied ZIP metadata. */
                    cli_ram_archive_trace("r6-parser-begin",ctx->fmap,0,ctx->fmap->len);
                    ret=cli_deferred_zip_r6_parse(ctx,&r6_plan);
                    cli_ram_archive_trace("r6-parser-return",ctx->fmap,0,ctx->fmap->len);
                } else if (ctx->recursion_level == 0 && !ctx->engine->sdb &&
                    !(zip_attributes & LAYER_ATTRIBUTES_EMBEDDED) &&
                    parent_first && strcmp(parent_first, "1") == 0 &&
                    ram_zip && strcmp(ram_zip, "1") == 0) {
                    experimental_deferred_ram_zip = true;
                    cli_ram_archive_trace("experimental-zip-deferred", ctx->fmap, 0, ctx->fmap->len);
                } else if ((zip_attributes & LAYER_ATTRIBUTES_EMBEDDED) &&
                    !(zip_attributes & LAYER_ATTRIBUTES_ZIP_CENTRAL)) {
                    /* If this is an embedded ZIP found by scanraw() with file type detection,
                     * then we only extract a single zip entry. */
                    ret = cli_unzip_single(ctx, 0);
                } else {
                    ret = cli_unzip(ctx);
                }
            }
            break;

        case CL_TYPE_GZ:
            if (SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_GZ))
                ret = cli_scangzip(ctx);
            break;

        case CL_TYPE_BZ:
            if (SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_BZ))
                ret = cli_scanbzip(ctx);
            break;

        case CL_TYPE_XZ:
            if (SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_XZ))
                ret = cli_scanxz(ctx);
            break;

        case CL_TYPE_GPT:
            if (SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_GPT))
                ret = cli_scangpt(ctx, 0);
            break;

        case CL_TYPE_APM:
            if (SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_APM))
                ret = cli_scanapm(ctx);
            break;

        case CL_TYPE_ARJ:
            if (SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_ARJ))
                ret = cli_scanarj(ctx);
            break;

        case CL_TYPE_NULSFT:
            if (SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_NSIS))
                ret = cli_scannulsft(ctx, 0);
            break;

        case CL_TYPE_AUTOIT:
            if (SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_AUTOIT))
                ret = cli_scanautoit(ctx, 23);
            break;

        case CL_TYPE_MSSZDD:
            if (SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_SZDD))
                ret = cli_scanszdd(ctx);
            break;

        case CL_TYPE_MSCAB:
            if (SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_CAB))
                ret = cli_scanmscab(ctx, 0);
            break;

        case CL_TYPE_HTML:
            if (SCAN_PARSE_HTML && (DCONF_DOC & DOC_CONF_HTML))
                ret = cli_scanhtml(ctx);
            break;

        case CL_TYPE_HTML_UTF16:
            if (SCAN_PARSE_HTML && (DCONF_DOC & DOC_CONF_HTML))
                ret = cli_scanhtml_utf16(ctx);
            break;

        case CL_TYPE_SCRIPT:
            if ((DCONF_DOC & DOC_CONF_SCRIPT) && dettype != CL_TYPE_HTML)
                ret = cli_scanscript(ctx, CL_TYPE_TEXT_ASCII, false);
            break;

        case CL_TYPE_SWF:
            if (SCAN_PARSE_SWF && (DCONF_DOC & DOC_CONF_SWF))
                ret = cli_scanswf(ctx);
            break;

        case CL_TYPE_RTF:
            if (SCAN_PARSE_ARCHIVE && (DCONF_DOC & DOC_CONF_RTF))
                ret = cli_scanrtf(ctx);
            break;

        case CL_TYPE_MAIL:
            if (SCAN_PARSE_MAIL && (DCONF_MAIL & MAIL_CONF_MBOX))
                ret = cli_scanmail(ctx);
            break;

        case CL_TYPE_MHTML:
            if (SCAN_PARSE_MAIL && (DCONF_MAIL & MAIL_CONF_MBOX))
                ret = cli_scanmail(ctx);
            break;

        case CL_TYPE_TNEF:
            if (SCAN_PARSE_MAIL && (DCONF_MAIL & MAIL_CONF_TNEF))
                ret = cli_scantnef(ctx);
            break;

        case CL_TYPE_UUENCODED:
            if (DCONF_OTHER & OTHER_CONF_UUENC)
                ret = cli_scanuuencoded(ctx);
            break;

        case CL_TYPE_MSCHM:
            if (SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_CHM))
                ret = cli_scanmschm(ctx);
            break;

        case CL_TYPE_MSOLE2:
            if (SCAN_PARSE_OLE2 && (DCONF_ARCH & ARCH_CONF_OLE2))
                ret = cli_scanole2(ctx);
            break;

        case CL_TYPE_7Z:
            if (SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_7Z))
                ret = cli_7unz(ctx, 0);
            break;

        case CL_TYPE_POSIX_TAR:
            if (SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_TAR))
                ret = cli_scantar(ctx, 1);
            break;

        case CL_TYPE_OLD_TAR:
            if (SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_TAR))
                ret = cli_scantar(ctx, 0);
            break;

        case CL_TYPE_CPIO_OLD:
            if (SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_CPIO))
                ret = cli_scancpio_old(ctx);
            break;

        case CL_TYPE_CPIO_ODC:
            if (SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_CPIO))
                ret = cli_scancpio_odc(ctx);
            break;

        case CL_TYPE_CPIO_NEWC:
            if (SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_CPIO))
                ret = cli_scancpio_newc(ctx, 0);
            break;

        case CL_TYPE_CPIO_CRC:
            if (SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_CPIO))
                ret = cli_scancpio_newc(ctx, 1);
            break;

        case CL_TYPE_BINHEX:
            if (SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_BINHEX))
                ret = cli_binhex(ctx);
            break;

        case CL_TYPE_SCRENC:
            if (DCONF_OTHER & OTHER_CONF_SCRENC)
                ret = cli_scanscrenc(ctx);
            break;

        case CL_TYPE_RIFF:
            if (SCAN_HEURISTICS && (DCONF_OTHER & OTHER_CONF_RIFF))
                ret = cli_scanriff(ctx);
            break;

        case CL_TYPE_GRAPHICS: {
            if (SCAN_PARSE_IMAGE) {
                /*
                 * This case remains the fallback for graphics types such as
                 * JPEG 2000 that do not yet have a structural parser.
                 *
                 * Note: JPEG 2000 is a very different format from JPEG, JPEG/JFIF, JPEG/Exif, JPEG/SPIFF (1994, 1997)
                 * JPEG 2000 is not handled by cli_parsejpeg.
                 */

                ret = cli_scanbmp(ctx);
                if (ret != CL_EFORMAT)
                    break;

                ret = cli_scanjp2(ctx);
                if (ret != CL_EFORMAT)
                    break;

                if (SCAN_PARSE_IMAGE_FUZZY_HASH && (DCONF_OTHER & OTHER_CONF_IMAGE_FUZZY_HASH)) {
                    ret = calculate_fuzzy_image_hash(ctx, type);
                    if (ret != CL_SUCCESS)
                        break;
                }

                /* CL_TYPE_GRAPHICS is the catch-all for recognized image
                 * formats without a structural parser (for example JPEG
                 * 2000). Raw matching and optional fuzzy matching do not
                 * constitute complete inspection of the image layer. Keep a
                 * detection/terminal matcher result, but make a non-detecting
                * scan explicitly incomplete instead of returning clean. */
                cli_mark_scan_incomplete(ctx, "generic graphics parser is unsupported");
                if (ret == CL_SUCCESS || ret == CL_EFORMAT)
                    ret = CL_EPARSE;
            }
            break;
        }

        case CL_TYPE_GIF: {
            if (SCAN_PARSE_IMAGE && (DCONF_OTHER & OTHER_CONF_GIF)) {
                if (SCAN_HEURISTICS && SCAN_HEURISTIC_BROKEN_MEDIA) {
                    /*
                     * Parse GIF files, checking for exploits and other file format issues.
                     */
                    ret = cli_parsegif(ctx);
                    if (CL_SUCCESS != ret) {
                        // do not calculate the fuzzy image hash if parsing failed, or a heuristic alert occurred.
                        break;
                    }
                }

                if (SCAN_PARSE_IMAGE_FUZZY_HASH && (DCONF_OTHER & OTHER_CONF_IMAGE_FUZZY_HASH)) {
                    ret = calculate_fuzzy_image_hash(ctx, type);
                    if (ret != CL_SUCCESS)
                        break;
                }
            }
            break;
        }

        case CL_TYPE_PNG: {
            if (SCAN_PARSE_IMAGE && (DCONF_OTHER & OTHER_CONF_PNG)) {
                if (SCAN_HEURISTICS && SCAN_HEURISTIC_BROKEN_MEDIA) {
                    /*
                     * Parse PNG files, checking for exploits and other file format issues.
                     */
                    ret = cli_parsepng(ctx); /* PNG parser detects a couple CVE's as well as Broken.Media */
                    if (CL_SUCCESS != ret) {
                        // do not calculate the fuzzy image hash if parsing failed, or a heuristic alert occurred.
                        break;
                    }
                }

                if (SCAN_PARSE_IMAGE_FUZZY_HASH && (DCONF_OTHER & OTHER_CONF_IMAGE_FUZZY_HASH)) {
                    ret = calculate_fuzzy_image_hash(ctx, type);
                    if (ret != CL_SUCCESS)
                        break;
                }
            }
            break;
        }

        case CL_TYPE_JPEG: {
            if (SCAN_PARSE_IMAGE && (DCONF_OTHER & OTHER_CONF_JPEG)) {
                if (SCAN_HEURISTICS && SCAN_HEURISTIC_BROKEN_MEDIA) {
                    /*
                     * Parse JPEG files, checking for exploits and other file format issues.
                     *
                     * Note: JPEG 2000 is a very different format from JPEG, JPEG/JFIF, JPEG/Exif, JPEG/SPIFF (1994, 1997)
                     * JPEG 2000 is not checked by cli_parsejpeg.
                     */
                    ret = cli_parsejpeg(ctx); /* JPG parser detects MS04-028 exploits as well as Broken.Media */
                    if (CL_SUCCESS != ret) {
                        // do not calculate the fuzzy image hash if parsing failed, or a heuristic alert occurred.
                        break;
                    }
                }

                if (SCAN_PARSE_IMAGE_FUZZY_HASH && (DCONF_OTHER & OTHER_CONF_IMAGE_FUZZY_HASH)) {
                    ret = calculate_fuzzy_image_hash(ctx, type);
                    if (ret != CL_SUCCESS)
                        break;
                }
            }
            break;
        }

        case CL_TYPE_TIFF: {
            if (SCAN_PARSE_IMAGE && (DCONF_OTHER & OTHER_CONF_TIFF)) {
                if (SCAN_HEURISTICS && SCAN_HEURISTIC_BROKEN_MEDIA) {
                    /*
                     * Parse TIFF files, checking for exploits and other file format issues.
                     */
                    ret = cli_parsetiff(ctx);
                    if (CL_SUCCESS != ret) {
                        // do not calculate the fuzzy image hash if parsing failed, or a heuristic alert occurred.
                        break;
                    }
                }

                if (SCAN_PARSE_IMAGE_FUZZY_HASH && (DCONF_OTHER & OTHER_CONF_IMAGE_FUZZY_HASH)) {
                    ret = calculate_fuzzy_image_hash(ctx, type);
                    if (ret != CL_SUCCESS)
                        break;
                }
            }
            break;
        }

        case CL_TYPE_CRYPTFF:
            if (DCONF_OTHER & OTHER_CONF_CRYPTFF)
                ret = cli_scancryptff(ctx);
            break;

        case CL_TYPE_ELF:
            if (SCAN_PARSE_ELF && ctx->dconf->elf)
                ret = cli_scanelf(ctx);
            break;

        case CL_TYPE_MACHO:
            if (ctx->dconf->macho)
                ret = cli_scanmacho(ctx, NULL);
            break;

        case CL_TYPE_MACHO_UNIBIN:
            if (ctx->dconf->macho)
                ret = cli_scanmacho_unibin(ctx);
            break;

        case CL_TYPE_SIS:
            if (SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_SIS))
                ret = cli_scansis(ctx);
            break;

        case CL_TYPE_XAR:
            if (SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_XAR))
                ret = cli_scanxar(ctx);
            break;

        case CL_TYPE_PART_HFSPLUS:
            if (SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_HFSPLUS))
                ret = cli_scanhfsplus(ctx);
            break;

        case CL_TYPE_ISHIELD_MSI:
            if (SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_ISHIELD))
                ret = cli_scanishield_msi(ctx, 14);
            break;

        case CL_TYPE_BINARY_DATA:
        case CL_TYPE_TEXT_UTF16BE:
            if (SCAN_HEURISTICS && (DCONF_OTHER & OTHER_CONF_MYDOOMLOG))
                ret = cli_check_mydoom_log(ctx);
            break;

        case CL_TYPE_TEXT_ASCII:
            if (SCAN_HEURISTIC_STRUCTURED && (DCONF_OTHER & OTHER_CONF_DLP))
                /* TODO: consider calling this from cli_scanscript() for
                 * a normalised text
                 */
                ret = cli_scan_structured(ctx);
            break;

        default:
            break;
    }
    perf_nested_stop(ctx, PERFT_CONTAINER, PERFT_SCAN);

    // Evaluate terminal parser results immediately.  A parser that marked the
    // layer incomplete, however, must not prevent the raw pass from running:
    // a raw signature can still identify the file as infected, while the
    // sticky incomplete state remains available to make a non-detecting scan
    // fail visible after the raw pass.
    status = cli_merge_scan_status(status, ret);
    if (!(ctx->scan_incomplete && cli_parser_result_allows_raw_fallback(ret)) &&
        cli_scan_result_should_halt(ctx, ret, &normalized_status)) {
        status = cli_merge_scan_status(status, normalized_status);
        goto done;
    }
    status = cli_merge_scan_status(status, normalized_status);

    /*
     * Perform the raw scan, which may include file type recognition signatures.
     */

    /* Disable type recognition for the raw scan for zip files larger than maxziptypercg */
    if (type == CL_TYPE_ZIP && SCAN_PARSE_ARCHIVE && (DCONF_ARCH & ARCH_CONF_ZIP)) {
        /* CL_ENGINE_MAX_ZIPTYPERCG */
        uint64_t curr_len = ctx->fmap->len;
        if (curr_len > ctx->engine->maxziptypercg) {
            cli_dbgmsg("cli_magic_scan: Not checking for embedded PEs (zip file > MaxZipTypeRcg)\n");
            typercg = 0;
        }
    }

    /*
     * Perform pattern matching for malware detections AND embedded file type recognition.
     * Embedded file type recognition may re-assign the current file as a new type, or
     * it may detect embedded files. E.g. ZIP entries in a PE file (i.e. self-extracting ZIP).
     */
    /* The outer raw matcher is mandatory for every recognized layer,
     * including explicitly unsupported ignored types. The legacy HTMLSKIPRAW
     * configuration could otherwise suppress this pass after an enabled
     * parser had skipped or partially normalized the input, violating the
     * fail-closed large-file scan contract. */
    if (!ctx->engine->sdb || typercg) {
        uint8_t raw_typercg = typercg;

        /* SDB-enabled engines already performed the outer raw virus scan
         * before parsing. Preserve embedded type recognition without
         * running those virus signatures a second time. */
        if (ctx->engine->sdb && raw_typercg)
            raw_typercg = SCANRAW_TYPE_RECOGNITION_ONLY;

        cli_dbgmsg("cli_magic_scan: Performing raw scan to pattern match and/or detect embedded files\n");

        cli_ram_archive_trace(r6_stage ? "r6-root-publication-begin" : "parent-raw-begin", ctx->fmap, 0, ctx->fmap->len);
        if (r6_stage) {
            r6_operation=cli_deferred_root_commit(r6_stage,ctx,&r6_flow);
            if (r6_operation!=CL_SUCCESS) { status=r6_operation;goto done; }
            ret=r6_flow.matcher_status;
            r6_operation=cli_deferred_root_close(&r6_stage);
            if (r6_operation!=CL_SUCCESS) { status=r6_operation;goto done; }
        } else {
            ret = scanraw(ctx, type, raw_typercg, &dettype);
        }
        cli_ram_archive_trace(r6_selected ? "r6-root-publication-return" : "parent-raw-return", ctx->fmap, 0, ctx->fmap->len);

        // Evaluate the result from the scan to see if it end the scan of this layer early,
        // and to decid if we should propagate an error or not.
        normalized_status = CL_SUCCESS;
        if (cli_scan_result_should_halt(ctx, ret, &normalized_status)) {
            status = cli_merge_scan_status(status, normalized_status);
            goto done;
        }
        status = cli_merge_scan_status(status, normalized_status);
        raw_scan_completed = true;
    }

    if (experimental_deferred_ram_zip) {
        if (!raw_scan_completed) {
            cli_mark_scan_incomplete(ctx, "experimental RAM ZIP dispatch requires completed parent matching");
            status = cli_merge_scan_status(status, CL_EREAD);
            goto done;
        }
        cli_ram_archive_trace("experimental-zip-after-parent-begin", ctx->fmap, 0, ctx->fmap->len);
        perf_nested_start(ctx, PERFT_CONTAINER, PERFT_SCAN);
        ret = cli_unzip(ctx);
        perf_nested_stop(ctx, PERFT_CONTAINER, PERFT_SCAN);
        cli_ram_archive_trace("experimental-zip-after-parent-return", ctx->fmap, 0, ctx->fmap->len);
        status = cli_merge_scan_status(status, ret);
        normalized_status = CL_SUCCESS;
        if (cli_scan_result_should_halt(ctx, ret, &normalized_status)) {
            status = cli_merge_scan_status(status, normalized_status);
            goto done;
        }
        status = cli_merge_scan_status(status, normalized_status);
    }

    /*
     * Now run the rest of the file type parsers. This is the application
     * boundary used by the R13 proof: the full-subject PCRE path has already
     * released its subject before this dispatch begins.
     */
    largefile_pcre_phase_dbg(ctx, "deep-parse", 0,
                             ctx->largefile_pcre_subject_released);
    switch (type) {
        /* bytecode hooks triggered by a lsig must be a hook
         * called from one of the functions here */
        case CL_TYPE_TEXT_ASCII:
        case CL_TYPE_TEXT_UTF16BE:
        case CL_TYPE_TEXT_UTF16LE:
        case CL_TYPE_TEXT_UTF8:
            perf_nested_start(ctx, PERFT_SCRIPT, PERFT_SCAN);
            if ((dettype != CL_TYPE_HTML) &&
                SCAN_PARSE_HTML && (DCONF_DOC & DOC_CONF_SCRIPT) && (ret != CL_VIRUS)) {
                ret = cli_merge_scan_status(ret, cli_scanscript(ctx, type,
                    cli_ram_ascii_final_reader_certificate(ctx, type, dettype,
                                                           raw_scan_completed, status, ret)));
            }
            if (((dettype == CL_TYPE_MAIL) || (cli_recursion_stack_get_type(ctx, -1) == CL_TYPE_MAIL)) &&
                SCAN_PARSE_MAIL && (DCONF_MAIL & MAIL_CONF_MBOX) && (ret != CL_VIRUS)) {

                ret = cli_merge_scan_status(ret, cli_scan_fmap(ctx, CL_TYPE_MAIL, false, NULL, AC_SCAN_VIR, NULL));
            }
            perf_nested_stop(ctx, PERFT_SCRIPT, PERFT_SCAN);
            break;

        /* Due to performance reasons all executables were first scanned
         * in raw mode. Now we will try to unpack them
         */
        case CL_TYPE_MSEXE:
            perf_nested_start(ctx, PERFT_PE, PERFT_SCAN);
            if (SCAN_PARSE_PE && ctx->dconf->pe) {
                // Setting ctx->corrupted_input will prevent the PE parser from reporting "broken executable" for unpacked/reconstructed files that may not be 100% to spec.
                // In here we're just carrying the corrupted_input flag from parent to child, in case the parent's flag was set.
                unsigned int corrupted_input = ctx->corrupted_input;
                ret                          = cli_scanpe(ctx);
                ctx->corrupted_input         = corrupted_input;
            }
            perf_nested_stop(ctx, PERFT_PE, PERFT_SCAN);
            break;

        case CL_TYPE_ELF:
            perf_nested_start(ctx, PERFT_ELF, PERFT_SCAN);
            ret = cli_unpackelf(ctx);
            perf_nested_stop(ctx, PERFT_ELF, PERFT_SCAN);
            break;

        case CL_TYPE_MACHO:
        case CL_TYPE_MACHO_UNIBIN:
            perf_nested_start(ctx, PERFT_MACHO, PERFT_SCAN);
            ret = cli_unpackmacho(ctx);
            perf_nested_stop(ctx, PERFT_MACHO, PERFT_SCAN);
            break;

        case CL_TYPE_AI_MODEL:
            ret = cli_scan_ai_model(ctx);
            break;

        case CL_TYPE_PYTHON_COMPILED:
            ret = cli_merge_scan_status(cli_scan_python_compiled(ctx),
                                         cli_scan_fmap(ctx, CL_TYPE_OTHER, false, NULL, AC_SCAN_VIR, NULL));
            break;

        case CL_TYPE_BINARY_DATA:
            /* The outer raw pass already covered this unnormalized layer.
             * Repeating the generic fmap scan would run full-subject PCRE a
             * second time after the phase boundary and contaminate the deep-
             * parse resource interval with another PCRE allocation. */
            if (!raw_scan_completed)
                ret = cli_scan_fmap(ctx, CL_TYPE_OTHER, false, NULL, AC_SCAN_VIR, NULL);
            break;

        case CL_TYPE_PDF: /* FIXMELIMITS: pdf should be an archive! */
            if (SCAN_PARSE_PDF && (DCONF_DOC & DOC_CONF_PDF)) {
                ret = cli_scanpdf(ctx, 0);
            }
            break;

        default:
            break;
    }

    // Evaluate the result from the parsers to see if it end the scan of this layer early,
    // and to decide if we should propagate an error or not.
    status = cli_merge_scan_status(status, ret);
    normalized_status = CL_SUCCESS;
    if (cli_scan_result_should_halt(ctx, ret, &normalized_status)) {
        status = cli_merge_scan_status(status, normalized_status);
        goto done;
    }
    status = cli_merge_scan_status(status, normalized_status);

done:

    if (r6_stage) {
        /* Parser terminal branch precedes baseline root raw. Distinguish a
         * genuine first-hit alert from failure/cancellation; never replay root
         * callbacks for the former, never drop validated findings for the latter. */
        update_layer_verdict_from_evidence(ctx);
        if (!ctx->scan_incomplete && !ctx->scan_timed_out && ctx->abort_scan &&
            !(ctx->options->general & CL_SCAN_GENERAL_ALLMATCHES) &&
            evidence_num_indicators_type(ctx->this_layer_evidence,IndicatorType_Strong)>0) {
            r6_operation=cli_deferred_root_parser_halt(&r6_stage,ctx,r6_report);
        } else {
            r6_operation=status;
            if (r6_operation==CL_SUCCESS || r6_operation==CL_VIRUS || r6_operation==CL_VERIFIED)
                r6_operation=ctx->scan_timed_out ? CL_ETIMEOUT : CL_ERESOURCE;
            cli_mark_scan_incomplete(ctx,"R6 parser/work failure requires staged finding disposition");
            r6_operation=cli_deferred_root_consume_failure(&r6_stage,ctx,r6_operation,r6_report);
        }
        if (r6_operation!=CL_SUCCESS) {
            cli_mark_scan_incomplete(ctx,"R6 staged root disposition could not be completed");
            status=cli_merge_scan_status(status,r6_operation);
        }
        if (r6_stage) {
            r6_operation=cli_deferred_root_retain_report_failure(&r6_stage,ctx,
                r6_operation==CL_SUCCESS ? CL_ERESOURCE : r6_operation,r6_report);
            status=cli_merge_scan_status(status,r6_operation);
        }
    }

    // Filter the result from the parsers so we don't propagate non-fatal errors.
    if (cli_consumed_postwork_guard_failed(ctx))
        cli_mark_scan_incomplete(ctx, "owned fmap read guard rejected a required read");
    // And to convert CL_VERIFIED -> CL_SUCCESS
    (void)cli_scan_result_should_halt(ctx, status, &status);

    /*
     * Root metadata preclass scans may add evidence, so run them before
     * finalizing the verdict for the root layer.
     */
    if ((NULL != ctx) &&
        (NULL != ctx->options) &&
        (NULL != ctx->engine) &&
        (ctx->recursion_level == 0) &&
        (ctx->options->general & CL_SCAN_GENERAL_COLLECT_METADATA) &&
        (NULL != ctx->metadata_json)) {
        ret = set_root_file_type_metadata(ctx);
        if ((ret != CL_SUCCESS) && (status == CL_SUCCESS)) {
            status = ret;
        }

        if ((ret == CL_SUCCESS) && (status != CL_VIRUS)) {
            ret = run_root_metadata_preclass_hook(ctx);
            if ((ret != CL_SUCCESS) || (status == CL_SUCCESS)) {
                status = ret;
            }
        }

        if ((ret == CL_SUCCESS) && (status != CL_VIRUS)) {
            ret = scan_root_metadata_json_preclass(ctx);
            if ((ret != CL_SUCCESS) || (status == CL_SUCCESS)) {
                status = ret;
            }
        }
    }

    /*
     * Update the verdict for this layer based on the collected evidence.
     */
    update_layer_verdict_from_evidence(ctx);

    if ((CL_VERDICT_TRUSTED == ctx->recursion_stack[ctx->recursion_level].verdict) &&
        (CL_VIRUS == status)) {
        status = CL_SUCCESS;
    }

    /*
     * Run the post_scan callback after we've finalized the verdict for this layer, so the callback can make informed
     * decisions based on the verdict and evidence.
     */
    cli_ram_archive_trace("post-callbacks-begin", ctx->fmap, 0, ctx->fmap->len);
    ret = cli_dispatch_scan_callback(ctx, CL_SCAN_CALLBACK_POST_SCAN);
    if (CL_VERIFIED == ret) {
        // Filter out CL_VERIFIED, because we don't want to propagate it up.
        status = CL_SUCCESS;
    } else if (CL_SUCCESS != ret) {
        cli_dbgmsg("cli_magic_scan: POST_SCAN callback returned %d\n", ret);
        status = ret;
    }

    /*
     * Run the deprecated post-scan callback (if one exists) and provide the verdict for this layer.
     */
    if (ctx->engine->cb_post_scan) {
        cl_error_t callback_ret;
        cl_error_t append_ret;
        const char *virusname = NULL;

        verdict_at_this_level = get_layer_verdict_from_evidence(ctx);

        // Get the last signature that matched (if any).
        if (0 < evidence_num_alerts(ctx->this_layer_evidence)) {
            virusname = cli_get_last_virus(ctx);
        }

        perf_start(ctx, PERFT_POSTCB);
        callback_ret = ctx->engine->cb_post_scan(fmap_fd(ctx->fmap), verdict_at_this_level, virusname, ctx->cb_ctx);
        perf_stop(ctx, PERFT_POSTCB);

        switch (callback_ret) {
            case CL_BREAK: {
                cl_error_t trust_ret;

                cli_dbgmsg("cli_magic_scan: file allowed by post_scan callback\n");

                // Remove any evidence for this layer and set the verdict to trusted.
                trust_ret = cli_trust_this_layer(ctx, "legacy post-scan application callback");
                if (CL_SUCCESS != trust_ret) {
                    cli_mark_scan_incomplete(ctx, "post-scan callback trust update failed");
                    status = trust_ret;
                }

                // status = CL_SUCCESS; // Do override the status here.
                //  If status == CL_VIRUS, we'll fix when we look at the verdict.
                break;
            }
            case CL_VIRUS:
                cli_dbgmsg("cli_magic_scan: file blocked by post_scan callback\n");
                append_ret = cli_append_virus(ctx, "Detected.By.Callback");
                if (append_ret != CL_SUCCESS) {
                    if (append_ret != CL_VIRUS && append_ret != CL_VERIFIED && append_ret != CL_BREAK) {
                        cli_mark_scan_incomplete(ctx, "post-scan callback alert could not be recorded");
                    }
                    status = append_ret;
                }
                break;
            case CL_SUCCESS:
                // No action requested by callback. Keep scanning.
                break;
            default:
                cli_mark_scan_incomplete(ctx, "post-scan callback returned an unexpected status");
                status = callback_ret;
                cli_warnmsg("cli_magic_scan: preserving post-scan callback return code %d\n", callback_ret);
        }
    }

    if (cli_consumed_postwork_guard_failed(ctx))
        cli_mark_scan_incomplete(ctx, "owned fmap read guard rejected a required read");

    /*
     * Post-scan callbacks may add evidence or trust the layer. Reconcile the
     * stored verdict and status again before returning or caching this layer.
     */
    (void)cli_scan_result_should_halt(ctx, status, &status);
    update_layer_verdict_from_evidence(ctx);

    if ((CL_VERDICT_TRUSTED == ctx->recursion_stack[ctx->recursion_level].verdict) &&
        (CL_VIRUS == status)) {
        status = CL_SUCCESS;
    }

    /* A trust callback may convert CL_VIRUS to success after the earlier
     * incomplete check.  Re-apply the invariant to the final return value. */
    (void)cli_scan_result_should_halt(ctx, status, &status);

    cli_ram_archive_trace("post-callbacks-return", ctx->fmap, 0, ctx->fmap->len);
    cli_dbgmsg("cli_magic_scan: returning %d %s\n", status, __AT__);

    /*
     * If the scan succeeded and the verdict for this layer is "clean", we can cache it.
     *
     * Note: clean_cache_add() will check the fmap->dont_cache_flag,
     * so this may not actually cache if we exceeded limits earlier.
     * It will also check if caching is disabled.
     */
    if (!defer_consumed_view_cache && (CL_SUCCESS == status) &&
        !ctx->scan_incomplete && !ctx->scan_timed_out &&
        ((CL_VERDICT_TRUSTED == ctx->recursion_stack[ctx->recursion_level].verdict) ||
         (CL_VERDICT_NOTHING_FOUND == ctx->recursion_stack[ctx->recursion_level].verdict))) {
        // Also verify we have no weak indicators before adding to the clean cache.
        // Weak indicators may be used in the future to match a strong indicator.
        if (evidence_num_indicators_type(ctx->this_layer_evidence, IndicatorType_Weak) == 0) {
            ret = cli_verify_consumed_cache_roots(ctx);
            if (ret != CL_SUCCESS) {
                cli_mark_scan_incomplete(ctx,
                    "consumed RAM remaining verification or quiescence failed before clean cache publication");
                /* Quiescence failure is a required resource failure, not a
                 * malformed child. Preserve evidence/verdict and prior status. */
                if (ret == CL_EBUSY)
                    ret = CL_ERESOURCE;
                status = cli_merge_scan_status(status, ret);
                (void)cli_scan_result_should_halt(ctx, status, &status);
            } else {
                perf_start(ctx, PERFT_CACHE);
                clean_cache_add(ctx);
                perf_stop(ctx, PERFT_CACHE);
            }
        }
    }

early_ret:

    if (cli_consumed_postwork_guard_failed(ctx)) {
        cli_mark_scan_incomplete(ctx, "owned fmap read guard rejected a required read");
        (void)cli_scan_result_should_halt(ctx, status, &status);
    }

    if (ctx->hook_lsig_matches != old_hook_lsig_matches) {
        /* Release this layer's bitset and restore the caller's ownership. */
        cli_bitset_free(ctx->hook_lsig_matches); // safe to call, even if NULL
        ctx->hook_lsig_matches = old_hook_lsig_matches;
    }

    return status;
}

static cl_error_t cli_preflight_child_size(cli_ctx *ctx, uint64_t size, uint32_t attributes, const char *who)
{
    cl_error_t status;

    /* Normalized and handler-retyped layers are alternate views of the
     * current logical object. Match cli_recursion_stack_push(): they only
     * need a time check here, while extracted/decompressed children must be
     * admitted against the shared logical-size and file-count limits. */
    if (attributes & (LAYER_ATTRIBUTES_NORMALIZED | LAYER_ATTRIBUTES_RETYPED))
        status = cli_checktimelimit(ctx);
    else
        status = cli_checklimits(who, ctx, size, 0, 0);

    if (status != CL_SUCCESS) {
        cli_dbgmsg("%s: child content was rejected before fmap creation\n", who);
        emax_reached(ctx);
    }

    return status;
}

static cl_error_t cli_reconcile_clean_scan_status(cli_ctx *ctx, cl_error_t status)
{
    if (ctx != NULL && (status == CL_SUCCESS || status == CL_CLEAN) && ctx->scan_incomplete)
        return CL_EPARSE;

    return status;
}

/* Diagnostic-only history, never ZIP admission, reader or cleanup authority.
 * Called only after the existing owned-FD eligibility check. The ticket is
 * prepared from the actual live parent twice, never manufactured from size,
 * object number, filename or a caller's guessed digest. */
static bool cli_zip_owned_history_prepare(fmap_t *owner_parent,
                                          struct fmap_history_derivation *ticket,
                                          bool *requested)
{
    bool prepared;
    *requested = owner_parent != NULL && fmap_consumed_history_requested(owner_parent);
    if (!*requested)
        return false;
    prepared = fmap_consumed_history_prepare(owner_parent, owner_parent, ticket);
    if (!prepared)
        fmap_consumed_history_invalidate();
    return prepared;
}

static void cli_zip_owned_history_bind(fmap_t *child,
                                       const unsigned char sha256[32],
                                       const struct fmap_history_derivation *ticket,
                                       bool requested, bool prepared)
{
    if (!requested)
        return;
    if (!prepared || !fmap_consumed_history_bind(child, FMAP_HISTORY_ZIP_MEMBER,
                                                ticket, sha256))
        fmap_consumed_history_invalidate();
}

static cl_error_t cli_child_known_size_preflight(cli_ctx *ctx, uint64_t bytes,
    uint32_t attributes, int desc)
{
    cl_error_t status;
    /* fmap_new() accepts a native size_t length. Do not narrow a valid
     * large-file stat result before applying policy or constructing a map. */
    if (bytes > (uint64_t)SIZE_MAX) {
        if (desc >= 0)
            cli_errmsg("cli_magic_scan_desc_type: Descriptor %d exceeds the native fmap size range\n", desc);
        else
            cli_errmsg("prepared Stored member exceeds the native fmap size range\n");
        cli_mark_scan_incomplete(ctx, "child descriptor exceeds the native fmap size range");
        status = CL_ERESOURCE;
        return status;
    }

    /* Apply known-size child limits before fmap_new() allocates its page
     * bitmap or reserves address space. The push below repeats the check as
     * an invariant, but it is deliberately too late to be the first gate. */
    status = cli_preflight_child_size(ctx, bytes, attributes, "cli_magic_scan_desc_type");
    if (status != CL_SUCCESS)
        return status;

    /* Preserve descriptor inspection and known-size admission failures before
     * requiring parser configuration. A valid child then needs dconf before
     * the child fmap is handed to parser dispatch. */
    status = cli_magic_scan_validate_dconf(ctx, "cli_magic_scan_desc_type");
    if (status != CL_SUCCESS)
        return status;

    return CL_SUCCESS;
}

/* Actual common nested scan for BOTH descriptors and already-owned members.
 * The same push/limits/dispatch/integrity/pop path, no direct matcher shortcut. */
static cl_error_t cli_scan_child_map_body(cli_ctx *ctx, fmap_t *new_map,
    cli_file_t type, uint32_t attributes, fmap_t *owner_parent,
    int desc, uint64_t child_size)
{
    cl_error_t status;
    status = cli_checktimelimit(ctx);
    if (status != CL_SUCCESS) {
        cli_mark_scan_incomplete(ctx, "child descriptor nested-scan handoff reached the configured time limit");
        return status;
    }

    status = cli_recursion_stack_push(ctx, new_map, type, true, attributes); /* Perform scan with child fmap */
    if (CL_SUCCESS != status) {
        cli_dbgmsg("Failed to scan fmap.\n");
        return status;
    }

    if (!owner_parent)
        cli_zip_materialized_identity_child(ctx, desc);
    r24_source_history_context(ctx); /* actual successful member push, no guess */

    status = cli_magic_scan(ctx, type);
    if (owner_parent) {
        cl_error_t integrity = cli_verify_consumed_cache_roots(ctx);
        if (integrity != CL_SUCCESS) {
            cli_mark_scan_incomplete(ctx, "owned ZIP member active-chain verification failed after scan");
            status = cli_merge_cleanup_status(status, integrity);
        }
        cli_dbgmsg("RAM_ZIP_OWNED_EVENT event=post-scan bytes=" STDu64 " parent=%p member=%p integrity=%d\n",
                   child_size, (void *)owner_parent, (void *)new_map, integrity);
    }

    (void)cli_recursion_stack_pop(ctx); /* Restore the parent fmap */
    return status;
}

static cl_error_t cli_close_child_map(cli_ctx *ctx, fmap_t **map,
    fmap_t *owner_parent, bool *cleanup_pending, cl_error_t status)
{
    if (!map || !*map) return status;
    if (owner_parent) {
        cl_error_t cleanup = fmap_consumed_ram_close_tracked_child(owner_parent, map);
        if (cleanup != CL_SUCCESS || *map != NULL) {
            cli_mark_scan_incomplete(ctx, "owned ZIP member checked cleanup failed or remains pending");
            ctx->abort_scan = true;
            status = cli_merge_cleanup_status(status, cleanup != CL_SUCCESS ? cleanup : CL_ERESOURCE);
        }
        if (cleanup_pending) *cleanup_pending = *map != NULL;
    } else {
        fmap_free(*map); *map = NULL;
    }
    return status;
}

static cl_error_t cli_magic_scan_desc_type_internal(int desc, const char *filepath, cli_ctx *ctx, cli_file_t type,
                                                    const char *name, uint32_t attributes,
                                                    bool temporary_already_reserved,
                                                    int *owned_fd, const unsigned char *owned_sha256,
                                                    bool *still_named, bool *cleanup_pending)
{
    STATBUF sb;
    cl_error_t status       = CL_SUCCESS;
    fmap_t *new_map         = NULL;
    bool temporary_reserved = false;
    uint64_t child_size     = 0;
    fmap_t *owner_parent = owned_fd && ctx ? ctx->fmap : NULL;
    struct fmap_history_derivation zip_history_ticket;
    bool zip_history_requested = false, zip_history_prepared = false;

    if (!ctx || !ctx->engine) {
        if (ctx && !ctx->engine)
            cli_mark_scan_incomplete(ctx, "child descriptor scan engine is unavailable");
        return CL_ENULLARG;
    }

    status = cli_magic_scan_validate_recursion_state(ctx, "cli_magic_scan_desc_type");
    if (status != CL_SUCCESS)
        goto done;

    status = cli_magic_scan_validate_options(ctx, "cli_magic_scan_desc_type");
    if (status != CL_SUCCESS)
        goto done;

    cli_dbgmsg("in cli_magic_scan_desc_type (recursion_level: %u/%u)\n", ctx->recursion_level, ctx->engine->max_recursion_level);

    if (FSTAT(desc, &sb) == -1) {
        cli_errmsg("cli_magic_scan_desc_type: Can't fstat descriptor %d\n", desc);
        cli_mark_scan_incomplete(ctx, "child descriptor could not be inspected");
        status = CL_ESTAT;
        goto done;
    }
    if (sb.st_size < 0) {
        cli_errmsg("cli_magic_scan_desc_type: Descriptor %d has an invalid negative size\n", desc);
        cli_mark_scan_incomplete(ctx, "child descriptor has an invalid size");
        status = CL_ESTAT;
        goto done;
    }
    child_size = (uint64_t)sb.st_size;

    status = cli_child_known_size_preflight(ctx, child_size, attributes, desc);
    if (status != CL_SUCCESS) goto done;

    if (sb.st_size == 0) {
        /* A descriptor is still a logical child when it has no bytes. Charge
         * the zero-byte child to MaxFiles before returning the no-match
         * result, while retaining the owning layer's sticky status. */
        cli_dbgmsg("cli_magic_scan_desc_type: Empty data has no bytes to match\n");
        status = cli_updatelimits(ctx, 0);
        if (status == CL_SUCCESS)
            status = cli_reconcile_clean_scan_status(ctx, CL_SUCCESS);
        goto done;
    }

    if (!temporary_already_reserved) {
        status = cli_scan_reserve_temporary(ctx, child_size);
        if (status != CL_SUCCESS)
            goto done;
        temporary_reserved = true;
        status = cli_checktimelimit(ctx);
        if (status != CL_SUCCESS) {
            cli_mark_scan_incomplete(ctx, "child descriptor temporary admission reached the configured time limit");
            goto done;
        }
    }

    if (owned_fd) {
        if (!cli_consumed_zip_member_eligible(ctx) || *owned_fd != desc ||
            !owned_sha256 || !still_named || !*still_named || !cleanup_pending) {
            status = CL_EARG;
            goto done;
        }
        zip_history_prepared = cli_zip_owned_history_prepare(owner_parent,
            &zip_history_ticket, &zip_history_requested);
        if (cli_unlink(filepath) != 0) {
            cli_mark_scan_incomplete(ctx, "owned ZIP member locator could not be removed");
            status = CL_EUNLINK;
            goto done;
        }
        *still_named = false;
        new_map = fmap_consumed_ram_create_child(owner_parent, owned_fd, child_size,
                                                owned_sha256, (size_t)1024 * 1024 * 1024, &status);
        if (!new_map && *owned_fd == -1) {
            *cleanup_pending = true; /* Parent owns admitted raw ROI on failure. */
            ctx->abort_scan = true;
        }
        if (new_map) {
            cli_zip_owned_history_bind(new_map, owned_sha256, &zip_history_ticket,
                                       zip_history_requested, zip_history_prepared);
            new_map->name = name ? cli_safer_strdup(name) : NULL;
            new_map->path = filepath ? cli_safer_strdup(filepath) : NULL;
            if ((name && !new_map->name) || (filepath && !new_map->path)) {
                status = CL_EMEM;
                cli_mark_scan_incomplete(ctx, "owned ZIP member metadata could not be preserved");
                goto done;
            }
            cli_dbgmsg("RAM_ZIP_OWNED_EVENT event=pre-scan bytes=" STDu64 " device=" STDu64 " inode=" STDu64 " parent=%p member=%p\n",
                       child_size, (uint64_t)sb.st_dev, (uint64_t)sb.st_ino,
                       (void *)owner_parent, (void *)new_map);
        }
    } else {
        perf_start(ctx, PERFT_MAP);
        new_map = fmap_new(desc, 0, sb.st_size, name, filepath);
        perf_stop(ctx, PERFT_MAP);
    }
    if (NULL == new_map) {
        cli_errmsg("cli_magic_scan_desc_type: CRITICAL: fmap_new() failed\n");
        cli_mark_scan_incomplete(ctx, "child descriptor map could not be created");
        if (!owned_fd)
            status = CL_EMEM;
        goto done;
    }

    status = cli_scan_child_map_body(ctx, new_map, type, attributes,
        owner_parent, desc, child_size);

done:
    if (temporary_reserved)
        cli_scan_release_temporary(ctx, child_size);
    status = cli_close_child_map(ctx, &new_map, owner_parent, cleanup_pending, status);
    if (owned_fd && status != CL_SUCCESS && status != CL_VIRUS && status != CL_VERIFIED)
        cli_mark_scan_incomplete(ctx, "owned ZIP member admission or scan failed");

    return status;
}

/* Only checked single-Stored catalogue TLS can call this path. No input FD
 * export, synthetic stat, copied lease or caller-supplied admission ticket. */
cl_error_t cli_magic_scan_prepared_stored_member(cli_ctx *ctx, size_t *num_files_unzipped)
{
    struct cli_prepared_zip_catalogue catalogue;
    struct fmap_original_transition transaction;
    fmap_t *parent, *member = NULL;
    cl_error_t status, integrity;
    bool temporary_reserved = false, cleanup_pending = false;
    if (!ctx || !ctx->engine || !num_files_unzipped) return CL_ENULLARG;
    if (*num_files_unzipped == SIZE_MAX) return CL_ERESOURCE;
    parent = ctx->fmap;
    status = cli_magic_scan_validate_recursion_state(ctx, "prepared Stored member");
    if (status != CL_SUCCESS) return status;
    status = cli_magic_scan_validate_options(ctx, "prepared Stored member");
    if (status != CL_SUCCESS) return status;
    if (!cli_consumed_zip_member_eligible(ctx)) return CL_ERESOURCE;
    status = cli_deferred_zip_checked_catalogue_copy(ctx, &catalogue);
    if (status != CL_SUCCESS) return status;
    if (!catalogue.member_bytes) return CL_EARG; /* selected single-Stored contract */
    status = cli_child_known_size_preflight(ctx, catalogue.member_bytes, LAYER_ATTRIBUTES_NONE, -1);
    if (status != CL_SUCCESS) return status;
    /* Exact real push policy, including recursion, BEFORE capability moves.
     * This is rechecked by the actual push; neither call charges a file twice. */
    status = cli_recursion_stack_preflight(ctx, catalogue.member_bytes, LAYER_ATTRIBUTES_NONE);
    if (status != CL_SUCCESS) return status;
    status = cli_scan_reserve_temporary(ctx, catalogue.member_bytes);
    if (status != CL_SUCCESS) return status;
    temporary_reserved = true;
    status = cli_checktimelimit(ctx);
    if (status != CL_SUCCESS) goto done;
    /* Real range witnesses, full original verification, sole FD/pin consume,
     * full member residency BEFORE hashes/admission, genuine history bind.
     * Name allocation belongs to that constructor and precedes consumption. */
    member = cli_deferred_root_prototype_consume_stored(ctx, (size_t)1048576,
        (size_t)1024 * 1024 * 1024, &status);
    if (!member) goto done;
    /* Same parser-local completed-materialization counter, before ANY child
     * scan/push or callback, including when that subsequent work fails. The
     * actual transform has already CRC/three-hash/readback verified full N.
     * No count merely for a header, partial copy or failed constructor. */
    ++*num_files_unzipped;
    cleanup_pending = true; /* borrowed; stable parent slot already owns it */
    integrity = fmap_original_transition_snapshot(parent,
        &ctx->report->deferred_root_binding, &transaction);
    if (integrity != CL_SUCCESS || transaction.member_state != FMAP_TRANSITION_MEMBER_LIVE ||
        transaction.member_id != (uintptr_t)member ||
        transaction.transaction.source_offset != catalogue.data_offset ||
        transaction.transaction.member_bytes != catalogue.member_bytes ||
        transaction.transaction.member.crc32 != catalogue.expected_crc ||
        !member->name || strcmp(member->name, catalogue.name) != 0) {
        status = integrity == CL_SUCCESS ? CL_EREAD : integrity;
        cli_mark_scan_incomplete(ctx, "prepared Stored member handoff identity failed");
        goto done;
    }
    /* No descriptor and no extra materialized file; normal internal scan path
     * obtains actual child object/role context at its real stack push. */
    status = cli_scan_child_map_body(ctx, member, CL_TYPE_ANY, LAYER_ATTRIBUTES_NONE,
        parent, -1, catalogue.member_bytes);
done:
    status = cli_close_child_map(ctx, &member, parent, &cleanup_pending, status);
    if (cleanup_pending || member) {
        /* Do not release charge or unwind exact parent custody/context while
         * a member owns it. No numeric FD close/retry or recovery claim. */
        return fmap_consumed_worker_quarantine(FMAP_Q_RETAINED_CUSTODY);
    }
    if (temporary_reserved) cli_scan_release_temporary(ctx, catalogue.member_bytes);
    if (status != CL_SUCCESS && status != CL_VIRUS && status != CL_VERIFIED)
        cli_mark_scan_incomplete(ctx, "prepared Stored member admission or scan failed");
    return status;
}

cl_error_t cli_magic_scan_desc_type(int desc, const char *filepath, cli_ctx *ctx, cli_file_t type,
                                    const char *name, uint32_t attributes)
{
    return cli_magic_scan_desc_type_internal(desc, filepath, ctx, type, name, attributes, false, NULL, NULL, NULL, NULL);
}

cl_error_t cli_magic_scan_desc_type_reserved(int desc, const char *filepath, cli_ctx *ctx, cli_file_t type,
                                             const char *name, uint32_t attributes)
{
    return cli_magic_scan_desc_type_internal(desc, filepath, ctx, type, name, attributes, true, NULL, NULL, NULL, NULL);
}

cl_error_t cli_magic_scan_desc(int desc, const char *filepath, cli_ctx *ctx, const char *name, uint32_t attributes)
{
    return cli_magic_scan_desc_type(desc, filepath, ctx, CL_TYPE_ANY, name, attributes);
}

/* unzip supplies a complete CRC/readback-verified member and a predeclared
 * bounded-read SHA, after the ZIP cache observation. Admission failure never falls back. */
cl_error_t cli_magic_scan_zip_owned_member_reserved(int *fd, const char *filepath,
                                                    cli_ctx *ctx, const char *name,
                                                    const unsigned char sha256[32],
                                                    bool *still_named, bool *cleanup_pending)
{
    if (!fd || !filepath || !sha256 || !still_named || !cleanup_pending ||
        !cli_consumed_zip_member_eligible(ctx))
        return CL_EARG;
    *cleanup_pending = false;
    return cli_magic_scan_desc_type_internal(*fd, filepath, ctx, CL_TYPE_ANY, name,
                                            LAYER_ATTRIBUTES_NONE, true, fd, sha256,
                                            still_named, cleanup_pending);
}

/**
 * @brief   Scan an offset/length into a file map.
 *
 * Magic-scan some portion of an existing fmap.
 *
 * @param map       File map.
 * @param offset    Offset into file map.
 * @param length    Length from offset.
 * @param ctx       Scanning context structure.
 * @param type      CL_TYPE of data to be scanned.
 * @param name      (optional) Original name of the file (to set fmap name metadata)
 * @return int      CL_SUCCESS, or an error code.
 */
static cl_error_t magic_scan_nested_fmap_type(cl_fmap_t *map, size_t offset, size_t length, cli_ctx *ctx,
                                              cli_file_t type, const char *name, uint32_t attributes)
{
    cl_error_t status = CL_SUCCESS;
    fmap_t *new_map   = NULL;

    cli_dbgmsg("magic_scan_nested_fmap_type: [0, +%zu), [%zu, +%zu)\n",
               map->len, offset, length);

    if (length == 0) {
        cli_dbgmsg("magic_scan_nested_fmap_type: Empty data has no bytes to match\n");
        goto done;
    }

    new_map = fmap_duplicate(map, offset, length, name);
    if (NULL == new_map) {
        cli_errmsg("magic_scan_nested_fmap_type: Failed to duplicate fmap for scan of fmap subsection\n");
        cli_mark_scan_incomplete(ctx, "nested fmap could not be duplicated");
        status = CL_EMAP;
        goto done;
    }

    status = cli_recursion_stack_push(ctx, new_map, type, false, attributes); /* Perform scan with child fmap */
    if (CL_SUCCESS != status) {
        cli_dbgmsg("magic_scan_nested_fmap_type: Failed to add map to recursion stack for magic scan.\n");
        goto done;
    }

    status = cli_magic_scan(ctx, type);

    (void)cli_recursion_stack_pop(ctx); /* Restore the parent fmap */

done:
    if (new_map && fmap_has_consumed_ram(new_map)) {
        cl_error_t closed = fmap_close_consumed_ram(&new_map);
        if (closed != CL_SUCCESS || new_map != NULL) {
            cli_mark_scan_incomplete(ctx, "consumed nested view required close failed");
            cli_scan_report_note_required_cleanup_failure(ctx->report,
                closed != CL_SUCCESS ? closed : CL_ERESOURCE,
                "consumed nested view required close failed");
            ctx->abort_scan = true;
            /* A borrowed header has no independent pending-owner slot. Never
             * drop its last pointer or return a successful lease-release claim. */
            if (new_map != NULL)
                return fmap_consumed_worker_quarantine(FMAP_Q_RETAINED_CUSTODY);
            status = cli_merge_cleanup_status(status, closed);
        }
    } else if (new_map) {
        free_duplicate_fmap(new_map);
    }

    return status;
}

/* For map scans that may be forced to disk */
cl_error_t cli_magic_scan_nested_fmap_type(cl_fmap_t *map, size_t offset, size_t length, cli_ctx *ctx,
                                           cli_file_t type, const char *name, uint32_t attributes)
{
    cl_error_t ret = CL_SUCCESS;
    bool explicit_length;

    if (NULL == map || NULL == ctx || NULL == ctx->engine) {
        return CL_ENULLARG;
    }

    ret = cli_magic_scan_validate_options(ctx, "cli_magic_scan_nested_fmap_type");
    if (ret != CL_SUCCESS)
        return ret;

    ret = cli_magic_scan_validate_recursion_state(ctx, "cli_magic_scan_nested_fmap_type");
    if (ret != CL_SUCCESS)
        return ret;

    cli_dbgmsg("cli_magic_scan_nested_fmap_type: [%zu, +%zu)\n", offset, length);

    ret = cli_magic_scan_validate_dconf(ctx, "cli_magic_scan_nested_fmap_type");
    if (ret != CL_SUCCESS)
        return ret;

    explicit_length = (length != 0);
    if (offset > map->len || (explicit_length && (offset == map->len || length > map->len - offset))) {
        cli_warnmsg("cli_magic_scan_nested_fmap_type: explicit range [%zu, +%zu) is outside map length %zu\n",
                    offset, length, map->len);
        cli_mark_scan_incomplete(ctx, "nested fmap range is outside the containing map");
        return CL_EPARSE;
    }

    if (!explicit_length)
        length = map->len - offset;

    /* The nested range has a known size. Preflight it before fmap_duplicate()
     * allocates a child page bitmap; the recursion push below repeats the
     * policy check after the map exists. */
    ret = cli_preflight_child_size(ctx, (uint64_t)length, attributes, "cli_magic_scan_nested_fmap_type");
    if (ret != CL_SUCCESS)
        return ret;

    if (length == 0) {
        /* A zero-byte nested range is still a logical child. Charge it
         * through the shared admission path before returning the no-match
         * result, just as descriptor-backed empty children are charged. */
        cli_dbgmsg("cli_magic_scan_nested_fmap_type: Empty data has no bytes to match\n");
        ret = cli_updatelimits(ctx, 0);
        if (ret == CL_SUCCESS)
            ret = cli_reconcile_clean_scan_status(ctx, CL_SUCCESS);
        return ret;
    }

    if ((ctx->engine->engine_options & ENGINE_OPTIONS_FORCE_TO_DISK) && !map->handle_is_fd) {
        /*
         * Force to disk!
         *
         * Write the offset + length section of the fmap to disk, and scan it.
         */
        uint8_t copybuf[FILEBUFF];
        char *tempfile          = NULL;
        int fd                  = -1;
        size_t copied           = 0;
        uint64_t temporary_size = (uint64_t)length;
        bool temporary_reserved = false;

        ret = cli_scan_reserve_temporary(ctx, temporary_size);
        if (ret != CL_SUCCESS)
            return ret;
        ret = cli_checktimelimit(ctx);
        if (ret != CL_SUCCESS) {
            cli_mark_scan_incomplete(ctx, "nested fmap temporary admission reached the configured time limit");
            cli_scan_release_temporary(ctx, temporary_size);
            return ret;
        }
        temporary_reserved = true;

        ret = cli_gentempfd(ctx->this_layer_tmpdir, &tempfile, &fd);
        if (ret != CL_SUCCESS) {
            cli_mark_scan_incomplete(ctx, "nested fmap temporary file could not be created");
            cli_scan_release_temporary(ctx, temporary_size);
            return ret;
        }

        cli_dbgmsg("cli_magic_scan_nested_fmap_type: writing nested map content to temp file %s\n", tempfile);
        while (copied < length) {
            size_t chunk = MIN(sizeof(copybuf), length - copied);
            size_t nread;

            ret = cli_checktimelimit(ctx);
            if (ret != CL_SUCCESS)
                break;

            nread = fmap_readn(map, copybuf, offset + copied, chunk);
            if (nread != chunk) {
                cli_errmsg("cli_magic_scan_nested_fmap_type: could not read complete nested fmap range\n");
                cli_mark_scan_incomplete(ctx, "nested fmap could not be read completely while forcing it to disk");
                /* The explicit range was admitted against the containing
                 * map above, so a failed window is an operational read
                 * failure rather than a malformed nested range. */
                ret = CL_EREAD;
                break;
            }
            if ((ret = cli_write_temp_output(ctx, fd, copybuf, chunk,
                                             "nested fmap temporary output reached the configured time limit",
                                             "nested fmap temporary output could not be written completely")) != CL_SUCCESS) {
                cli_errmsg("cli_magic_scan_nested_fmap_type: cli_writen error writing subdoc temporary file.\n");
                break;
            }
            copied += chunk;
        }

        if (ret == CL_SUCCESS) {
            /* Scan only a complete copy. A partial tempfile must never be
             * treated as a faithful representation of the nested layer. */
            ret = cli_checktimelimit(ctx);
            if (ret != CL_SUCCESS)
                cli_mark_scan_incomplete(ctx, "nested fmap nested-scan handoff reached the configured time limit");
            else
                ret = cli_magic_scan_desc_type_reserved(fd, tempfile, ctx, type, name, attributes);
        }

        ret = cli_cleanup_compressed_temp(ctx, &fd, tempfile, ret,
                                          temporary_reserved ? temporary_size : 0,
                                          "nested fmap temporary output could not be closed",
                                          "nested fmap temporary output could not be removed");
        free(tempfile);
    } else {
        /*
         * Either force-to-disk is disabled, or the nested fmap is already
         * backed by a file descriptor. In the latter case, duplicating the
         * same range to another temporary file would consume disk quota
         * without making the nested scan any more disk-backed.
         *
         * Scan the nested range as a view of the existing fmap.
         */
        if (ctx->engine->engine_options & ENGINE_OPTIONS_FORCE_TO_DISK)
            cli_dbgmsg("cli_magic_scan_nested_fmap_type: nested fmap is already file-backed; skipping redundant temporary copy\n");
        ret = magic_scan_nested_fmap_type(map, offset, length, ctx, type, name, attributes);
    }
    return ret;
}

cl_error_t cli_magic_scan_buff(const void *buffer, size_t length, cli_ctx *ctx, const char *name, uint32_t attributes)
{
    cl_error_t ret;
    fmap_t *map = NULL;

    if (NULL == ctx || NULL == ctx->engine || (NULL == buffer && length != 0)) {
        return CL_ENULLARG;
    }

    ret = cli_magic_scan_validate_options(ctx, "cli_magic_scan_buff");
    if (ret != CL_SUCCESS)
        return ret;

    ret = cli_magic_scan_validate_recursion_state(ctx, "cli_magic_scan_buff");
    if (ret != CL_SUCCESS)
        return ret;

    ret = cli_magic_scan_validate_dconf(ctx, "cli_magic_scan_buff");
    if (ret != CL_SUCCESS)
        return ret;

    map = fmap_open_memory(buffer, length, name);
    if (!map) {
        return CL_EMAP;
    }

    ret = cli_magic_scan_nested_fmap_type(map, 0, length, ctx, CL_TYPE_ANY, name, attributes);

    fmap_free(map);

    return ret;
}

/**
 * @brief   The main function to initiate a scan of an fmap.
 *
 * @param map                 File map.
 * @param filepath            (optional, recommended) filepath of the open file descriptor or file map.
 * @param[out] verdict_out    A pointer to a cl_verdict_t that will be set to the scan verdict.
 *                            You should check the verdict even if the function returns an error.
 * @param[out] last_alert_out Will be set to a statically allocated (i.e. needs not be freed) signature name if the scan matches against a signature.
 * @param[out] scanned_out    (Optional) The number of bytes scanned.
 * @param engine              The scanning engine.
 * @param scanoptions         Scanning options.
 * @param[in,out] context     (Optional) An application-defined context struct, opaque to libclamav.
 *                            May be used within your callback functions.
 * @param hash_hint           (Optional) A NULL terminated string of the file hash so that
 *                            libclamav does not need to calculate it.
 * @param[out] hash_out       (Optional) A NULL terminated string of the file hash.
 *                            The caller is responsible for freeing this string.
 * @param hash_alg            The hashing algorithm used for either `hash_hint` or `hash_out`.
 *                            Supported algorithms are "md5", "sha1", "sha2-256".
 *                            Required only if you provide a `hash_hint` or want to receive a `hash_out`.
 * @param file_type_hint      (Optional) A NULL terminated string of the file type hint.
 *                            E.g. "pe", "elf", "zip", etc.
 *                            You may also use ClamAV type names such as "CL_TYPE_PE".
 *                            ClamAV will ignore the hint if it is not familiar with the specified type.
 * @param file_type_out       (Optional) A NULL terminated string of the file type
 *                            of the top layer as determined by ClamAV.
 *                            Will take the form of the standard ClamAV file type format. E.g. "CL_TYPE_PE".
 *                            The caller is responsible for freeing this string.
 * @return cl_error_t         CL_SUCCESS if no error occured.
 *                            Otherwise a CL_E* error code.
 *                            Does NOT return CL_VIRUS for a signature match. Check the `verdict_out` parameter instead.
 */
static cl_error_t scan_common(
    cl_fmap_t *map,
    const char *filepath,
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
    cl_scan_report_t *report,
    uint64_t temporary_bytes_reserved,
    const struct cli_consumed_ram_profile *consumed_profile)
{
    cl_error_t status = CL_SUCCESS;
    cl_error_t ret;

    cli_ctx ctx = {0};

    bool logg_initialized = false;

    char *target_basename = NULL;
    char *new_temp_prefix = NULL;
    size_t new_temp_prefix_len;
    char *new_temp_path = NULL;
    bool scan_tempdir_created = false;

    time_t current_time;
    struct tm tm_struct;

    size_t num_potentially_unwanted_indicators = 0;

    // The default type is SHA2-256.
    cli_hash_type_t requested_hash_type = CLI_HASH_SHA2_256;
    // The type of the file being scanned.
    cli_file_t file_type = CL_TYPE_ANY;

    if (NULL == map || NULL == scanoptions || NULL == verdict_out || NULL == last_alert_out || NULL == engine) {
        return CL_ENULLARG;
    }

    /* Initialize output variables */
    *verdict_out    = CL_VERDICT_NOTHING_FOUND;
    *last_alert_out = NULL;

    // If the caller provided a file type hint, we make a best effort to use it.
    if (file_type_hint) {
        file_type = cli_ftcode_human_friendly(file_type_hint);
        if (CL_TYPE_ERROR == file_type) {
            cli_dbgmsg("scan_common: Unsupported file type hint: %s. Will treat it as unknown (CL_TYPE_ANY)\n", file_type_hint);
            file_type = CL_TYPE_ANY;
        }
    }

    if (NULL != hash_out) {
        *hash_out = NULL;
    }

    if (NULL != hash_alg) {
        // Set the fmap hash for the given algorithm.
        if (3 == strlen(hash_alg) && (0 == strncmp(hash_alg, "md5", 3) || (0 == strncmp(hash_alg, "MD5", 3)))) {
            requested_hash_type = CLI_HASH_MD5;
        } else if (4 == strlen(hash_alg) && (0 == strncmp(hash_alg, "sha1", 4) || (0 == strncmp(hash_alg, "SHA1", 4)))) {
            requested_hash_type = CLI_HASH_SHA1;
        } else if ((8 == strlen(hash_alg) && (0 == strncmp(hash_alg, "sha2-256", 8) || (0 == strncmp(hash_alg, "SHA2-256", 8)))) ||
                   (6 == strlen(hash_alg) && (0 == strncmp(hash_alg, "sha256", 6) || (0 == strncmp(hash_alg, "SHA256", 6))))) {
            requested_hash_type = CLI_HASH_SHA2_256;
        } else {
            cli_errmsg("scan_common: Unsupported hash algorithm: %s\n", hash_alg);
            status = CL_EARG;
            goto done;
        }
    }

    // If hash_hint is provided, we need to check if the hash_alg is valid.
    if (NULL != hash_hint) {
        uint8_t hash[CLI_HASHLEN_MAX] = {0};
        size_t hash_string_len        = strlen(hash_hint);

        if (hash_string_len != cli_hash_len(requested_hash_type) * 2) {
            cli_errmsg("scan_common: hash_hint provided, but its length (%zu) does not match the expected length for %s (%zu).\n",
                       hash_string_len, hash_alg, cli_hash_len(requested_hash_type) * 2);
            status = CL_EARG;
            goto done;
        }

        // Convert the hash_hint string to a binary hash.
        ret = cli_hexstr_to_bytes(hash_hint, hash_string_len, hash);
        if (ret != CL_SUCCESS) {
            cli_errmsg("scan_common: hash_hint provided, but it is not a valid hex string.\n");
            status = CL_EARG;
            goto done;
        }
        // Set the fmap hash for the given algorithm.
        if (CL_SUCCESS != fmap_set_hash(map, hash, requested_hash_type)) {
            cli_errmsg("scan_common: Failed to set fmap hash for %s.\n", hash_alg);
            status = CL_EARG;
            goto done;
        }

        cli_dbgmsg("scan_common: recorded %s hash hint: %s\n", cli_hash_name(requested_hash_type), hash_hint);
    }

    ctx.engine  = engine;
    ctx.scanned = scanned_out;
    ctx.report  = report;
    CLI_MALLOC_OR_GOTO_DONE(ctx.options, sizeof(struct cl_scan_options), status = CL_EMEM);

    memcpy(ctx.options, scanoptions, sizeof(struct cl_scan_options));

    ctx.dconf  = (struct cli_dconf *)engine->dconf;
    ctx.cb_ctx = context;
    ctx.consumed_ram_profile = consumed_profile;

    /* A caller may already own disk-backed bytes that remain live for this
     * scan, such as clamd's fully staged INSTREAM source. Charge them before
     * any parser output is reserved so both pools share MaxTemporarySize. */
    status = cli_scan_reserve_temporary(&ctx, temporary_bytes_reserved);
    if (status != CL_SUCCESS)
        goto done;

    if (!(ctx.hook_lsig_matches = cli_bitset_init())) {
        status = CL_EMEM;
        goto done;
    }

    ctx.recursion_stack_size = ctx.engine->max_recursion_level;
    ctx.recursion_stack      = cli_max_calloc(ctx.recursion_stack_size, sizeof(cli_scan_layer_t));
    if (!ctx.recursion_stack) {
        cli_errmsg("scan_common: unable to allocate the bounded recursion stack\n");
        status = CL_EMEM;
        goto done;
    }

    // ctx was memset, so recursion_level starts at 0.
    ctx.recursion_stack[ctx.recursion_level].fmap = map;
    ctx.recursion_stack[ctx.recursion_level].size = map->len;
    ctx.recursion_stack[ctx.recursion_level].type = CL_TYPE_ANY;
    ctx.fmap                                      = ctx.recursion_stack[ctx.recursion_level].fmap;

    perf_init(&ctx);

    if (ctx.engine->maxscantime != 0) {
        if (gettimeofday(&ctx.time_limit, NULL) == 0) {
            uint32_t secs  = ctx.engine->maxscantime / 1000;
            uint32_t usecs = (ctx.engine->maxscantime % 1000) * 1000;
            ctx.time_limit.tv_sec += secs;
            ctx.time_limit.tv_usec += usecs;
            if (ctx.time_limit.tv_usec >= 1000000) {
                ctx.time_limit.tv_usec -= 1000000;
                ctx.time_limit.tv_sec++;
            }
        } else {
            char buf[64];
            cli_errmsg("scan_common: gettimeofday error: %s; scan deadline could not be established\n",
                       cli_strerror(errno, buf, 64));
            cli_mark_scan_incomplete(&ctx, "scan deadline could not be established");
            status = CL_ERESOURCE;
            goto done;
        }

        if (cli_scan_set_monotonic_deadline(&ctx, ctx.engine->maxscantime) != CL_SUCCESS) {
            cli_errmsg("scan_common: monotonic scan deadline could not be established\n");
            cli_mark_scan_incomplete(&ctx, "monotonic scan deadline could not be established");
            status = CL_ERESOURCE;
            goto done;
        }
    }

    if (filepath != NULL) {
        ctx.target_filepath = strdup(filepath);
    }

    /*
     * Create a tmp sub-directory for the temp files generated by this scan.
     *
     * If keeptmp (LeaveTemporaryFiles / --leave-temps) is enabled, we'll include the
     *   basename in the tmp directory.
     * If keeptmp is not enabled, we'll just call it "scantemp".
     */
    current_time = time(NULL);

#ifdef _WIN32
    if (0 != localtime_s(&tm_struct, &current_time)) {
#else
    if (!localtime_r(&current_time, &tm_struct)) {
#endif
        cli_errmsg("scan_common: Failed to get local time.\n");
        status = CL_ESTAT;
        goto done;
    }

    if ((ctx.engine->engine_options & ENGINE_OPTIONS_TMPDIR_RECURSION)) {
        if ((ctx.engine->keeptmp) &&
            (NULL != ctx.target_filepath) &&
            (CL_SUCCESS == cli_basename(ctx.target_filepath, strlen(ctx.target_filepath), &target_basename, true /* posix_support_backslash_pathsep */))) {
            /* Include the basename in the temp directory */
            new_temp_prefix_len = strlen("YYYYMMDD_HHMMSS-") + strlen(target_basename);
            new_temp_prefix     = cli_max_calloc(1, new_temp_prefix_len + 1);
            if (!new_temp_prefix) {
                cli_errmsg("scan_common: Failed to allocate memory for temp directory name.\n");
                cli_mark_scan_incomplete(&ctx, "scan-level temporary directory name could not be allocated");
                status = CL_EMEM;
                goto done;
            }
            strftime(new_temp_prefix, new_temp_prefix_len + 1, "%Y%m%d_%H%M%S-", &tm_struct);
            strcpy(new_temp_prefix + strlen("YYYYMMDD_HHMMSS-"), target_basename);
        } else {
            /* Just use date */
            new_temp_prefix_len = strlen("YYYYMMDD_HHMMSS-scantemp");
            new_temp_prefix     = cli_max_calloc(1, new_temp_prefix_len + 1);
            if (!new_temp_prefix) {
                cli_errmsg("scan_common: Failed to allocate memory for temp directory name.\n");
                cli_mark_scan_incomplete(&ctx, "scan-level temporary directory name could not be allocated");
                status = CL_EMEM;
                goto done;
            }
            strftime(new_temp_prefix, new_temp_prefix_len + 1, "%Y%m%d_%H%M%S-scantemp", &tm_struct);
        }

        /* Place the new temp sub-directory within the configured temp directory */
        new_temp_path = cli_gentemp_with_prefix(ctx.engine->tmpdir, new_temp_prefix);
        free(new_temp_prefix);
        if (NULL == new_temp_path) {
            cli_errmsg("scan_common: Failed to generate temp directory name.\n");
            cli_mark_scan_incomplete(&ctx, "scan-level temporary directory could not be allocated");
            status = CL_EMEM;
            goto done;
        }

        ctx.recursion_stack[ctx.recursion_level].tmpdir = new_temp_path;
        ctx.this_layer_tmpdir                           = new_temp_path;

        if (mkdir(ctx.this_layer_tmpdir, 0700)) {
            cli_errmsg("Can't create temporary directory for scan: %s.\n", ctx.this_layer_tmpdir);
            cli_mark_scan_incomplete(&ctx, "scan-level temporary directory could not be created");
            status = CL_EACCES;
            goto done;
        }
        scan_tempdir_created = true;
    } else {
        /*
         * Use the configured temp directory.
         * Making a unique subdirectory per scan is slower, and particularly slow on Windows.
         */
        /* A newly created engine may leave tmpdir unset. Keep the public
         * engine default consistent with the rest of the temporary-file
         * helpers, which fall back to the platform temporary directory. */
        ctx.recursion_stack[ctx.recursion_level].tmpdir = ctx.engine->tmpdir ? ctx.engine->tmpdir : (char *)cli_gettmpdir();
        ctx.this_layer_tmpdir                           = ctx.recursion_stack[ctx.recursion_level].tmpdir;
    }

    cli_logg_setup(&ctx);
    logg_initialized = true;

    // Assign a unique object_id to the new container.
    ctx.recursion_stack[ctx.recursion_level].object_id = ctx.object_count;
    ctx.object_count++;

    cli_zip_materialized_identity_root(&ctx);

    if (ctx.options->general & CL_SCAN_GENERAL_COLLECT_METADATA) {
        ctx.metadata_json = json_object_new_object();
        if (NULL == ctx.metadata_json) {
            cli_errmsg("scan_common: no memory for json properties object\n");
            cli_mark_scan_incomplete(&ctx, "scan-level root metadata could not be allocated");
            status = CL_EMEM;
            goto done;
        }
        /* Set the convenience pointer to the current properties object */
        ctx.recursion_stack[ctx.recursion_level].metadata_json = ctx.metadata_json;
        ctx.this_layer_metadata_json                           = ctx.metadata_json;

        status = cli_jsonstr(ctx.metadata_json, "Magic", "CLAMJSONv0");
        if (status != CL_SUCCESS) {
            cli_errmsg("scan_common: error setting Magic property in metadata.json\n");
            cli_mark_scan_incomplete(&ctx, "scan-level root metadata could not be recorded");
            goto done;
        }
        if (ctx.fmap->name) {
            status = cli_jsonstr(ctx.metadata_json, "FileName", ctx.fmap->name);
            if (status != CL_SUCCESS) {
                cli_errmsg("scan_common: error setting FileName property in metadata.json\n");
                cli_mark_scan_incomplete(&ctx, "scan-level root metadata could not be recorded");
                goto done;
            }
        }
        if (ctx.fmap->path) {
            status = cli_jsonstr(ctx.metadata_json, "FilePath", ctx.fmap->path);
            if (status != CL_SUCCESS) {
                cli_errmsg("scan_common: error setting FilePath property in metadata.json\n");
                cli_mark_scan_incomplete(&ctx, "scan-level root metadata could not be recorded");
                goto done;
            }
        }
        status = cli_jsonuint64(ctx.metadata_json, "FileSize", (uint64_t)ctx.fmap->len);
        if (status != CL_SUCCESS) {
            cli_errmsg("scan_common: error setting FileSize property in metadata.json\n");
            cli_mark_scan_incomplete(&ctx, "scan-level root metadata could not be recorded");
            goto done;
        }
        status = cli_jsonuint64(ctx.metadata_json, "ObjectID", (uint64_t)ctx.recursion_stack[ctx.recursion_level].object_id);
        if (status != CL_SUCCESS) {
            cli_errmsg("scan_common: error setting ObjectID property in metadata.json\n");
            cli_mark_scan_incomplete(&ctx, "scan-level root metadata could not be recorded");
            goto done;
        }
    }

    /* The actual root stack/map/object/report now exist. Flush its admitted
     * history and context before ordinary parser dispatch can admit a child.
     * Inactive tracing is a no-op; validation/failure handling stays in the
     * bounded R24 writer. The deferred collector must not emit it again. */
    r24_source_history_context(&ctx);

    /*
     * DO THE SCAN!
     */
    status = cli_magic_scan(&ctx, file_type);

    if (ctx.options->general & CL_SCAN_GENERAL_COLLECT_METADATA && (ctx.metadata_json != NULL)) {
        const char *jstring;

        /* serialize json properties to string */
#ifdef JSON_C_TO_STRING_NOSLASHESCAPE
        jstring = json_object_to_json_string_ext(ctx.metadata_json, JSON_C_TO_STRING_PRETTY | JSON_C_TO_STRING_NOSLASHESCAPE);
#else
        jstring = json_object_to_json_string_ext(ctx.metadata_json, JSON_C_TO_STRING_PRETTY);
#endif
        if (NULL == jstring) {
            cli_errmsg("scan_common: no memory for json serialization.\n");
            cli_mark_scan_incomplete(&ctx, "scan-level metadata JSON could not be serialized");
            status = CL_EMEM;
            goto done;
        }

        debug_log_long_string(jstring);

        /*
         * Invoke file props callback.
         */
        if (ctx.engine->cb_file_props != NULL) {
            ret = ctx.engine->cb_file_props(jstring, status, ctx.cb_ctx);
            if (ret != CL_SUCCESS) {
                status = ret;
            }
        }

        /*
         * Write the file properties metadata JSON to metadata.json if keeptmp is enabled and temp-dir recursion is enabled.
         * At present, the `metadata.json` filename is hardcoded, and cannot be written to a directory containing temp files from other scans.
         */
        if ((ctx.engine->keeptmp) &&
            (ctx.engine->engine_options & ENGINE_OPTIONS_TMPDIR_RECURSION)) {

            int fd        = -1;
            char *tmpname = NULL;

            if ((ret = cli_newfilepathfd(ctx.this_layer_tmpdir, "metadata.json", &tmpname, &fd)) != CL_SUCCESS) {
                cli_dbgmsg("scan_common: Can't create json properties file, ret = %i.\n", ret);
                cli_mark_scan_incomplete(&ctx, "scan-level metadata JSON could not be created");
                status = cli_merge_cleanup_status(status, ret);
            } else {
                if (cli_writen(fd, jstring, strlen(jstring)) != strlen(jstring)) {
                    cli_dbgmsg("scan_common: cli_writen error writing json properties file.\n");
                    cli_mark_scan_incomplete(&ctx, "scan-level metadata JSON could not be written completely");
                    status = cli_merge_cleanup_status(status, CL_EWRITE);
                } else {
                    cli_dbgmsg("json written to: %s\n", tmpname);
                }
            }
            if (fd != -1) {
                if (close(fd) != 0) {
                    cli_mark_scan_incomplete(&ctx, "scan-level metadata JSON could not be closed");
                    status = cli_merge_cleanup_status(status, CL_EWRITE);
                }
            }
            if (NULL != tmpname) {
                free(tmpname);
            }
        }
    }

    /*
     * Report PUA alerts here.
     */
    num_potentially_unwanted_indicators = evidence_num_indicators_type(
        ctx.this_layer_evidence,
        IndicatorType_PotentiallyUnwanted);
    if (0 != num_potentially_unwanted_indicators) {
        // We have "potentially unwanted" indicators that would not have been reported yet.
        // We may wish to report them now, ... depending ....

        if (ctx.options->general & CL_SCAN_GENERAL_ALLMATCHES) {
            // We're in allmatch mode, so report all "potentially unwanted" matches now.

            size_t i;

            for (i = 0; i < num_potentially_unwanted_indicators; i++) {
                const char *pua_alert = evidence_get_indicator(
                    ctx.this_layer_evidence,
                    IndicatorType_PotentiallyUnwanted,
                    i,
                    NULL, // Don't need to get the depth here.
                    NULL  // Don't need to get the object ID here.
                );

                if (NULL != pua_alert) {
                    // We don't know exactly which layer the alert happened at.
                    // There's a decent chance it wasn't at this layer, and in that case we wouldn't
                    // even have access to that file anymore (it's gone!). So we'll pass back -1 for the
                    // file descriptor rather than using `cli_virus_found_cb() which would pass back
                    // The top level file descriptor.
                    if (ctx.engine->cb_virus_found) {
                        ctx.engine->cb_virus_found(
                            -1,
                            pua_alert,
                            ctx.cb_ctx);
                    }
                }
            }

        } else {
            // Not allmatch mode. Only want to report one thing...
            if (0 == evidence_num_indicators_type(ctx.this_layer_evidence, IndicatorType_Strong)) {
                // And it looks like we haven't reported anything else, so report the last "potentially unwanted" one.
                // cli_get_last_virus() will do that, grabbing the last alerting indicator of any type.
                cl_error_t callback_ret = CL_SUCCESS;

                while ((CL_SUCCESS == callback_ret) &&
                       (0 < evidence_num_indicators_type(ctx.this_layer_evidence, IndicatorType_PotentiallyUnwanted))) {
                    callback_ret = cli_virus_found_cb(
                        &ctx,
                        cli_get_last_virus(&ctx),
                        IndicatorType_PotentiallyUnwanted);
                    // If the callback returned CL_SUCCESS then it will have also removed the indicator from evidence
                    // And we must loop around and report the next one.
                }

                /* Do not lose an operational failure encountered while the
                 * deferred callback removes or annotates an ignored PUA. */
                if ((CL_EMEM == callback_ret) || (CL_ERROR == callback_ret)) {
                    status = callback_ret;
                }
            }
        }
    }

    /* Deferred PUA callbacks may remove a configured-limit indicator after
     * cli_magic_scan() represented it as a successful PUA verdict. Rebuild the
     * verdict from the remaining evidence, then reapply the incomplete-scan
     * policy so an ignored limit alert cannot turn skipped content into clean. */
    update_layer_verdict_from_evidence(&ctx);
    (void)cli_scan_residency_guard(&ctx);
    if (ctx.scan_incomplete) {
        cl_error_t reconciled_status = status;

        (void)cli_scan_result_should_halt(&ctx, status, &reconciled_status);
        status = reconciled_status;
    }

    /* PUA callbacks can also remove the alert that was current before they
     * ran, so publish outputs only after the deferred callback phase. */
    if (0 < evidence_num_alerts(ctx.this_layer_evidence)) {
        *last_alert_out = cli_get_last_virus_str(&ctx);
    } else {
        *last_alert_out = NULL;
    }
    *verdict_out = ctx.recursion_stack[ctx.recursion_level].verdict;

    /*
     * If the caller requested a hash, we need to get it from the fmap.
     */
    if (NULL != hash_out && !cli_ram_residency_is_terminal()) {
        // Allocate a buffer for the hash
        size_t hash_len   = cli_hash_len(requested_hash_type);
        char *hash_string = malloc(hash_len * 2 + 1); // +1 for the null terminator
        if (NULL == hash_string) {
            cli_errmsg("scan_common: no memory for hash string buffer\n");
            status = CL_EMEM;
        } else {
            // Get the hash from the fmap.
            uint8_t *hash = NULL;
            ret           = fmap_get_hash_ctx(map, &hash, requested_hash_type, &ctx);
            if (CL_SUCCESS != ret || hash == NULL) {
                cli_errmsg("scan_common: fmap_get_hash failed: %d\n", ret);
                status = ret;
            } else {
                // Convert hash to string.
                if (!scanners_hash_to_hex(hash, hash_len, hash_string, hash_len * 2 + 1)) {
                    cli_errmsg("scan_common: failed to encode hash string\n");
                    free(hash_string);
                    status = CL_EARG;
                } else {
                    *hash_out = hash_string;
                }
            }
        }
    }

    /*
     * If the caller requested a file type, we need to get it from the fmap.
     */
    if (NULL != file_type_out) {
        const char *ftname = cli_ftname(ctx.recursion_stack[ctx.recursion_level].type);
        if ((NULL == ftname) ||
            (strcmp(ftname, "CL_TYPE_ANY") == 0)) {
            cli_dbgmsg("scan_common: unknown file type.\n");
            // Default to CL_TYPE_BINARY_DATA if we never determined the type.
            *file_type_out = cli_safer_strdup("CL_TYPE_BINARY_DATA");
        } else {
            // Set the output pointer to the file type name.
            *file_type_out = cli_safer_strdup(ftname);
        }
    }

done:

    if ((NULL != ctx.engine) &&
        (ctx.engine->engine_options & ENGINE_OPTIONS_TMPDIR_RECURSION) &&
        scan_tempdir_created &&
        (NULL != ctx.this_layer_tmpdir)) {

        if (!ctx.engine->keeptmp && cli_rmdirs(ctx.this_layer_tmpdir) != 0) {
            cli_mark_scan_incomplete(&ctx, "scan-level temporary directory could not be removed");
            status = cli_merge_cleanup_status(status, CL_EUNLINK);
        }
    }

    if (NULL != ctx.report) {
        cli_scan_report_finish(
            ctx.report,
            &ctx,
            status,
            (NULL != ctx.recursion_stack) ? ctx.recursion_stack[ctx.recursion_level].verdict : *verdict_out,
            (NULL != last_alert_out) ? *last_alert_out : NULL);
    }

    if (logg_initialized) {
        cli_logg_unsetup();
    }

    if (NULL != ctx.metadata_json) {
        cli_json_delobj(ctx.metadata_json);
    }

    if ((NULL != ctx.engine) &&
        (ctx.engine->engine_options & ENGINE_OPTIONS_TMPDIR_RECURSION) &&
        (NULL != ctx.this_layer_tmpdir)) {
        free(ctx.this_layer_tmpdir);
    } else {
        // If we didn't create a temp directory, we don't need to free it,
        // and have to trust that all temp files were cleaned up by their respective modules.
    }

    if (NULL != target_basename) {
        free(target_basename);
    }

    if (NULL != ctx.target_filepath) {
        free(ctx.target_filepath);
    }

    if (NULL != ctx.perf) {
        perf_done(&ctx);
    }

    if (NULL != ctx.hook_lsig_matches) {
        cli_bitset_free(ctx.hook_lsig_matches);
    }

    if (NULL != ctx.recursion_stack) {
        if (NULL != ctx.recursion_stack[ctx.recursion_level].evidence) {
            evidence_free(ctx.recursion_stack[ctx.recursion_level].evidence);
        }

        free(ctx.recursion_stack);
    }

    if (NULL != ctx.options) {
        free(ctx.options);
    }

    return status;
}

static cl_error_t cli_legacy_scan_status(cl_error_t status,
                                         cl_verdict_t verdict,
                                         const char **virname)
{
    const char *alert = (virname != NULL) ? *virname : NULL;

    if (verdict == CL_VERDICT_POTENTIALLY_UNWANTED && alert != NULL) {
        if (strcmp(alert, "Heuristics.Limits.Exceeded.MaxFileSize") == 0 ||
            strcmp(alert, "Heuristics.Limits.Exceeded.MaxScanSize") == 0)
            return CL_EMAXSIZE;
        if (strcmp(alert, "Heuristics.Limits.Exceeded.MaxFiles") == 0)
            return CL_EMAXFILES;
        if (strcmp(alert, "Heuristics.Limits.Exceeded.MaxRecursion") == 0)
            return CL_EMAXREC;
        if (strcmp(alert, "Heuristics.Limits.Exceeded.MaxScanTime") == 0)
            return CL_ETIMEOUT;
    }

    if (verdict == CL_VERDICT_STRONG_INDICATOR ||
        verdict == CL_VERDICT_POTENTIALLY_UNWANTED)
        return CL_VIRUS;

    return status;
}

cl_error_t cl_scandesc(
    int desc,
    const char *filename,
    const char **virname,
    unsigned long int *scanned,
    const struct cl_engine *engine,
    struct cl_scan_options *scanoptions)
{
    cl_error_t status;
    uint64_t scanned_out;
    cl_verdict_t verdict_out = CL_VERDICT_NOTHING_FOUND;

    status = cl_scandesc_ex(
        desc,
        filename,
        &verdict_out,
        virname,
        &scanned_out,
        engine,
        scanoptions,
        NULL,  // void *context,
        NULL,  // const char *hash_hint,
        NULL,  // char **hash_out,
        NULL,  // const char *hash_alg,
        NULL,  // const char *file_type_hint,
        NULL); // char **file_type_out);

    if (NULL != scanned) {
        if ((SIZEOF_LONG == 4) &&
            (scanned_out / CL_COUNT_PRECISION > UINT32_MAX)) {
            cli_warnmsg("cl_scanfile_callback: scanned_out exceeds UINT32_MAX, setting to UINT32_MAX\n");
            *scanned = UINT32_MAX;
        } else {
            *scanned = (unsigned long int)(scanned_out / CL_COUNT_PRECISION);
        }
    }

    status = cli_legacy_scan_status(status, verdict_out, virname);

    return status;
}

cl_error_t cl_scandesc_callback(
    int desc,
    const char *filename,
    const char **virname,
    unsigned long int *scanned,
    const struct cl_engine *engine,
    struct cl_scan_options *scanoptions,
    void *context)
{
    cl_error_t status;
    uint64_t scanned_bytes;
    cl_verdict_t verdict_out = CL_VERDICT_NOTHING_FOUND;

    status = cl_scandesc_ex(
        desc,
        filename,
        &verdict_out,
        virname,
        &scanned_bytes,
        engine,
        scanoptions,
        context,
        NULL,  // const char *hash_hint,
        NULL,  // char **hash_out,
        NULL,  // const char *hash_alg,
        NULL,  // const char *file_type_hint,
        NULL); // char **file_type_out);

    if (NULL != scanned) {
        if ((SIZEOF_LONG == 4) &&
            (scanned_bytes / CL_COUNT_PRECISION > UINT32_MAX)) {
            cli_warnmsg("cl_scanfile_callback: scanned_bytes exceeds UINT32_MAX, setting to UINT32_MAX\n");
            *scanned = UINT32_MAX;
        } else {
            *scanned = (unsigned long int)(scanned_bytes / CL_COUNT_PRECISION);
        }
    }

    status = cli_legacy_scan_status(status, verdict_out, virname);

    return status;
}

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
    fmap_t **pending_cleanup)
{
    /* Existing callers retain the conservative whole-input protocol. */
    return cli_scan_consumed_ram_profile_ex2(input, display_name, verdict_out,
        last_alert_out, scanned_out, engine, scanoptions, context, NULL,
        report_out, pending_cleanup);
}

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
    fmap_t **pending_cleanup)
{
    cl_error_t status = CL_SUCCESS;
    cl_error_t cleanup_status = CL_SUCCESS;
    struct r89_pcre_session diagnostic_session;
    bool diagnostic_cleanup_attempted=false, diagnostic_input_known=false, diagnostic_pending_known=false;
    cl_error_t reported_status;
    enum roi_status owner_status;
    struct roi_stats owner_stats;
    fmap_t *map = NULL;
    cl_scan_report_t *report = NULL;
    cli_ctx failure = {0};
    bool scan_called = false;
    bool history_requested = false;
    const char *failure_reason = "consumed RAM scan admission failed";
    char *display_basename = NULL;

    /* A trusted metadata callback profile is NOT process containment. Generic
     * embedding/profile-less callers refuse BEFORE report/ROI/payload work. */
    if (!fmap_consumed_worker_matches(profile, context, input, pending_cleanup, report_out))
        return CL_ERESOURCE;

    r89_pcre_session_begin(&diagnostic_session);

    if (verdict_out != NULL)
        *verdict_out = CL_VERDICT_NOTHING_FOUND;
    if (last_alert_out != NULL)
        *last_alert_out = NULL;
    if (scanned_out != NULL)
        *scanned_out = 0;

    /* An occupied report is a caller-owned resource, not a reusable slot. */
    if (report_out == NULL) {
        r89_pcre_session_end(&diagnostic_session,CL_ENULLARG,0,0,0,CL_SUCCESS,0,NULL,0,NULL,0);
        return CL_ENULLARG;
    }
    if (*report_out != NULL) {
        r89_pcre_session_end(&diagnostic_session,CL_EARG,0,0,0,CL_SUCCESS,0,NULL,0,NULL,0);
        return CL_EARG;
    }
    status = cli_scan_report_create(&report, engine);
    if (status != CL_SUCCESS) {
        r89_pcre_session_end(&diagnostic_session,status,0,0,0,CL_SUCCESS,0,NULL,0,NULL,0);
        return status; /* No owner transfer or new report exists. */
    }
    *report_out = report;
    cli_scan_report_set_target(report, display_name);

    if (input == NULL || *input == NULL || verdict_out == NULL ||
        last_alert_out == NULL || engine == NULL || scanoptions == NULL ||
        pending_cleanup == NULL) {
        status = CL_ENULLARG;
        failure_reason = "consumed RAM scan requires owner, verdict, alert, engine, options and cleanup slot";
        goto done;
    }
    diagnostic_input_known=true; diagnostic_pending_known=true;
    if (!profile || profile->version != CLI_CONSUMED_RAM_PROFILE_VERSION ||
        profile->fixed_engine != engine || profile->callback_context != context ||
        (profile->stored_policy != CLI_RAM_STORED_EXISTING &&
         profile->stored_policy != CLI_RAM_STORED_REQUIRE_VIEW)) {
        status = CL_EARG;
        failure_reason = "consumed RAM profile or Stored policy is invalid";
        goto done;
    }
    if (profile->kernel_seals_required && !profile->terminal_residency_required) {
        status = CL_EARG;
        failure_reason = "sealed backing requires stable-root terminal residency policy";
        goto done;
    }
    if (profile->allocation_domain_required && !profile->kernel_seals_required) {
        status = CL_EARG;
        failure_reason = "allocation domain requires sealed stable-root policy";
        goto done;
    }
    report->ram_teardown.required = profile->terminal_residency_required;
    if (profile->stored_policy == CLI_RAM_STORED_REQUIRE_VIEW || profile->terminal_residency_required) {
        static const char *conflicts[] = {
            "CLAMAV_EXPERIMENTAL_DEFERRED_STORED_R6", "CLAMAV_RAM_ZIP_OWNED_STORED",
            "CLAMAV_EXPERIMENTAL_RAM_ZIP_PARENT_FIRST",
            "CLAMAV_ZIP_READBACK_DIAG", "CLAMAV_ZIP_IMMEDIATE_READBACK_DIAG",
            "CLAMAV_ZIP_RETAIN_FAILED_OUTPUT_DIAG", "CLAMAV_ZIP_MATERIALIZED_TRACE_FD"
        };
        size_t option;
        if (engine->keeptmp || (engine->engine_options & ENGINE_OPTIONS_FORCE_TO_DISK) ||
            (profile->stored_policy == CLI_RAM_STORED_REQUIRE_VIEW &&
             (!(scanoptions->parse & CL_SCAN_PARSE_ARCHIVE) || !engine->dconf ||
              !(engine->dconf->archive & ARCH_CONF_ZIP)))) {
            status = CL_EARG;
            failure_reason = "required Stored views conflict with keep-temp, force-to-disk or disabled ZIP parsing";
            goto done;
        }
        for (option = 0; option < sizeof(conflicts) / sizeof(conflicts[0]); ++option) {
            if (getenv(conflicts[option]) != NULL) {
                status = CL_EARG;
                failure_reason = "required Stored views conflict with transform or output-retaining settings";
                goto done;
            }
        }
        if (profile->stored_policy == CLI_RAM_STORED_REQUIRE_VIEW)
            cli_dbgmsg("RAM_STORED_POLICY policy=required_resident_view materialization_fallback=0\n");
    }
    if (*pending_cleanup != NULL) {
        status = CL_EARG;
        failure_reason = "consumed RAM scan cleanup slot is already occupied";
        goto done;
    }

    owner_status = roi_get_stats(*input, &owner_stats);
    switch (owner_status) {
        case ROI_OK:
            break;
        case ROI_INVALID:
            status = CL_EARG;
            goto done;
        case ROI_RESOURCE:
            status = CL_ERESOURCE;
            goto done;
        case ROI_BUSY:
            status = CL_EBUSY;
            goto done;
        default:
            status = CL_EREAD;
            goto done;
    }
    if (profile->kernel_seals_required &&
        (owner_stats.kernel_seals_required != ROI_REQUIRED_KERNEL_SEALS ||
         roi_check_health(*input, 0) != ROI_OK)) {
        status = CL_ERESOURCE;
        failure_reason = "native sealed-backing admission policy or health mismatch";
        goto done;
    }
    if ((bool)owner_stats.domain_required != profile->allocation_domain_required ||
        (profile->allocation_domain_required && roi_check_domain_health(*input) != ROI_OK)) {
        status = CL_ERESOURCE;
        failure_reason = "native allocation-domain policy or health mismatch";
        goto done;
    }
    cli_scan_report_set_root_size(report, owner_stats.bytes);
    if (owner_stats.bytes == 0) {
        status = CL_EARG;
        failure_reason = "consumed RAM scan requires a nonempty owner";
        goto done;
    }
    if (owner_stats.bytes > SIZE_MAX) {
        status = CL_ERESOURCE;
        failure_reason = "consumed RAM root exceeds the native fmap size range";
        goto done;
    }
    if ((engine->maxfilesize != 0 && owner_stats.bytes > engine->maxfilesize) ||
        (engine->maxscansize != 0 && owner_stats.bytes > engine->maxscansize)) {
        status = CL_EMAXSIZE;
        failure_reason = "consumed RAM root exceeds configured limits";
        goto done;
    }

    if (display_name != NULL) {
        status = cli_basename(display_name, strlen(display_name), &display_basename, true);
        if (status != CL_SUCCESS) {
            failure_reason = "consumed RAM display basename could not be preserved";
            goto done;
        }
    }
    {
        int saved_errno = errno;
        const char *option = getenv("CLAMAV_RAM_HISTORY_BIND");
        history_requested = option != NULL && strcmp(option, "1") == 0;
        errno = saved_errno;
    }
    /* Recording scope begins before any attempted opt-in history constructor.
     * Refusal is diagnostic only: preserve the original scanner admission. */
    if (history_requested && !fmap_consumed_history_evidence_enable())
        fmap_consumed_history_invalidate();
    map = history_requested ? fmap_open_consumed_ram_with_history(input, &status)
                            : fmap_open_consumed_ram(input, &status);
    if (map == NULL) {
        if (history_requested)
            fmap_consumed_history_invalidate();
        if (status == CL_SUCCESS)
            status = CL_ERESOURCE; /* Never serialize rejected admission as clean. */
        goto done;
    }

    if (history_requested) {
        struct fmap_history_record history;
        if (!fmap_consumed_history_snapshot(map, &history) ||
            !fmap_consumed_history_bind(map, FMAP_HISTORY_ORIGINAL_ROOT, NULL,
                                        history.output.sha256))
            fmap_consumed_history_invalidate();
    }

    /* Preserve filename metadata without turning the label into a locator. */
    map->name = display_basename;
    display_basename = NULL;
    if (profile->terminal_residency_required) {
        status = fmap_consumed_ram_require_terminal(map);
        if (status != CL_SUCCESS) {
            failure_reason = "stable root terminal residency binding refused";
            goto done;
        }
    }
    scan_called = true;
    status = scan_common(map, display_name, verdict_out, last_alert_out,
                         scanned_out, engine, scanoptions, context,
                         NULL, NULL, NULL, NULL, NULL, report, 0, profile);
    if (profile->terminal_residency_required && fmap_consumed_ram_scan_returned(map) != CL_SUCCESS)
        cli_scan_report_note_required_cleanup_failure(report, CL_ERESOURCE,
            "terminal residency scan-return binding failed");

done:
    if (!scan_called) {
        failure.scan_incomplete = true;
        failure.scan_incomplete_reason = failure_reason;
        failure.skipped_operations = 1;
        failure.limit_exceeded = status == CL_EMAXSIZE;
        if (!failure.limit_exceeded)
            failure.limit_exceeded_result = CL_ERESOURCE;
        cli_scan_report_finish(report, &failure, status,
                               verdict_out != NULL ? *verdict_out : CL_VERDICT_NOTHING_FOUND,
                               last_alert_out != NULL ? *last_alert_out : NULL);
    } else {
        /* scan_common normally finalized this report with its full metrics.
         * This is only a fallback; finalized reports are not overwritten. */
        cli_scan_report_finish(report, NULL, status, *verdict_out, *last_alert_out);
    }

    if (map != NULL) {
        diagnostic_cleanup_attempted=true;
        if (report->ram_teardown.required) {
            struct roi_teardown_receipt receipt = {0};
            cleanup_status = fmap_close_consumed_ram_observed(&map, &receipt);
            report->ram_teardown = receipt;
            report->ram_teardown.required = 1;
            cli_scan_report_capture_ram_residency(report);
        } else {
            cleanup_status = fmap_close_consumed_ram(&map);
        }
        if (map != NULL) {
            /* A valid empty slot was checked before any ownership transfer.
             * Keep a retryable owner reachable even when teardown is pending. */
            *pending_cleanup = map;
            if (cleanup_status == CL_SUCCESS)
                cleanup_status = CL_EREAD;
        }
        if (cleanup_status != CL_SUCCESS) {
            cli_scan_report_note_required_cleanup_failure(
                report, cleanup_status,
                map != NULL ? "required consumed RAM teardown is still pending"
                            : "required consumed RAM integrity verification or cleanup failed");
        }
    }

    if (report->deferred_binding_owned && !cli_ram_residency_is_terminal())
        (void)cli_deferred_report_flush_pending(report);
    if (report->deferred_receipts_json || report->deferred_binding_owned) {
        /* Historical failure reconciliation can preserve a validated finding
         * without inventing a callback or mutating the destroyed ctx. The
         * checked private API's required report owns any fallback alert. */
        (void)cl_scan_report_get_verdict(report,verdict_out);
        if (*last_alert_out==NULL) (void)cl_scan_report_get_last_alert(report,last_alert_out);
    }

    /* Use the same detection-preserving outcome as the report helper. In
     * particular, a positive allmatch success stays success/resource-incomplete;
     * an earlier parser/abort error stays that error. Avoid merging CL_BREAK
     * into a different API error while the report preserves the abort status.
     * Also reflect report serialization/allocation failures in the API status. */
    free(display_basename);
    if (cl_scan_report_get_status(report, &reported_status) == CL_SUCCESS)
        status = reported_status;
    r89_pcre_session_end(&diagnostic_session,status,scan_called,1,
        diagnostic_cleanup_attempted,cleanup_status,diagnostic_input_known,input,
        diagnostic_pending_known,pending_cleanup,report!=NULL);
    return status;
}

static cl_error_t scandesc_ex2_with_private_ram(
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
    cl_scan_report_t **report_out,
    bool private_ram)
{
    cl_error_t status = CL_SUCCESS;
    cl_fmap_t *map    = NULL;
    STATBUF sb;
    char *filename_base      = NULL;
    cl_scan_report_t *report = NULL;
    struct fmap_private_ram_cleanup *private_cleanup = NULL;
    bool private_admission_failed = false;
    const char *private_failure_reason = "private RAM admission failed";
    uint64_t root_size;

    if (NULL != verdict_out)
        *verdict_out = CL_VERDICT_NOTHING_FOUND;
    if (NULL != last_alert_out)
        *last_alert_out = NULL;
    if (NULL != scanned_out)
        *scanned_out = 0;
    if (NULL != hash_out)
        *hash_out = NULL;
    if (NULL != file_type_out)
        *file_type_out = NULL;

    if (NULL != report_out)
        *report_out = NULL;

    if (NULL != report_out) {
        status = cli_scan_report_create(&report, engine);
        if (status != CL_SUCCESS)
            return status;
        *report_out = report;
    }

    cli_scan_report_set_target(report, filename);

    if (NULL == verdict_out || NULL == last_alert_out || NULL == engine || NULL == scanoptions) {
        cli_scan_report_finish(report, NULL, CL_ENULLARG, CL_VERDICT_NOTHING_FOUND, NULL);
        return CL_ENULLARG;
    }

    if (FSTAT(desc, &sb) == -1) {
        cli_errmsg("cl_scandesc_callback: Can't fstat descriptor %d\n", desc);
        status = CL_ESTAT;
        goto done;
    }
    if (sb.st_size < 0) {
        cli_errmsg("cl_scandesc_callback: Descriptor %d has an invalid negative size\n", desc);
        status = CL_ESTAT;
        goto done;
    }
    root_size = (uint64_t)sb.st_size;
    cli_scan_report_set_root_size(report, root_size);

    if (root_size > SIZE_MAX) {
        cli_errmsg("cl_scandesc_callback: Descriptor %d exceeds the native fmap size range\n", desc);
        status = CL_ERESOURCE;
        goto done;
    }

    /* Reject a known-size root before fmap_new() allocates its page bitmap or
     * reserves address space. Use the normal scan path with a metadata-only
     * fmap so AlertExceedsMax, callbacks, reports, and the legacy result
     * contract remain identical to an ordinary limit rejection. */
    if ((engine->maxfilesize != 0 && root_size > engine->maxfilesize) ||
        (engine->maxscansize != 0 && root_size > engine->maxscansize)) {
        fmap_t preflight_map = {0};
        if (private_ram) {
            status = CL_EMAXSIZE;
            private_admission_failed = true;
            private_failure_reason = "private RAM root exceeds configured limits";
            goto done;
        }

        if (root_size > SIZE_MAX) {
            status = CL_ERESOURCE;
            goto done;
        }

        preflight_map.handle       = (void *)(ptrdiff_t)desc;
        preflight_map.handle_is_fd = true;
        preflight_map.len          = (size_t)root_size;
        preflight_map.real_len     = preflight_map.len;
        status                     = scan_common(
            &preflight_map,
            filename,
            verdict_out,
            last_alert_out,
            scanned_out,
            engine,
            scanoptions,
            context,
            hash_hint,
            NULL,
            hash_alg,
            file_type_hint,
            NULL,
            report,
            temporary_bytes_reserved, NULL);
        goto done;
    }

    if (sb.st_size == 0) {
        if (private_ram) {
            status = CL_EARG;
            private_admission_failed = true;
            private_failure_reason = "private RAM admission requires a nonempty object";
            goto done;
        }
        cli_dbgmsg("cl_scandesc_callback: Empty file has no bytes to match\n");
        status = CL_SUCCESS;
        goto done;
    }
    if (NULL != filename) {
        (void)cli_basename(filename, strlen(filename), &filename_base, true /* posix_support_backslash_pathsep */);
    }

    if (private_ram) {
        map = fmap_new_private_ram_fd(desc, (size_t)root_size, filename_base, filename, &status);
        if (map == NULL) {
            private_admission_failed = true;
            goto done;
        }
        private_cleanup = fmap_private_ram_cleanup_observe(map);
        if (private_cleanup == NULL) {
            status = CL_EMEM;
            private_admission_failed = true;
            private_failure_reason = "private RAM cleanup observer allocation failed";
            goto done;
        }
    } else if (NULL == (map = fmap_new(desc, 0, sb.st_size, filename_base, filename))) {
        cli_errmsg("CRITICAL: fmap_new() failed\n");
        status = CL_EMEM;
        goto done;
    }

    status = scan_common(
        map,
        filename,
        verdict_out,
        last_alert_out,
        scanned_out,
        engine,
        scanoptions,
        context,
        hash_hint,
        hash_out,
        hash_alg,
        file_type_hint,
        file_type_out,
        report,
        temporary_bytes_reserved, NULL);

done:
    if (private_admission_failed) {
        cli_ctx failure = {0};
        failure.scan_incomplete = true;
        failure.scan_incomplete_reason = private_failure_reason;
        failure.skipped_operations = 1;
        failure.limit_exceeded = status == CL_EMAXSIZE;
        /* These are private backing/admission failures, not unsupported file
         * formats. Keep the precise API status (including empty-input EARG). */
        if (!failure.limit_exceeded)
            failure.limit_exceeded_result = CL_ERESOURCE;
        cli_scan_report_finish(report, &failure, status, *verdict_out, *last_alert_out);
    } else {
        cli_scan_report_finish(report, NULL, status, *verdict_out, *last_alert_out);
    }
    if (NULL != map) {
        fmap_free(map);
    }
    if (private_cleanup != NULL) {
        bool closed = false;
        cl_error_t cleanup_status = fmap_private_ram_cleanup_result(private_cleanup, &closed);
        if (!closed)
            cleanup_status = CL_EREAD;
        if (cleanup_status != CL_SUCCESS) {
            cli_scan_report_note_required_cleanup_failure(report, cleanup_status,
                closed ? "required private RAM descriptor close failed"
                       : "required private RAM teardown is still pending");
            /* All-match detections may return CL_SUCCESS with a positive
             * verdict. Keep their legacy status consistent with the report;
             * completion/skipped metadata independently records the failure. */
            if (status != CL_SUCCESS ||
                (*verdict_out != CL_VERDICT_STRONG_INDICATOR &&
                 *verdict_out != CL_VERDICT_POTENTIALLY_UNWANTED))
                status = cli_merge_cleanup_status(status, cleanup_status);
        }
        fmap_private_ram_cleanup_release(&private_cleanup);
    }
    if (NULL != filename_base) {
        free(filename_base);
    }

    return status;
}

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
    cl_scan_report_t **report_out)
{
    return scandesc_ex2_with_private_ram(desc, filename, verdict_out, last_alert_out, scanned_out, engine, scanoptions,
        context, hash_hint, hash_out, hash_alg, file_type_hint, file_type_out,
        temporary_bytes_reserved, report_out, false);
}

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
    cl_scan_report_t **report_out)
{
    return scandesc_ex2_with_private_ram(desc, filename, verdict_out, last_alert_out, scanned_out, engine, scanoptions,
        context, hash_hint, hash_out, hash_alg, file_type_hint, file_type_out,
        temporary_bytes_reserved, report_out, true);
}

cl_error_t cl_scandesc_ex2(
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
    cl_scan_report_t **report_out)
{
    return cli_scandesc_ex2_with_temporary_bytes(
        desc,
        filename,
        verdict_out,
        last_alert_out,
        scanned_out,
        engine,
        scanoptions,
        context,
        hash_hint,
        hash_out,
        hash_alg,
        file_type_hint,
        file_type_out,
        0,
        report_out);
}

cl_error_t cl_scandesc_ex(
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
    char **file_type_out)
{
    return cl_scandesc_ex2(
        desc,
        filename,
        verdict_out,
        last_alert_out,
        scanned_out,
        engine,
        scanoptions,
        context,
        hash_hint,
        hash_out,
        hash_alg,
        file_type_hint,
        file_type_out,
        NULL);
}

cl_error_t cl_scanmap_callback(
    cl_fmap_t *map,
    const char *filename,
    const char **virname,
    unsigned long int *scanned,
    const struct cl_engine *engine,
    struct cl_scan_options *scanoptions,
    void *context)
{
    cl_error_t status;
    uint64_t scanned_bytes;
    cl_verdict_t verdict_out = CL_VERDICT_NOTHING_FOUND;

    status = cl_scanmap_ex(
        map,
        filename,
        &verdict_out,
        virname,
        &scanned_bytes,
        engine,
        scanoptions,
        context,
        NULL,
        NULL,
        NULL,
        NULL,
        NULL);

    if (NULL != scanned) {
        if ((SIZEOF_LONG == 4) &&
            (scanned_bytes / CL_COUNT_PRECISION > UINT32_MAX)) {
            cli_warnmsg("cl_scanfile_callback: scanned_bytes exceeds UINT32_MAX, setting to UINT32_MAX\n");
            *scanned = UINT32_MAX;
        } else {
            *scanned = (unsigned long int)(scanned_bytes / CL_COUNT_PRECISION);
        }
    }

    status = cli_legacy_scan_status(status, verdict_out, virname);

    return status;
}

cl_error_t cl_scanmap_ex2(
    cl_fmap_t *map,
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
    cl_scan_report_t **report_out)
{
    cl_error_t status;
    cl_scan_report_t *report = NULL;

    if (NULL != verdict_out)
        *verdict_out = CL_VERDICT_NOTHING_FOUND;
    if (NULL != last_alert_out)
        *last_alert_out = NULL;
    if (NULL != scanned_out)
        *scanned_out = 0;
    if (NULL != hash_out)
        *hash_out = NULL;
    if (NULL != file_type_out)
        *file_type_out = NULL;

    if (NULL != report_out)
        *report_out = NULL;

    if (NULL != report_out) {
        status = cli_scan_report_create(&report, engine);
        if (status != CL_SUCCESS)
            return status;
        *report_out = report;
    }

    cli_scan_report_set_target(report, filename);

    if (NULL == map || NULL == verdict_out || NULL == last_alert_out || NULL == engine || NULL == scanoptions) {
        cli_scan_report_finish(report, NULL, CL_ENULLARG, CL_VERDICT_NOTHING_FOUND, NULL);
        return CL_ENULLARG;
    }

    cli_scan_report_set_root_size(report, (uint64_t)map->len);

    if (NULL != filename && map->name == NULL) {
        // Use the provided name for the fmap name if one wasn't already set.
        (void)cli_basename(filename, strlen(filename), &map->name, true /* posix_support_backslash_pathsep */);
    }

    return scan_common(
        map,
        filename,
        verdict_out,
        last_alert_out,
        scanned_out,
        engine,
        scanoptions,
        context,
        hash_hint,
        hash_out,
        hash_alg,
        file_type_hint,
        file_type_out,
        report,
        0, NULL);
}

cl_error_t cl_scanmap_ex(
    cl_fmap_t *map,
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
    char **file_type_out)
{
    return cl_scanmap_ex2(
        map,
        filename,
        verdict_out,
        last_alert_out,
        scanned_out,
        engine,
        scanoptions,
        context,
        hash_hint,
        hash_out,
        hash_alg,
        file_type_hint,
        file_type_out,
        NULL);
}

cl_error_t cli_magic_scan_file(const char *filename, cli_ctx *ctx, const char *original_name, uint32_t attributes)
{
    int fd         = -1;
    cl_error_t ret = CL_EOPEN;

    if (filename == NULL || ctx == NULL || ctx->engine == NULL)
        return CL_ENULLARG;

    ret = cli_magic_scan_validate_options(ctx, "cli_magic_scan_file");
    if (ret != CL_SUCCESS)
        return ret;

    ret = cli_magic_scan_validate_dconf(ctx, "cli_magic_scan_file");
    if (ret != CL_SUCCESS)
        return ret;

    /* internal version of cl_scanfile with arec/mrec preserved */
    fd = safe_open(filename, O_RDONLY | O_BINARY);
    if (fd < 0) {
        cli_mark_scan_incomplete(ctx, "temporary scan directory file could not be opened");
        goto done;
    }

    ret = cli_magic_scan_desc(fd, filename, ctx, original_name, attributes);

done:
    if (fd >= 0) {
        if (close(fd) != 0) {
            cli_mark_scan_incomplete(ctx, "temporary scan directory file could not be closed");
            ret = cli_merge_cleanup_status(ret, CL_EREAD);
        }
    }

    return ret;
}

cl_error_t cl_scanfile(
    const char *filename,
    const char **virname,
    unsigned long int *scanned,
    const struct cl_engine *engine,
    struct cl_scan_options *scanoptions)
{
    cl_error_t status;
    uint64_t scanned_bytes;
    cl_verdict_t verdict_out = CL_VERDICT_NOTHING_FOUND;

    status = cl_scanfile_ex(
        filename,
        &verdict_out,
        virname,
        &scanned_bytes,
        engine,
        scanoptions,
        NULL,
        NULL,
        NULL,
        NULL,
        NULL,
        NULL);

    if (NULL != scanned) {
        if (SIZEOF_LONG == 4 && scanned_bytes > UINT32_MAX) {
            cli_warnmsg("cl_scanfile_callback: scanned_bytes exceeds UINT32_MAX, setting to UINT32_MAX\n");
            *scanned = UINT32_MAX;
        } else {
            *scanned = (unsigned long int)scanned_bytes;
        }
    }

    status = cli_legacy_scan_status(status, verdict_out, virname);

    return status;
}

cl_error_t cl_scanfile_callback(
    const char *filename,
    const char **virname,
    unsigned long int *scanned,
    const struct cl_engine *engine,
    struct cl_scan_options *scanoptions,
    void *context)
{
    cl_error_t status;
    uint64_t scanned_out;
    cl_verdict_t verdict_out = CL_VERDICT_NOTHING_FOUND;

    status = cl_scanfile_ex(
        filename,
        &verdict_out,
        virname,
        &scanned_out,
        engine,
        scanoptions,
        context,
        NULL,
        NULL,
        NULL,
        NULL,
        NULL);

    if (NULL != scanned) {
        if (SIZEOF_LONG == 4 && scanned_out > UINT32_MAX) {
            cli_warnmsg("cl_scanfile_callback: scanned_out exceeds UINT32_MAX, setting to UINT32_MAX\n");
            *scanned = UINT32_MAX;
        } else {
            *scanned = (unsigned long int)scanned_out;
        }
    }

    status = cli_legacy_scan_status(status, verdict_out, virname);

    return status;
}

static cl_error_t scanfile_ex2_with_temporary_bytes(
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
    cl_scan_report_t **report_out)
{
    int fd;
    cl_error_t ret;
    cl_scan_report_t *report = NULL;
    const char *fname;

    if (NULL != verdict_out)
        *verdict_out = CL_VERDICT_NOTHING_FOUND;
    if (NULL != last_alert_out)
        *last_alert_out = NULL;
    if (NULL != scanned_out)
        *scanned_out = 0;
    if (NULL != hash_out)
        *hash_out = NULL;
    if (NULL != file_type_out)
        *file_type_out = NULL;

    if (NULL != report_out)
        *report_out = NULL;

    if (NULL == filename || NULL == verdict_out || NULL == last_alert_out ||
        NULL == engine || NULL == scanoptions) {
        if (NULL != report_out && cli_scan_report_create(&report, engine) == CL_SUCCESS) {
            *report_out = report;
            cli_scan_report_set_target(report, filename);
            cli_scan_report_finish(report, NULL, CL_ENULLARG, CL_VERDICT_NOTHING_FOUND, NULL);
        }
        return CL_ENULLARG;
    }

    fname = cli_to_utf8_maybe_alloc(filename);

    if (!fname) {
        if (NULL != report_out) {
            if (cli_scan_report_create(&report, engine) == CL_SUCCESS) {
                *report_out = report;
                cli_scan_report_set_target(report, filename);
                cli_scan_report_finish(report, NULL, CL_EARG, CL_VERDICT_NOTHING_FOUND, NULL);
            }
        }
        return CL_EARG;
    }

    if ((fd = safe_open(fname, O_RDONLY | O_BINARY)) == -1) {
        int open_errno = errno;

        if (NULL != report_out) {
            if (cli_scan_report_create(&report, engine) == CL_SUCCESS) {
                *report_out = report;
                cli_scan_report_set_target(report, filename);
                cli_scan_report_finish(report, NULL, open_errno == EACCES ? CL_EACCES : CL_EOPEN,
                                       CL_VERDICT_NOTHING_FOUND, NULL);
            }
        }
        if (fname != filename)
            free((char *)fname);
        if (open_errno == EACCES) {
            return CL_EACCES;
        } else {
            return CL_EOPEN;
        }
    }

    if (fname != filename)
        free((char *)fname);

    ret = cli_scandesc_ex2_with_temporary_bytes(
        fd,
        filename,
        verdict_out,
        last_alert_out,
        scanned_out,
        engine,
        scanoptions,
        context,
        hash_hint,
        hash_out,
        hash_alg,
        file_type_hint,
        file_type_out,
        temporary_bytes_reserved,
        report_out);

    if (close(fd) != 0) {
        cli_scan_report_note_post_scan_failure(
            (NULL != report_out) ? *report_out : NULL,
            CL_EREAD,
            "input descriptor could not be closed");
        ret = cli_merge_cleanup_status(ret, CL_EREAD);
    }

    return ret;
}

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
    cl_scan_report_t **report_out)
{
    return scanfile_ex2_with_temporary_bytes(
        filename,
        verdict_out,
        last_alert_out,
        scanned_out,
        engine,
        scanoptions,
        context,
        hash_hint,
        hash_out,
        hash_alg,
        file_type_hint,
        file_type_out,
        temporary_bytes_reserved,
        report_out);
}

cl_error_t cl_scanfile_ex2(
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
    cl_scan_report_t **report_out)
{
    return scanfile_ex2_with_temporary_bytes(
        filename,
        verdict_out,
        last_alert_out,
        scanned_out,
        engine,
        scanoptions,
        context,
        hash_hint,
        hash_out,
        hash_alg,
        file_type_hint,
        file_type_out,
        0,
        report_out);
}

cl_error_t cl_scanfile_ex(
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
    char **file_type_out)
{
    return cl_scanfile_ex2(
        filename,
        verdict_out,
        last_alert_out,
        scanned_out,
        engine,
        scanoptions,
        context,
        hash_hint,
        hash_out,
        hash_alg,
        file_type_hint,
        file_type_out,
        NULL);
}

/*
Local Variables:
   c-basic-offset: 4
End:
*/
