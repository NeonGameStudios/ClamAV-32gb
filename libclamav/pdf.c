/*
 *  Copyright (C) 2013-2025 Cisco Systems, Inc. and/or its affiliates. All rights reserved.
 *  Copyright (C) 2007-2013 Sourcefire, Inc.
 *
 *  Authors: Nigel Horne, Török Edvin
 *
 *  Also based on Matt Olney's pdf parser in snort-nrt.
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
 *
 * TODO: Embedded fonts
 * TODO: Predictor image handling
 */

#if HAVE_CONFIG_H
#include "clamav-config.h"
#endif

#include <stdio.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <ctype.h>
#include <string.h>
#include <fcntl.h>
#include <stdlib.h>
#include <errno.h>
#ifdef HAVE_LIMITS_H
#include <limits.h>
#endif
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#if defined(HAVE_MMAP) && defined(HAVE_SYS_MMAN_H)
#include <sys/mman.h>
#endif
#include <zlib.h>

#if HAVE_ICONV
#include <iconv.h>
#endif

#ifdef _WIN32
#include <stdint.h>
#endif

#include "clamav.h"
#include "others.h"
#include "pdf.h"
#include "pdfdecode.h"
#include "scanners.h"
#include "fmap.h"
#include "str.h"
#include "entconv.h"
#include "bytecode.h"
#include "bytecode_api.h"
#include "arc4.h"
#include "rijndael.h"
#include "textnorm.h"
#include "conv.h"
#include "json_api.h"

#ifdef CL_DEBUG
/*#define	SAVE_TMP
 *Save the file being worked on in tmp */
#endif

#define MAX_PDF_OBJECTS (64 * 1024)
#define PDF_SEARCH_WINDOW (64U * 1024U)

struct pdf_struct;

static const char *pdf_nextlinestart(struct pdf_struct *pdf, const char *ptr, size_t len);
static const char *pdf_nextobject(struct pdf_struct *pdf, const char *ptr, size_t len);

static const char *pdf_memstr_deadline(struct pdf_struct *pdf, const char *start, size_t len,
                                       const char *needle, size_t needle_len, cl_error_t *status)
{
    const char *match = NULL;
    size_t searched  = 0;
    size_t overlap;
    size_t window;

    if (status != NULL)
        *status = CL_SUCCESS;
    if (pdf == NULL || start == NULL || needle == NULL || needle_len == 0 || needle_len > len)
        return NULL;

    overlap = needle_len - 1;
    while (searched < len) {
        if (cli_checktimelimit(pdf->ctx) != CL_SUCCESS) {
            if (status != NULL)
                *status = CL_ETIMEOUT;
            return NULL;
        }

        if (len - searched > (size_t)PDF_SEARCH_WINDOW) {
            if (overlap > (size_t)-1 - (size_t)PDF_SEARCH_WINDOW) {
                if (status != NULL)
                    *status = CL_EPARSE;
                return NULL;
            }
            window = (size_t)PDF_SEARCH_WINDOW + overlap;
        } else {
            window = len - searched;
        }

        if (window < needle_len)
            break;

        match = cli_memstr(start + searched, window, needle, needle_len);
        if (match != NULL)
            return match;
        if (window <= overlap)
            break;
        searched += window - overlap;
    }

    if (cli_checktimelimit(pdf->ctx) != CL_SUCCESS) {
        if (status != NULL)
            *status = CL_ETIMEOUT;
    }
    return NULL;
}

static cl_error_t pdf_stream_dictionary_start(struct pdf_struct *pdf,
                                              const char *start, size_t len,
                                              const char **dict_start)
{
    size_t offset = 0;
    cl_error_t status;

    if (pdf == NULL || pdf->ctx == NULL || start == NULL || dict_start == NULL)
        return CL_ENULLARG;

    *dict_start = NULL;
    while (offset < len) {
        if (offset % PDF_SEARCH_WINDOW == 0) {
            status = cli_checktimelimit(pdf->ctx);
            if (status != CL_SUCCESS)
                return status;
        }

        if (isspace((unsigned char)start[offset])) {
            offset++;
            continue;
        }

        if (start[offset] != '%')
            break;

        do {
            offset++;
            if (offset < len && offset % PDF_SEARCH_WINDOW == 0) {
                status = cli_checktimelimit(pdf->ctx);
                if (status != CL_SUCCESS)
                    return status;
            }
        } while (offset < len && start[offset] != '\r' &&
                 start[offset] != '\n');
    }

    if (len - offset < 2 || start[offset] != '<' || start[offset + 1] != '<')
        return CL_EPARSE;

    *dict_start = start + offset;
    return CL_SUCCESS;
}

static void pdf_record_object_id_metadata(struct pdf_struct *pdf,
                                          const char *array_name,
                                          uint32_t object_id)
{
    cli_ctx *ctx;
    json_object *pdfobj;
    json_object *objects;
    cl_error_t status;

    if (!pdf || !(ctx = pdf->ctx) || !ctx->options ||
        !(ctx->options->general & CL_SCAN_GENERAL_COLLECT_METADATA) ||
        !ctx->this_layer_metadata_json)
        return;

    pdfobj = cli_jsonobj(ctx->this_layer_metadata_json, "PDFStats");
    if (!pdfobj) {
        cli_mark_scan_incomplete(ctx, "PDF derived-object metadata could not be recorded");
        pdf->metadata_status = cli_merge_scan_status(pdf->metadata_status, CL_EMEM);
        return;
    }

    objects = cli_jsonarray(pdfobj, array_name);
    if (!objects) {
        cli_mark_scan_incomplete(ctx, "PDF derived-object metadata could not be recorded");
        pdf->metadata_status = cli_merge_scan_status(pdf->metadata_status, CL_EMEM);
        return;
    }

    status = cli_jsonint_array(objects, (int32_t)object_id);
    if (status != CL_SUCCESS) {
        cli_mark_scan_incomplete(pdf->ctx, "PDF derived-object metadata could not be recorded");
        pdf->metadata_status = cli_merge_scan_status(pdf->metadata_status, status);
    }
}

static void pdf_record_preclassification_metadata_failure(struct pdf_struct *pdf,
                                                           cl_error_t status)
{
    if (!pdf || !pdf->ctx || status == CL_SUCCESS)
        return;

    cli_mark_scan_incomplete(pdf->ctx, "PDF preclassification metadata could not be recorded");
    pdf->metadata_status = cli_merge_scan_status(pdf->metadata_status, status);
}

static void pdf_record_preclassification_bool(struct pdf_struct *pdf,
                                               json_object *pdfobj,
                                               const char *key,
                                               int value)
{
    if (pdfobj && cli_jsonbool(pdfobj, key, value) != CL_SUCCESS)
        pdf_record_preclassification_metadata_failure(pdf, CL_EMEM);
}

static void pdf_record_preclassification_string(struct pdf_struct *pdf,
                                                json_object *pdfobj,
                                                const char *key,
                                                const char *value)
{
    if (pdfobj && cli_jsonstr(pdfobj, key, value) != CL_SUCCESS)
        pdf_record_preclassification_metadata_failure(pdf, CL_EMEM);
}

/* PDF statistics callbacks and related */
struct pdfname_action;

static cl_error_t pdf_export_json(struct pdf_struct *);

static void ASCIIHexDecode_cb(struct pdf_struct *, struct pdf_obj *, struct pdfname_action *);
static void ASCII85Decode_cb(struct pdf_struct *, struct pdf_obj *, struct pdfname_action *);
static void EmbeddedFile_cb(struct pdf_struct *, struct pdf_obj *, struct pdfname_action *);
static void FlateDecode_cb(struct pdf_struct *, struct pdf_obj *, struct pdfname_action *);
static void Image_cb(struct pdf_struct *, struct pdf_obj *, struct pdfname_action *);
static void LZWDecode_cb(struct pdf_struct *, struct pdf_obj *, struct pdfname_action *);
static void RunLengthDecode_cb(struct pdf_struct *, struct pdf_obj *, struct pdfname_action *);
static void CCITTFaxDecode_cb(struct pdf_struct *, struct pdf_obj *, struct pdfname_action *);
static void JBIG2Decode_cb(struct pdf_struct *, struct pdf_obj *, struct pdfname_action *);
static void DCTDecode_cb(struct pdf_struct *, struct pdf_obj *, struct pdfname_action *);
static void JPXDecode_cb(struct pdf_struct *, struct pdf_obj *, struct pdfname_action *);
static void Crypt_cb(struct pdf_struct *, struct pdf_obj *, struct pdfname_action *);
static void Standard_cb(struct pdf_struct *, struct pdf_obj *, struct pdfname_action *);
static void Sig_cb(struct pdf_struct *, struct pdf_obj *, struct pdfname_action *);
static void JavaScript_cb(struct pdf_struct *, struct pdf_obj *, struct pdfname_action *);
static void OpenAction_cb(struct pdf_struct *, struct pdf_obj *, struct pdfname_action *);
static void Launch_cb(struct pdf_struct *, struct pdf_obj *, struct pdfname_action *);
static void Page_cb(struct pdf_struct *, struct pdf_obj *, struct pdfname_action *);
static void Author_cb(struct pdf_struct *, struct pdf_obj *, struct pdfname_action *);
static void Creator_cb(struct pdf_struct *, struct pdf_obj *, struct pdfname_action *);
static void Producer_cb(struct pdf_struct *, struct pdf_obj *, struct pdfname_action *);
static void CreationDate_cb(struct pdf_struct *, struct pdf_obj *, struct pdfname_action *);
static void ModificationDate_cb(struct pdf_struct *, struct pdf_obj *, struct pdfname_action *);
static void Title_cb(struct pdf_struct *, struct pdf_obj *, struct pdfname_action *);
static void Subject_cb(struct pdf_struct *, struct pdf_obj *, struct pdfname_action *);
static void Keywords_cb(struct pdf_struct *, struct pdf_obj *, struct pdfname_action *);
static void Pages_cb(struct pdf_struct *, struct pdf_obj *, struct pdfname_action *);
static void Colors_cb(struct pdf_struct *pdf, struct pdf_obj *obj, struct pdfname_action *act);
static void RichMedia_cb(struct pdf_struct *pdf, struct pdf_obj *obj, struct pdfname_action *act);
static void AcroForm_cb(struct pdf_struct *pdf, struct pdf_obj *obj, struct pdfname_action *act);
static void XFA_cb(struct pdf_struct *pdf, struct pdf_obj *obj, struct pdfname_action *act);
static void URI_cb(struct pdf_struct *pdf, struct pdf_obj *obj, struct pdfname_action *act);

/* End PDF statistics callbacks and related */

static int pdf_readint(struct pdf_struct *pdf, const char *q0, int len, const char *key);
static const char *pdf_getdict(struct pdf_struct *pdf, const char *q0, int *len, const char *key);
static char *pdf_readval(struct pdf_struct *pdf, const char *q, int len, const char *key);
static char *pdf_readstring(struct pdf_struct *pdf, const char *q0, int len, const char *key, unsigned *slen,
                            const char **qend, bool noescape);

static cl_error_t pdf_cleanup_temp_output(cli_ctx *ctx, int *fd, const char *filename, cl_error_t status,
                                          bool remove_file, uint64_t temporary_reserved,
                                          const char *close_reason, const char *remove_reason)
{
    if (fd != NULL && *fd >= 0) {
        if (close(*fd) != 0) {
            cli_mark_scan_incomplete(ctx, close_reason);
            status = cli_merge_cleanup_status(status, CL_EWRITE);
        }
        *fd = -1;
    }

    if (remove_file && filename != NULL && cli_unlink(filename) != 0) {
        cli_mark_scan_incomplete(ctx, remove_reason);
        status = cli_merge_cleanup_status(status, CL_EUNLINK);
    }

    if (temporary_reserved)
        cli_scan_release_temporary(ctx, temporary_reserved);

    return status;
}

void pdf_objstm_release_range(struct objstm_struct *objstm, size_t offset,
                              size_t length)
{
#if PDF_HAVE_FILE_BACKED_OBJECT_STREAMS && defined(MADV_DONTNEED)
    size_t end;
    size_t page_size;
    size_t release_start;
    size_t release_end;
    long system_page_size;

    if (objstm == NULL || !objstm->streambuf_is_mapped ||
        objstm->streambuf == NULL || length == 0 ||
        offset >= objstm->streambuf_len)
        return;

    length = MIN(length, objstm->streambuf_len - offset);
    end    = offset + length;
    system_page_size = sysconf(_SC_PAGESIZE);
    if (system_page_size <= 0)
        return;
    page_size     = (size_t)system_page_size;
    release_start = (offset / page_size) * page_size;
    if (end > SIZE_MAX - (page_size - 1U)) {
        release_end = objstm->streambuf_len;
    } else {
        release_end = ((end + page_size - 1U) / page_size) * page_size;
        release_end = MIN(release_end, objstm->streambuf_len);
    }
    if (release_end > release_start)
        (void)madvise(objstm->streambuf + release_start,
                      release_end - release_start, MADV_DONTNEED);
#else
    UNUSEDPARAM(objstm);
    UNUSEDPARAM(offset);
    UNUSEDPARAM(length);
#endif
}

cl_error_t pdf_objstm_attach_file(struct pdf_struct *pdf,
                                  struct objstm_struct *objstm, int fd,
                                  size_t length)
{
#if PDF_HAVE_FILE_BACKED_OBJECT_STREAMS
    STATBUF output_stat;
    void *mapping;

    if (pdf == NULL || pdf->ctx == NULL || objstm == NULL || fd < 0 ||
        length == 0 || objstm->streambuf != NULL)
        return CL_EARG;
    if (pdf->temporary_reserved == NULL) {
        cli_mark_scan_incomplete(
            pdf->ctx,
            "PDF object-stream backing was not temporary-quota accounted");
        return CL_ERESOURCE;
    }
    if (FSTAT(fd, &output_stat) != 0 || output_stat.st_size < 0 ||
        !S_ISREG(output_stat.st_mode) ||
        (uint64_t)output_stat.st_size != (uint64_t)length) {
        cli_mark_scan_incomplete(
            pdf->ctx,
            "PDF object-stream backing size could not be verified");
        return CL_EWRITE;
    }
    if (*pdf->temporary_reserved < (uint64_t)length) {
        cli_mark_scan_incomplete(
            pdf->ctx,
            "PDF object-stream temporary accounting was inconsistent");
        return CL_ERESOURCE;
    }

    mapping = mmap(NULL, length, PROT_READ, MAP_PRIVATE, fd, 0);
    if (mapping == MAP_FAILED) {
        cli_mark_scan_incomplete(
            pdf->ctx,
            "PDF object-stream backing could not be mapped");
        return CL_EMEM;
    }
#ifdef MADV_SEQUENTIAL
    (void)madvise(mapping, length, MADV_SEQUENTIAL);
#endif

    objstm->streambuf           = (char *)mapping;
    objstm->streambuf_len       = length;
    objstm->streambuf_is_mapped = true;
    objstm->temporary_reserved = (uint64_t)length;
    *pdf->temporary_reserved -= (uint64_t)length;
    cli_dbgmsg("pdf_objstm_attach_file: retained %zu-byte quota-accounted file-backed object stream\n",
               length);

    objstm->parse_status = pdf_find_and_parse_objs_in_objstm(pdf, objstm);
    if (objstm->parse_status != CL_SUCCESS) {
        cli_mark_scan_incomplete(pdf->ctx,
                                 (objstm->parse_status == CL_EFORMAT || objstm->parse_status == CL_EPARSE)
                                     ? "PDF object-stream malformed: parsing did not complete"
                                     : "PDF object-stream parsing did not complete");
    }
    pdf_objstm_release_range(objstm, 0, objstm->streambuf_len);
    return CL_SUCCESS;
#else
    UNUSEDPARAM(objstm);
    UNUSEDPARAM(fd);
    UNUSEDPARAM(length);
    if (pdf != NULL && pdf->ctx != NULL) {
        cli_mark_scan_incomplete(
            pdf->ctx,
            "PDF object streams require file-backed mapping support");
    }
    return CL_ERESOURCE;
#endif
}

cl_error_t pdf_objstm_cleanup(struct pdf_struct *pdf,
                              struct objstm_struct *objstm,
                              cl_error_t status)
{
    if (objstm == NULL)
        return status;

    if (objstm->streambuf != NULL) {
        if (objstm->streambuf_is_mapped) {
#if PDF_HAVE_FILE_BACKED_OBJECT_STREAMS
            cli_dbgmsg("pdf_objstm_cleanup: releasing %zu-byte file-backed object stream\n",
                       objstm->streambuf_len);
            if (munmap(objstm->streambuf, objstm->streambuf_len) != 0) {
                if (pdf != NULL && pdf->ctx != NULL) {
                    cli_mark_scan_incomplete(
                        pdf->ctx,
                        "PDF object-stream backing could not be unmapped");
                }
                status = cli_merge_cleanup_status(status, CL_ERESOURCE);
            }
#else
            if (pdf != NULL && pdf->ctx != NULL) {
                cli_mark_scan_incomplete(
                    pdf->ctx,
                    "PDF object-stream mapping state was not supported");
            }
            status = cli_merge_cleanup_status(status, CL_ERESOURCE);
#endif
        } else {
            free(objstm->streambuf);
        }
        objstm->streambuf = NULL;
    }

    if (objstm->temporary_reserved != 0) {
        if (pdf == NULL || pdf->ctx == NULL) {
            status = cli_merge_cleanup_status(status, CL_ERESOURCE);
        } else {
            cli_scan_release_temporary(pdf->ctx,
                                       objstm->temporary_reserved);
        }
        objstm->temporary_reserved = 0;
    }
    objstm->streambuf_len       = 0;
    objstm->streambuf_is_mapped = false;
    return status;
}

static cl_error_t pdf_objstm_discard_last(struct pdf_struct *pdf,
                                          struct objstm_struct *objstm,
                                          cl_error_t status)
{
    if (pdf == NULL || objstm == NULL || pdf->objstms == NULL ||
        pdf->nobjstms == 0 ||
        pdf->objstms[pdf->nobjstms - 1U] != objstm) {
        if (pdf != NULL && pdf->ctx != NULL) {
            cli_mark_scan_incomplete(
                pdf->ctx,
                "PDF object-stream ownership was inconsistent");
        }
        status = cli_merge_cleanup_status(status, CL_EPARSE);
        return status;
    }

    status = pdf_objstm_cleanup(pdf, objstm, status);
    free(objstm);
    pdf->nobjstms--;
    pdf->objstms[pdf->nobjstms] = NULL;
    if (pdf->nobjstms == 0) {
        free(pdf->objstms);
        pdf->objstms = NULL;
    }
    return status;
}

static int xrefCheck(const char *xref, const char *eof)
{
    const char *q;

    while (xref < eof && (*xref == ' ' || *xref == '\n' || *xref == '\r'))
        xref++;

    if (xref + 4 >= eof)
        return -1;

    if (!memcmp(xref, "xref", strlen("xref"))) {
        cli_dbgmsg("cli_pdf: found xref\n");
        return 0;
    }

    /* could be xref stream */
    for (q = xref; q + 5 < eof; q++) {
        if (!memcmp(q, "/XRef", strlen("/XRef"))) {
            cli_dbgmsg("cli_pdf: found /XRef\n");
            return 0;
        }
    }

    return -1;
}

/* define this to be noisy about things that we can't parse properly */
#undef NOISY

#ifdef NOISY
#define noisy_msg(pdf, ...) cli_infomsg(pdf->ctx, __VA_ARGS__)
#define noisy_warnmsg(...) cli_warnmsg(__VA_ARGS__)
#else
#define noisy_msg(pdf, ...)
#define noisy_warnmsg(...)
#endif

cl_error_t cli_pdf_header_check(fmap_t *map, off_t offset)
{
    const uint8_t *header;

    if (!map)
        return CL_ENULLARG;
    if (offset < 0 || (uint64_t)offset > map->len)
        return CL_EFORMAT;
    if (map->len - (size_t)offset < 8)
        return CL_EFORMAT;
    if (!(header = fmap_need_off_once(map, offset, 8)))
        return CL_EREAD;
    if (memcmp(header, "%PDF-", 5) != 0)
        return CL_EFORMAT;
    if (header[5] != '1' || header[6] != '.' || header[7] < '1' || header[7] > '9')
        return CL_EPARSE;
    return CL_SUCCESS;
}

cl_error_t cli_pdf_embedded_header_check(cli_ctx *ctx, off_t offset)
{
    cl_error_t status;

    if (ctx == NULL)
        return CL_ENULLARG;
    if (ctx->fmap == NULL) {
        cli_mark_scan_incomplete(ctx, "embedded PDF header input map is unavailable");
        return CL_EPARSE;
    }

    status = cli_pdf_header_check(ctx->fmap, offset);
    if (status == CL_EREAD) {
        cli_mark_scan_incomplete(ctx, "embedded PDF header could not be read completely");
        return status;
    }
    if ((status == CL_SUCCESS || status == CL_CLEAN) && ctx->scan_incomplete)
        return CL_EPARSE;

    return status;
}

/**
 * @brief   Searching BACKwards, find the next character that is not a whitespace.
 *
 * @param q         Index to start from (at the end of the search space)
 * @param start     Beginning of the search space.
 *
 * @return const char*  Address of the final non-whitespace character OR the same address as the start.
 */
static const char *findNextNonWSBack(const char *q, const char *start)
{
    while (q > start && (*q == 0 || *q == 9 || *q == 0xa || *q == 0xc || *q == 0xd || *q == 0x20))
        q--;

    return q;
}

/**
 * @brief   Searching FORwards, find the next character that is not a whitespace.
 *
 * @param q         Index to start from (at the end of the search space)
 * @param end       End of the search space.
 *
 * @return const char*  Address of the final non-whitespace character OR the same address as the start.
 */
static const char *findNextNonWS(const char *q, const char *end)
{
    while (q < end && (*q == 0 || *q == 9 || *q == 0xa || *q == 0xc || *q == 0xd || *q == 0x20))
        q++;

    return q;
}

/**
 * @brief   Find bounds of stream.
 *
 * PDF streams are prefixed with "stream" and suffixed with "endstream".
 * Return value indicates success or failure.
 *
 * @param start             start address of search space.
 * @param size              size of search space
 * @param pdf               PDF context used for deadline-aware searches.
 * @param[out] stream       output param, address of start of stream data
 * @param[out] stream_size  output param, size of stream data
 * @param newline_hack      hack to support newlines that are \r\n, and not just \n or just \r.
 *
 * @return cl_error_t       CL_SUCCESS if stream bounds were found.
 * @return cl_error_t       CL_BREAK if stream bounds could not be found.
 * @return cl_error_t       CL_EFORMAT if stream start was found, but not end. (truncated)
 * @return cl_error_t       CL_EARG if invalid args were provided.
 */
static cl_error_t find_stream_bounds(
    struct pdf_struct *pdf,
    const char *start,
    size_t size,
    const char **stream,
    size_t *stream_size,
    int newline_hack)
{
    cl_error_t status = CL_BREAK;

    const char *idx;
    const char *stream_begin;
    const char *endstream_begin;
    cl_error_t search_status;
    size_t bytesleft = size;

    if ((NULL == start) || (0 == bytesleft) || (NULL == stream) || (NULL == stream_size)) {
        status = CL_EARG;
        return status;
    }

    *stream      = NULL;
    *stream_size = 0;

    /* Begin by finding the "stream" string that prefixes stream data. */
    stream_begin = pdf_memstr_deadline(pdf, start, bytesleft, "stream", strlen("stream"), &search_status);
    if (CL_ETIMEOUT == search_status)
        return CL_ETIMEOUT;

    if (stream_begin) {
        idx = stream_begin + strlen("stream");
        if ((size_t)(idx - start) >= bytesleft)
            goto done;
        bytesleft -= idx - start;

        /* Skip any new line characters. */
        if (bytesleft >= 2 && idx[0] == '\xd' && idx[1] == '\xa') {
            idx += 2;
            bytesleft -= 2;
            if (newline_hack && (bytesleft > 2) && idx[0] == '\xa') {
                idx++;
                bytesleft--;
            }
        } else if (bytesleft && idx[0] == '\xa') {
            idx++;
            bytesleft--;
        }

        /* Pass back start of the stream data. */
        *stream = idx;

        /* Now find the "endstream" string that suffixes stream data. */
        endstream_begin = pdf_memstr_deadline(pdf, idx, bytesleft, "endstream", strlen("endstream"), &search_status);
        if (CL_ETIMEOUT == search_status)
            return CL_ETIMEOUT;
        if (!endstream_begin) {
            /* Couldn't find "endstream", but that's ok --
             * -- we'll just count the rest of the provided buffer. */
            cli_dbgmsg("find_stream_bounds: Truncated stream found!\n");
            endstream_begin = start + size;
            status          = CL_EFORMAT;
        }

        /* Pass back end of the stream data, as offset from start. */
        *stream_size = endstream_begin - *stream;

        if (CL_EFORMAT != status)
            status = CL_SUCCESS;
    }

done:

    return status;
}

/**
 * @brief Find the next *indirect* object in an object stream, adds it to our list of
 *        objects, and increments nobj.
 *
 * Indirect objects in a stream DON'T begin with "obj" and end with "endobj".
 * Instead, they have an objid and an offset from the first object to point you
 * right at them.
 *
 * If found, objstm->current will be updated to the next objid.
 *
 * All objects in an object stream are indirect and thus do not begin or start
 * with "obj" or "endobj".  Instead, the object stream takes the following
 * format.
 *
 *      <dictionary describing stream> objstm content endobjstm
 *
 * where content looks something like the following:
 *
 *      15 0 16 3 17 46 (ab)<</IDS 8 0 R/JavaScript 27 0 R/URLS 9 0 R>><</Names[(Test)28 0 R]>>
 *
 * In the above example, the literal string (ab) is indirect object # 15, and
 * begins at offset 0 of the set of objects.  The next object, # 16 begis at
 * offset 3 is a dictionary.  The final object is also a dictionary, beginning
 * at offset 46.
 *
 * @param pdf   Pdf struct that keeps track of all information found in the PDF.
 * @param objstm
 *
 * @return CL_SUCCESS  if success
 * @return CL_EPARSE   if parsing error
 * @return CL_EMEM     if error allocating memory
 * @return CL_EARG     if invalid arguments
 */
int pdf_findobj_in_objstm(struct pdf_struct *pdf, struct objstm_struct *objstm, struct pdf_obj **obj_found)
{
    cl_error_t status   = CL_EPARSE;
    struct pdf_obj *obj = NULL;
    struct pdf_obj **new_objs;
    size_t old_nobjs_found = 0;
    size_t new_count;
    unsigned long objid = 0, objoff = 0;
    long temp_long         = 0;
    const char *index      = NULL;
    size_t bytes_remaining = 0;

    if (NULL == pdf || NULL == objstm || NULL == obj_found ||
        NULL == objstm->streambuf ||
        objstm->first >= objstm->streambuf_len ||
        objstm->current_pair >= objstm->first) {
        cli_warnmsg("pdf_findobj_in_objstm: invalid arguments\n");
        return CL_EARG;
    }

    old_nobjs_found = objstm->nobjs_found;

    if (pdf->nobjs >= MAX_PDF_OBJECTS) {
        pdf->flags |= 1 << BAD_PDF_TOOMANYOBJS;

        cli_dbgmsg("pdf_findobj_in_objstm: reached object maximum\n");
        status = CL_BREAK;
        goto done;
    }

    *obj_found = NULL;

    index           = objstm->streambuf + objstm->current_pair;
    bytes_remaining = objstm->streambuf_len - objstm->current_pair;

    obj = calloc(sizeof(struct pdf_obj), 1);
    if (!obj) {
        cli_warnmsg("pdf_findobj_in_objstm: out of memory finding objects in stream\n");
        if (pdf->ctx != NULL)
            cli_mark_scan_incomplete(pdf->ctx, "PDF object-stream object could not be allocated");
        status = CL_EMEM;
        goto done;
    }

    /* This object is in a stream, not in the regular map buffer. */
    obj->objstm = objstm;

    /* objstm->current_pair points directly to the objid */
    if (CL_SUCCESS != cli_strntol_wrap(index, bytes_remaining, 0, 10, &temp_long)) {
        /* Failed to find objid */
        cli_dbgmsg("pdf_findobj_in_objstm: Failed to find objid for obj in object stream\n");
        status = CL_EPARSE;
        goto done;
    } else if (temp_long < 0) {
        cli_dbgmsg("pdf_findobj_in_objstm: Encountered invalid negative objid (%ld).\n", temp_long);
        status = CL_EPARSE;
        goto done;
    }
    objid = (unsigned long)temp_long;

    /* Find the obj offset that appears just after the objid*/
    while ((index < objstm->streambuf + objstm->streambuf_len) && isdigit(*index)) {
        index++;
        bytes_remaining--;
    }
    index           = findNextNonWS(index, objstm->streambuf + objstm->first);
    bytes_remaining = objstm->streambuf + objstm->streambuf_len - index;

    if (CL_SUCCESS != cli_strntol_wrap(index, bytes_remaining, 0, 10, &temp_long)) {
        /* Failed to find obj offset */
        cli_dbgmsg("pdf_findobj_in_objstm: Failed to find obj offset for obj in object stream\n");
        status = CL_EPARSE;
        goto done;
    } else if (temp_long < 0) {
        cli_dbgmsg("pdf_findobj_in_objstm: Encountered invalid negative obj offset (%ld).\n", temp_long);
        status = CL_EPARSE;
        goto done;
    }
    objoff = (unsigned long)temp_long;

    if (objstm->first > objstm->streambuf_len ||
        (size_t)objoff > objstm->streambuf_len - objstm->first) {
        /* Alleged obj location is further than the length of the stream */
        cli_dbgmsg("pdf_findobj_in_objstm: obj offset found is greater than the length of the stream.\n");
        status = CL_EPARSE;
        goto done;
    }

    objstm->current = objstm->first + objoff;

    if (objid > PDF_PACKED_OBJECT_NUMBER_MAX) {
        if (pdf->ctx)
            cli_mark_scan_incomplete(pdf->ctx, "PDF indirect object reference exceeds the packed object-ID width");
        cli_dbgmsg("pdf_findobj_in_objstm: object number exceeds packed ID width\n");
        status = CL_EPARSE;
        goto done;
    }

    obj->id    = (uint32_t)(objid << 8);
    obj->start = objstm->current;
    obj->flags = 0;

    objstm->nobjs_found++;

    while ((index < objstm->streambuf + objstm->streambuf_len) && isdigit(*index)) {
        index++;
        bytes_remaining--;
    }
    objstm->current_pair = (size_t)(findNextNonWS(index, objstm->streambuf + objstm->first) - objstm->streambuf);

    /* Update current_pair, if there are more */
    if ((objstm->nobjs_found < objstm->n) &&
        (index < objstm->streambuf + objstm->streambuf_len)) {
        unsigned long next_objoff = 0;

        /*
         * While we're at it,
         *   lets record the size as running up to the next object offset.
         *
         * To do so, we will need to parse the next obj pair.
         */
        /* objstm->current_pair points directly to the objid */
        index           = objstm->streambuf + objstm->current_pair;
        bytes_remaining = objstm->streambuf + objstm->streambuf_len - index;

        /* We don't actually care about the object id at this point, so reading the object id is commented out.
           I didn't delete it entirely in case the object id is needed in the future. */
        // if (CL_SUCCESS != cli_strntol_wrap(index, bytes_remaining, 0, 10, &temp_long)) {
        //     /* Failed to find objid for next obj */
        //     cli_dbgmsg("pdf_findobj_in_objstm: Failed to find next objid for obj in object stream though there should be {%u} more.\n", objstm->n - objstm->nobjs_found);
        //     status = CL_EPARSE;
        //     goto done;
        // } else if (temp_long < 0) {
        //     cli_dbgmsg("pdf_findobj_in_objstm: Encountered invalid negative objid (%ld).\n", temp_long);
        //     status = CL_EPARSE;
        //     goto done;
        // }
        // next_objid = (unsigned long)temp_long;

        /* Find the obj offset that appears just after the objid*/
        while ((index < objstm->streambuf + objstm->streambuf_len) && isdigit(*index)) {
            index++;
            bytes_remaining--;
        }
        index           = findNextNonWS(index, objstm->streambuf + objstm->first);
        bytes_remaining = objstm->streambuf + objstm->streambuf_len - index;

        if (CL_SUCCESS != cli_strntol_wrap(index, bytes_remaining, 0, 10, &temp_long)) {
            /* Failed to find obj offset for next obj */
            cli_dbgmsg("pdf_findobj_in_objstm: Failed to find next obj offset for obj in object stream though there should be {%zu} more.\n", objstm->n - objstm->nobjs_found);
            status = CL_EPARSE;
            goto done;
        } else if (temp_long < 0) {
            cli_dbgmsg("pdf_findobj_in_objstm: Encountered invalid negative obj offset (%ld).\n", temp_long);
            status = CL_EPARSE;
            goto done;
        }
        next_objoff = (unsigned long)temp_long;

        if (next_objoff <= objoff) {
            /* Failed to find obj offset for next obj */
            cli_dbgmsg("pdf_findobj_in_objstm: Found next obj offset for obj in object stream but it's less than or equal to the current one!\n");
            status = CL_EPARSE;
            goto done;
        } else if (objstm->first > objstm->streambuf_len ||
                   (size_t)next_objoff > objstm->streambuf_len - objstm->first) {
            /* Failed to find obj offset for next obj */
            cli_dbgmsg("pdf_findobj_in_objstm: Found next obj offset for obj in object stream but it's further out than the size of the stream!\n");
            status = CL_EPARSE;
            goto done;
        }

        obj->size = next_objoff - objoff;
    } else {
        /*
         * Should be no more objects. We should verify.
         *
         * Either way...
         *   obj->size should be the rest of the buffer.
         */
        if (objstm->nobjs_found < objstm->n) {
            cli_warnmsg("pdf_findobj_in_objstm: Fewer objects found in object stream than expected!\n");
        }

        obj->size = objstm->streambuf_len - obj->start;
    }

    /* Success! Add the object to the list of all objects found. Publish the
     * count only after the table has been grown; a failed reallocation must
     * not leave cleanup indexing an uninitialized slot. */
    new_count = pdf->nobjs + 1U;
    if (new_count < pdf->nobjs || new_count > SIZE_MAX / sizeof(*pdf->objs)) {
        cli_warnmsg("pdf_findobj_in_objstm: out of memory finding objects in stream\n");
        if (pdf->ctx != NULL)
            cli_mark_scan_incomplete(pdf->ctx, "PDF object table could not be grown");
        status = CL_EMEM;
        goto done;
    }
    new_objs = cli_max_realloc(pdf->objs, sizeof(*pdf->objs) * new_count);
    if (new_objs == NULL) {
        cli_warnmsg("pdf_findobj_in_objstm: out of memory finding objects in stream\n");
        if (pdf->ctx != NULL)
            cli_mark_scan_incomplete(pdf->ctx, "PDF object table could not be grown");
        status = CL_EMEM;
        goto done;
    }
    pdf->objs = new_objs;
    pdf->objs[pdf->nobjs++] = obj;

    *obj_found = obj;

    status = CL_SUCCESS;

done:
    if (CL_SUCCESS != status) {
        objstm->nobjs_found = old_nobjs_found;
        if (NULL != obj) {
            free(obj);
        }
    }
    return status;
}

/**
 * @brief Find the next *indirect* object.
 *
 * Indirect objects located outside of an object stream are prefaced with:
 *      <objid> <genid> obj
 *
 * Each of the above are separated by whitespace of some sort.
 *
 * Indirect objects are postfaced with:
 *      endobj
 *
 * The specification does not say if whitespace is required before or after "endobj".
 *
 * Identify truncated objects.
 *
 * If found, pdf->offset will be updated to just after the "endobj".
 * If truncated, pdf->offset will == pdf->size.
 * If not found, pdf->offset will not be updated.
 *
 * @param pdf   Pdf context struct that keeps track of all information found in the PDF.
 *
 * @return CL_SUCCESS  if success
 * @return CL_BREAK    if no more objects
 * @return CL_EPARSE   if parsing error
 * @return CL_EMEM     if error allocating memory
 */
cl_error_t pdf_findobj(struct pdf_struct *pdf)
{
    cl_error_t status = CL_EPARSE;
    const char *start, *idx, *genid_search_index, *objid_search_index;

    const char *obj_begin = NULL, *obj_end = NULL;
    const char *endobj_begin = NULL, *endobj_end = NULL;

    struct pdf_obj *obj = NULL;
    struct pdf_obj **new_objs;
    size_t bytesleft;
    size_t new_count;
    bool obj_in_table = false;
    cl_error_t search_status;
    unsigned long genid, objid;
    long temp_long;

    if (pdf->nobjs >= MAX_PDF_OBJECTS) {
        pdf->flags |= 1 << BAD_PDF_TOOMANYOBJS;

        cli_dbgmsg("pdf_findobj: reached object maximum\n");
        status = CL_BREAK;
        goto done;
    }
    obj = malloc(sizeof(struct pdf_obj));
    if (!obj) {
        if (pdf->ctx != NULL)
            cli_mark_scan_incomplete(pdf->ctx, "PDF object could not be allocated");
        status = CL_EMEM;
        goto done;
    }

    new_count = pdf->nobjs + 1U;
    if (new_count < pdf->nobjs || new_count > SIZE_MAX / sizeof(*pdf->objs) ||
        (new_objs = cli_max_realloc(pdf->objs, sizeof(*pdf->objs) * new_count)) == NULL) {
        if (pdf->ctx != NULL)
            cli_mark_scan_incomplete(pdf->ctx, "PDF object table could not be grown");
        status = CL_EMEM;
        goto done;
    }
    pdf->objs             = new_objs;
    pdf->objs[pdf->nobjs] = obj;
    pdf->nobjs            = new_count;
    obj_in_table          = true;

    memset(obj, 0, sizeof(*obj));

    start     = pdf->map + pdf->offset;
    bytesleft = pdf->size - pdf->offset;

    /*
     * Start by searching for "obj"
     */
    idx = start + 1;
    while (bytesleft > 1 + strlen("obj")) {
        /* `- 1` accounts for size of white space before obj */
        idx = pdf_memstr_deadline(pdf, idx, bytesleft - 1, "obj", strlen("obj"), &search_status);
        if (search_status != CL_SUCCESS) {
            if (search_status == CL_ETIMEOUT)
                cli_mark_scan_incomplete(pdf->ctx, "PDF object-header search reached the configured time limit");
            status = search_status;
            goto done;
        }
        if (NULL == idx) {
            status = CL_BREAK;
            goto done; /* No more objs. */
        }

        /* verify that the word has a whitespace before it, and is not the end of
         * a previous word */
        idx--;
        bytesleft = (pdf->size - pdf->offset) - (size_t)(idx - start);

        if (*idx != 0 && *idx != 9 && *idx != 0xa && *idx != 0xc && *idx != 0xd && *idx != 0x20) {
            /* This instance of "obj" appears to be part of a longer string.
             * Skip it, and keep searching for an object. */
            idx += 1 + strlen("obj");
            bytesleft -= 1 + strlen("obj");
            continue;
        }

        /* Found the beginning of the word */
        obj_begin = idx;
        obj_end   = idx + 1 + strlen("obj");

        break;
    }

    if ((NULL == obj_begin) || (NULL == obj_end)) {
        status = CL_BREAK;
        goto done; /* No more objs. */
    }

    /* Find the generation id (genid) that appears before the "obj" */
    genid_search_index = findNextNonWSBack(obj_begin - 1, start);
    while (genid_search_index > start && isdigit(*genid_search_index))
        genid_search_index--;

    if (CL_SUCCESS != cli_strntol_wrap(genid_search_index, (size_t)((obj_begin)-genid_search_index), 0, 10, &temp_long)) {
        cli_dbgmsg("pdf_findobj: Failed to parse object genid (# objects found: %u)\n", pdf->nobjs);
        /* Failed to parse, probably not a real object.  Skip past the "obj" thing, and continue. */
        pdf->offset = obj_end - pdf->map;
        status      = CL_EPARSE;
        goto done;
    } else if (temp_long < 0) {
        cli_dbgmsg("pdf_findobj: Encountered invalid negative obj genid (%ld).\n", temp_long);
        pdf->offset = obj_end - pdf->map;
        status      = CL_EPARSE;
        goto done;
    }
    genid = (unsigned long)temp_long;

    /* Find the object id (objid) that appears before the genid */
    objid_search_index = findNextNonWSBack(genid_search_index - 1, start);
    while (objid_search_index > start && isdigit(*objid_search_index))
        objid_search_index--;

    if (CL_SUCCESS != cli_strntol_wrap(objid_search_index, (size_t)((genid_search_index)-objid_search_index), 0, 10, &temp_long)) {
        /*
         * Edge case:
         *
         * PDFs with multiple revisions will have %%EOF before the end of the file,
         * followed by the next revision of the PDF, which will probably be an immediate objid.
         *
         * Example:
         *   %%EOF1 1 obj <blah> endobj
         *
         * If this is the case, we can detect it and continue parsing after the %%EOF.
         */
        if (objid_search_index - strlen("%%EO") > start) {
            const char *lastfile = objid_search_index - strlen("%%EO");
            if (0 != strncmp(lastfile, "%%EOF", 5)) {
                /* Nope, wasn't %%EOF */
                cli_dbgmsg("pdf_findobj: Failed to parse object objid (# objects found: %u)\n", pdf->nobjs);
                /* Skip past the "obj" thing, and continue. */
                pdf->offset = obj_end - pdf->map;
                status      = CL_EPARSE;
                goto done;
            }
            /* Yup, Looks, like the file continues after %%EOF.
             * Probably another revision.  Keep parsing... */
            objid_search_index++;
            cli_dbgmsg("pdf_findobj: %%%%EOF detected before end of file, at offset: %zu\n", (size_t)(objid_search_index - pdf->map));
        } else {
            /* Failed parsing at the very beginning */
            cli_dbgmsg("pdf_findobj: Failed to parse object objid (# objects found: %u)\n", pdf->nobjs);
            /* Probably not a real object.  Skip past the "obj" thing, and continue. */
            pdf->offset = obj_end - pdf->map;
            status      = CL_EPARSE;
            goto done;
        }
        /* Try again, with offset slightly adjusted */
        if (CL_SUCCESS != cli_strntol_wrap(objid_search_index, (size_t)((genid_search_index - 1) - objid_search_index), 0, 10, &temp_long)) {
            cli_dbgmsg("pdf_findobj: Failed to parse object objid (# objects found: %u)\n", pdf->nobjs);
            /* Still failed... Probably not a real object.  Skip past the "obj" thing, and continue. */
            pdf->offset = obj_end - pdf->map;
            status      = CL_EPARSE;
            goto done;
        } else if (temp_long < 0) {
            cli_dbgmsg("pdf_findobj: Encountered invalid negative objid (%ld).\n", temp_long);
            pdf->offset = obj_end - pdf->map;
            status      = CL_EPARSE;
            goto done;
        }

        cli_dbgmsg("pdf_findobj: There appears to be an additional revision. Continuing to parse...\n");
    } else if (temp_long < 0) {
        cli_dbgmsg("pdf_findobj: Encountered invalid negative objid (%ld).\n", temp_long);
        pdf->offset = obj_end - pdf->map;
        status      = CL_EPARSE;
        goto done;
    }
    objid = (unsigned long)temp_long;

    if (objid > PDF_PACKED_OBJECT_NUMBER_MAX || genid > PDF_PACKED_GENERATION_NUMBER_MAX) {
        cli_mark_scan_incomplete(pdf->ctx, "PDF indirect object reference exceeds the packed object-ID width");
        cli_dbgmsg("pdf_findobj: object number or generation exceeds packed ID width\n");
        pdf->offset = obj_end - pdf->map;
        status = CL_EPARSE;
        goto done;
    }

    obj->id    = (uint32_t)(objid << 8) | (uint32_t)genid;
    obj->start = obj_end - pdf->map; /* obj start begins just after the "obj" string */
    obj->flags = 0;

    /*
     * We now have the objid, genid, and object start.
     * Find the object end ("endobj").
     */
    /* `- 1` accounts for size of white space before obj */
    endobj_begin = pdf_memstr_deadline(pdf, obj_end, pdf->map + pdf->size - obj_end,
                                       "endobj", strlen("endobj"), &search_status);
    if (search_status != CL_SUCCESS) {
        if (search_status == CL_ETIMEOUT)
            cli_mark_scan_incomplete(pdf->ctx, "PDF object-end search reached the configured time limit");
        status = search_status;
        goto done;
    }
    if (NULL == endobj_begin) {
        /* No end to object.
         * PDF appears to be malformed or truncated.
         * Will record the object size as going ot the end of the file.
         * Will record that the object is truncated.
         * Will position the pdf offset to the end of the PDF.
         * The next iteration of this function will find no more objects. */
        obj->flags |= 1 << OBJ_TRUNCATED;
        obj->size   = (pdf->map + pdf->size) - obj_end;
        pdf->offset = pdf->size;
        pdf->stats.ninvalidobjs++;

        /* Truncated "object" found! */
        status = CL_SUCCESS;
        goto done;
    }
    endobj_end = endobj_begin + strlen("endobj");

    /* Size of the object goes from "obj" <-> "endobject". */
    obj->size   = endobj_begin - obj_end;
    pdf->offset = endobj_end - pdf->map;

    /*
     * Object found!
     */
    status = CL_SUCCESS; /* truncated file, no end to obj. */

done:
    if (status == CL_SUCCESS) {
        cli_dbgmsg("pdf_findobj: found %d %d obj @%lld, size: %zu bytes.\n", obj->id >> 8, obj->id & 0xff, (long long)(obj->start + pdf->startoff), obj->size);
    } else {
        /* Remove the unused obj reference from our list of objects found */
        /* No need to realloc pdf->objs back down.  It won't leak. */
        if (obj_in_table) {
            pdf->objs[pdf->nobjs - 1] = NULL;
            pdf->nobjs--;
        }

        /* Free up the obj struct. */
        if (NULL != obj)
            free(obj);

        if (status == CL_BREAK) {
            cli_dbgmsg("pdf_findobj: No more objects (# objects found: %u)\n", pdf->nobjs);
        } else if (status == CL_EMEM) {
            cli_warnmsg("pdf_findobj: Error allocating memory (# objects found: %u)\n", pdf->nobjs);
        } else {
            cli_dbgmsg("pdf_findobj: Unexpected status code %d.\n", status);
        }
    }

    return status;
}

static cl_error_t pdf_write_reserved_output(struct pdf_struct *pdf, int fout, const void *buf, size_t len,
                                            uint64_t *temporary_reserved, const char *quota_reason,
                                            const char *admission_reason,
                                            const char *write_reason, const char *failure_reason)
{
    cl_error_t status;

    if (pdf == NULL || pdf->ctx == NULL || temporary_reserved == NULL || (len != 0 && buf == NULL))
        return CL_ENULLARG;

    status = cli_checktimelimit(pdf->ctx);
    if (status != CL_SUCCESS) {
        cli_mark_scan_incomplete(pdf->ctx, admission_reason);
        return status;
    }

    status = cli_scan_reserve_temporary(pdf->ctx, (uint64_t)len);
    if (status != CL_SUCCESS) {
        cli_mark_scan_incomplete(pdf->ctx, quota_reason);
        return status;
    }

    if (*temporary_reserved > UINT64_MAX - (uint64_t)len) {
        cli_scan_release_temporary(pdf->ctx, (uint64_t)len);
        cli_mark_scan_incomplete(pdf->ctx, "PDF extracted object temporary size overflowed");
        return CL_EPARSE;
    }
    *temporary_reserved += (uint64_t)len;

    status = cli_checktimelimit(pdf->ctx);
    if (status != CL_SUCCESS) {
        cli_scan_release_temporary(pdf->ctx, (uint64_t)len);
        *temporary_reserved -= (uint64_t)len;
        cli_mark_scan_incomplete(pdf->ctx, write_reason);
        return status;
    }

    if (cli_writen(fout, buf, len) != len) {
        cli_scan_release_temporary(pdf->ctx, (uint64_t)len);
        *temporary_reserved -= (uint64_t)len;
        cli_mark_scan_incomplete(pdf->ctx, failure_reason);
        return CL_EWRITE;
    }

    return CL_SUCCESS;
}

static cl_error_t filter_writen(struct pdf_struct *pdf, struct pdf_obj *obj, int fout, const char *buf, size_t len,
                                size_t *sum, uint64_t *temporary_reserved)
{
    uint64_t needed;
    cl_error_t status;

    UNUSEDPARAM(obj);

    if (UINT64_MAX - (uint64_t)*sum < (uint64_t)len)
        needed = UINT64_MAX;
    else
        needed = (uint64_t)*sum + (uint64_t)len;

    status = cli_checklimits("pdf", pdf->ctx, needed, 0, 0);
    if (status != CL_SUCCESS) {
        cli_mark_scan_incomplete(pdf->ctx, "PDF extracted object exceeded configured scan limits");
        return status;
    }

    status = pdf_write_reserved_output(pdf, fout, buf, len, temporary_reserved,
                                       "PDF extracted object exceeds temporary storage limits",
                                       "PDF extracted object output admission reached the configured time limit",
                                       "PDF extracted object output write reached the configured time limit",
                                       "PDF extracted object could not be written completely");
    if (status != CL_SUCCESS)
        return status;

    if (len > SIZE_MAX - *sum) {
        cli_mark_scan_incomplete(pdf->ctx, "PDF extracted object size overflowed");
        return CL_EPARSE;
    }
    *sum += len;
    return CL_SUCCESS;
}

void pdfobj_flag(struct pdf_struct *pdf, struct pdf_obj *obj, enum pdf_flag flag)
{
    const char *s = "";
    pdf->flags |= 1 << flag;
    if (!cli_debug_flag)
        return;

    switch (flag) {
        case UNTERMINATED_OBJ_DICT:
            s = "dictionary not terminated";
            break;
        case ESCAPED_COMMON_PDFNAME:
            /* like /JavaScript */
            s = "escaped common pdfname";
            break;
        case BAD_STREAM_FILTERS:
            s = "duplicate stream filters";
            break;
        case BAD_PDF_VERSION:
            s = "bad pdf version";
            break;
        case BAD_PDF_HEADERPOS:
            s = "bad pdf header position";
            break;
        case BAD_PDF_TRAILER:
            s = "bad pdf trailer";
            break;
        case BAD_PDF_TOOMANYOBJS:
            s = "too many pdf objs";
            break;
        case BAD_FLATE:
            s = "bad deflate stream";
            break;
        case BAD_FLATESTART:
            s = "bad deflate stream start";
            break;
        case BAD_STREAMSTART:
            s = "bad stream start";
            break;
        case UNKNOWN_FILTER:
            s = "unknown filter used";
            break;
        case BAD_ASCIIDECODE:
            s = "bad ASCII decode";
            break;
        case HEX_JAVASCRIPT:
            s = "hex javascript";
            break;
        case BAD_INDOBJ:
            s = "referencing nonexistent obj";
            break;
        case HAS_OPENACTION:
            s = "has /OpenAction";
            break;
        case HAS_LAUNCHACTION:
            s = "has /LaunchAction";
            break;
        case BAD_STREAMLEN:
            s = "bad /Length, too small";
            break;
        case ENCRYPTED_PDF:
            s = "PDF is encrypted";
            break;
        case LINEARIZED_PDF:
            s = "linearized PDF";
            break;
        case MANY_FILTERS:
            s = "more than 2 filters per obj";
            break;
        case DECRYPTABLE_PDF:
            s = "decryptable PDF";
            break;
    }

    cli_dbgmsg("pdfobj_flag: %s flagged in object %u %u\n", s, obj->id >> 8, obj->id & 0xff);
}

struct pdf_obj *find_obj(struct pdf_struct *pdf, struct pdf_obj *obj, uint32_t objid)
{
    uint32_t j;
    uint32_t i;

    /* search starting at previous obj (if exists) */
    for (i = 0; i < pdf->nobjs; i++) {
        if (pdf->objs[i] == obj)
            break;
    }

    for (j = i; j < pdf->nobjs; j++) {
        obj = pdf->objs[j];
        if (obj->id == objid)
            return obj;
    }

    /* restart search from beginning if not found */
    for (j = 0; j < i; j++) {
        obj = pdf->objs[j];
        if (obj->id == objid)
            return obj;
    }

    return NULL;
}

/**
 * @brief   Find and interpret the "/Length" dictionary key value.
 *
 * The value may be:
 *  - a direct object (i.e. just a number)
 *  - an indirect object, where the value is somewhere else in the document and we have to look it up.
 *    indirect objects are referenced using an object id (objid), generation id (genid) genid, and the letter 'R'.
 *
 * Example dictionary with a single key "/Length" that relies direct object for the value.
 *
 *      1 0 obj
 *          << /Length 534
 *              /Filter [ /ASCII85Decode /LZWDecode ]
 *          >>
 *          stream
 *              J..)6T`?p&<!J9%_[umg"B7/Z7KNXbN'S+,*Q/&"OLT'FLIDK#!n`$"<Atdi`\Vn%b%)&'cA*VnK\CJY(sF>c!Jnl@
 *              RM]WM;jjH6Gnc75idkL5]+cPZKEBPWdR>FF(kj1_R%W_d&/jS!;iuad7h?[L-F$+]]0A3Ck*$I0KZ?;<)CJtqi65Xb
 *              Vc3\n5ua:Q/=0$W<#N3U;H,MQKqfg1?:lUpR;6oN[C2E4ZNr8Udn.'p+?#X+1>0Kuk$bCDF/(3fL5]Oq)^kJZ!C2H1
 *              'TO]Rl?Q:&'<5&iP!$Rq;BXRecDN[IJB`,)o8XJOSJ9sDS]hQ;Rj@!ND)bD_q&C\g:inYC%)&u#:u,M6Bm%IY!Kb1+
 *              ":aAa'S`ViJglLb8<W9k6Yl\\0McJQkDeLWdPN?9A'jX*al>iG1p&i;eVoK&juJHs9%;Xomop"5KatWRT"JQ#qYuL,
 *              JD?M$0QP)lKn06l1apKDC@\qJ4B!!(5m+j.7F790m(Vj88l8Q:_CZ(Gm1%X\N1&u!FKHMB~>
 *          endstream
 *      endobj
 *
 * Example dictionary with a single key "/Length" that relies on an indirect object for the value.
 *
 *      7 0 obj
 *          << /Length 8 0 R >> % An indirect reference to object 8, with generation id 0.
 *          stream
 *              BT
 *                  /F1 12 Tf
 *                   72 712 Td
 *                  ( A stream with an indirect length ) Tj
 *              ET
 *          endstream
 *      endobj
 *
 *      8 0 obj
 *          77 % The length of the preceding stream
 *      endobj
 *
 * @param pdf       Pdf context structure.
 * @param obj       Pdf object context structure.
 * @param start     Pointer start of the dictionary string.
 * @param len       Remaining length of the dictioary string in bytes.
 * @return size_t   Unsigned integer value of the "/Length" key
 */
static size_t find_length(struct pdf_struct *pdf, struct pdf_obj *obj, const char *dict_start, size_t dict_len)
{
    size_t length          = 0;
    const char *obj_start  = dict_start;
    size_t bytes_remaining = dict_len;
    long temp_long         = 0;
    const char *index;
    cl_error_t search_status;

    if (bytes_remaining < 8) {
        return 0;
    }

    /*
     * Find the "/Length" dictionary key
     */
    index = pdf_memstr_deadline(pdf, obj_start, bytes_remaining, "/Length", 7, &search_status);
    if (CL_ETIMEOUT == search_status) {
        cli_mark_scan_incomplete(pdf->ctx, "PDF stream-length dictionary search reached the configured time limit");
        return 0;
    }
    if (!index)
        return 0;

    bytes_remaining -= index - obj_start;

    if (bytes_remaining < 1) {
        return 0;
    }

    /* Step the index into the "/Length" string. */
    index++;
    bytes_remaining--;

    /* Find the start of the next direct or indirect object.
     * pdf_nextobject() assumes we started searching from within a previous object */
    obj_start = pdf_nextobject(pdf, index, bytes_remaining);
    if (!obj_start)
        return 0;

    if (bytes_remaining < (size_t)(obj_start - index)) {
        return 0;
    }
    bytes_remaining -= obj_start - index;
    index = obj_start;

    /* Read the value.  This could either be the direct length value,
       or the object id of the indirect object that has the length */
    if (CL_SUCCESS != cli_strntol_wrap(index, bytes_remaining, 0, 10, &temp_long)) {
        cli_dbgmsg("find_length: failed to parse object length or objid\n");
        return 0;
    } else if (temp_long < 0) {
        cli_dbgmsg("find_length: Encountered invalid negative object length or objid (%ld).\n", temp_long);
        return 0;
    }
    length = (size_t)temp_long; /* length or maybe object id */

    /*
     * Keep parsing, skipping past the first integer that might have been what we wanted.
     * If it's an indirect object, we'll find a Generation ID followed by the letter 'R'
     * I.e. something like " 0 R"
     */
    while ((bytes_remaining > 0) && isdigit(*index)) {
        index++;
        bytes_remaining--;
    }

    if ((bytes_remaining > 0) && (*index == ' ')) {
        unsigned long genid;

        do {
            index++;
            bytes_remaining--;
        } while (bytes_remaining > 0 &&
                 (*index == ' ' || *index == '\t' || *index == '\r' ||
                  *index == '\n' || *index == '\f' || *index == '\0'));

        /* A direct /Length can be followed by another key or the end of the
         * dictionary. Do not interpret that separator as an indirect genid. */
        if (bytes_remaining == 0 || *index == '/' || *index == '>' ||
            *index == ']')
            goto limit_length;

        if (!isdigit((unsigned char)*index)) {
            cli_dbgmsg("find_length: invalid token after object length or objid\n");
            return 0;
        }

        if (CL_SUCCESS != cli_strntol_wrap(index, bytes_remaining, 0, 10, &temp_long)) {
            cli_dbgmsg("find_length: failed to parse object genid\n");
            return 0;
        } else if (temp_long < 0) {
            cli_dbgmsg("find_length: Encountered invalid negative object genid (%ld).\n", temp_long);
            return 0;
        }
        genid = (unsigned long)temp_long;

        while ((bytes_remaining > 0) && isdigit(*index)) {
            index++;
            bytes_remaining--;
        }

        if (bytes_remaining < 2) {
            return 0;
        }

        if (index[0] == ' ' && index[1] == 'R') {
            /*
             * Ok so we found a genid and that 'R'.  Which means that first value
             * was actually the objid.
             * We can look up the indirect object using this information.
             */
            unsigned long objid            = length;
            const char *indirect_obj_start = NULL;

            cli_dbgmsg("find_length: length is in indirect object %lu %lu\n", objid, genid);

            if (length > PDF_PACKED_OBJECT_NUMBER_MAX || genid > PDF_PACKED_GENERATION_NUMBER_MAX) {
                if (pdf->ctx)
                    cli_mark_scan_incomplete(pdf->ctx, "PDF indirect object reference exceeds the packed object-ID width");
                cli_dbgmsg("find_length: object number or generation exceeds packed ID width\n");
                return 0;
            }

            obj = find_obj(pdf, obj, (uint32_t)(length << 8) | (uint32_t)genid);
            if (!obj) {
                cli_dbgmsg("find_length: indirect object not found\n");
                return 0;
            }

            if (NULL == obj->objstm) {
                indirect_obj_start = (const char *)(obj->start + pdf->map);

                if (!CLI_ISCONTAINED(pdf->map, pdf->size, indirect_obj_start, obj->size)) {
                    cli_dbgmsg("find_length: indirect object found, but not contained in PDF\n");
                    return 0;
                }

                bytes_remaining = pdf->size - obj->start;

            } else {
                indirect_obj_start = (const char *)(obj->start + obj->objstm->streambuf);

                if (!CLI_ISCONTAINED(obj->objstm->streambuf, obj->objstm->streambuf_len, indirect_obj_start, obj->size)) {
                    cli_dbgmsg("find_length: indirect object found, but not contained in PDF streambuf\n");
                    return 0;
                }

                bytes_remaining = obj->objstm->streambuf_len - obj->start;
            }

            /* Ok so we found the indirect object, lets read the value. */
            index = pdf_nextobject(pdf, indirect_obj_start, bytes_remaining);
            if (!index) {
                cli_dbgmsg("find_length: next object not found\n");
                return 0;
            }

            if (bytes_remaining < (size_t)(index - indirect_obj_start)) {
                return 0;
            }
            bytes_remaining -= index - indirect_obj_start;

            /* Found the value, so lets parse it as a long, but prohibit negative lengths. */
            if (CL_SUCCESS != cli_strntol_wrap(index, bytes_remaining, 0, 10, &temp_long)) {
                cli_dbgmsg("find_length: failed to parse object length from indirect object\n");
                return 0;
            } else if (temp_long < 0) {
                cli_dbgmsg("find_length: Encountered invalid negative obj length (%ld).\n", temp_long);
                return 0;
            }
            length = (size_t)temp_long;
        }
    }

limit_length:
    /* limit length */
    if ((size_t)(obj_start - pdf->map) + length + 5 > pdf->size)
        length = pdf->size - (obj_start - pdf->map) - 5;

    return length;
}

#define DUMP_MASK ((1 << OBJ_CONTENTS) | (1 << OBJ_FILTER_FLATE) | (1 << OBJ_FILTER_DCT) | (1 << OBJ_FILTER_AH) | (1 << OBJ_FILTER_A85) | (1 << OBJ_EMBEDDED_FILE) | (1 << OBJ_JAVASCRIPT) | (1 << OBJ_OPENACTION) | (1 << OBJ_LAUNCHACTION))

static int run_pdf_hooks(struct pdf_struct *pdf, enum pdf_phase phase, int fd, const char *filepath)
{
    int ret;
    struct cli_bc_ctx *bc_ctx;
    cli_ctx *ctx = NULL;
    fmap_t *map;

    if (NULL == pdf)
        return CL_EARG;

    ctx = pdf->ctx;

    bc_ctx = cli_bytecode_context_alloc();
    if (!bc_ctx) {
        cli_errmsg("run_pdf_hooks: can't allocate memory for bc_ctx\n");
        cli_mark_scan_incomplete(ctx, "PDF bytecode hook context could not be allocated");
        return CL_EMEM;
    }

    map = ctx->fmap;
    if (fd != -1) {
        /* The fmap in this bytecode context is an extracted pdf object. */
        map = fmap_new(fd, 0, 0, NULL, filepath);
        if (!map) {
            cli_dbgmsg("run_pdf_hooks: can't mmap pdf extracted obj\n");
            cli_mark_scan_incomplete(ctx, "PDF extracted object could not be mapped for bytecode hook");
            cli_bytecode_context_destroy(bc_ctx);
            return CL_EREAD;
        }
    }

    cli_bytecode_context_setpdf(bc_ctx, phase, pdf->nobjs, pdf->objs, &pdf->flags, pdf->size, pdf->startoff);
    cli_bytecode_context_setctx(bc_ctx, ctx);
    ret = cli_bytecode_runhook(ctx, ctx->engine, bc_ctx, BC_PDF, map);
    cli_bytecode_context_destroy(bc_ctx);

    if (fd != -1)
        fmap_free(map);

    return ret;
}

static void dbg_printhex(const char *msg, const char *hex, unsigned len);

static void aes_256cbc_decrypt(const unsigned char *in, size_t *length, unsigned char *q, char *key, unsigned key_n, int has_iv)
{
    uint32_t rk[RKLENGTH(256)];
    unsigned char iv[16];
    size_t len = 0;
    unsigned char pad, i;
    int nrounds;

    if (in == NULL || length == NULL) {
        cli_dbgmsg("aes_256cbc_decrypt: invalid NULL parameters!\n");
        noisy_warnmsg("aes_256cbc_decrypt: invalid NULL parameters!\n");
        return;
    }

    len = *length;

    cli_dbgmsg("aes_256cbc_decrypt: key length: %d, data length: %zu\n", key_n, *length);
    if (!(key_n == 16 || key_n == 24 || key_n == 32)) {
        cli_dbgmsg("aes_256cbc_decrypt: invalid key length: %u!\n", key_n * 8);
        noisy_warnmsg("aes_256cbc_decrypt: invalid key length: %u!\n", key_n * 8);
        return;
    }

    if (len < 32) {
        cli_dbgmsg("aes_256cbc_decrypt: len is <32: %zu\n", len);
        noisy_warnmsg("aes_256cbc_decrypt: len is <32: %zu\n", len);
        return;
    }

    if (has_iv) {
        memcpy(iv, in, 16);
        in += 16;
        len -= 16;
    } else {
        memset(iv, 0, sizeof(iv));
    }

    cli_dbgmsg("aes_256cbc_decrypt: Calling rijndaelSetupDecrypt\n");
    nrounds = rijndaelSetupDecrypt(rk, (const unsigned char *)key, key_n * 8);
    if (!nrounds) {
        cli_dbgmsg("aes_256cbc_decrypt: nrounds = 0\n");
        return;
    }
    cli_dbgmsg("aes_256cbc_decrypt: Beginning rijndaelDecrypt\n");

    while (len >= 16) {
        unsigned i;

        rijndaelDecrypt(rk, nrounds, in, q);
        for (i = 0; i < 16; i++)
            q[i] ^= iv[i];

        memcpy(iv, in, 16);

        q += 16;
        in += 16;
        len -= 16;
    }
    if (has_iv) {
        len += 16;
        pad = q[-1];

        if (pad > 0x10) {
            cli_dbgmsg("aes_256cbc_decrypt: bad pad: %x (extra len: %zu)\n", pad, len - 16);
            noisy_warnmsg("aes_256cbc_decrypt: bad pad: %x (extra len: %zu)\n", pad, len - 16);
            *length -= len;
            return;
        }

        q -= pad;
        for (i = 1; i < pad; i++) {
            if (q[i] != pad) {
                cli_dbgmsg("aes_256cbc_decrypt: bad pad: %x != %x\n", q[i], pad);
                noisy_warnmsg("aes_256cbc_decrypt: bad pad: %x != %x\n", q[i], pad);
                *length -= len;

                return;
            }
        }

        len += pad;
    }

    *length -= len;

    cli_dbgmsg("aes_256cbc_decrypt: length is %zu\n", *length);
}

static void aes_128cbc_encrypt(const unsigned char *in, size_t in_length, unsigned char *out, size_t *out_length, const unsigned char *key, size_t key_n, const unsigned char *iv)
{
    uint32_t rk[RKLENGTH(128)];
    unsigned char real_iv[16] = {0};
    int nrounds;
    uint8_t i = 0;

    cli_dbgmsg("cli_pdf: aes_128cbc_encrypt: key length: %zu, data length: %zu\n", key_n, in_length);
    if (key_n > 16) {
        cli_dbgmsg("cli_pdf: aes_128cbc_encrypt: key length is %zu!\n", key_n * 8);
        return;
    }

    if (in_length < 16) {
        cli_dbgmsg("cli_pdf: aes_128cbc_encrypt: in_length is <16: %zu\n", in_length);
        noisy_warnmsg("cli_pdf: aes_128cbc_encrypt: in_length is <16: %zu\n", in_length);
        return;
    }

    cli_dbgmsg("aes_128cbc_encrypt: Calling rijndaelSetupEncrypt\n");
    nrounds = rijndaelSetupEncrypt(rk, key, key_n * 8);
    if (!nrounds) {
        cli_dbgmsg("cli_pdf: aes_128cbc_encrypt: nrounds = 0\n");
        return;
    }
    cli_dbgmsg("aes_128cbc_encrypt: Beginning rijndaelEncrypt\n");

    if (iv)
        memcpy(real_iv, iv, sizeof(real_iv));

    *out_length = 0;
    while (in_length >= 16) {
        for (i = 0; i < 16; i++)
            real_iv[i] ^= in[i];

        rijndaelEncrypt(rk, nrounds, real_iv, real_iv);

        for (i = 0; i < 16; i++)
            out[i] = real_iv[i];

        out += 16;
        *out_length += 16;
        in += 16;
        in_length -= 16;
    }

    cli_dbgmsg("cli_pdf: aes_128cbc_encrypt: length is %zu\n", *out_length);
}

cl_error_t pdf_derive_object_key(struct pdf_struct *pdf, uint32_t id,
                                 enum enc_method enc_method,
                                 unsigned char result[16], size_t *key_length)
{
    unsigned char *key;
    unsigned char *q;
    size_t key_bytes;
    size_t hash_input_length;

    if (pdf == NULL || result == NULL || key_length == NULL ||
        (enc_method != ENC_V2 && enc_method != ENC_AESV2))
        return CL_EARG;
    *key_length = 0;

    if (NULL == pdf->key || 0 == pdf->keylen) {
        noisy_warnmsg("decrypt_any: decrypt failed for obj %u %u:  PDF key never identified.\n", id >> 8, id & 0xff);
        return CL_EPARSE;
    }
    key_bytes = (size_t)pdf->keylen;
    if (key_bytes > SIZE_MAX - 9U) {
        noisy_warnmsg("decrypt_any: object-key input length overflowed\n");
        return CL_ERESOURCE;
    }

    hash_input_length = key_bytes + 5U;
    if (enc_method == ENC_AESV2)
        hash_input_length += 4U;

    key = cli_max_malloc(hash_input_length);
    if (!key) {
        noisy_warnmsg("decrypt_any: malloc failed\n");
        return CL_EMEM;
    }

    memcpy(key, pdf->key, pdf->keylen);
    q    = key + pdf->keylen;
    *q++ = id >> 8;
    *q++ = id >> 16;
    *q++ = id >> 24;
    *q++ = id;
    *q++ = 0;
    if (enc_method == ENC_AESV2)
        memcpy(q, "sAlT", 4);

    if (cl_hash_data("md5", key, hash_input_length, result, NULL) == NULL) {
        free(key);
        noisy_warnmsg("decrypt_any: object-key hash failed\n");
        return CL_EPARSE;
    }
    free(key);

    *key_length = MIN((size_t)pdf->keylen + 5U, (size_t)16U);
    return CL_SUCCESS;
}

char *decrypt_any(struct pdf_struct *pdf, uint32_t id, const char *in, size_t *length, enum enc_method enc_method)
{
    unsigned char *q;
    unsigned char result[16];
    size_t key_length = 0;
    struct arc4_state arc4;

    if (!length || !*length || !in) {
        noisy_warnmsg("decrypt_any: decrypt failed for obj %u %u:  Invalid arguments.\n", id >> 8, id & 0xff);
        return NULL;
    }

    if (enc_method != ENC_IDENTITY &&
        (NULL == pdf->key || 0 == pdf->keylen)) {
        noisy_warnmsg("decrypt_any: decrypt failed for obj %u %u:  PDF key never identified.\n", id >> 8, id & 0xff);
        return NULL;
    }

    if ((enc_method == ENC_V2 || enc_method == ENC_AESV2) &&
        pdf_derive_object_key(pdf, id, enc_method, result,
                              &key_length) != CL_SUCCESS)
        return NULL;

    q = cli_max_calloc(*length, sizeof(char));
    if (!q) {
        noisy_warnmsg("decrypt_any: malloc failed\n");
        return NULL;
    }

    switch (enc_method) {
        case ENC_V2:
            cli_dbgmsg("cli_pdf: enc is v2\n");
            memcpy(q, in, *length);
            if (false == arc4_init(&arc4, result, (unsigned)key_length)) {
                noisy_warnmsg("decrypt_any: failed to init arc4\n");
                free(q);
                return NULL;
            }
            arc4_apply(&arc4, q, *length);

            noisy_msg(pdf, "decrypt_any: decrypted ARC4 data\n");

            break;
        case ENC_AESV2:
            cli_dbgmsg("cli_pdf: enc is aesv2\n");
            aes_256cbc_decrypt((const unsigned char *)in, length, q,
                               (char *)result, (unsigned)key_length, 1);

            noisy_msg(pdf, "decrypt_any: decrypted AES(v2) data\n");

            break;
        case ENC_AESV3:
            cli_dbgmsg("decrypt_any: enc is aesv3\n");

            aes_256cbc_decrypt((const unsigned char *)in, length, q, pdf->key, pdf->keylen, 1);

            noisy_msg(pdf, "decrypted AES(v3) data\n");

            break;
        case ENC_IDENTITY:
            cli_dbgmsg("decrypt_any: enc is identity\n");
            memcpy(q, in, *length);

            noisy_msg(pdf, "decrypt_any: identity encryption\n");

            break;
        case ENC_NONE:
            cli_dbgmsg("decrypt_any: enc is none\n");

            noisy_msg(pdf, "encryption is none\n");

            free(q);
            return NULL;
        case ENC_UNKNOWN:
            cli_dbgmsg("decrypt_any: enc is unknown\n");
            free(q);

            noisy_warnmsg("decrypt_any: unknown encryption method for obj %u %u\n",
                          id >> 8, id & 0xff);

            return NULL;
    }

    return (char *)q;
}

enum enc_method get_enc_method(struct pdf_struct *pdf, struct pdf_obj *obj)
{
    if (obj->flags & (1 << OBJ_EMBEDDED_FILE))
        return pdf->enc_method_embeddedfile;

    if (obj->flags & (1 << OBJ_STREAM))
        return pdf->enc_method_stream;

    return pdf->enc_method_string;
}

enum cstate {
    CSTATE_NONE,
    CSTATE_TJ,
    CSTATE_TJ_PAROPEN
};

static cl_error_t process(struct pdf_struct *pdf, struct text_norm_state *s, enum cstate *st, const char *buf,
                          size_t length, int fout, uint64_t *temporary_reserved)
{
    cl_error_t status;

    do {
        switch (*st) {
            case CSTATE_NONE:
                if (*buf == '[') {
                    *st = CSTATE_TJ;
                } else {
                    const char *nl = memchr(buf, '\n', length);
                    if (!nl)
                        return CL_SUCCESS;

                    if ((size_t)(nl - buf) > length) {
                        length = 0;
                    } else {
                        length -= nl - buf;
                    }
                    buf = nl;
                }

                break;
            case CSTATE_TJ:
                if (*buf == '(')
                    *st = CSTATE_TJ_PAROPEN;

                break;
            case CSTATE_TJ_PAROPEN:
                if (*buf == ')') {
                    *st = CSTATE_TJ;
                } else {
                    if (text_normalize_buffer(s, (const unsigned char *)buf, 1) != 1) {
                        status = pdf_write_reserved_output(pdf, fout, s->out, s->out_pos, temporary_reserved,
                                                           "PDF normalized contents exceed temporary storage limits",
                                                           "PDF normalized contents output admission reached the configured time limit",
                                                           "PDF normalized contents output write reached the configured time limit",
                                                           "PDF normalized contents could not be written completely");
                        if (status != CL_SUCCESS)
                            return status;
                        text_normalize_reset(s);
                    }
                }

                break;
        }

        buf++;
        if (length > 0)
            length--;
    } while (length > 0);

    return CL_SUCCESS;
}

static int pdf_scan_contents(int fd, struct pdf_struct *pdf, struct pdf_obj *obj)
{
    struct text_norm_state s;
    char fullname[1024];
    char outbuff[BUFSIZ];
    char inbuf[BUFSIZ];
    int fout;
    size_t n;
    cl_error_t rc;
    uint64_t temporary_reserved = 0;
    enum cstate st = CSTATE_NONE;

    snprintf(fullname, sizeof(fullname), "%s" PATHSEP "pdf obj %d %d contents", pdf->dir, obj->id >> 8, obj->id & 0xff);
    fout = open(fullname, O_RDWR | O_CREAT | O_EXCL | O_TRUNC | O_BINARY, 0600);
    if (fout < 0) {
        char err[128];

        cli_errmsg("pdf_scan_contents: can't create temporary file %s: %s\n", fullname, cli_strerror(errno, err, sizeof(err)));
        return CL_ETMPFILE;
    }

    text_normalize_init(&s, (unsigned char *)outbuff, sizeof(outbuff));
    while (1) {
        n = cli_readn(fd, inbuf, sizeof(inbuf));
        if (n == (size_t)-1) {
            cli_mark_scan_incomplete(pdf->ctx, "PDF contents could not be read completely");
            rc = CL_EREAD;
            goto done;
        }
        if (n == 0)
            break;

        rc = process(pdf, &s, &st, inbuf, n, fout, &temporary_reserved);
        if (rc != CL_SUCCESS)
            goto done;
    }

    rc = pdf_write_reserved_output(pdf, fout, s.out, s.out_pos, &temporary_reserved,
                                   "PDF normalized contents exceed temporary storage limits",
                                   "PDF normalized contents output admission reached the configured time limit",
                                   "PDF normalized contents output write reached the configured time limit",
                                   "PDF normalized contents could not be written completely");
    if (rc != CL_SUCCESS)
        goto done;

    if (lseek(fout, 0, SEEK_SET) == (off_t)-1) {
        cli_mark_scan_incomplete(pdf->ctx, "PDF normalized contents could not be rewound");
        rc = CL_ESEEK;
        goto done;
    }
    rc = cli_magic_scan_desc_type_reserved(fout, fullname, pdf->ctx, CL_TYPE_ANY, NULL, LAYER_ATTRIBUTES_NONE);

done:
    rc = pdf_cleanup_temp_output(pdf->ctx, &fout, fullname, rc,
                                 !pdf->ctx->engine->keeptmp || (s.out_pos == 0), temporary_reserved,
                                 "PDF normalized contents could not be closed",
                                 "PDF normalized contents could not be removed");
    temporary_reserved = 0;

    return rc;
}

cl_error_t pdf_extract_obj(struct pdf_struct *pdf, struct pdf_obj *obj, uint32_t flags)
{
    cl_error_t status = CL_SUCCESS;
    cl_error_t ret;

    char fullname[PATH_MAX + 1];
    bool extracted_an_object = false;
    int fout                 = -1;
    size_t sum               = 0;
    uint64_t temporary_reserved = 0;
    bool dump                = true;
    struct pdf_dict *dparams        = NULL;
    struct pdf_array *dparams_array = NULL;
    struct pdf_dict *stream_dict    = NULL;
    cl_error_t search_status;

    pdf->temporary_reserved = &temporary_reserved;

    cli_dbgmsg("pdf_extract_obj: obj %u %u\n", obj->id >> 8, obj->id & 0xff);

    if (PDF_OBJECT_RECURSION_LIMIT < pdf->parse_recursion_depth) {
        cli_dbgmsg("pdf_extract_obj: Recursion limit reached.\n");
        status = CL_SUCCESS;
        goto done;
    }

    if (obj->extracted) {
        // Should not attempt to extract the same object more than once.
        status = CL_SUCCESS;
        goto done;
    }
    // We're not done yet, but this is enough to say we've tried.
    // Trying again won't help any.
    obj->extracted = true;

    if (obj->objstm) {
        cli_dbgmsg("pdf_extract_obj: extracting obj found in objstm.\n");
        if (obj->objstm->streambuf == NULL) {
            cli_warnmsg("pdf_extract_obj: object in object stream has null stream buffer!\n");
            status = CL_EFORMAT;
            goto done;
        }
    }

    /* Check to see if this is a URI referenced from a prior URI object */
    if (obj->flags & (1 << OBJ_URI)) {
        URI_cb(pdf, obj, NULL);
        status = CL_SUCCESS;
        goto done;
    }

    /* TODO: call bytecode hook here, allow override dumpability */
    if ((!(obj->flags & (1 << OBJ_STREAM)) || (obj->flags & (1 << OBJ_HASFILTERS))) && !(obj->flags & DUMP_MASK)) {
        /* don't dump all streams */
        dump = false;
    }

    if ((obj->flags & (1 << OBJ_IMAGE)) && !(obj->flags & (1 << OBJ_FILTER_DCT))) {
        /* don't dump / scan non-JPG images */
        dump = false;
    }

    if (obj->flags & (1 << OBJ_FORCEDUMP)) {
        /* bytecode can force dump by setting this flag */
        dump = true;
    }

    if (!dump) {
        status = CL_SUCCESS;
        goto done;
    }

    cli_dbgmsg("pdf_extract_obj: dumping obj %u %u\n", obj->id >> 8, obj->id & 0xff);

    snprintf(fullname, sizeof(fullname), "%s" PATHSEP "pdf obj %d %d", pdf->dir, obj->id >> 8, obj->id & 0xff);
    fout = open(fullname, O_RDWR | O_CREAT | O_EXCL | O_TRUNC | O_BINARY, 0600);
    if (fout < 0) {
        char err[128];
        cli_errmsg("pdf_extract_obj: can't create temporary file %s: %s\n", fullname, cli_strerror(errno, err, sizeof(err)));
        status = CL_ETMPFILE;
        goto done;
    }

    extracted_an_object = true;

    if (!(flags & PDF_EXTRACT_OBJ_SCAN)) {
        /*
         * When PDF_EXTRACT_OBJ_SCAN is not set, this function is used to extract the object to a temp file
         * and so we need to save off the path in obj->path for the caller to use.
         */
        if (NULL != obj->path) {
            obj->path = strdup(fullname);
        }
    }

    if ((NULL == obj->objstm) &&
        (obj->flags & (1 << OBJ_STREAM))) {
        /*
         * Object contains a stream. Parse this now.
         */
        cli_dbgmsg("pdf_extract_obj: parsing a stream in obj %u %u\n", obj->id >> 8, obj->id & 0xff);

        const char *start = pdf->map + obj->start;

        size_t length;
        size_t orig_length;
        size_t dict_size;
        int dict_len; /* Legacy dictionary helpers use an int length. */

        struct objstm_struct *objstm = NULL;
        int xref                     = 0;
        bool is_objstm              = false;

        if (obj->stream == NULL || obj->stream < start) {
            cli_mark_scan_incomplete(pdf->ctx, "PDF stream dictionary bounds are invalid");
            status = CL_EFORMAT;
            goto done;
        }
        dict_size = (size_t)(obj->stream - start);
        if (cli_pdf_legacy_dict_length(dict_size, &dict_len) != CL_SUCCESS) {
            cli_mark_scan_incomplete(pdf->ctx, "PDF stream dictionary exceeds the legacy parser width");
            status = CL_ERESOURCE;
            goto done;
        }

        /* Find and interpret the length dictionary value */
        length = find_length(pdf, obj, start, dict_len);

        orig_length = length;

        if (length > obj->stream_size) {
            cli_dbgmsg("cli_pdf: Stream length exceeds object length by %zu bytes. Length truncated to %zu bytes\n", length - obj->stream_size, obj->stream_size);
            noisy_warnmsg("Stream length exceeds object length by %zu bytes. Length truncated to %zu bytes\n", length - obj->stream_size, obj->stream_size);

            length = obj->stream_size;
        }

        if (!(obj->flags & (1 << OBJ_FILTER_FLATE)) && (length == 0)) {
            /*
             * If the length is unknown and this doesn't contain a FLATE encoded filter...
             * Calculate the length using the stream size, and trimming
             * off any newline/carriage returns from the end of the stream.
             */
            const char *q = start + obj->stream_size;
            length        = obj->stream_size;
            q--;

            if (length > 0) {
                if (*q == '\n') {
                    q--;
                    length--;

                    if (length > 0 && *q == '\r')
                        length--;
                } else if (*q == '\r') {
                    length--;
                }
            }

            cli_dbgmsg("pdf_extract_obj: calculated length %zu\n", length);
        } else {
            if (obj->stream_size > (size_t)length + 2) {
                cli_dbgmsg("cli_pdf: calculated length %zu < %zu\n",
                           length, obj->stream_size);
                length = obj->stream_size;
            }
        }

        if ((0 != orig_length) && (obj->stream_size > orig_length + 20)) {
            cli_dbgmsg("pdf_extract_obj: orig length: %zu, length: %zu, size: %zu\n",
                       orig_length, length, obj->stream_size);
            pdfobj_flag(pdf, obj, BAD_STREAMLEN);
        }

        if (0 == length) {
            length = obj->stream_size;
            if (0 == length) {
                cli_dbgmsg("pdf_extract_obj: Alleged or calculated stream length and stream buffer size both 0\n");

                /* An empty stream is still a logical extracted child. Leave
                 * the output empty and route it through the shared descriptor
                 * admission path below so MaxFiles accounting and cache
                 * invalidation match non-empty streams. */
                status = CL_SUCCESS;
                goto scan_extracted_objects;
            }
        }

        /* Check if XRef is enabled */
        if (pdf_memstr_deadline(pdf, start, dict_len, "/XRef", strlen("/XRef"), &search_status)) {
            xref = 1;
        }
        if (CL_ETIMEOUT == search_status) {
            cli_mark_scan_incomplete(pdf->ctx, "PDF stream dictionary search reached the configured time limit");
            status = CL_ETIMEOUT;
            goto done;
        }

        /*
         * Identify the DecodeParms, if available.
         */
        {
            const char *dict_start;
            struct pdf_dict_node *decodeparms_node = NULL;
            struct pdf_dict_node *node;

            status = pdf_stream_dictionary_start(
                pdf, start, (size_t)dict_len, &dict_start);
            if (status == CL_ETIMEOUT) {
                cli_mark_scan_incomplete(
                    pdf->ctx,
                    "PDF stream dictionary start search reached the configured time limit");
                goto done;
            }
            if (status != CL_SUCCESS) {
                cli_mark_scan_incomplete(
                    pdf->ctx, "PDF stream dictionary start was not found");
                goto done;
            }

            pdf->parse_recursion_depth++;
            stream_dict = pdf_parse_dict(
                pdf, obj, obj->size, (char *)dict_start, NULL);
            pdf->parse_recursion_depth--;
            if (stream_dict == NULL) {
                status = cli_checktimelimit(pdf->ctx);
                if (status == CL_SUCCESS) {
                    cli_mark_scan_incomplete(
                        pdf->ctx,
                        "PDF stream dictionary could not be parsed exactly");
                    status = CL_EPARSE;
                }
                goto done;
            }

            for (node = stream_dict->nodes; node != NULL; node = node->next) {
                if (node->key != NULL &&
                    pdf_name_equals(node->key, "Type") &&
                    node->type == PDF_DICT_STRING &&
                    pdf_name_equals((const char *)node->value, "ObjStm")) {
                    is_objstm = true;
                }
                if (node->key != NULL &&
                    strcmp(node->key, "/DecodeParms") == 0) {
                    if (decodeparms_node != NULL) {
                        cli_mark_scan_incomplete(
                            pdf->ctx,
                            "PDF stream dictionary contains duplicate DecodeParms keys");
                        status = CL_EPARSE;
                        goto done;
                    }
                    decodeparms_node = node;
                }
            }
            if (decodeparms_node == NULL) {
                for (node = stream_dict->nodes; node != NULL;
                     node = node->next) {
                    if (node->key != NULL && strcmp(node->key, "/DP") == 0) {
                        if (decodeparms_node != NULL) {
                            cli_mark_scan_incomplete(
                                pdf->ctx,
                                "PDF stream dictionary contains duplicate DP keys");
                            status = CL_EPARSE;
                            goto done;
                        }
                        decodeparms_node = node;
                    }
                }
            }

            if (decodeparms_node != NULL) {
                if (decodeparms_node->type == PDF_DICT_DICT) {
                    dparams = (struct pdf_dict *)decodeparms_node->value;
                } else if (decodeparms_node->type == PDF_DICT_ARRAY) {
                    dparams_array =
                        (struct pdf_array *)decodeparms_node->value;
                } else {
                    cli_mark_scan_incomplete(
                        pdf->ctx,
                        "PDF DecodeParms value is neither a dictionary nor an array");
                    status = CL_EPARSE;
                    goto done;
                }
            } else {
                pdf_free_dict(stream_dict);
                stream_dict = NULL;
            }
        }

        /*
         * Go back to the start of the dictionary and check to see if the stream
         * is an object stream. If so, collect the relevant info.
         */
        /* The parsed dictionary recognizes both `/Type /ObjStm` and the
         * whitespace-free `/Type/ObjStm` form as separate name tokens. */
        if (is_objstm) {
            int objstm_first  = -1;
            int objstm_length = -1;
            int objstm_n      = -1;

            cli_dbgmsg("pdf_extract_obj: Found /Type/ObjStm\n");

            if (-1 == (objstm_first = pdf_readint(pdf, start, dict_len, "/First"))) {
                cli_warnmsg("pdf_extract_obj: Failed to find offset of first object in object stream\n");
            } else if (-1 == (objstm_length = pdf_readint(pdf, start, dict_len, "/Length"))) {
                cli_warnmsg("pdf_extract_obj: Failed to find length of object stream\n");
            } else if (-1 == (objstm_n = pdf_readint(pdf, start, dict_len, "/N"))) {
                cli_warnmsg("pdf_extract_obj: Failed to find num objects in object stream\n");
            } else {
                struct objstm_struct **new_objstms;
                size_t new_count = (size_t)pdf->nobjstms + 1U;

                CLI_CALLOC_OR_GOTO_DONE(
                    objstm, 1, sizeof(struct objstm_struct),
                    cli_warnmsg("pdf_extract_obj: out of memory parsing object stream (%zu)\n", new_count),
                    status = CL_EMEM);

                if (new_count > SIZE_MAX / sizeof(*pdf->objstms) ||
                    (new_objstms = cli_max_realloc(
                         pdf->objstms,
                         sizeof(*pdf->objstms) * new_count)) == NULL) {
                    cli_warnmsg("pdf_extract_obj: out of memory recording object stream (%zu)\n",
                                new_count);
                    free(objstm);
                    objstm = NULL;
                    status = CL_EMEM;
                    goto done;
                }
                pdf->objstms                  = new_objstms;
                pdf->objstms[pdf->nobjstms] = objstm;
                pdf->nobjstms++;

                objstm->first        = (size_t)objstm_first;
                objstm->current      = (size_t)objstm_first;
                objstm->current_pair = 0;
                objstm->length       = (size_t)objstm_length;
                objstm->n            = (size_t)objstm_n;

                cli_dbgmsg("pdf_extract_obj: ObjStm first obj at offset %zu\n", objstm->first);
                cli_dbgmsg("pdf_extract_obj: ObjStm length is %zu bytes\n", objstm->length);
                cli_dbgmsg("pdf_extract_obj: ObjStm should contain %zu objects\n", objstm->n);
            }
        }

        sum = pdf_decodestream_with_params_array(
            pdf, obj, dparams, dparams_array, obj->stream, length, xref,
            fout, &status, objstm);
        if ((CL_SUCCESS != status) && (CL_VIRUS != status)) {
            cli_dbgmsg("Error decoding stream! Error code: %d\n", status);

            /* Keep decoder parse failures fail-visible. The decoder may have
             * written the raw stream for a failed optional filter fallback,
             * but CL_EPARSE still means the required filtered representation
             * was not completely inspected. Independent PDF objects are
             * handled by the caller's bad-object accounting below. */
            if (NULL != objstm && objstm->streambuf == NULL) {
                status = pdf_objstm_discard_last(pdf, objstm, status);
                objstm = NULL;
            }

            if (CL_EMEM == status)
                goto done;
        }

        if (stream_dict) {
            pdf_free_dict(stream_dict);
            stream_dict   = NULL;
            dparams       = NULL;
            dparams_array = NULL;
        }

        if (status == CL_SUCCESS && objstm != NULL &&
            objstm->streambuf != NULL &&
            objstm->parse_status != CL_SUCCESS) {
            status = objstm->parse_status;
        }

        if (status == CL_VIRUS) {
            /* skip post-filter scan */
            goto done;
        }

    } else if (obj->flags & (1 << OBJ_JAVASCRIPT)) {
        const char *q2;
        const char *q = (obj->objstm) ? (const char *)(obj->start + obj->objstm->streambuf)
                                      : (const char *)(obj->start + pdf->map);

        /* TODO: get obj-endobj size */
        off_t bytesleft = obj->size;

        if (bytesleft < 0) {
            goto scan_extracted_objects;
        }

        do {
            char *js      = NULL;
            size_t js_len = 0;
            const char *q3;

            q2 = pdf_memstr_deadline(pdf, q, bytesleft, "/JavaScript", 11, &search_status);
            if (CL_ETIMEOUT == search_status) {
                cli_mark_scan_incomplete(pdf->ctx, "PDF JavaScript search reached the configured time limit");
                status = CL_ETIMEOUT;
                break;
            }
            if (!q2)
                break;

            bytesleft -= q2 - q + 11;
            q = q2 + 11;

            /* Object-stream strings are plaintext after the stream is
             * decrypted, so use the ordinary unencrypted-string path. */
            js = pdf_readstring(pdf, q, bytesleft, "/JS", NULL, &q2,
                                obj->objstm != NULL || !(pdf->flags & (1 << DECRYPTABLE_PDF)));
            bytesleft -= q2 - q;
            q = q2;

            if (js) {
                char *decrypted = NULL;
                const char *out = js;
                js_len          = strlen(js);
                /* Strings inside an object stream are already decrypted with
                 * that stream. Decrypting them again corrupts embedded script
                 * bytes (PDF 1.7, object-stream encryption rule). */
                if ((pdf->flags & (1 << DECRYPTABLE_PDF)) && obj->objstm == NULL) {
                    cli_dbgmsg("pdf_extract_obj: encrypted string\n");
                    decrypted = decrypt_any(pdf, obj->id, js, &js_len, pdf->enc_method_string);

                    if (decrypted) {
                        noisy_msg(pdf, "pdf_extract_obj: decrypted Javascript string from obj %u %u\n", obj->id >> 8, obj->id & 0xff);
                        out = decrypted;
                    }
                }

                if ((pdf->ctx->options->general & CL_SCAN_GENERAL_COLLECT_METADATA) && pdf->ctx->this_layer_metadata_json != NULL) {
                    pdf_record_object_id_metadata(pdf, "JavascriptObjects", obj->id >> 8);
                }

                pdf->stats.njs++;

                status = filter_writen(pdf, obj, fout, out, js_len, &sum, &temporary_reserved);
                if (status != CL_SUCCESS) {
                    free(js);
                    break;
                }

                free(decrypted);
                free(js);
                cli_dbgmsg("pdf_extract_obj: bytesleft: %d\n", (int)bytesleft);

                if (bytesleft > 0) {
                    q2 = pdf_nextobject(pdf, q, bytesleft);
                    if (!q2)
                        q2 = q + bytesleft - 1;

                    /* non-conforming PDFs that don't escape ) properly */
                    q3 = pdf_memstr_deadline(pdf, q, bytesleft, ")", 1, &search_status);
                    if (CL_ETIMEOUT == search_status) {
                        cli_mark_scan_incomplete(pdf->ctx, "PDF JavaScript delimiter search reached the configured time limit");
                        status = CL_ETIMEOUT;
                        break;
                    }
                    if (q3 && q3 < q2)
                        q2 = q3;

                    while (q2 > q && q2[-1] == ' ')
                        q2--;

                    if (q2 > q) {
                        q--;
                        status = filter_writen(pdf, obj, fout, q, q2 - q, &sum, &temporary_reserved);
                        q++;
                        if (status != CL_SUCCESS)
                            break;
                    }
                }
            }

        } while (bytesleft > 0);
    } else {
        off_t bytesleft = obj->size;

        if (bytesleft < 0)
            status = CL_EFORMAT;
        else {
            if (obj->objstm) {
                status = filter_writen(pdf, obj, fout, obj->objstm->streambuf + obj->start, bytesleft, &sum,
                                       &temporary_reserved);
            } else {
                status = filter_writen(pdf, obj, fout, pdf->map + obj->start, bytesleft, &sum, &temporary_reserved);
            }
        }
    }

scan_extracted_objects:

    cli_dbgmsg("pdf_extract_obj: extracted %td bytes %u %u obj\n", sum, obj->id >> 8, obj->id & 0xff);
    cli_dbgmsg("pdf_extract_obj:         ... to %s\n", fullname);

    if (flags & PDF_EXTRACT_OBJ_SCAN) {
        /*
         * Scan the extracted objects for potential threats.
         * PDF_EXTRACT_OBJ_SCAN is used when the extracted object should be
         * scanned and then deleted. An object that decodes to zero bytes is
         * still a logical child: descriptor admission must account for it
         * against MaxFiles and preserve the empty-file scan semantics.
         */

        /* TODO: invoke bytecode on this pdf obj with metainformation associated */
        if (lseek(fout, 0, SEEK_SET) == (off_t)-1) {
            cli_mark_scan_incomplete(pdf->ctx, "PDF extracted object could not be rewound before nested scanning");
            status = CL_ESEEK;
            goto done;
        }
        ret = cli_magic_scan_desc_type_reserved(fout, fullname, pdf->ctx, CL_TYPE_ANY, NULL, LAYER_ATTRIBUTES_NONE);
        if (ret != CL_SUCCESS) {
            status = ret;
            goto done;
        }

        /* Bytecode hooks require a readable fmap and cannot be created for a
         * zero-length descriptor. The empty child has already been admitted
         * and scanned above; preserve the historical no-hook behavior for
         * that case while retaining normal hooks for materialized output. */
        if (sum > 0 && ((status == CL_CLEAN) || (status == CL_VIRUS))) {
            ret = run_pdf_hooks(pdf, PDF_PHASE_POSTDUMP, fout, fullname);
            if (ret != CL_SUCCESS && ret != CL_BREAK) {
                status = ret;
                goto done;
            }
        }

        if (sum > 0 && ((status == CL_CLEAN) || (status == CL_VIRUS)) && (obj->flags & (1 << OBJ_CONTENTS))) {
            if (lseek(fout, 0, SEEK_SET) == (off_t)-1) {
                cli_mark_scan_incomplete(pdf->ctx, "PDF extracted object could not be rewound before content scanning");
                status = CL_ESEEK;
                goto done;
            }
            cli_dbgmsg("pdf_extract_obj: dumping contents from obj %u %u\n", obj->id >> 8, obj->id & 0xff);

            ret = pdf_scan_contents(fout, pdf, obj);
            if (ret != CL_SUCCESS) {
                status = ret;
                goto done;
            }
        }
    }

done:

    if (NULL != stream_dict)
        pdf_free_dict(stream_dict);

    if (obj != NULL && obj->objstm != NULL)
        pdf_objstm_release_range(obj->objstm, obj->start, obj->size);

    status = pdf_cleanup_temp_output(pdf->ctx, &fout, fullname, status,
                                     extracted_an_object && (flags & PDF_EXTRACT_OBJ_SCAN) &&
                                         !pdf->ctx->engine->keeptmp,
                                     temporary_reserved,
                                     "PDF extracted object could not be closed",
                                     "PDF extracted object could not be removed");
    temporary_reserved = 0;
    pdf->temporary_reserved = NULL;
    status = cli_merge_scan_status(status, pdf->metadata_status);

    return status;
}

enum objstate {
    STATE_NONE,
    STATE_S,
    STATE_FILTER,
    STATE_JAVASCRIPT,
    STATE_OPENACTION,
    STATE_LINEARIZED,
    STATE_LAUNCHACTION,
    STATE_CONTENTS,
    STATE_URI,
    STATE_ANY /* for actions table below */
};

#define NAMEFLAG_NONE 0x0
#define NAMEFLAG_HEURISTIC 0x1

struct pdfname_action {
    const char *pdfname;
    enum pdf_objflags set_objflag; /* OBJ_DICT is noop */
    enum objstate from_state;      /* STATE_NONE is noop */
    enum objstate to_state;
    uint32_t nameflags;
    void (*pdf_stats_cb)(struct pdf_struct *pdf, struct pdf_obj *obj, struct pdfname_action *act);
};

static struct pdfname_action pdfname_actions[] = {
    {"ASCIIHexDecode", OBJ_FILTER_AH, STATE_FILTER, STATE_FILTER, NAMEFLAG_HEURISTIC, ASCIIHexDecode_cb},
    {"ASCII85Decode", OBJ_FILTER_A85, STATE_FILTER, STATE_FILTER, NAMEFLAG_HEURISTIC, ASCII85Decode_cb},
    {"A85", OBJ_FILTER_A85, STATE_FILTER, STATE_FILTER, NAMEFLAG_HEURISTIC, ASCII85Decode_cb},
    {"AHx", OBJ_FILTER_AH, STATE_FILTER, STATE_FILTER, NAMEFLAG_HEURISTIC, ASCIIHexDecode_cb},
    {"EmbeddedFile", OBJ_EMBEDDED_FILE, STATE_NONE, STATE_NONE, NAMEFLAG_HEURISTIC, EmbeddedFile_cb},
    {"FlateDecode", OBJ_FILTER_FLATE, STATE_FILTER, STATE_FILTER, NAMEFLAG_HEURISTIC, FlateDecode_cb},
    {"Fl", OBJ_FILTER_FLATE, STATE_FILTER, STATE_FILTER, NAMEFLAG_HEURISTIC, FlateDecode_cb},
    {"Image", OBJ_IMAGE, STATE_NONE, STATE_NONE, NAMEFLAG_HEURISTIC, Image_cb},
    {"LZWDecode", OBJ_FILTER_LZW, STATE_FILTER, STATE_FILTER, NAMEFLAG_HEURISTIC, LZWDecode_cb},
    {"LZW", OBJ_FILTER_LZW, STATE_FILTER, STATE_FILTER, NAMEFLAG_HEURISTIC, LZWDecode_cb},
    {"RunLengthDecode", OBJ_FILTER_RL, STATE_FILTER, STATE_FILTER, NAMEFLAG_HEURISTIC, RunLengthDecode_cb},
    {"RL", OBJ_FILTER_RL, STATE_FILTER, STATE_FILTER, NAMEFLAG_HEURISTIC, RunLengthDecode_cb},
    {"CCITTFaxDecode", OBJ_FILTER_FAX, STATE_FILTER, STATE_FILTER, NAMEFLAG_HEURISTIC, CCITTFaxDecode_cb},
    {"CCF", OBJ_FILTER_FAX, STATE_FILTER, STATE_FILTER, NAMEFLAG_HEURISTIC, CCITTFaxDecode_cb},
    {"JBIG2Decode", OBJ_FILTER_DCT, STATE_FILTER, STATE_FILTER, NAMEFLAG_HEURISTIC, JBIG2Decode_cb},
    {"DCTDecode", OBJ_FILTER_DCT, STATE_FILTER, STATE_FILTER, NAMEFLAG_HEURISTIC, DCTDecode_cb},
    {"DCT", OBJ_FILTER_DCT, STATE_FILTER, STATE_FILTER, NAMEFLAG_HEURISTIC, DCTDecode_cb},
    {"JPXDecode", OBJ_FILTER_JPX, STATE_FILTER, STATE_FILTER, NAMEFLAG_HEURISTIC, JPXDecode_cb},
    {"Crypt", OBJ_FILTER_CRYPT, STATE_FILTER, STATE_NONE, NAMEFLAG_HEURISTIC, Crypt_cb},
    {"Standard", OBJ_FILTER_STANDARD, STATE_FILTER, STATE_FILTER, NAMEFLAG_HEURISTIC, Standard_cb},
    {"Sig", OBJ_SIGNED, STATE_ANY, STATE_NONE, NAMEFLAG_HEURISTIC, Sig_cb},
    {"V", OBJ_SIGNED, STATE_ANY, STATE_NONE, NAMEFLAG_HEURISTIC, NULL},
    {"R", OBJ_SIGNED, STATE_ANY, STATE_NONE, NAMEFLAG_HEURISTIC, NULL},
    {"Linearized", OBJ_DICT, STATE_NONE, STATE_LINEARIZED, NAMEFLAG_HEURISTIC, NULL},
    {"Filter", OBJ_HASFILTERS, STATE_ANY, STATE_FILTER, NAMEFLAG_HEURISTIC, NULL},
    {"JavaScript", OBJ_JAVASCRIPT, STATE_ANY, STATE_JAVASCRIPT, NAMEFLAG_HEURISTIC, JavaScript_cb},
    {"Length", OBJ_DICT, STATE_FILTER, STATE_NONE, NAMEFLAG_HEURISTIC, NULL},
    {"S", OBJ_DICT, STATE_NONE, STATE_S, NAMEFLAG_HEURISTIC, NULL},
    {"Type", OBJ_DICT, STATE_NONE, STATE_NONE, NAMEFLAG_HEURISTIC, NULL},
    {"OpenAction", OBJ_OPENACTION, STATE_ANY, STATE_OPENACTION, NAMEFLAG_HEURISTIC, OpenAction_cb},
    {"Launch", OBJ_LAUNCHACTION, STATE_ANY, STATE_LAUNCHACTION, NAMEFLAG_HEURISTIC, Launch_cb},
    {"Page", OBJ_PAGE, STATE_NONE, STATE_NONE, NAMEFLAG_HEURISTIC, Page_cb},
    {"Contents", OBJ_CONTENTS, STATE_NONE, STATE_CONTENTS, NAMEFLAG_HEURISTIC, NULL},
    {"Author", OBJ_DICT, STATE_NONE, STATE_NONE, NAMEFLAG_NONE, Author_cb},
    {"Producer", OBJ_DICT, STATE_NONE, STATE_NONE, NAMEFLAG_NONE, Producer_cb},
    {"CreationDate", OBJ_DICT, STATE_NONE, STATE_NONE, NAMEFLAG_NONE, CreationDate_cb},
    {"ModDate", OBJ_DICT, STATE_NONE, STATE_NONE, NAMEFLAG_NONE, ModificationDate_cb},
    {"Creator", OBJ_DICT, STATE_NONE, STATE_NONE, NAMEFLAG_NONE, Creator_cb},
    {"Title", OBJ_DICT, STATE_NONE, STATE_NONE, NAMEFLAG_NONE, Title_cb},
    {"Keywords", OBJ_DICT, STATE_NONE, STATE_NONE, NAMEFLAG_NONE, Keywords_cb},
    {"Subject", OBJ_DICT, STATE_NONE, STATE_NONE, NAMEFLAG_NONE, Subject_cb},
    {"Pages", OBJ_DICT, STATE_NONE, STATE_NONE, NAMEFLAG_NONE, Pages_cb},
    {"Colors", OBJ_DICT, STATE_NONE, STATE_NONE, NAMEFLAG_NONE, Colors_cb},
    {"RichMedia", OBJ_DICT, STATE_NONE, STATE_NONE, NAMEFLAG_NONE, RichMedia_cb},
    {"AcroForm", OBJ_DICT, STATE_NONE, STATE_NONE, NAMEFLAG_NONE, AcroForm_cb},
    {"XFA", OBJ_DICT, STATE_NONE, STATE_NONE, NAMEFLAG_NONE, XFA_cb},
    {"URI", OBJ_DICT, STATE_NONE, STATE_URI, NAMEFLAG_NONE, URI_cb}};

#define KNOWN_FILTERS ((1 << OBJ_FILTER_AH) | (1 << OBJ_FILTER_RL) | (1 << OBJ_FILTER_A85) | (1 << OBJ_FILTER_FLATE) | (1 << OBJ_FILTER_LZW) | (1 << OBJ_FILTER_FAX) | (1 << OBJ_FILTER_DCT) | (1 << OBJ_FILTER_JPX) | (1 << OBJ_FILTER_CRYPT))

static void handle_pdfname(struct pdf_struct *pdf, struct pdf_obj *obj, const char *pdfname, int escapes, enum objstate *state)
{
    struct pdfname_action *act = NULL;
    unsigned j;

    // If we process STATE_S we will get duplicate URIs from the prior STATE_NONE
    if (!strcmp(pdfname, "URI") && *state == STATE_S) {
        *state = STATE_NONE;
        return;
    }

    obj->statsflags |= OBJ_FLAG_PDFNAME_DONE;

    // Check to see if this object was observed to be a reference to a URI
    if (obj->flags & (1 << OBJ_URI)) {
        // Forcing URI here, so we run the pdf_stats_cb for a URI.
        pdfname = "URI";
    }

    for (j = 0; j < sizeof(pdfname_actions) / sizeof(pdfname_actions[0]); j++) {
        if (!strcmp(pdfname, pdfname_actions[j].pdfname)) {
            act = &pdfname_actions[j];
            break;
        }
    }

    if (!act) {
        /* these are digital signature objects, filter doesn't matter,
         * we don't need them anyway */
        if (*state == STATE_FILTER && !(obj->flags & (1 << OBJ_SIGNED)) && !(obj->flags & KNOWN_FILTERS)) {
            cli_dbgmsg("handle_pdfname: unknown filter %s\n", pdfname);
            obj->flags |= 1 << OBJ_FILTER_UNKNOWN;
        }

        return;
    }

    /* record filter order */
    if (obj->numfilters < PDF_FILTERLIST_MAX && (*state == STATE_FILTER) && ((1 << act->set_objflag) & KNOWN_FILTERS))
        obj->filterlist[obj->numfilters++] = act->set_objflag;

    if ((act->nameflags & NAMEFLAG_HEURISTIC) && escapes) {
        /* if a commonly used PDF name is escaped that is certainly
           suspicious. */
        cli_dbgmsg("handle_pdfname: pdfname %s is escaped\n", pdfname);
        pdfobj_flag(pdf, obj, ESCAPED_COMMON_PDFNAME);
    }

    if ((act->pdf_stats_cb))
        act->pdf_stats_cb(pdf, obj, act);

    if (act->from_state == *state || act->from_state == STATE_ANY) {
        *state = act->to_state;

        if (*state == STATE_FILTER && act->set_objflag != OBJ_DICT && (obj->flags & (1 << act->set_objflag))) {
            cli_dbgmsg("handle_pdfname: duplicate stream filter %s\n", pdfname);
            pdfobj_flag(pdf, obj, BAD_STREAM_FILTERS);
        }

        obj->flags |= 1 << act->set_objflag;
    } else {
        /* auto-reset states */
        switch (*state) {
            case STATE_S:
                *state = STATE_NONE;
                break;
            default:
                break;
        }
    }
}

static void pdf_parse_encrypt(struct pdf_struct *pdf, const char *enc, int len)
{
    const char *q, *q2;
    cl_error_t search_status;
    unsigned long objid;
    unsigned long genid;
    long temp_long;

    if (len >= 16 && !strncmp(enc, "/EncryptMetadata", 16)) {
        q = pdf_memstr_deadline(pdf, enc + 16, len - 16, "/Encrypt", 8, &search_status);
        if (CL_ETIMEOUT == search_status) {
            cli_mark_scan_incomplete(pdf->ctx, "PDF encryption dictionary search reached the configured time limit");
            return;
        }
        if (!q)
            return;

        len -= q - enc;
        enc = q;
    }

    q = enc + 8;
    len -= 8;
    q2 = pdf_nextobject(pdf, q, len);
    if (!q2 || !isdigit(*q2))
        return;
    len -= q2 - q;
    q = q2;

    if (CL_SUCCESS != cli_strntol_wrap(q2, (size_t)len, 0, 10, &temp_long)) {
        cli_dbgmsg("pdf_parse_encrypt: Found Encrypt dictionary but failed to parse objid\n");
        return;
    } else if (temp_long < 0) {
        cli_dbgmsg("pdf_parse_encrypt: Encountered invalid negative objid (%ld).\n", temp_long);
        return;
    }
    objid = (unsigned long)temp_long;

    if (objid > PDF_PACKED_OBJECT_NUMBER_MAX) {
        cli_mark_scan_incomplete(pdf->ctx, "PDF indirect object reference exceeds the packed object-ID width");
        cli_dbgmsg("pdf_parse_encrypt: object number exceeds packed ID width\n");
        return;
    }

    objid = objid << 8;
    q2    = pdf_nextobject(pdf, q, len);
    if (!q2 || !isdigit(*q2))
        return;
    len -= q2 - q;
    q = q2;

    if (CL_SUCCESS != cli_strntol_wrap(q2, (size_t)len, 0, 10, &temp_long)) {
        cli_dbgmsg("pdf_parse_encrypt: Found Encrypt dictionary but failed to parse genid\n");
        return;
    } else if (temp_long < 0) {
        cli_dbgmsg("pdf_parse_encrypt: Encountered invalid negative genid (%ld).\n", temp_long);
        return;
    }
    genid = (unsigned long)temp_long;

    if (genid > PDF_PACKED_GENERATION_NUMBER_MAX) {
        cli_mark_scan_incomplete(pdf->ctx, "PDF indirect object reference exceeds the packed object-ID width");
        cli_dbgmsg("pdf_parse_encrypt: generation number exceeds packed ID width\n");
        return;
    }

    objid |= genid;
    q2 = pdf_nextobject(pdf, q, len);
    if (!q2 || *q2 != 'R')
        return;

    cli_dbgmsg("pdf_parse_encrypt: Encrypt dictionary in obj %lu %lu\n", objid >> 8, objid & 0xff);

    pdf->enc_objid = (uint32_t)objid;
}

static void pdf_parse_trailer(struct pdf_struct *pdf, const char *s, long length)
{
    const char *enc;
    cl_error_t search_status;

    enc = pdf_memstr_deadline(pdf, s, length, "/Encrypt", 8, &search_status);
    if (CL_ETIMEOUT == search_status) {
        cli_mark_scan_incomplete(pdf->ctx, "PDF trailer encryption search reached the configured time limit");
        return;
    }
    if (enc) {
        char *newID;
        unsigned int newIDlen = 0;

        pdf->flags |= 1 << ENCRYPTED_PDF;
        pdf_parse_encrypt(pdf, enc, s + length - enc);
        newID = pdf_readstring(pdf, s, length, "/ID", &newIDlen, NULL, false);

        if (newID) {
            free(pdf->fileID);
            pdf->fileID    = newID;
            pdf->fileIDlen = newIDlen;
        }
    }
}

void pdf_parseobj(struct pdf_struct *pdf, struct pdf_obj *obj)
{
    /* enough to hold common pdf names, we don't need all the names */
    char pdfname[64] = {0};
    const char *q2, *q3;
    const char *nextobj = NULL, *nextopen = NULL, *nextclose = NULL;
    const char *q    = NULL;
    const char *dict = NULL, *enddict = NULL, *start = NULL;
    off_t dict_length = 0, full_dict_length = 0, bytesleft = 0;
    size_t i         = 0;
    unsigned filters = 0, blockopens = 0;
    enum objstate objstate = STATE_NONE;
    cl_error_t search_status;

    if (NULL == pdf || NULL == obj) {
        cli_warnmsg("pdf_parseobj: invalid arguments\n");
        return;
    }

    cli_dbgmsg("pdf_parseobj: Parsing object %u %u\n", obj->id >> 8, obj->id & 0xff);

    if (obj->objstm) {
        if ((size_t)obj->start > obj->objstm->streambuf_len) {
            cli_dbgmsg("pdf_parseobj: %u %u obj: obj start (%zu) is greater than size of object stream (%zu).\n",
                       obj->id >> 8, obj->id & 0xff, obj->start, obj->objstm->streambuf_len);
            return;
        }
        q = (const char *)(obj->start + obj->objstm->streambuf);
    } else {
        if ((size_t)obj->start > pdf->size) {
            cli_dbgmsg("pdf_parseobj: %u %u obj: obj start (%zu) is greater than size of PDF (%lld).\n",
                       obj->id >> 8, obj->id & 0xff, obj->start, (long long)pdf->size);
            return;
        }
        q = (const char *)(obj->start + pdf->map);
    }
    start = q;

    if (obj->size <= 0)
        return;

    if (obj->objstm) {
        bytesleft = MIN(obj->size, obj->objstm->streambuf_len - obj->start);
    } else {
        bytesleft = MIN(obj->size, pdf->size - obj->start);
    }

    /* For objects that aren't already in an object stream^, check if they contain a stream.
     * ^Objects in object streams aren't supposed to contain streams, so we don't check them. */
    if (NULL == obj->objstm) {
        /* Check if object contains stream */
        cl_error_t has_stream;
        const char *stream = NULL;
        size_t stream_size = 0;

        has_stream = find_stream_bounds(
            pdf,
            start,
            obj->size,
            &stream,
            &stream_size,
            (pdf->enc_method_stream <= ENC_IDENTITY) && (pdf->enc_method_embeddedfile <= ENC_IDENTITY));

        if (CL_ETIMEOUT == has_stream) {
            cli_mark_scan_incomplete(pdf->ctx, "PDF stream-boundary search reached the configured time limit");
            return;
        }

        if ((CL_SUCCESS == has_stream) ||
            (CL_EFORMAT == has_stream)) {
            /* Stream found. Store this fact and the stream bounds. */
            cli_dbgmsg("pdf_parseobj: %u %u contains stream, size: %zu\n", obj->id >> 8, obj->id & 0xff, stream_size);
            obj->flags |= (1 << OBJ_STREAM);
            obj->stream      = stream;
            obj->stream_size = stream_size;
        }
    }

    /* find start of dictionary */
    do {
        nextobj = pdf_nextobject(pdf, q, bytesleft);
        if (!nextobj)
            bytesleft = -1;
        else
            bytesleft -= nextobj - q;

        if (!nextobj || bytesleft < 0) {
            cli_dbgmsg("pdf_parseobj: %u %u obj: no dictionary\n", obj->id >> 8, obj->id & 0xff);

            pdf_record_object_id_metadata(pdf, "ObjectsWithoutDictionaries", obj->id >> 8);

            return;
        }

        /*
         * Opening `<` for object's dictionary may be back 1 character,
         * provided q is not at the start of the buffer (it shouldn't be).
         */
        if (obj->objstm) {
            if (obj->objstm->streambuf == q) {
                q3 = memchr(q, '<', nextobj - q);
            } else {
                q3 = memchr(q - 1, '<', nextobj - q + 1);
            }
        } else {
            if (pdf->map == q) {
                q3 = memchr(q, '<', nextobj - q);
            } else {
                q3 = memchr(q - 1, '<', nextobj - q + 1);
            }
        }
        nextobj++;
        bytesleft--;
        q = nextobj;
    } while (!q3 || q3[1] != '<');
    dict = q3 + 2;
    q    = dict;
    blockopens++;
    bytesleft = obj->size - (q - start);
    enddict   = q + bytesleft - 1;

    /* find end of dictionary block */
    if (bytesleft < 0) {
        cli_dbgmsg("pdf_parseobj: %u %u obj: broken dictionary\n", obj->id >> 8, obj->id & 0xff);

        pdf_record_object_id_metadata(pdf, "ObjectsWithBrokenDictionaries", obj->id >> 8);

        return;
    }

    /* while still looking ... */
    while ((q < enddict - 1) && (blockopens > 0)) {
        /* find next close */
        nextclose = memchr(q, '>', enddict - q);
        if (nextclose && (nextclose[1] == '>')) {
            /* check for nested open */
            while ((nextopen = memchr(q - 1, '<', nextclose - q + 1)) != NULL) {
                if (nextopen[1] == '<') {
                    /* nested open */
                    blockopens++;
                    q = nextopen + 2;
                } else {
                    /* unmatched < before next close */
                    q = nextopen + 2;
                }
            }
            /* close block */
            blockopens--;
            q = nextclose + 2;
        } else if (nextclose) {
            /* found one > but not two */
            q = nextclose + 2;
        } else {
            /* next closing not found */
            break;
        }
    }

    /* Was end of dictionary found? */
    if (blockopens) {
        /* probably truncated */
        cli_dbgmsg("pdf_parseobj: %u %u obj broken dictionary\n", obj->id >> 8, obj->id & 0xff);

        pdf_record_object_id_metadata(pdf, "ObjectsWithBrokenDictionaries", obj->id >> 8);

        return;
    }

    enddict = nextclose;
    obj->flags |= 1 << OBJ_DICT;
    full_dict_length = dict_length = enddict - dict;

    /* This code prints the dictionary content.
    {
        char * dictionary = malloc(dict_length + 1);
        if (dictionary) {
            for (i = 0; i < dict_length; i++) {
                if (dict[i] == '\r')
                    dictionary[i] = '\n';
                else if (isprint(dict[i]) || isspace(dict[i]))
                    dictionary[i] = dict[i];
                else
                    dictionary[i] = '*';
            }
            dictionary[dict_length] = '\0';
            cli_dbgmsg("pdf_parseobj: dictionary is <<%s>>\n", dictionary);
            free(dictionary);
        }
    }
    */

    /*  process pdf names */
    for (q = dict; dict_length > 0;) {
        int escapes = 0, breakout = 0;
        q2 = pdf_memstr_deadline(pdf, q, dict_length, "/", 1, &search_status);
        if (CL_ETIMEOUT == search_status) {
            cli_mark_scan_incomplete(pdf->ctx, "PDF dictionary-name search reached the configured time limit");
            return;
        }
        if (!q2)
            break;

        dict_length -= q2 - q;
        q = q2;
        /* normalize PDF names */
        for (i = 0; dict_length > 0 && (i < sizeof(pdfname) - 1); i++) {
            q++;
            dict_length--;

            if (*q == '#') {
                if (cli_hex2str_to(q + 1, pdfname + i, 2) == -1)
                    break;

                q += 2;
                dict_length -= 2;
                escapes = 1;
                continue;
            }

            switch (*q) {
                case ' ':
                case '\t':
                case '\r':
                case '\n':
                case '/':
                case '>':
                case '[':
                case ']':
                case '<':
                case '(':
                    breakout = 1;
            }

            if (breakout)
                break;

            pdfname[i] = *q;
        }

        pdfname[i] = '\0';

        handle_pdfname(pdf, obj, pdfname, escapes, &objstate);
        if (objstate == STATE_LINEARIZED) {
            long trailer_end, trailer;

            pdfobj_flag(pdf, obj, LINEARIZED_PDF);
            objstate    = STATE_NONE;
            trailer_end = pdf_readint(pdf, dict, full_dict_length, "/H");
            if ((trailer_end > 0) && ((size_t)trailer_end < pdf->size)) {
                trailer = trailer_end - 1024;
                if (trailer < 0)
                    trailer = 0;

                q2 = pdf->map + trailer;
                cli_dbgmsg("pdf_parseobj: looking for trailer in linearized pdf: %ld - %ld\n", trailer, trailer_end);
                pdf_parse_trailer(pdf, q2, trailer_end - trailer);
                if (pdf->fileID)
                    cli_dbgmsg("pdf_parseobj: found fileID\n");
            }
        }

        if (objstate == STATE_LAUNCHACTION)
            pdfobj_flag(pdf, obj, HAS_LAUNCHACTION);
        if (dict_length > 0 && (objstate == STATE_JAVASCRIPT ||
                                objstate == STATE_OPENACTION ||
                                objstate == STATE_CONTENTS ||
                                objstate == STATE_URI)) {
            off_t dict_remaining = dict_length;

            if (objstate == STATE_OPENACTION)
                pdfobj_flag(pdf, obj, HAS_OPENACTION);

            q2 = pdf_nextobject(pdf, q, dict_remaining);
            if (q2 && isdigit(*q2)) {
                const char *q2_old = NULL;
                unsigned long objid;
                unsigned long genid;
                long temp_long;

                dict_remaining -= (off_t)(q2 - q);

                if (CL_SUCCESS != cli_strntol_wrap(q2, (size_t)dict_remaining, 0, 10, &temp_long)) {
                    cli_dbgmsg("pdf_parseobj: failed to parse object objid\n");
                    return;
                } else if (temp_long < 0) {
                    cli_dbgmsg("pdf_parseobj: Encountered invalid negative genid (%ld).\n", temp_long);
                    return;
                }
                objid = (unsigned long)temp_long;

                if (objid > PDF_PACKED_OBJECT_NUMBER_MAX) {
                    cli_mark_scan_incomplete(pdf->ctx, "PDF indirect object reference exceeds the packed object-ID width");
                    cli_dbgmsg("pdf_parseobj: object number exceeds packed ID width\n");
                    return;
                }

                objid = objid << 8;

                while ((dict_remaining > 0) && isdigit(*q2)) {
                    q2++;
                    dict_remaining--;
                }

                q2_old = q2;
                q2     = pdf_nextobject(pdf, q2, dict_remaining);
                if (q2 && isdigit(*q2)) {
                    dict_remaining -= (off_t)(q2 - q2_old);
                    if (CL_SUCCESS != cli_strntol_wrap(q2, (size_t)dict_remaining, 0, 10, &temp_long)) {
                        cli_dbgmsg("pdf_parseobj: failed to parse object genid\n");
                        return;
                    } else if (temp_long < 0) {
                        cli_dbgmsg("pdf_parseobj: Encountered invalid negative genid (%ld).\n", temp_long);
                        return;
                    }
                    genid = (unsigned long)temp_long;

                    if (genid > PDF_PACKED_GENERATION_NUMBER_MAX) {
                        cli_mark_scan_incomplete(pdf->ctx, "PDF indirect object reference exceeds the packed object-ID width");
                        cli_dbgmsg("pdf_parseobj: generation number exceeds packed ID width\n");
                        return;
                    }

                    objid |= genid;

                    q2 = pdf_nextobject(pdf, q2, dict_remaining);
                    if (q2 && *q2 == 'R') {
                        struct pdf_obj *obj2;

                        cli_dbgmsg("pdf_parseobj: found %s stored in indirect object %lu %lu\n", pdfname, objid >> 8, objid & 0xff);
                        obj2 = find_obj(pdf, obj, objid);
                        if (obj2) {
                            enum pdf_objflags flag = OBJ_STREAM;

                            switch (objstate) {
                                case STATE_JAVASCRIPT:
                                    flag = OBJ_JAVASCRIPT;
                                    break;
                                case STATE_OPENACTION:
                                    flag = OBJ_OPENACTION;
                                    break;
                                case STATE_CONTENTS:
                                    flag = OBJ_CONTENTS;
                                    break;
                                case STATE_URI:
                                    flag = OBJ_URI;
                                    break;
                                default:
                                    cli_dbgmsg("pdf_parseobj: Unexpected object type\n");
                                    return;
                            }

                            obj->flags &= ~(1 << flag); /* Disable flag for current object ...                   */
                            obj2->flags |= 1 << flag;   /* ... and set the flag for the indirect object instead! */
                        } else {
                            pdfobj_flag(pdf, obj, BAD_INDOBJ);
                        }
                    }
                }
            }

            objstate = STATE_NONE;
        }
    }

    for (i = 0; i < sizeof(pdfname_actions) / sizeof(pdfname_actions[0]); i++) {
        const struct pdfname_action *act = &pdfname_actions[i];

        if ((obj->flags & (1 << act->set_objflag)) &&
            act->from_state == STATE_FILTER &&
            act->to_state == STATE_FILTER &&
            act->set_objflag != OBJ_FILTER_CRYPT &&
            act->set_objflag != OBJ_FILTER_STANDARD) {
            filters++;
        }
    }

    if (filters > 2) {
        /* more than 2 non-crypt filters */
        pdfobj_flag(pdf, obj, MANY_FILTERS);
    }

    if (obj->flags & ((1 << OBJ_SIGNED) | KNOWN_FILTERS))
        obj->flags &= ~(1 << OBJ_FILTER_UNKNOWN);

    if (obj->flags & (1 << OBJ_FILTER_UNKNOWN))
        pdfobj_flag(pdf, obj, UNKNOWN_FILTER);

    cli_dbgmsg("pdf_parseobj: %u %u obj flags: %02x\n", obj->id >> 8, obj->id & 0xff, obj->flags);
}

/**
 * @brief   Given a pointer to a dictionary object and a key, get the key's value.
 *
 * @param q0            Offset of the start of the dictionary.
 * @param[in,out] len   In: The number of bytes in the dictionary.
 *                      Out: The number of bytes remaining from the start
 *                           of the value to the end of the dict
 * @param key           Null terminated 'key' to search for.
 * @return const char*  Address of the dictionary key's 'value'.
 */
static const char *pdf_getdict(struct pdf_struct *pdf, const char *q0, int *len, const char *key)
{
    const char *q;
    const char *search_start;
    const char *end;
    size_t search_len;
    size_t key_len;
    cl_error_t search_status;

    if (*len <= 0) {
        cli_dbgmsg("pdf_getdict: bad length %d\n", *len);
        return NULL;
    }

    if (!q0)
        return NULL;

    /* A shorter name must not match a longer one (for example /P in /Perms). */
    end          = q0 + *len;
    search_start = q0;
    search_len   = (size_t)*len;
    key_len      = strlen(key);
    for (;;) {
        if (pdf != NULL)
            q = pdf_memstr_deadline(pdf, search_start, search_len, key, key_len, &search_status);
        else
            q = cli_memstr(search_start, search_len, key, key_len);
        if (pdf != NULL && CL_ETIMEOUT == search_status) {
            cli_mark_scan_incomplete(pdf->ctx, "PDF dictionary key search reached the configured time limit");
            return NULL;
        }
        if (q == NULL)
            break;
        search_start = q + key_len;
        if (search_start == end || isspace((unsigned char)*search_start) ||
            strchr("/<>[]()%", (unsigned char)*search_start) != NULL)
            break;
        search_len = (size_t)(end - search_start);
    }
    if (!q) {
        cli_dbgmsg("pdf_getdict: %s not found in dict\n", key);
        return NULL;
    }

    *len -= q - q0;
    q0 = q;

    /* find the start of the value object */
    q = pdf_nextobject(pdf, q0 + 1, *len - 1);
    if (!q) {
        cli_dbgmsg("pdf_getdict: %s is invalid in dict\n", key);
        return NULL;
    }

    /* pdf_nextobject() skips both opening '<' characters and the whitespace
     * immediately after them. Restore the dictionary start for ordinary
     * `/Key << ... >>` formatting without changing scalar value pointers. */
    {
        const char *dict_value = q;

        while (dict_value > q0 && isspace((unsigned char)dict_value[-1]))
            dict_value--;
        if (dict_value >= q0 + 2 && dict_value[-1] == '<' && dict_value[-2] == '<')
            q = dict_value - 2;
        else
            while (q > q0 && (q[-1] == '<' || q[-1] == '\n'))
                q--;
    }

    *len -= q - q0;
    return q;
}

/**
 * @brief Read the value string from a PDF dictionary key/value pair.
 *
 * @param q0            A pointer into the PDF dictionary.
 * @param len           The bytes remaining in the file.
 * @param key           The key we're looking for.
 * @param [out] slen    The length of the output string
 * @param [out] qend    The pointer we wound up at, after the end of the value.
 * @param noescape      Select 'true' to ignore escape characters, 'false' to process them.
 * @return char*
 */
static char *pdf_readstring(struct pdf_struct *pdf, const char *q0, int len, const char *key, unsigned *slen,
                            const char **qend, bool noescape)
{
    char *s, *s0;
    const char *start, *q, *end;
    cl_error_t search_status;
    if (slen)
        *slen = 0;

    if (qend)
        *qend = q0;

    q = pdf_getdict(pdf, q0, &len, key);
    if (!q || len <= 0)
        return NULL;

    if (*q == '(') {
        int paren = 1;
        start     = ++q;
        len--;
        for (; paren > 0 && len > 0; q++, len--) {
            if (pdf != NULL && 0 == ((size_t)(q - start) % PDF_SEARCH_WINDOW) && cli_checktimelimit(pdf->ctx) != CL_SUCCESS) {
                cli_mark_scan_incomplete(pdf->ctx, "PDF literal string search reached the configured time limit");
                return NULL;
            }
            switch (*q) {
                case '(':
                    paren++;
                    break;
                case ')':
                    paren--;
                    break;
                case '\\':
                    q++;
                    len--;
                    break;
                default:
                    break;
            }
        }

        if (len <= 0) {
            cli_errmsg("pdf_readstring: Invalid, truncated dictionary.\n");
            return NULL;
        }

        if (qend)
            *qend = q;

        q--;
        len = q - start;
        s0 = s = cli_max_malloc(len + 1);
        if (!s) {
            cli_errmsg("pdf_readstring: Unable to allocate buffer\n");
            return NULL;
        }

        end = start + len;
        if (noescape) {
            memcpy(s0, start, len);
            s = s0 + len;
        } else {
            for (q = start; q < end; q++) {
                if (*q != '\\') {
                    *s++ = *q;
                } else {
                    q++;
                    switch (*q) {
                        case 'n':
                            *s++ = '\n';
                            break;
                        case 'r':
                            *s++ = '\r';
                            break;
                        case 't':
                            *s++ = '\t';
                            break;
                        case 'b':
                            *s++ = '\b';
                            break;
                        case 'f':
                            *s++ = '\f';
                            break;
                        case '(': /* fall-through */
                        case ')': /* fall-through */
                        case '\\':
                            *s++ = *q;
                            break;
                        case '\n':
                            /* ignore */
                            break;
                        case '\r':
                            /* ignore */
                            if (q + 1 < end && q[1] == '\n')
                                q++;
                            break;
                        case '0':
                        case '1':
                        case '2':
                        case '3':
                        case '4':
                        case '5':
                        case '6':
                        case '7':
                        case '8':
                        case '9':
                            /* octal escape */
                            if (q + 2 < end) {
                                *s++ = 64 * (q[0] - '0') + 8 * (q[1] - '0') + (q[2] - '0');
                                q += 2;
                            }
                            break;
                        default:
                            /* ignore */
                            *s++ = '\\';
                            q--;
                            break;
                    }
                }
            }
        }

        *s++ = '\0';
        if (slen)
            *slen = s - s0 - 1;

        return s0;
    }

    if ((*q == '<') && (len >= 3)) {
        start = ++q;
        len -= 1;
        // skip newlines after <
        while (len > 0 && *start == '\n') {
            if (pdf != NULL && 0 == ((size_t)(start - q) % PDF_SEARCH_WINDOW) && cli_checktimelimit(pdf->ctx) != CL_SUCCESS) {
                cli_mark_scan_incomplete(pdf->ctx, "PDF hexadecimal string search reached the configured time limit");
                return NULL;
            }
            start = ++q;
            len -= 1;
        }
        if (pdf != NULL)
            q = pdf_memstr_deadline(pdf, q + 1, len - 1, ">", 1, &search_status);
        else
            q = memchr(q + 1, '>', len - 1);
        if (pdf != NULL && CL_ETIMEOUT == search_status) {
            cli_mark_scan_incomplete(pdf->ctx, "PDF hexadecimal string search reached the configured time limit");
            return NULL;
        }
        if (!q)
            return NULL;

        if (qend)
            *qend = q;

        s = cli_max_malloc((q - start) / 2 + 1);
        if (s == NULL) { /* oops, couldn't allocate memory */
            cli_dbgmsg("pdf_readstring: unable to allocate memory...\n");
            return NULL;
        }

        if (cli_hex2str_to(start, s, q - start)) {
            cli_dbgmsg("pdf_readstring: %s has bad hex value\n", key);
            free(s);
            return NULL;
        }

        s[(q - start) / 2] = '\0';
        if (slen)
            *slen = (q - start) / 2;

        return s;
    }

    cli_dbgmsg("pdf_readstring: %s is invalid string in dict\n", key);
    return NULL;
}

static char *pdf_readval(struct pdf_struct *pdf, const char *q, int len, const char *key)
{
    const char *end;
    char *s;
    int origlen = len;

    q = pdf_getdict(pdf, q, &len, key);
    if (!q || len <= 0)
        return NULL;

    while (len > 0 && *q && *q == ' ') {
        q++;
        len--;
    }

    if (*q != '/')
        return NULL;

    q++;
    len--;
    end = q;

    while (len > 0 && *end && !(*end == '/' || (len > 1 && end[0] == '>' && end[1] == '>'))) {
        if (pdf != NULL && 0 == ((size_t)(end - q) % PDF_SEARCH_WINDOW) && cli_checktimelimit(pdf->ctx) != CL_SUCCESS) {
            cli_mark_scan_incomplete(pdf->ctx, "PDF dictionary value search reached the configured time limit");
            return NULL;
        }
        end++;
        len--;
    }

    /* end-of-buffer whitespace trimming */
    while (len < origlen && isspace(*(end - 1))) {
        end--;
        len++;
    }

    s = cli_max_malloc(end - q + 1);
    if (!s)
        return NULL;

    memcpy(s, q, end - q);
    s[end - q] = '\0';

    return s;
}

static int pdf_readint(struct pdf_struct *pdf, const char *q0, int len, const char *key)
{
    long value    = 0;
    const char *q = pdf_getdict(pdf, q0, &len, key);

    if (q == NULL) {
        value = -1;
    } else if (CL_SUCCESS != cli_strntol_wrap(q, (size_t)len, 0, 10, &value)) {
        value = -1;
    }
    return value;
}

static int pdf_readbool(struct pdf_struct *pdf, const char *q0, int len, const char *key, int Default)
{
    const char *q = pdf_getdict(pdf, q0, &len, key);

    if (!q || len < 5)
        return Default;

    if (!strncmp(q, "true", 4))
        return 1;

    if (!strncmp(q, "false", 5))
        return 0;

    cli_dbgmsg("pdf_readbool: invalid value for %s bool\n", key);

    return Default;
}

static const char *key_padding =
    "\x28\xBF\x4E\x5E\x4E\x75\x8A\x41\x64\x00\x4e\x56\xff\xfa\x01\x08"
    "\x2e\x2e\x00\xB6\xD0\x68\x3E\x80\x2F\x0C\xA9\xFE\x64\x53\x69\x7A";

static void dbg_printhex(const char *msg, const char *hex, unsigned len)
{
    if (cli_debug_flag) {
        char *kh = cli_str2hex(hex, len);

        cli_dbgmsg("cli_pdf: %s: %s\n", msg, kh);

        free(kh);
    }
}

/**
 * @brief Compute the hash of the password concatenated with the validation salt and (for owner-password checks) the U string.
 *
 * Some details and comments for how to compute this hash comes from the PyPDF project:
 * https://github.com/py-pdf/pypdf/blob/3.17.4/pypdf/_encryption.py#L568
 *
 * @param password  The password to hash.
 * @param pwlen     The length of the password.
 * @param salt      The validation salt.
 * @param hash      The resulting hash.
 * @param U         [Optional] The U string (for owner-password checks).
 */
static void compute_hash_r6(const char *password, size_t pwlen, const unsigned char salt[16], unsigned char hash[32], const char *U)
{
    unsigned char data[(128 + 64 + 48) * 64];
    unsigned char block[64];
    int32_t block_size = 32;
    size_t in_data_len = 0, out_data_len;
    int32_t i, j, sum;
    uint8_t sha2_256[32], sha2_384[48], sha2_512[64];

    /*
     * Compute a SHA-256 hash of the UTF-8 password concatenated with the 8 bytes of the owner or user validation salt.
     */
    memcpy(data, password, pwlen);
    memcpy(data + pwlen, salt, 8);

    if (NULL != U) {
        // If it's for the owner password check, we also concatenate the 48-byte U string.
        memcpy(data + pwlen + 8, U, 48);

        cl_sha256(data, pwlen + 8 + 48, block, NULL);
    } else {
        cl_sha256(data, pwlen + 8, block, NULL);
    }

    for (i = 0; i < 64 || i < (data[(in_data_len * 64) - 1] + 32); i++) {
        memcpy(data, password, pwlen);
        memcpy(data + pwlen, block, block_size);

        in_data_len = pwlen + block_size;

        if (NULL != U) {
            // If it's for the owner password check, we also concatenate the 48-byte U string.
            memcpy(data + pwlen + block_size, U, 48);
            in_data_len += 48;
        }

        for (j = 1; j < 64; j++)
            memcpy(data + j * in_data_len, data, in_data_len);

        aes_128cbc_encrypt(data, in_data_len * 64, data, &out_data_len, block, 16, block + 16);

        for (j = 0, sum = 0; j < 16; j++)
            sum += data[j];

        block_size = 32 + (sum % 3) * 16;
        switch (block_size) {
            case 32:
                cl_sha256(data, in_data_len * 64, sha2_256, NULL);
                memcpy(block, sha2_256, 32);
                break;

            case 48:
                cl_sha384(data, in_data_len * 64, sha2_384, NULL);
                memcpy(block, sha2_384, 48);
                break;

            case 64:
                cl_sha512(data, in_data_len * 64, sha2_512, NULL);
                memcpy(block, sha2_512, 64);
                break;
        }
    }

    memcpy(hash, block, 32);
}

/**
 * @brief Check if the owner password matches an empty password.
 *
 * Will set the DECRYPTABLE_PDF flag if the owner password is empty.
 * Will also set the key and keylen fields in the pdf_struct.
 *
 * Some details and comments for how to check the owner password comes from the PyPDF project:
 * https://github.com/py-pdf/pypdf/blob/3.17.4/pypdf/_encryption.py#L397
 *
 * @param pdf       The PDF context.
 * @param R         The encryption version.
 * @param O         The /O string.
 * @param U         The /U string.
 * @param OE        The /OE string.
 * @param OE_len    The length of the /OE string.
 */
static void check_owner_password(struct pdf_struct *pdf, int R,
                                 const char *O, const char *U,
                                 const char *OE, size_t OE_len)
{
    bool password_empty = false;

    dbg_printhex("U: ", U, 32);
    dbg_printhex("O: ", O, 32);

    switch (R) {
        case 6: {
            unsigned char hash[32], validationkey[32];

            size_t pwlen    = 0;
            char password[] = "";

            if (NULL == OE) {
                cli_dbgmsg("check_owner_password: Missing OE value!\n");
                noisy_warnmsg("check_owner_password: Missing OE value!\n");
                goto done;
            }

            dbg_printhex("OE: ", OE, OE_len);

            /*
             * Test the password against the owner key by computing the SHA-256 hash of the UTF-8 password concatenated
             * with the 8 bytes of owner validation salt, concatenated with the 48-byte U string.
             */
            compute_hash_r6(
                password,
                pwlen,
                (const unsigned char *)(O + 32), // owner validation salt
                validationkey,
                U);

            /* If the 32-byte result matches the first 32 bytes of the O string, this is the owner password. */
            if (0 != memcmp(O, validationkey, sizeof(validationkey))) {
                cli_dbgmsg("check_owner_password: Owner password check did not match!\n");
                break;
            }

            /*
             * Compute an intermediate owner key by computing the SHA-256 hash of the UTF-8 password concatenated with
             * the 8 bytes of owner key salt, concatenated with the 48-byte U string.
             */
            compute_hash_r6(
                password,
                pwlen,
                (const unsigned char *)(O + 40), // owner key salt
                hash,
                U);

            if (OE_len != 32) {
                cli_dbgmsg("check_owner_password: OE length is not 32: %zu\n", OE_len);
                noisy_warnmsg("check_owner_password: OE length is not 32: %zu\n", OE_len);
            } else {
                pdf->keylen = 32;
                pdf->key    = cli_max_malloc(pdf->keylen);
                if (!pdf->key) {
                    cli_errmsg("check_owner_password: Cannot allocate memory for pdf->key\n");
                    goto done;
                }

                aes_256cbc_decrypt((const unsigned char *)OE, &OE_len, (unsigned char *)(pdf->key), (char *)hash, 32, 0);
                dbg_printhex("check_owner_password: Candidate encryption key", pdf->key, pdf->keylen);

                password_empty = true;
            }

            break;
        }
        default: {
            cli_dbgmsg("check_owner_password: Unknown or unsupported encryption version. R: %d\n", R);
            noisy_warnmsg("check_owner_password: Unknown or unsupported encryption version. R: %d\n", R);
        }
    }

    if (password_empty) {
        /* The key we computed above is the key used to encrypt the streams. We could decrypt it now if we wanted to */
        pdf->flags |= 1 << DECRYPTABLE_PDF;

        cli_dbgmsg("check_owner_password: encrypted PDF found, owner password is empty, will attempt to decrypt\n");
        noisy_msg(pdf, "check_owner_password: encrypted PDF found, owner password is empty, will attempt to decrypt\n");
    } else {
        /* The key is not valid, we would need the user or the owner password to decrypt */
        cli_dbgmsg("check_owner_password: encrypted PDF found but cannot decrypt with empty owner password\n");
        noisy_warnmsg("check_owner_password: encrypted PDF found but cannot decrypt with empty owner password\n");
    }

done:

    return;
}

static void check_user_password(struct pdf_struct *pdf, int R, const char *O,
                                const char *U, int32_t P, int EM,
                                const char *UE, size_t UE_len,
                                unsigned length)
{
    unsigned i;
    uint8_t result[16];
    char data[32];
    struct arc4_state arc4;
    bool password_empty = false;

    dbg_printhex("U: ", U, 32);
    dbg_printhex("O: ", O, 32);

    switch (R) {
        case 2:
        case 3:
        case 4: {
            unsigned char *d;
            size_t sz;
            size_t suffix_length = (R >= 4 && !EM) ? 4U : 0U;

            if (cli_pdf_encryption_buffer_size(pdf->fileIDlen, 68U,
                                                suffix_length, &sz) != CL_SUCCESS) {
                cli_mark_scan_incomplete(pdf->ctx, "PDF encryption password-check workspace exceeds the allocation boundary");
                goto done;
            }
            d = cli_max_calloc(1, sz);

            if (!(d)) {
                cli_mark_scan_incomplete(pdf->ctx, "PDF encryption password-check workspace could not be allocated");
                goto done;
            }

            memcpy(d, key_padding, 32);
            memcpy(d + 32, O, 32);
            P = le32_to_host(P);
            memcpy(d + 64, &P, 4);
            memcpy(d + 68, pdf->fileID, pdf->fileIDlen);

            /* 7.6.3.3 Algorithm 2 */
            /* empty password, password == padding */
            if (R >= 4 && !EM) {
                uint32_t v = 0xFFFFFFFF;
                memcpy(d + 68 + pdf->fileIDlen, &v, 4);
            }

            cl_hash_data("md5", d, sz, result, NULL);
            free(d);
            if (length > 128)
                length = 128;
            if (R >= 3) {
                /* Yes, this really is on purpose */
                for (i = 0; i < 50; i++)
                    cl_hash_data("md5", result, length / 8, result, NULL);
            }
            if (R == 2)
                length = 40;

            pdf->keylen = length / 8;
            pdf->key    = cli_max_malloc(pdf->keylen);
            if (!pdf->key)
                goto done;

            memcpy(pdf->key, result, pdf->keylen);
            dbg_printhex("md5", (const char *)result, 16);
            dbg_printhex("Candidate encryption key", pdf->key, pdf->keylen);

            /* 7.6.3.3 Algorithm 6 */
            if (R == 2) {
                /* 7.6.3.3 Algorithm 4 */
                memcpy(data, key_padding, 32);
                if (false == arc4_init(&arc4, (const uint8_t *)(pdf->key), pdf->keylen)) {
                    noisy_warnmsg("check_user_password: failed to init arc4\n");
                    goto done;
                }
                arc4_apply(&arc4, (uint8_t *)data, 32);
                dbg_printhex("computed U (R2)", data, 32);
                if (!memcmp(data, U, 32))
                    password_empty = true;
            } else {
                // R is 3 or 4
                unsigned len = pdf->keylen;
                unsigned char *d;
                size_t sz;

                if (cli_pdf_encryption_buffer_size(pdf->fileIDlen, 32U, 0,
                                                    &sz) != CL_SUCCESS) {
                    cli_mark_scan_incomplete(pdf->ctx, "PDF encryption password-check workspace exceeds the allocation boundary");
                    goto done;
                }
                d = cli_max_calloc(1, sz);
                if (!(d)) {
                    cli_mark_scan_incomplete(pdf->ctx, "PDF encryption password-check workspace could not be allocated");
                    goto done;
                }

                /* 7.6.3.3 Algorithm 5 */
                memcpy(d, key_padding, 32);
                memcpy(d + 32, pdf->fileID, pdf->fileIDlen);
                cl_hash_data("md5", d, sz, result, NULL);
                memcpy(data, pdf->key, len);

                if (false == arc4_init(&arc4, (const uint8_t *)data, len)) {
                    noisy_warnmsg("check_user_password: failed to init arc4\n");
                    goto done;
                }
                arc4_apply(&arc4, result, 16);
                for (i = 1; i <= 19; i++) {
                    unsigned j;

                    for (j = 0; j < len; j++)
                        data[j] = pdf->key[j] ^ i;

                    if (false == arc4_init(&arc4, (const uint8_t *)data, len)) {
                        noisy_warnmsg("check_user_password: failed to init arc4\n");
                        goto done;
                    }
                    arc4_apply(&arc4, result, 16);
                }

                dbg_printhex("fileID", pdf->fileID, pdf->fileIDlen);
                dbg_printhex("computed U (R>=3)", (const char *)result, 16);
                if (!memcmp(result, U, 16))
                    password_empty = true;
                free(d);
            }

            break;
        }
        case 5: {
            uint8_t result2[32];

            /* supplement to ISO3200, 3.5.2 Algorithm 3.11 */
            /* user validation salt */
            cl_sha256(U + 32, 8, result2, NULL);
            dbg_printhex("Computed U", (const char *)result2, 32);
            if (!memcmp(result2, U, 32)) {
                /* Algorithm 3.2a could be used to recover encryption key */
                cl_sha256(U + 40, 8, result2, NULL);

                if (UE_len != 32) {
                    cli_dbgmsg("check_user_password: UE length is not 32: %zu\n", UE_len);
                    noisy_warnmsg("check_user_password: UE length is not 32: %zu\n", UE_len);
                } else {
                    pdf->keylen = 32;
                    pdf->key    = cli_max_malloc(pdf->keylen);
                    if (!pdf->key) {
                        cli_errmsg("check_user_password: Cannot allocate memory for pdf->key\n");
                        goto done;
                    }

                    aes_256cbc_decrypt((const unsigned char *)UE, &UE_len, (unsigned char *)(pdf->key), (char *)result2, 32, 0);
                    dbg_printhex("check_user_password: Candidate encryption key", pdf->key, pdf->keylen);

                    password_empty = true;
                }
            }

            break;
        }
        case 6: {
            unsigned char hash[32], validationkey[32];

            size_t pwlen    = 0;
            char password[] = "";

            if (NULL == UE) {
                cli_dbgmsg("check_user_password: Missing UE value!\n");
                noisy_warnmsg("check_user_password: Missing UE value!\n");
                goto done;
            }

            dbg_printhex("UE: ", UE, UE_len);

            /*
             * Test the password against the user key by computing the SHA-256 hash of the UTF-8 password concatenated
             * with the 8 bytes of user validation salt.
             */
            compute_hash_r6(
                password,
                pwlen,
                (const unsigned char *)(U + 32), // user validation salt
                validationkey,
                NULL); // no U string for user password check

            /* If the 32-byte result matches the first 32 bytes of the U string, this is the user password. */
            if (0 != memcmp(U, validationkey, sizeof(validationkey))) {
                cli_dbgmsg("check_user_password: User password check did not match!\n");
                break;
            }

            /*
             * Compute an intermediate user key by computing the SHA-256 hash of the UTF-8 password concatenated with
             * the 8 bytes of user key salt.
             */
            compute_hash_r6(
                password,
                pwlen,
                (const unsigned char *)(U + 40), // user key salt
                hash,
                NULL); // no U string for user password check

            if (UE_len != 32) {
                cli_dbgmsg("check_user_password: UE length is not 32: %zu\n", UE_len);
                noisy_warnmsg("check_user_password: UE length is not 32: %zu\n", UE_len);
            } else {
                pdf->keylen = 32;
                pdf->key    = cli_max_malloc(pdf->keylen);
                if (!pdf->key) {
                    cli_errmsg("check_user_password: Cannot allocate memory for pdf->key\n");
                    goto done;
                }

                aes_256cbc_decrypt((const unsigned char *)UE, &UE_len, (unsigned char *)(pdf->key), (char *)hash, 32, 0);
                dbg_printhex("check_user_password: Candidate encryption key", pdf->key, pdf->keylen);

                password_empty = true;
            }

            break;
        }
        default: {
            /* Supported R is in {2,3,4,5} */
            cli_dbgmsg("check_user_password: R value out of range\n");
            noisy_warnmsg("check_user_password: R value out of range\n");
        }
    }

    if (password_empty) {
        cli_dbgmsg("check_user_password: user password is empty\n");
        noisy_msg(pdf, "check_user_password: encrypted PDF found, user password is empty, will attempt to decrypt\n");
        /* The key we computed above is the key used to encrypt the streams.
         * We could decrypt it now if we wanted to */
        pdf->flags |= 1 << DECRYPTABLE_PDF;
    } else {
        /* the key is not valid, we would need the user or the owner password to decrypt */
        cli_dbgmsg("check_user_password: user/owner password would be required for decryption\n");
        noisy_warnmsg("check_user_password: encrypted PDF found, user password is NOT empty, cannot decrypt!\n");
    }

done:
    return;
}

bool pdf_name_equals(const char *left, const char *right)
{
    size_t left_len;
    size_t right_len;

    if (left == NULL || right == NULL)
        return false;

    left_len  = strlen(left);
    right_len = strlen(right);
    while (left_len > 0 && isspace((unsigned char)left[left_len - 1U]))
        left_len--;
    while (right_len > 0 && isspace((unsigned char)right[right_len - 1U]))
        right_len--;
    if (left_len > 0 && left[0] == '/') {
        left++;
        left_len--;
    }
    if (right_len > 0 && right[0] == '/') {
        right++;
        right_len--;
    }

    while (left_len > 0 && right_len > 0) {
        unsigned char left_value;
        unsigned char right_value;

        if (left[0] == '#') {
            if (left_len < 3U)
                return false;
            if (cli_hex2str_to(left + 1, (char *)&left_value, 2U) != 0)
                return false;
            left += 3;
            left_len -= 3U;
        } else {
            left_value = (unsigned char)*left++;
            left_len--;
        }

        if (right[0] == '#') {
            if (right_len < 3U)
                return false;
            if (cli_hex2str_to(right + 1, (char *)&right_value, 2U) != 0)
                return false;
            right += 3;
            right_len -= 3U;
        } else {
            right_value = (unsigned char)*right++;
            right_len--;
        }

        if (left_value != right_value)
            return false;
    }

    return left_len == 0 && right_len == 0;
}

static enum enc_method parse_enc_method_ctx(struct pdf_struct *pdf, const char *dict, unsigned len, const char *key,
                                            enum enc_method def)
{
    struct pdf_struct parser_pdf;
    struct pdf_obj parser_obj;
    struct pdf_dict *crypt_filters    = NULL;
    struct pdf_dict_node *filter_node = NULL;
    struct pdf_dict_node *cfm_node    = NULL;
    struct pdf_dict_node *node;
    enum enc_method ret = ENC_UNKNOWN;

    if (!key)
        return def;

    if (pdf_name_equals(key, "Identity"))
        return ENC_IDENTITY;

    if (dict == NULL || len < 4U)
        return ENC_UNKNOWN;

    memset(&parser_pdf, 0, sizeof(parser_pdf));
    memset(&parser_obj, 0, sizeof(parser_obj));
    parser_pdf.map  = dict;
    parser_pdf.size = len;
    parser_pdf.ctx  = pdf == NULL ? NULL : pdf->ctx;
    if (pdf != NULL)
        parser_pdf.parse_recursion_depth = pdf->parse_recursion_depth;
    parser_obj.size = len;

    crypt_filters = pdf_parse_dict(&parser_pdf, &parser_obj, len,
                                   (char *)dict, NULL);
    if (crypt_filters == NULL)
        return ENC_UNKNOWN;

    for (node = crypt_filters->nodes; node != NULL; node = node->next) {
        if (node->key == NULL || !pdf_name_equals(node->key, key))
            continue;
        if (filter_node != NULL) {
            filter_node = NULL;
            goto done;
        }
        filter_node = node;
    }
    if (filter_node == NULL || filter_node->type != PDF_DICT_DICT)
        goto done;

    for (node = ((struct pdf_dict *)filter_node->value)->nodes;
         node != NULL; node = node->next) {
        if (node->key == NULL || !pdf_name_equals(node->key, "CFM"))
            continue;
        if (cfm_node != NULL) {
            cfm_node = NULL;
            goto done;
        }
        cfm_node = node;
    }
    if (cfm_node == NULL || cfm_node->type != PDF_DICT_STRING ||
        cfm_node->value == NULL)
        goto done;

    cli_dbgmsg("parse_enc_method: %s CFM: %s\n", key,
               (const char *)cfm_node->value);
    if (pdf_name_equals((const char *)cfm_node->value, "V2"))
        ret = ENC_V2;
    else if (pdf_name_equals((const char *)cfm_node->value, "AESV2"))
        ret = ENC_AESV2;
    else if (pdf_name_equals((const char *)cfm_node->value, "AESV3"))
        ret = ENC_AESV3;
    else if (pdf_name_equals((const char *)cfm_node->value, "None"))
        ret = ENC_NONE;

done:
    pdf_free_dict(crypt_filters);
    return ret;
}

enum enc_method parse_enc_method(const char *dict, unsigned len, const char *key, enum enc_method def)
{
    return parse_enc_method_ctx(NULL, dict, len, key, def);
}

void pdf_handle_enc(struct pdf_struct *pdf)
{
    struct pdf_obj *obj = NULL;
    cl_error_t search_status;
    uint32_t len, n, R, P, length, EM = 1, i, oulen;
    int cf_len;

    char *O       = NULL;
    char *OE      = NULL;
    size_t OE_len = 0;

    char *U       = NULL;
    char *UE      = NULL;
    size_t UE_len = 0;

    char *StmF = NULL;
    char *StrF = NULL;
    char *EFF  = NULL;

    const char *q, *q2;

    if (pdf->enc_objid == ~0u)
        return;
    if (!pdf->fileID) {
        cli_dbgmsg("pdf_handle_enc: no file ID\n");
        noisy_warnmsg("pdf_handle_enc: no file ID\n");
        return;
    }

    obj = find_obj(pdf, pdf->objs[0], pdf->enc_objid);
    if (!obj) {
        cli_dbgmsg("pdf_handle_enc: can't find encryption object %d %d\n", pdf->enc_objid >> 8, pdf->enc_objid & 0xff);
        noisy_warnmsg("pdf_handle_enc: can't find encryption object %d %d\n", pdf->enc_objid >> 8, pdf->enc_objid & 0xff);
        return;
    }

    if (obj->size > UINT32_MAX || obj->size > (size_t)INT_MAX) {
        cli_mark_scan_incomplete(pdf->ctx, "PDF encryption dictionary exceeds the legacy parser width");
        goto done;
    }
    len = (uint32_t)obj->size;

    if (NULL == obj->objstm) {
        q = (const char *)(obj->start + pdf->map);

        if (!CLI_ISCONTAINED(pdf->map, pdf->size, q, len)) {
            cli_dbgmsg("pdf_handle_enc: encryption object found, but not contained in PDF\n");
            noisy_warnmsg("pdf_handle_enc: encryption object found, but not contained in PDF\n");
            return;
        }
    } else {
        q = (const char *)(obj->start + obj->objstm->streambuf);

        if (!CLI_ISCONTAINED(obj->objstm->streambuf, obj->objstm->streambuf_len, q, len)) {
            cli_dbgmsg("pdf_handle_enc: encryption object found, but not contained in PDF streambuf\n");
            noisy_warnmsg("pdf_handle_enc: encryption object found, but not contained in PDF streambuf\n");
            return;
        }
    }

    O = U = UE = StmF = StrF = EFF = NULL;

    pdf->enc_method_string       = ENC_UNKNOWN;
    pdf->enc_method_stream       = ENC_UNKNOWN;
    pdf->enc_method_embeddedfile = ENC_UNKNOWN;

    q2 = pdf_memstr_deadline(pdf, q, len, "/Standard", 9, &search_status);
    if (CL_ETIMEOUT == search_status) {
        cli_mark_scan_incomplete(pdf->ctx, "PDF encryption standard search reached the configured time limit");
        goto done;
    }
    if (!q2) {
        cli_dbgmsg("pdf_handle_enc: /Standard not found\n");
        noisy_warnmsg("pdf_handle_enc: /Standard not found\n");
        goto done;
    }

    /* we can have both of these:
     * /AESV2/Length /Standard/Length
     * /Length /Standard
     * make sure we don't mistake AES's length for Standard's */
    length = pdf_readint(pdf, q2, len - (q2 - q), "/Length");
    if (length == ~0u)
        length = pdf_readint(pdf, q, len, "/Length");

    if (length < 40) {
        cli_dbgmsg("pdf_handle_enc: invalid length: %d\n", length);
        length = 40;
    }

    R = pdf_readint(pdf, q, len, "/R");
    if (R == ~0u) {
        cli_dbgmsg("pdf_handle_enc: invalid R\n");
        noisy_warnmsg("pdf_handle_enc: invalid R\n");
        goto done;
    }

    if ((R > 6) || (R < 2)) {
        cli_dbgmsg("pdf_handle_enc: R value outside supported range [2..6]\n");
        noisy_warnmsg("pdf_handle_enc: R value outside supported range [2..6]\n");
        goto done;
    }

    P = pdf_readint(pdf, q, len, "/P");
    if (R < 6) { // P field doesn't seem to be required for R6.
        if (P == ~0u) {
            cli_dbgmsg("pdf_handle_enc: invalid P\n");
            noisy_warnmsg("pdf_handle_enc: invalid P\n");
            goto done;
        }
    }

    if (R < 5) {
        oulen = 32;
    } else {
        oulen = 48;
    }

    if (R == 2 || R == 3) {
        pdf->enc_method_stream       = ENC_V2;
        pdf->enc_method_string       = ENC_V2;
        pdf->enc_method_embeddedfile = ENC_V2;
    } else if (R == 4 || R == 5 || R == 6) {
        EM        = pdf_readbool(pdf, q, len, "/EncryptMetadata", 1);
        StmF      = pdf_readval(pdf, q, len, "/StmF");
        StrF      = pdf_readval(pdf, q, len, "/StrF");
        EFF       = pdf_readval(pdf, q, len, "/EFF");
        if (cli_pdf_legacy_dict_length((size_t)len, &cf_len) != CL_SUCCESS) {
            cli_mark_scan_incomplete(pdf->ctx, "PDF encryption dictionary exceeds the legacy parser width");
            goto done;
        }
        pdf->CF   = pdf_getdict(pdf, q, &cf_len, "/CF");
        pdf->CF_n = cf_len;

        if (StmF) {
            cli_dbgmsg("pdf_handle_enc: StmF: %s\n", StmF);
        }
        if (StrF) {
            cli_dbgmsg("pdf_handle_enc: StrF: %s\n", StrF);
        }
        if (EFF) {
            cli_dbgmsg("pdf_handle_enc: EFF: %s\n", EFF);
        }

        pdf->enc_method_stream       = parse_enc_method_ctx(pdf, pdf->CF, (unsigned)cf_len, StmF, ENC_IDENTITY);
        pdf->enc_method_string       = parse_enc_method_ctx(pdf, pdf->CF, (unsigned)cf_len, StrF, ENC_IDENTITY);
        pdf->enc_method_embeddedfile = parse_enc_method_ctx(pdf, pdf->CF, (unsigned)cf_len, EFF, pdf->enc_method_stream);

        cli_dbgmsg("pdf_handle_enc: EncryptMetadata: %s\n", EM ? "true" : "false");

        if (R == 4) {
            length = 128;
        } else {
            length = 256;

            /*
             * Read the UE value (for checking user-password)
             */
            n      = 0;
            UE     = pdf_readstring(pdf, q, len, "/UE", &n, NULL, false);
            UE_len = n;

            /*
             * Read the OE value (for checking owner-password)
             */
            n      = 0;
            OE     = pdf_readstring(pdf, q, len, "/OE", &n, NULL, false);
            OE_len = n;
        }
    }

    if (length == ~0u)
        length = 40;

    /*
     * Read the O value
     */
    n = 0;
    O = pdf_readstring(pdf, q, len, "/O", &n, NULL, false);
    if (!O || n < oulen) {
        cli_dbgmsg("pdf_handle_enc: invalid O: %d\n", n);
        noisy_warnmsg("pdf_handle_enc: invalid O: %d\n", n);
        if (O) {
            dbg_printhex("invalid O", O, n);
        }

        goto done;
    }
    if (n > oulen) {
        for (i = oulen; i < n; i++) {
            if (O[i]) {
                dbg_printhex("pdf_handle_enc: too long O", O, n);
                noisy_warnmsg("pdf_handle_enc: too long O: %u", n);
                goto done;
            }
        }
    }

    /*
     * Read the U value
     */
    n = 0;
    U = pdf_readstring(pdf, q, len, "/U", &n, NULL, false);
    if (!U || n < oulen) {
        cli_dbgmsg("pdf_handle_enc: invalid U: %u\n", n);
        noisy_warnmsg("pdf_handle_enc: invalid U: %u\n", n);
        if (U) {
            dbg_printhex("invalid U", U, n);
        }

        goto done;
    }

    if (n > oulen) {
        for (i = oulen; i < n; i++) {
            if (U[i]) {
                dbg_printhex("too long U", U, n);
                goto done;
            }
        }
    }

    cli_dbgmsg("pdf_handle_enc: Encrypt R: %d, P %x, length: %u\n", R, P, length);
    if (length % 8) {
        cli_dbgmsg("pdf_handle_enc: wrong key length, not multiple of 8\n");
        noisy_warnmsg("pdf_handle_enc: wrong key length, not multiple of 8\n");
        goto done;
    }

    // Check the owner password.
    check_owner_password(pdf, R, O, U, OE, OE_len);

    if (NULL == pdf->key) {
        // Wasn't the owner password, let's try the user password.
        check_user_password(pdf, R, O, U, P, EM, UE, UE_len, length);
    }

done:
    if (obj != NULL && obj->objstm != NULL)
        pdf_objstm_release_range(obj->objstm, obj->start, obj->size);

    free(O);
    free(OE);

    free(U);
    free(UE);

    free(StmF);
    free(StrF);
    free(EFF);
}

/**
 * @brief Search pdf buffer for objects.  Parse each.
 *
 * Newly found objects will be extracted after completion when the extraction for loop continues.
 *
 * @param pdf           Pdf struct that keeps track of all information found in the PDF.
 * @param objstm        Pointer to an object stream to parse.
 *
 * @return cl_error_t   Error code.
 */
cl_error_t pdf_find_and_parse_objs_in_objstm(struct pdf_struct *pdf, struct objstm_struct *objstm)
{
    cl_error_t status   = CL_EFORMAT;
    cl_error_t retval   = CL_EPARSE;
    uint32_t badobjects = 0;
    size_t i            = 0;

    struct pdf_obj *obj = NULL;

    if ((NULL == pdf) || (NULL == objstm) || (NULL == objstm->streambuf)) {
        status = CL_EARG;
        goto done;
    }

    if ((0 == objstm->first) ||
        (0 == objstm->streambuf_len) ||
        (0 == objstm->n)) {
        cli_dbgmsg("pdf_find_and_parse_objs_in_objstm: Empty object stream.\n");
        goto done;
    }

    if (objstm->first >= objstm->streambuf_len) {
        cli_dbgmsg("pdf_find_and_parse_objs_in_objstm: Invalid objstm values. Offset of first obj greater than stream length.\n");
        goto done;
    }

    if (objstm->current_pair >= objstm->first) {
        cli_dbgmsg("pdf_find_and_parse_objs_in_objstm: Invalid objstm values. Object pair is not within the pair table.\n");
        goto done;
    }

    /* Process each object */
    for (i = 0; i < objstm->n; i++) {
        obj = NULL;

        if (cli_checktimelimit(pdf->ctx) != CL_SUCCESS) {
            cli_dbgmsg("Timeout reached in the PDF parser while parsing object stream.\n");
            status = CL_ETIMEOUT;
            goto done;
        }

        /* Find object */
        retval = pdf_findobj_in_objstm(pdf, objstm, &obj);
        if (retval != CL_SUCCESS) {
            if (retval != CL_BREAK) {
                cli_dbgmsg("pdf_find_and_parse_objs_in_objstm: Fewer objects in stream than expected: %zu found, %zu expected.\n",
                           objstm->nobjs_found, objstm->n);
                badobjects++;
                pdf->stats.ninvalidobjs++;
            }
            break;
        }

        cli_dbgmsg("pdf_find_and_parse_objs_in_objstm: Found object %u %u in object stream at offset: %zu\n", obj->id >> 8, obj->id & 0xff, obj->start);

        if (cli_checktimelimit(pdf->ctx) != CL_SUCCESS) {
            cli_dbgmsg("Timeout reached in the PDF parser while parsing object stream.\n");
            status = CL_ETIMEOUT;
            goto done;
        }

        /* Parse object */
        pdf_parseobj(pdf, obj);
        pdf_objstm_release_range(objstm, obj->start, obj->size);
    }

    if (badobjects) {
        status = CL_EFORMAT;
        goto done;
    }

    status = CL_SUCCESS;

done:
    return status;
}

/**
 * @brief Search pdf buffer for objects.  Parse each and then extract each.
 *
 * @param pdf               Pdf struct that keeps track of all information found in the PDF.
 *
 * @return cl_error_t       Error code.
 */
static cl_error_t pdf_find_and_extract_objs(struct pdf_struct *pdf)
{
    cl_error_t status   = CL_SUCCESS;
    int32_t rv          = 0;
    unsigned int i      = 0;
    uint32_t badobjects = 0;
    cli_ctx *ctx        = NULL;

    if (NULL == pdf) {
        cli_errmsg("pdf_find_and_extract_objs: Invalid arguments.\n");
        status = CL_EARG;
        goto done;
    }

    ctx = pdf->ctx;

    /* parse PDF and find obj offsets */
    while (CL_BREAK != (rv = pdf_findobj(pdf))) {
        if (rv == CL_EMEM) {
            cli_errmsg("pdf_find_and_extract_objs: Memory allocation error.\n");
            status = CL_EMEM;
            goto done;
        }
    }

    /* must parse after finding all objs, so we can flag indirect objects */
    for (i = 0; i < pdf->nobjs; i++) {
        struct pdf_obj *obj = pdf->objs[i];

        if (cli_checktimelimit(pdf->ctx) != CL_SUCCESS) {
            cli_dbgmsg("pdf_find_and_extract_objs: Timeout reached in the PDF parser while parsing objects.\n");

            status = CL_ETIMEOUT;
            goto done;
        }

        pdf_parseobj(pdf, obj);
    }

    pdf_handle_enc(pdf);
    if (pdf->flags & (1 << ENCRYPTED_PDF))
        cli_dbgmsg("pdf_find_and_extract_objs: encrypted pdf found, %s!\n",
                   (pdf->flags & (1 << DECRYPTABLE_PDF)) ? "decryptable" : "not decryptable, stream will probably fail to decompress");

    if (SCAN_HEURISTIC_ENCRYPTED_DOC &&
        (pdf->flags & (1 << ENCRYPTED_PDF)) &&
        !(pdf->flags & (1 << DECRYPTABLE_PDF))) {
        /* It is encrypted, and a password/key needs to be supplied to decrypt.
         * This doesn't trigger for PDFs that are encrypted but don't need
         * a password to decrypt */
        status = cli_append_potentially_unwanted(pdf->ctx, "Heuristics.Encrypted.PDF");
    }

    if (CL_SUCCESS == status) {
        status = run_pdf_hooks(pdf, PDF_PHASE_PARSED, -1, NULL);
        cli_dbgmsg("pdf_find_and_extract_objs: (parsed hooks) returned %d\n", status);
    }

    if (CL_SUCCESS == status) {
        /* extract PDF objs */
        for (i = 0; !status && i < pdf->nobjs; i++) {
            struct pdf_obj *obj = pdf->objs[i];

            if (cli_checktimelimit(pdf->ctx) != CL_SUCCESS) {
                cli_dbgmsg("pdf_find_and_extract_objs: Timeout reached in the PDF parser while extracting objects.\n");

                status = CL_ETIMEOUT;
                goto done;
            }

            pdf->parse_recursion_depth++;
            status = pdf_extract_obj(pdf, obj, PDF_EXTRACT_OBJ_SCAN);
            pdf->parse_recursion_depth--;
            switch (status) {
                case CL_EFORMAT:
                case CL_EPARSE:
                    /* Don't halt on one bad object */
                    cli_dbgmsg("pdf_find_and_extract_objs: Object extraction was incomplete, skipping to the next object.\n");
                    badobjects++;
                    pdf->stats.ninvalidobjs++;
                    status = CL_CLEAN;
                    break;
                case CL_VIRUS:
                    break;
                default:
                    break;
            }
        }
    }

done:
    if ((CL_SUCCESS == status) && badobjects) {
        status = CL_EFORMAT;
    }

    return status;
}

/**
 * @brief Primary function for parsing and scanning a PDF.
 *
 * @param dir       Filepath for temp file.
 * @param ctx       clam scan context structure.
 * @param offset    offset of pdf in ctx->fmap
 *
 * @return int      Returns cl_error_t status value.
 */
cl_error_t cli_pdf(const char *dir, cli_ctx *ctx, off_t offset)
{
    cl_error_t rc                  = CL_SUCCESS;
    const char *parse_error_reason = NULL;
    const char *read_error_reason  = NULL;
    struct pdf_struct pdf;
    fmap_t *map = ctx ? ctx->fmap : NULL;
    size_t size;
    off_t versize;
    off_t map_off, bytesleft;
    unsigned long xref;
    long temp_long;
    const char *pdfver, *tmp, *start, *eofmap, *q, *eof;
    unsigned i;
    unsigned int objs_found     = 0;
    char *pdf_input             = NULL;
    char *pdf_tempfile          = NULL;
    int pdf_tempfd              = -1;
    uint64_t pdf_input_reserved = 0;
#if defined(HAVE_MMAP) && defined(HAVE_SYS_MMAN_H)
    void *pdf_mapping = NULL;
#endif
    size_t copied;
    size_t wanted;
    size_t nread;

    json_object *pdfobj = NULL;
    char *begin, *end, *p1;

    if (!ctx)
        return CL_ENULLARG;
    if (!map) {
        cli_mark_scan_incomplete(ctx, "PDF input map is unavailable");
        return CL_EPARSE;
    }
    if (!ctx->engine)
        return CL_ENULLARG;
    if (!ctx->options || !ctx->dconf)
        return CL_ENULLARG;
    if (offset < 0 || (uint64_t)offset > map->len)
        return CL_EFORMAT;

    size = map->len - (size_t)offset;
    if (size == 0)
        return CL_EFORMAT;
    versize = size > 1032 ? 1032 : (off_t)size;

    cli_dbgmsg("in cli_pdf(%s)\n", dir);
    memset(&pdf, 0, sizeof(pdf));
    pdf.ctx       = ctx;
    pdf.dir       = dir;
    pdf.enc_objid = ~0u;

    pdfver = start = fmap_need_off_once(map, offset, versize);

    /* Check PDF version */
    if (!pdfver) {
        cli_errmsg("cli_pdf: mmap() failed (1)\n");
        cli_mark_scan_incomplete(ctx, "PDF parser version window could not be read completely");
        rc = CL_EREAD;
        goto done;
    }

    /* offset is 0 when coming from filetype2 */
    tmp = cli_memstr(pdfver, versize, "%PDF-", 5);
    if (!tmp) {
        cli_dbgmsg("cli_pdf: no PDF- header found\n");
        noisy_warnmsg("cli_pdf: no PDF- header found\n");

        rc = CL_SUCCESS;
        goto done;
    }

    versize -= tmp - pdfver;
    pdfver = tmp;

    if (versize < 8) {
        rc = CL_EFORMAT;
        goto done;
    }

    if (ctx->this_layer_metadata_json) {
        pdfobj = cli_jsonobj(ctx->this_layer_metadata_json, "PDFStats");
        if (!pdfobj)
            pdf_record_preclassification_metadata_failure(&pdf, CL_EMEM);
    }

    /* Check for PDF-1.[0-9]. Although 1.7 is highest now, allow for future versions */
    if (pdfver[5] != '1' || pdfver[6] != '.' ||
        pdfver[7] < '1' || pdfver[7] > '9') {
        pdf.flags |= 1 << BAD_PDF_VERSION;
        cli_dbgmsg("cli_pdf: bad pdf version: %.8s\n", pdfver);

        pdf_record_preclassification_bool(&pdf, pdfobj, "BadVersion", 1);
    } else {
        if (pdfobj) {
            begin = (char *)(pdfver + 5);
            end   = begin + 2;
            strtoul(end, &end, 10);
            p1 = cli_max_calloc((end - begin) + 2, 1);
            if (p1) {
                strncpy(p1, begin, end - begin);
                p1[end - begin] = '\0';
                pdf_record_preclassification_string(&pdf, pdfobj, "PDFVersion", p1);
                free(p1);
            } else
                pdf_record_preclassification_metadata_failure(&pdf, CL_EMEM);
        }
    }

    if (pdfver != start || offset) {
        pdf.flags |= 1 << BAD_PDF_HEADERPOS;
        cli_dbgmsg("cli_pdf: PDF header is not at position 0: %lld\n", (long long)(pdfver - start + offset));

        pdf_record_preclassification_bool(&pdf, pdfobj, "BadVersionLocation", 1);
    }

    offset += pdfver - start;

    /* find trailer and xref, don't fail if not found */
    map_off = (off_t)map->len - 2048;
    if (map_off < 0)
        map_off = 0;

    bytesleft = map->len - map_off;

    eofmap = fmap_need_off_once(map, map_off, bytesleft);
    if (!eofmap) {
        cli_errmsg("cli_pdf: mmap() failed (2)\n");

        cli_mark_scan_incomplete(ctx, "PDF parser trailer window could not be read completely");
        rc = CL_EREAD;
        goto done;
    }

    eof = eofmap + bytesleft;
    for (q = &eofmap[bytesleft - 5]; q > eofmap; q--) {
        if (memcmp(q, "%%EOF", 5) == 0)
            break;
    }

    if (q <= eofmap) {
        pdf.flags |= 1 << BAD_PDF_TRAILER;
        parse_error_reason = "PDF trailer is missing the %%EOF marker";
        cli_dbgmsg("cli_pdf: %%%%EOF not found\n");

        pdf_record_preclassification_bool(&pdf, pdfobj, "NoEOF", 1);
    } else {
        const char *t;

        /*size = q - eofmap + map_off;*/
        q -= 9;
        for (; q > eofmap; q--) {
            if (memcmp(q, "startxref", 9) == 0)
                break;
        }

        if (q <= eofmap) {
            pdf.flags |= 1 << BAD_PDF_TRAILER;
            parse_error_reason = "PDF trailer is missing startxref";
            cli_dbgmsg("cli_pdf: startxref not found\n");

            pdf_record_preclassification_bool(&pdf, pdfobj, "NoXREF", 1);
        } else {
            for (t = q; t > eofmap; t--) {
                if (memcmp(t, "trailer", 7) == 0)
                    break;
            }

            pdf_parse_trailer(&pdf, eofmap, eof - eofmap);
            q += 9;

            while (q < eof && (*q == ' ' || *q == '\n' || *q == '\r')) {
                q++;
            }

            if (CL_SUCCESS != cli_strntol_wrap(q, q - eofmap + map_off, 0, 10, &temp_long)) {
                cli_dbgmsg("cli_pdf: failed to parse PDF trailer xref\n");
                pdf.flags |= 1 << BAD_PDF_TRAILER;
                parse_error_reason = "PDF trailer xref could not be parsed";
            } else if (temp_long < 0) {
                cli_dbgmsg("cli_pdf: Encountered invalid negative PDF trailer xref (%ld).\n", temp_long);
                pdf.flags |= 1 << BAD_PDF_TRAILER;
                parse_error_reason = "PDF trailer xref is negative";
            } else {
                xref = (unsigned long)temp_long;
                if ((uint64_t)xref > map->len - (size_t)offset) {
                    cli_dbgmsg("cli_pdf: did not find valid xref\n");
                    pdf.flags |= 1 << BAD_PDF_TRAILER;
                    parse_error_reason = "PDF trailer xref is outside the input map";
                } else {
                    bytesleft = map->len - (size_t)offset - xref;
                    if (bytesleft > 4096)
                        bytesleft = 4096;

                    if (bytesleft == 0) {
                        cli_dbgmsg("cli_pdf: did not find valid xref\n");
                        pdf.flags |= 1 << BAD_PDF_TRAILER;
                        parse_error_reason = "PDF trailer xref is invalid";
                    } else {
                        q = fmap_need_off_once(map, (size_t)offset + xref, bytesleft);
                        if (!q) {
                            cli_dbgmsg("cli_pdf: PDF trailer xref could not be read completely\n");
                            pdf.flags |= 1 << BAD_PDF_TRAILER;
                            read_error_reason = "PDF trailer xref could not be read completely";
                        } else if (xrefCheck(q, q + bytesleft) == -1) {
                            cli_dbgmsg("cli_pdf: did not find valid xref\n");
                            pdf.flags |= 1 << BAD_PDF_TRAILER;
                            parse_error_reason = "PDF trailer xref is invalid";
                        }
                    }
                }
            }
        }
    }

    size = map->len - (size_t)offset;
    /* The parser still requires stable pointers. Stage the layer through the
     * shared temporary quota and expose a disk-backed virtual mapping instead
     * of allocating and retaining the entire PDF in heap memory. */
    rc = cli_scan_reserve_temporary(ctx, (uint64_t)size);
    if (rc != CL_SUCCESS) {
        cli_mark_scan_incomplete(ctx, "PDF parser staging exceeds temporary storage limits");
        goto done;
    }
    pdf_input_reserved = (uint64_t)size;

    rc = cli_checktimelimit(ctx);
    if (rc != CL_SUCCESS) {
        cli_mark_scan_incomplete(ctx, "PDF parser staging admission reached the configured time limit");
        goto done;
    }

    rc = cli_gentempfd(ctx->this_layer_tmpdir, &pdf_tempfile, &pdf_tempfd);
    if (rc != CL_SUCCESS) {
        cli_mark_scan_incomplete(ctx, "PDF parser staging tempfile could not be created");
        goto done;
    }

    {
        uint8_t buffer[PDF_INPUT_WINDOW_SIZE];

        copied = 0;
        while (copied < size) {
            rc = cli_checktimelimit(ctx);
            if (rc != CL_SUCCESS) {
                cli_mark_scan_incomplete(ctx, "PDF parser staging read reached the configured time limit");
                goto done;
            }
            wanted = MIN((size_t)PDF_INPUT_WINDOW_SIZE, size - copied);
            nread  = fmap_readn(map, buffer, (size_t)offset + copied, wanted);
            if (nread != wanted) {
                cli_errmsg("cli_pdf: bounded input read failed at offset %zu\n", copied);
                cli_mark_scan_incomplete(ctx, "PDF parser input could not be read completely");
                rc = CL_EREAD;
                goto done;
            }
            rc = cli_checktimelimit(ctx);
            if (rc != CL_SUCCESS) {
                cli_mark_scan_incomplete(ctx, "PDF parser staging write reached the configured time limit");
                goto done;
            }
            if (cli_writen(pdf_tempfd, buffer, nread) != nread) {
                cli_errmsg("cli_pdf: staged input write failed at offset %zu\n", copied);
                cli_mark_scan_incomplete(ctx, "PDF parser input could not be staged completely");
                rc = CL_EWRITE;
                goto done;
            }
            copied += nread;
        }
    }

#if defined(HAVE_MMAP) && defined(HAVE_SYS_MMAN_H)
    pdf_mapping = mmap(NULL, size, PROT_READ, MAP_PRIVATE, pdf_tempfd, 0);
    if (pdf_mapping == MAP_FAILED) {
        pdf_mapping = NULL;
        cli_errmsg("cli_pdf: mmap() failed for staged parser input\n");
        cli_mark_scan_incomplete(ctx, "PDF staged parser mapping could not be created");
        rc = CL_EMEM;
        goto done;
    }
    pdf_input = (char *)pdf_mapping;
#else
    if (size > PDF_DEEP_PARSE_MAX_SIZE) {
        cli_mark_scan_incomplete(ctx, "PDF large parser input requires a file-backed mapping");
        rc = CL_ERESOURCE;
        goto done;
    }
    pdf_input = cli_max_malloc(size);
    if (!pdf_input || lseek(pdf_tempfd, 0, SEEK_SET) == (off_t)-1 ||
        cli_readn(pdf_tempfd, pdf_input, size) != size) {
        free(pdf_input);
        pdf_input = NULL;
        cli_mark_scan_incomplete(ctx, "PDF staged parser input could not be materialized");
        rc = CL_EREAD;
        goto done;
    }
#endif

    pdf.size = size;
    pdf.map  = pdf_input;

    pdf.startoff = offset;

    rc = run_pdf_hooks(&pdf, PDF_PHASE_PRE, -1, NULL);
    if (CL_SUCCESS != rc) {
        cli_dbgmsg("cli_pdf: (pre hooks) returning %d\n", rc);

        rc = rc == CL_BREAK ? CL_CLEAN : rc;
        goto done;
    }

    /*
     * Find and extract all objects in the PDF.
     * This methodology adds objects from object streams.
     */
    objs_found = pdf.nobjs;
    rc         = pdf_find_and_extract_objs(&pdf);

    if (CL_EMEM == rc) {
        cli_dbgmsg("cli_pdf: pdf_find_and_extract_objs had an allocation failure\n");
        goto err;
    } else if (pdf.nobjs <= objs_found) {
        cli_dbgmsg("cli_pdf: pdf_find_and_extract_objs did not find any new objects!\n");
    } else {
        cli_dbgmsg("cli_pdf: pdf_find_and_extract_objs found %d new objects.\n", pdf.nobjs - objs_found);
    }

    if (pdf.flags & (1 << ENCRYPTED_PDF))
        pdf.flags &= ~((1 << BAD_FLATESTART) | (1 << BAD_STREAMSTART) | (1 << BAD_ASCIIDECODE));

    if (pdf.flags && CL_SUCCESS == rc) {
        cli_dbgmsg("cli_pdf: flags 0x%02x\n", pdf.flags);
        rc = run_pdf_hooks(&pdf, PDF_PHASE_END, -1, NULL);

        if (CL_SUCCESS == rc && SCAN_HEURISTICS && (ctx->dconf->other & OTHER_CONF_PDFNAMEOBJ)) {
            if (pdf.flags & (1 << ESCAPED_COMMON_PDFNAME)) {
                /* for example /Fl#61te#44#65#63#6f#64#65 instead of /FlateDecode */
                rc = cli_append_potentially_unwanted(ctx, "Heuristics.PDF.ObfuscatedNameObject");
            }
        }
#if 0
    /* TODO: find both trailers, and /Encrypt settings */
    if (pdf.flags & (1 << LINEARIZED_PDF))
        pdf.flags &= ~ (1 << BAD_ASCIIDECODE);
    if (pdf.flags & (1 << MANY_FILTERS))
        pdf.flags &= ~ (1 << BAD_ASCIIDECODE);
    if (CL_SUCCESS == rc && (pdf.flags &
        ((1 << BAD_PDF_TOOMANYOBJS) | (1 << BAD_STREAM_FILTERS) |
         (1<<BAD_FLATE) | (1<<BAD_ASCIIDECODE)|
             (1<<UNTERMINATED_OBJ_DICT) | (1<<UNKNOWN_FILTER)))) {
        rc = CL_EUNPACK;
    }
#endif
    }

done:
    if (pdf.stats.ninvalidobjs > 0) {
        cli_mark_scan_incomplete(ctx, "PDF object parsing ended before inspection completed");
        if (CL_SUCCESS == rc)
            rc = CL_EFORMAT;
    }

    if (read_error_reason != NULL) {
        cli_mark_scan_incomplete(ctx, read_error_reason);
        if (CL_SUCCESS == rc)
            rc = CL_EREAD;
    }

    if (parse_error_reason != NULL) {
        cli_mark_scan_incomplete(ctx, parse_error_reason);
        if (CL_SUCCESS == rc)
            rc = CL_EPARSE;
    }

err:

    rc = cli_merge_scan_status(rc, pdf_export_json(&pdf));
    rc = cli_merge_scan_status(rc, pdf.metadata_status);

    if (pdf.objstms) {
        for (i = 0; i < pdf.nobjstms; i++) {
            if (pdf.objstms[i]) {
                rc = pdf_objstm_cleanup(&pdf, pdf.objstms[i], rc);
                free(pdf.objstms[i]);
                pdf.objstms[i] = NULL;
            }
        }
        free(pdf.objstms);
        pdf.objstms = NULL;
    }

    if (NULL != pdf.objs) {
        for (i = 0; i < pdf.nobjs; i++) {
            if (NULL != pdf.objs[i]) {
                if (NULL != pdf.objs[i]->path) {
                    free(pdf.objs[i]->path);
                    pdf.objs[i]->path = NULL;
                }
                free(pdf.objs[i]);
                pdf.objs[i] = NULL;
            }
        }
        free(pdf.objs);
        pdf.objs = NULL;
    }
    if (pdf.fileID) {
        free(pdf.fileID);
        pdf.fileID = NULL;
    }
    if (pdf.key) {
        free(pdf.key);
        pdf.key = NULL;
    }
#if defined(HAVE_MMAP) && defined(HAVE_SYS_MMAN_H)
    if (pdf_mapping)
        munmap(pdf_mapping, size);
#else
    free(pdf_input);
#endif
    pdf_input = NULL;
    rc = pdf_cleanup_temp_output(ctx, &pdf_tempfd, pdf_tempfile, rc, !ctx->engine->keeptmp,
                                 pdf_input_reserved,
                                 "PDF parser staging tempfile could not be closed",
                                 "PDF parser staging tempfile could not be removed");
    pdf_input_reserved = 0;
    if (pdf_tempfile) {
        free(pdf_tempfile);
        pdf_tempfile = NULL;
    }

    /* PDF hooks may abort, don't return CL_BREAK to caller! */
    rc = (rc == CL_BREAK) ? CL_CLEAN : rc;

    /* A valid PDF can finish after a required nested inspection was skipped
     * or failed. Do not normalize that sticky state to a clean result for
     * direct PDF callers. */
    if ((rc == CL_SUCCESS || rc == CL_CLEAN) && ctx->scan_incomplete)
        rc = CL_EPARSE;

    cli_dbgmsg("cli_pdf: returning %d\n", rc);
    return rc;
}

/**
 * @brief   Skip the rest of the current line, and find the start of the next line.
 *
 * @param pdf  PDF context used for deadline checkpoints, or NULL for compatibility callers.
 * @param ptr   Current offset into buffer.
 * @param len   Remaining bytes in buffer.
 *
 * @return const char*  Address of next line, or NULL if no next line in buffer.
 */
static const char *
pdf_nextlinestart(struct pdf_struct *pdf, const char *ptr, size_t len)
{
    const char *start = ptr;

    if (!ptr || (0 == len)) {
        /* Invalid args */
        return NULL;
    }

    while (strchr("\r\n", *ptr) == NULL) {
        if (pdf && 0 == ((size_t)(ptr - start) % PDF_SEARCH_WINDOW) && cli_checktimelimit(pdf->ctx) != CL_SUCCESS) {
            cli_mark_scan_incomplete(pdf->ctx, "PDF object-token search reached the configured time limit");
            return NULL;
        }
        if (--len == 0L)
            return NULL;

        ptr++;
    }

    while (strchr("\r\n", *ptr) != NULL) {
        if (pdf && 0 == ((size_t)(ptr - start) % PDF_SEARCH_WINDOW) && cli_checktimelimit(pdf->ctx) != CL_SUCCESS) {
            cli_mark_scan_incomplete(pdf->ctx, "PDF object-token search reached the configured time limit");
            return NULL;
        }
        if (--len == 0L)
            return NULL;

        ptr++;
    }

    return ptr;
}

/**
 * @brief   Return the start of the next PDF object.
 *
 * This assumes that we're not in a stream.
 *
 * @param pdf  PDF context used for deadline checkpoints, or NULL for compatibility callers.
 * @param ptr   Current offset into buffer.
 * @param len   Remaining bytes in buffer.
 *
 * @return const char*  Address of next object in the buffer, or NULL if there is none in the buffer.
 */
static const char *
pdf_nextobject(struct pdf_struct *pdf, const char *ptr, size_t len)
{
    const char *p;
    const char *start = ptr;
    int inobject = 1;

    while (len) {
        if (pdf && 0 == ((size_t)(ptr - start) % PDF_SEARCH_WINDOW) && cli_checktimelimit(pdf->ctx) != CL_SUCCESS) {
            cli_mark_scan_incomplete(pdf->ctx, "PDF object-token search reached the configured time limit");
            return NULL;
        }
        switch (*ptr) {
            case '\n':
            case '\r':
            case '%': /* comment */
                p = pdf_nextlinestart(pdf, ptr, len);
                if (p == NULL)
                    return NULL;

                len -= (size_t)(p - ptr);
                ptr      = p;
                inobject = 0;

                break;
            case ' ':
            case '\t':
            case '[': /* Start of an array object */
            case '\v':
            case '\f':
            case '<': /* Start of a dictionary object */
                inobject = 0;
                ptr++;
                len--;

                break;
            case '/': /* Start of a name object */
                return ptr;
            case '(': /* start of JS */
                return ptr;
            default:
                if (!inobject) {
                    /* TODO: parse and return object type */
                    return ptr;
                }

                ptr++;
                len--;
        }
    }

    return NULL;
}

/* PDF statistics */
static void ASCIIHexDecode_cb(struct pdf_struct *pdf, struct pdf_obj *obj, struct pdfname_action *act)
{
    UNUSEDPARAM(obj);
    UNUSEDPARAM(act);

    if (NULL == pdf)
        return;

    pdf->stats.nasciihexdecode++;
}

static void ASCII85Decode_cb(struct pdf_struct *pdf, struct pdf_obj *obj, struct pdfname_action *act)
{
    UNUSEDPARAM(obj);
    UNUSEDPARAM(act);

    if (NULL == pdf)
        return;

    pdf->stats.nascii85decode++;
}

static void EmbeddedFile_cb(struct pdf_struct *pdf, struct pdf_obj *obj, struct pdfname_action *act)
{
    UNUSEDPARAM(obj);
    UNUSEDPARAM(act);

    if (NULL == pdf)
        return;

    pdf->stats.nembeddedfile++;
}

static void FlateDecode_cb(struct pdf_struct *pdf, struct pdf_obj *obj, struct pdfname_action *act)
{
    UNUSEDPARAM(obj);
    UNUSEDPARAM(act);

    if (NULL == pdf)
        return;

    pdf->stats.nflate++;
}

static void Image_cb(struct pdf_struct *pdf, struct pdf_obj *obj, struct pdfname_action *act)
{
    UNUSEDPARAM(obj);
    UNUSEDPARAM(act);

    if (NULL == pdf)
        return;

    pdf->stats.nimage++;
}

static void LZWDecode_cb(struct pdf_struct *pdf, struct pdf_obj *obj, struct pdfname_action *act)
{
    UNUSEDPARAM(obj);
    UNUSEDPARAM(act);

    if (NULL == pdf)
        return;

    pdf->stats.nlzw++;
}

static void RunLengthDecode_cb(struct pdf_struct *pdf, struct pdf_obj *obj, struct pdfname_action *act)
{
    UNUSEDPARAM(obj);
    UNUSEDPARAM(act);

    if (NULL == pdf)
        return;

    pdf->stats.nrunlengthdecode++;
}

static void CCITTFaxDecode_cb(struct pdf_struct *pdf, struct pdf_obj *obj, struct pdfname_action *act)
{
    UNUSEDPARAM(obj);
    UNUSEDPARAM(act);

    if (NULL == pdf)
        return;

    pdf->stats.nfaxdecode++;
}

static void JBIG2Decode_cb(struct pdf_struct *pdf, struct pdf_obj *obj, struct pdfname_action *act)
{
    cli_ctx *ctx;

    UNUSEDPARAM(act);

    if (NULL == pdf || NULL == (ctx = pdf->ctx) || NULL == ctx->options || NULL == obj)
        return;

    if (!(ctx->options->general & CL_SCAN_GENERAL_COLLECT_METADATA))
        return;

    pdf_record_object_id_metadata(pdf, "JBIG2Objects", obj->id >> 8);

    pdf->stats.njbig2decode++;
}

static void DCTDecode_cb(struct pdf_struct *pdf, struct pdf_obj *obj, struct pdfname_action *act)
{
    UNUSEDPARAM(obj);
    UNUSEDPARAM(act);

    if (NULL == pdf)
        return;

    pdf->stats.ndctdecode++;
}

static void JPXDecode_cb(struct pdf_struct *pdf, struct pdf_obj *obj, struct pdfname_action *act)
{
    UNUSEDPARAM(obj);
    UNUSEDPARAM(act);

    if (NULL == pdf)
        return;

    pdf->stats.njpxdecode++;
}

static void Crypt_cb(struct pdf_struct *pdf, struct pdf_obj *obj, struct pdfname_action *act)
{
    UNUSEDPARAM(obj);
    UNUSEDPARAM(act);

    if (NULL == pdf)
        return;

    pdf->stats.ncrypt++;
}

static void Standard_cb(struct pdf_struct *pdf, struct pdf_obj *obj, struct pdfname_action *act)
{
    UNUSEDPARAM(obj);
    UNUSEDPARAM(act);

    if (NULL == pdf)
        return;

    pdf->stats.nstandard++;
}

static void Sig_cb(struct pdf_struct *pdf, struct pdf_obj *obj, struct pdfname_action *act)
{
    UNUSEDPARAM(obj);
    UNUSEDPARAM(act);

    if (NULL == pdf)
        return;

    pdf->stats.nsigned++;
}

static void JavaScript_cb(struct pdf_struct *pdf, struct pdf_obj *obj, struct pdfname_action *act)
{
    UNUSEDPARAM(pdf);
    UNUSEDPARAM(obj);
    UNUSEDPARAM(act);

    /*
     * Don't record the pdf->stats or JSON now, we'll look for the actual
     * Javascript in the object when we extract it later. This is to prevent
     * false positives when objects reference an indirect object which doesn't
     * actually have any content.
     */
}

static void OpenAction_cb(struct pdf_struct *pdf, struct pdf_obj *obj, struct pdfname_action *act)
{
    UNUSEDPARAM(obj);
    UNUSEDPARAM(act);

    if (NULL == pdf)
        return;

    pdf->stats.nopenaction++;
}

static void Launch_cb(struct pdf_struct *pdf, struct pdf_obj *obj, struct pdfname_action *act)
{
    UNUSEDPARAM(obj);
    UNUSEDPARAM(act);

    if (NULL == pdf)
        return;

    pdf->stats.nlaunch++;
}

static void Page_cb(struct pdf_struct *pdf, struct pdf_obj *obj, struct pdfname_action *act)
{
    UNUSEDPARAM(obj);
    UNUSEDPARAM(act);

    if (NULL == pdf)
        return;

    pdf->stats.npage++;
}

static void Author_cb(struct pdf_struct *pdf, struct pdf_obj *obj, struct pdfname_action *act)
{
    cli_ctx *ctx = NULL;

    UNUSEDPARAM(act);

    if (!(pdf) || !(ctx = pdf->ctx) || !(ctx->options) || !(obj) ||
        !(ctx->this_layer_metadata_json))
        return;

    if (!(SCAN_COLLECT_METADATA))
        return;

    if (!(pdf->stats.author)) {
        const char *objstart = (obj->objstm) ? (const char *)(obj->start + obj->objstm->streambuf)
                                             : (const char *)(obj->start + pdf->map);

        pdf->stats.author = calloc(1, sizeof(struct pdf_stats_entry));
        if (!(pdf->stats.author))
            return;

        pdf->parse_recursion_depth++;
        pdf->stats.author->data = pdf_parse_string(pdf, obj, objstart, obj->size, "/Author", NULL, &(pdf->stats.author->meta));
        pdf->parse_recursion_depth--;
    }
}

static void Creator_cb(struct pdf_struct *pdf, struct pdf_obj *obj, struct pdfname_action *act)
{
    cli_ctx *ctx = NULL;

    UNUSEDPARAM(act);

    if (!(pdf) || !(ctx = pdf->ctx) || !(ctx->options) || !(obj) ||
        !(ctx->this_layer_metadata_json))
        return;

    if (!(SCAN_COLLECT_METADATA))
        return;

    if (!(pdf->stats.creator)) {
        const char *objstart = (obj->objstm) ? (const char *)(obj->start + obj->objstm->streambuf)
                                             : (const char *)(obj->start + pdf->map);

        pdf->stats.creator = calloc(1, sizeof(struct pdf_stats_entry));
        if (!(pdf->stats.creator))
            return;

        pdf->parse_recursion_depth++;
        pdf->stats.creator->data = pdf_parse_string(pdf, obj, objstart, obj->size, "/Creator", NULL, &(pdf->stats.creator->meta));
        pdf->parse_recursion_depth--;
    }
}

static void ModificationDate_cb(struct pdf_struct *pdf, struct pdf_obj *obj, struct pdfname_action *act)
{
    cli_ctx *ctx = NULL;

    UNUSEDPARAM(act);

    if (!(pdf) || !(ctx = pdf->ctx) || !(ctx->options) || !(obj) ||
        !(ctx->this_layer_metadata_json))
        return;

    if (!(SCAN_COLLECT_METADATA))
        return;

    if (!(pdf->stats.modificationdate)) {
        const char *objstart = (obj->objstm) ? (const char *)(obj->start + obj->objstm->streambuf)
                                             : (const char *)(obj->start + pdf->map);

        pdf->stats.modificationdate = calloc(1, sizeof(struct pdf_stats_entry));
        if (!(pdf->stats.modificationdate))
            return;

        pdf->parse_recursion_depth++;
        pdf->stats.modificationdate->data = pdf_parse_string(pdf, obj, objstart, obj->size, "/ModDate", NULL, &(pdf->stats.modificationdate->meta));
        pdf->parse_recursion_depth--;
    }
}

static void CreationDate_cb(struct pdf_struct *pdf, struct pdf_obj *obj, struct pdfname_action *act)
{
    cli_ctx *ctx = NULL;

    UNUSEDPARAM(act);

    if (!(pdf) || !(ctx = pdf->ctx) || !(ctx->options) || !(obj) ||
        !(ctx->this_layer_metadata_json))
        return;

    if (!(SCAN_COLLECT_METADATA))
        return;

    if (!(pdf->stats.creationdate)) {
        const char *objstart = (obj->objstm) ? (const char *)(obj->start + obj->objstm->streambuf)
                                             : (const char *)(obj->start + pdf->map);

        pdf->stats.creationdate = calloc(1, sizeof(struct pdf_stats_entry));
        if (!(pdf->stats.creationdate))
            return;

        pdf->parse_recursion_depth++;
        pdf->stats.creationdate->data = pdf_parse_string(pdf, obj, objstart, obj->size, "/CreationDate", NULL, &(pdf->stats.creationdate->meta));
        pdf->parse_recursion_depth--;
    }
}

static void Producer_cb(struct pdf_struct *pdf, struct pdf_obj *obj, struct pdfname_action *act)
{
    cli_ctx *ctx = NULL;

    UNUSEDPARAM(act);

    if (!(pdf) || !(ctx = pdf->ctx) || !(ctx->options) || !(obj) ||
        !(ctx->this_layer_metadata_json))
        return;

    if (!(SCAN_COLLECT_METADATA))
        return;

    if (!(pdf->stats.producer)) {
        const char *objstart = (obj->objstm) ? (const char *)(obj->start + obj->objstm->streambuf)
                                             : (const char *)(obj->start + pdf->map);

        pdf->stats.producer = calloc(1, sizeof(struct pdf_stats_entry));
        if (!(pdf->stats.producer))
            return;

        pdf->parse_recursion_depth++;
        pdf->stats.producer->data = pdf_parse_string(pdf, obj, objstart, obj->size, "/Producer", NULL, &(pdf->stats.producer->meta));
        pdf->parse_recursion_depth--;
    }
}

static void Title_cb(struct pdf_struct *pdf, struct pdf_obj *obj, struct pdfname_action *act)
{
    cli_ctx *ctx = NULL;

    UNUSEDPARAM(act);

    if (!(pdf) || !(ctx = pdf->ctx) || !(ctx->options) || !(obj) ||
        !(ctx->this_layer_metadata_json))
        return;

    if (!(SCAN_COLLECT_METADATA))
        return;

    if (!(pdf->stats.title)) {
        const char *objstart = (obj->objstm) ? (const char *)(obj->start + obj->objstm->streambuf)
                                             : (const char *)(obj->start + pdf->map);

        pdf->stats.title = calloc(1, sizeof(struct pdf_stats_entry));
        if (!(pdf->stats.title))
            return;

        pdf->parse_recursion_depth++;
        pdf->stats.title->data = pdf_parse_string(pdf, obj, objstart, obj->size, "/Title", NULL, &(pdf->stats.title->meta));
        pdf->parse_recursion_depth--;
    }
}

static void Keywords_cb(struct pdf_struct *pdf, struct pdf_obj *obj, struct pdfname_action *act)
{
    cli_ctx *ctx = NULL;

    UNUSEDPARAM(act);

    if (!(pdf) || !(ctx = pdf->ctx) || !(ctx->options) || !(obj) ||
        !(ctx->this_layer_metadata_json))
        return;

    if (!(SCAN_COLLECT_METADATA))
        return;

    if (!(pdf->stats.keywords)) {
        const char *objstart = (obj->objstm) ? (const char *)(obj->start + obj->objstm->streambuf)
                                             : (const char *)(obj->start + pdf->map);

        pdf->stats.keywords = calloc(1, sizeof(struct pdf_stats_entry));
        if (!(pdf->stats.keywords))
            return;

        pdf->parse_recursion_depth++;
        pdf->stats.keywords->data = pdf_parse_string(pdf, obj, objstart, obj->size, "/Keywords", NULL, &(pdf->stats.keywords->meta));
        pdf->parse_recursion_depth--;
    }
}

static void Subject_cb(struct pdf_struct *pdf, struct pdf_obj *obj, struct pdfname_action *act)
{
    cli_ctx *ctx = NULL;

    UNUSEDPARAM(act);

    if (!(pdf) || !(ctx = pdf->ctx) || !(ctx->options) || !(obj) ||
        !(ctx->this_layer_metadata_json))
        return;

    if (!(SCAN_COLLECT_METADATA))
        return;

    if (!(pdf->stats.subject)) {
        const char *objstart = (obj->objstm) ? (const char *)(obj->start + obj->objstm->streambuf)
                                             : (const char *)(obj->start + pdf->map);

        pdf->stats.subject = calloc(1, sizeof(struct pdf_stats_entry));
        if (!(pdf->stats.subject))
            return;

        pdf->parse_recursion_depth++;
        pdf->stats.subject->data = pdf_parse_string(pdf, obj, objstart, obj->size, "/Subject", NULL, &(pdf->stats.subject->meta));
        pdf->parse_recursion_depth--;
    }
}

static void RichMedia_cb(struct pdf_struct *pdf, struct pdf_obj *obj, struct pdfname_action *act)
{
    UNUSEDPARAM(obj);
    UNUSEDPARAM(act);

    if (NULL == pdf)
        return;

    pdf->stats.nrichmedia++;
}

static void AcroForm_cb(struct pdf_struct *pdf, struct pdf_obj *obj, struct pdfname_action *act)
{
    UNUSEDPARAM(obj);
    UNUSEDPARAM(act);

    if (NULL == pdf)
        return;

    pdf->stats.nacroform++;
}

static void XFA_cb(struct pdf_struct *pdf, struct pdf_obj *obj, struct pdfname_action *act)
{
    UNUSEDPARAM(obj);
    UNUSEDPARAM(act);

    if (NULL == pdf)
        return;

    pdf->stats.nxfa++;
}

static void pdf_record_incorrect_pages_count(cli_ctx *ctx, json_object *pdfobj)
{
    if (cli_jsonbool(pdfobj, "IncorrectPagesCount", 1) != CL_SUCCESS)
        cli_mark_scan_incomplete(ctx, "PDF page-count metadata could not be recorded");
}

static void Pages_cb(struct pdf_struct *pdf, struct pdf_obj *obj, struct pdfname_action *act)
{
    cli_ctx *ctx = NULL;
    struct pdf_array *array;
    const char *objstart;
    const char *begin;
    unsigned long npages = 0, count;
    long temp_long;
    struct pdf_array_node *node;
    json_object *pdfobj;
    size_t countsize = 0;
    cl_error_t search_status;

    UNUSEDPARAM(act);

    if (!(pdf) || !(ctx = pdf->ctx) || !(ctx->options) ||
        !(ctx->this_layer_metadata_json) || !(obj))
        return;

    if (!(SCAN_COLLECT_METADATA))
        return;

    objstart = (obj->objstm) ? (const char *)(obj->start + obj->objstm->streambuf)
                             : (const char *)(obj->start + pdf->map);

    pdfobj = cli_jsonobj(pdf->ctx->this_layer_metadata_json, "PDFStats");
    if (!(pdfobj))
        return;

    begin = pdf_memstr_deadline(pdf, objstart, obj->size, "/Kids", 5, &search_status);
    if (CL_ETIMEOUT == search_status) {
        cli_mark_scan_incomplete(pdf->ctx, "PDF page-tree /Kids search reached the configured time limit");
        return;
    }
    if (!(begin))
        return;

    begin += 5;

    pdf->parse_recursion_depth++;
    array = pdf_parse_array(pdf, obj, obj->size, (char *)begin, NULL);
    pdf->parse_recursion_depth--;

    if (!(array)) {
        pdf_record_incorrect_pages_count(ctx, pdfobj);
        return;
    }

    for (node = array->nodes; node != NULL; node = node->next)
        if (node->datasz)
            if (strchr((char *)(node->data), 'R'))
                npages++;

    begin = pdf_memstr_deadline(pdf, objstart, obj->size, "/Count", 6, &search_status);
    if (CL_ETIMEOUT == search_status) {
        cli_mark_scan_incomplete(pdf->ctx, "PDF page-tree /Count search reached the configured time limit");
        goto cleanup;
    }
    if (!(begin)) {
        pdf_record_incorrect_pages_count(ctx, pdfobj);
        goto cleanup;
    }

    begin += 6;
    while (((size_t)(begin - objstart) < obj->size) && isspace(begin[0]))
        begin++;

    if ((size_t)(begin - objstart) >= obj->size) {
        goto cleanup;
    }

    countsize = (obj->objstm) ? (size_t)(obj->start + obj->objstm->streambuf + obj->size - begin)
                              : (size_t)(obj->start + pdf->map + obj->size - begin);

    if (CL_SUCCESS != cli_strntol_wrap(begin, countsize, 0, 10, &temp_long)) {
        pdf_record_incorrect_pages_count(ctx, pdfobj);
    } else if (temp_long < 0) {
        pdf_record_incorrect_pages_count(ctx, pdfobj);
    } else {
        count = (unsigned long)temp_long;
        if (count != npages) {
            pdf_record_incorrect_pages_count(ctx, pdfobj);
        }
    }

cleanup:
    pdf_free_array(array);
}

static void Colors_cb(struct pdf_struct *pdf, struct pdf_obj *obj, struct pdfname_action *act)
{
    cli_ctx *ctx;
    unsigned long ncolors;
    long temp_long;
    char *p1;
    const char *objstart;
    cl_error_t search_status;

    UNUSEDPARAM(act);

    if (!(pdf) || !(ctx = pdf->ctx) || !(ctx->options) || !(obj) || !(ctx->this_layer_metadata_json))
        return;

    if (!(ctx->options->general & CL_SCAN_GENERAL_COLLECT_METADATA))
        return;

    objstart = (obj->objstm) ? (const char *)(obj->start + obj->objstm->streambuf)
                             : (const char *)(obj->start + pdf->map);

    p1 = (char *)pdf_memstr_deadline(pdf, objstart, obj->size, "/Colors", 7, &search_status);
    if (CL_ETIMEOUT == search_status) {
        cli_mark_scan_incomplete(ctx, "PDF /Colors search reached the configured time limit");
        return;
    }
    if (!(p1))
        return;

    p1 += 7;

    /* Ensure that we have at least one whitespace character plus at least one number */
    if (obj->size - (size_t)(p1 - objstart) < 2)
        return;

    while (((size_t)(p1 - objstart) < obj->size) && isspace(p1[0]))
        p1++;

    if ((size_t)(p1 - objstart) == obj->size)
        return;

    if (CL_SUCCESS != cli_strntol_wrap(p1, obj->size - (size_t)(p1 - objstart), 0, 10, &temp_long)) {
        return;
    } else if (temp_long < 0) {
        return;
    }
    ncolors = (unsigned long)temp_long;

    /* We only care if the number of colors > 2**24 */
    if (ncolors < 1 << 24)
        return;

    pdf_record_object_id_metadata(pdf, "BigColors", obj->id >> 8);
}

static void URI_cb(struct pdf_struct *pdf, struct pdf_obj *obj, struct pdfname_action *act)
{
    cli_ctx *ctx         = NULL;
    off_t bytesleft      = 0;
    char *uri_start      = NULL;
    char *uri_heap       = NULL;
    const char *objstart = NULL;
    json_object *uriarr  = NULL;

    UNUSEDPARAM(act);

    if (!(pdf) || !(pdf->ctx) || !(pdf->ctx->this_layer_metadata_json) || !obj) {
        return;
    }

    objstart = (obj->objstm) ? (const char *)(obj->start + obj->objstm->streambuf)
                             : (const char *)(obj->start + pdf->map);
    ctx      = pdf->ctx;

    if (!(SCAN_COLLECT_METADATA) || !(SCAN_STORE_PDF_URIS)) {
        return;
    }

    if (obj->size == 0) {
        return;
    }

    if (obj->objstm) {
        bytesleft = MIN(obj->size, obj->objstm->streambuf_len - obj->start);
    } else {
        bytesleft = MIN(obj->size, pdf->size - obj->start);
    }

    // Advance forward to the first '(' character
    size_t start = 0;
    while (bytesleft > 0 && objstart[start] != '(') {
        if (0 == (start % PDF_SEARCH_WINDOW) && cli_checktimelimit(ctx) != CL_SUCCESS) {
            cli_mark_scan_incomplete(ctx, "PDF URI search reached the configured time limit");
            return;
        }
        start++;
        bytesleft--;
    }
    if (bytesleft == 0) {
        return;
    }
    // The first character past '(' is the start of the URI
    uri_start = (char *)(objstart + start + 1);
    bytesleft--;

    // Advance forward to the first ')' character
    size_t end = 0;
    while (bytesleft > 0 && uri_start[end] != ')') {
        if (0 == (end % PDF_SEARCH_WINDOW) && cli_checktimelimit(ctx) != CL_SUCCESS) {
            cli_mark_scan_incomplete(ctx, "PDF URI search reached the configured time limit");
            return;
        }
        end++;
        bytesleft--;
    }
    if (bytesleft == 0) {
        cli_mark_scan_incomplete(ctx, "PDF URI literal was not terminated");
        return;
    }
    if (uri_start[end] != ')')
        return;

    // Create a new string containing only the URI
    CLI_MAX_MALLOC_OR_GOTO_DONE(uri_heap, end + 1,
                                cli_errmsg("cli_pdf: malloc() failed (URI)\n");
                                cli_mark_scan_incomplete(ctx, "PDF URI metadata could not be allocated"));
    strncpy(uri_heap, uri_start, end);
    uri_heap[end] = '\0';

    uriarr = cli_jsonarray(pdf->ctx->this_layer_metadata_json, "URIs");
    if (!uriarr) {
        cli_errmsg("cli_pdf: malloc() failed (URI array)\n");
        cli_mark_scan_incomplete(ctx, "PDF URI metadata array could not be allocated");
        goto done;
    }
    if (cli_jsonstr(uriarr, NULL, uri_heap) != CL_SUCCESS)
        cli_mark_scan_incomplete(ctx, "PDF URI metadata could not be recorded");
done:
    free(uri_heap);
}

static void pdf_free_stats(struct pdf_struct *pdf)
{

    if (!pdf) {
        return;
    }

    if ((pdf->stats.author)) {
        if (pdf->stats.author->data)
            free(pdf->stats.author->data);
        free(pdf->stats.author);
        pdf->stats.author = NULL;
    }

    if (pdf->stats.creator) {
        if (pdf->stats.creator->data)
            free(pdf->stats.creator->data);
        free(pdf->stats.creator);
        pdf->stats.creator = NULL;
    }

    if (pdf->stats.producer) {
        if (pdf->stats.producer->data)
            free(pdf->stats.producer->data);
        free(pdf->stats.producer);
        pdf->stats.producer = NULL;
    }

    if (pdf->stats.modificationdate) {
        if (pdf->stats.modificationdate->data)
            free(pdf->stats.modificationdate->data);
        free(pdf->stats.modificationdate);
        pdf->stats.modificationdate = NULL;
    }

    if (pdf->stats.creationdate) {
        if (pdf->stats.creationdate->data)
            free(pdf->stats.creationdate->data);
        free(pdf->stats.creationdate);
        pdf->stats.creationdate = NULL;
    }

    if (pdf->stats.title) {
        if (pdf->stats.title->data)
            free(pdf->stats.title->data);
        free(pdf->stats.title);
        pdf->stats.title = NULL;
    }

    if (pdf->stats.subject) {
        if (pdf->stats.subject->data)
            free(pdf->stats.subject->data);
        free(pdf->stats.subject);
        pdf->stats.subject = NULL;
    }

    if (pdf->stats.keywords) {
        if (pdf->stats.keywords->data)
            free(pdf->stats.keywords->data);
        free(pdf->stats.keywords);
        pdf->stats.keywords = NULL;
    }
}

static cl_error_t pdf_export_json(struct pdf_struct *pdf)
{
    cli_ctx *ctx = NULL;
    json_object *pdfobj;
    unsigned long i;
    cl_error_t status = CL_SUCCESS;

#define PDF_RECORD_JSON(call)                                  \
    do {                                                        \
        cl_error_t json_status = (call);                       \
        if (json_status != CL_SUCCESS) {                       \
            cli_mark_scan_incomplete(ctx,                     \
                                     "PDF metadata JSON could not be recorded"); \
            status = cli_merge_scan_status(status, json_status); \
        }                                                       \
    } while (0)

    if (NULL == pdf)
        return CL_SUCCESS;

    if (!(pdf->ctx)) {
        goto cleanup;
    }

    ctx = pdf->ctx;

    if (!(SCAN_COLLECT_METADATA) || !(pdf->ctx->this_layer_metadata_json)) {
        goto cleanup;
    }

    pdfobj = cli_jsonobj(pdf->ctx->this_layer_metadata_json, "PDFStats");
    if (!(pdfobj)) {
        cli_mark_scan_incomplete(ctx, "PDF metadata JSON object could not be created");
        status = CL_EMEM;
        goto cleanup;
    }

    if (pdf->stats.author) {
        if (!pdf->stats.author->meta.success) {
            char *out = pdf_finalize_string(pdf, pdf->stats.author->meta.obj, pdf->stats.author->data, pdf->stats.author->meta.length);
            if (out) {
                free(pdf->stats.author->data);
                pdf->stats.author->data         = out;
                pdf->stats.author->meta.length  = strlen(out);
                pdf->stats.author->meta.success = 1;
            }
        }

        if (pdf->stats.author->meta.success && cli_isutf8(pdf->stats.author->data, pdf->stats.author->meta.length)) {
            PDF_RECORD_JSON(cli_jsonstr(pdfobj, "Author", pdf->stats.author->data));
        } else if (pdf->stats.author->data && pdf->stats.author->meta.length) {
            char *b64 = cl_base64_encode(pdf->stats.author->data, pdf->stats.author->meta.length);
            PDF_RECORD_JSON(cli_jsonstr(pdfobj, "Author", b64));
            PDF_RECORD_JSON(cli_jsonbool(pdfobj, "Author_base64", 1));
            free(b64);
        } else {
            PDF_RECORD_JSON(cli_jsonstr(pdfobj, "Author", ""));
        }
    }
    if (pdf->stats.creator) {
        if (!pdf->stats.creator->meta.success) {
            char *out = pdf_finalize_string(pdf, pdf->stats.creator->meta.obj, pdf->stats.creator->data, pdf->stats.creator->meta.length);
            if (out) {
                free(pdf->stats.creator->data);
                pdf->stats.creator->data         = out;
                pdf->stats.creator->meta.length  = strlen(out);
                pdf->stats.creator->meta.success = 1;
            }
        }

        if (pdf->stats.creator->meta.success && cli_isutf8(pdf->stats.creator->data, pdf->stats.creator->meta.length)) {
            PDF_RECORD_JSON(cli_jsonstr(pdfobj, "Creator", pdf->stats.creator->data));
        } else if (pdf->stats.creator->data && pdf->stats.creator->meta.length) {
            char *b64 = cl_base64_encode(pdf->stats.creator->data, pdf->stats.creator->meta.length);
            PDF_RECORD_JSON(cli_jsonstr(pdfobj, "Creator", b64));
            PDF_RECORD_JSON(cli_jsonbool(pdfobj, "Creator_base64", 1));
            free(b64);
        } else {
            PDF_RECORD_JSON(cli_jsonstr(pdfobj, "Creator", ""));
        }
    }
    if (pdf->stats.producer) {
        if (!pdf->stats.producer->meta.success) {
            char *out = pdf_finalize_string(pdf, pdf->stats.producer->meta.obj, pdf->stats.producer->data, pdf->stats.producer->meta.length);
            if (out) {
                free(pdf->stats.producer->data);
                pdf->stats.producer->data         = out;
                pdf->stats.producer->meta.length  = strlen(out);
                pdf->stats.producer->meta.success = 1;
            }
        }

        if (pdf->stats.producer->meta.success && cli_isutf8(pdf->stats.producer->data, pdf->stats.producer->meta.length)) {
            PDF_RECORD_JSON(cli_jsonstr(pdfobj, "Producer", pdf->stats.producer->data));
        } else if (pdf->stats.producer->data && pdf->stats.producer->meta.length) {
            char *b64 = cl_base64_encode(pdf->stats.producer->data, pdf->stats.producer->meta.length);
            PDF_RECORD_JSON(cli_jsonstr(pdfobj, "Producer", b64));
            PDF_RECORD_JSON(cli_jsonbool(pdfobj, "Producer_base64", 1));
            free(b64);
        } else {
            PDF_RECORD_JSON(cli_jsonstr(pdfobj, "Producer", ""));
        }
    }
    if (pdf->stats.modificationdate) {
        if (!pdf->stats.modificationdate->meta.success) {
            char *out = pdf_finalize_string(pdf, pdf->stats.modificationdate->meta.obj, pdf->stats.modificationdate->data, pdf->stats.modificationdate->meta.length);
            if (out) {
                free(pdf->stats.modificationdate->data);
                pdf->stats.modificationdate->data         = out;
                pdf->stats.modificationdate->meta.length  = strlen(out);
                pdf->stats.modificationdate->meta.success = 1;
            }
        }

        if (pdf->stats.modificationdate->meta.success && cli_isutf8(pdf->stats.modificationdate->data, pdf->stats.modificationdate->meta.length)) {
            PDF_RECORD_JSON(cli_jsonstr(pdfobj, "ModificationDate", pdf->stats.modificationdate->data));
        } else if (pdf->stats.modificationdate->data && pdf->stats.modificationdate->meta.length) {
            char *b64 = cl_base64_encode(pdf->stats.modificationdate->data, pdf->stats.modificationdate->meta.length);
            PDF_RECORD_JSON(cli_jsonstr(pdfobj, "ModificationDate", b64));
            PDF_RECORD_JSON(cli_jsonbool(pdfobj, "ModificationDate_base64", 1));
            free(b64);
        } else {
            PDF_RECORD_JSON(cli_jsonstr(pdfobj, "ModificationDate", ""));
        }
    }
    if (pdf->stats.creationdate) {
        if (!pdf->stats.creationdate->meta.success) {
            char *out = pdf_finalize_string(pdf, pdf->stats.creationdate->meta.obj, pdf->stats.creationdate->data, pdf->stats.creationdate->meta.length);
            if (out) {
                free(pdf->stats.creationdate->data);
                pdf->stats.creationdate->data         = out;
                pdf->stats.creationdate->meta.length  = strlen(out);
                pdf->stats.creationdate->meta.success = 1;
            }
        }

        if (pdf->stats.creationdate->meta.success && cli_isutf8(pdf->stats.creationdate->data, pdf->stats.creationdate->meta.length)) {
            PDF_RECORD_JSON(cli_jsonstr(pdfobj, "CreationDate", pdf->stats.creationdate->data));
        } else if (pdf->stats.creationdate->data && pdf->stats.creationdate->meta.length) {
            char *b64 = cl_base64_encode(pdf->stats.creationdate->data, pdf->stats.creationdate->meta.length);
            PDF_RECORD_JSON(cli_jsonstr(pdfobj, "CreationDate", b64));
            PDF_RECORD_JSON(cli_jsonbool(pdfobj, "CreationDate_base64", 1));
            free(b64);
        } else {
            PDF_RECORD_JSON(cli_jsonstr(pdfobj, "CreationDate", ""));
        }
    }
    if (pdf->stats.title) {
        if (!pdf->stats.title->meta.success) {
            char *out = pdf_finalize_string(pdf, pdf->stats.title->meta.obj, pdf->stats.title->data, pdf->stats.title->meta.length);
            if (out) {
                free(pdf->stats.title->data);
                pdf->stats.title->data         = out;
                pdf->stats.title->meta.length  = strlen(out);
                pdf->stats.title->meta.success = 1;
            }
        }

        if (pdf->stats.title->meta.success && cli_isutf8(pdf->stats.title->data, pdf->stats.title->meta.length)) {
            PDF_RECORD_JSON(cli_jsonstr(pdfobj, "Title", pdf->stats.title->data));
        } else if (pdf->stats.title->data && pdf->stats.title->meta.length) {
            char *b64 = cl_base64_encode(pdf->stats.title->data, pdf->stats.title->meta.length);
            PDF_RECORD_JSON(cli_jsonstr(pdfobj, "Title", b64));
            PDF_RECORD_JSON(cli_jsonbool(pdfobj, "Title_base64", 1));
            free(b64);
        } else {
            PDF_RECORD_JSON(cli_jsonstr(pdfobj, "Title", ""));
        }
    }
    if (pdf->stats.subject) {
        if (!pdf->stats.subject->meta.success) {
            char *out = pdf_finalize_string(pdf, pdf->stats.subject->meta.obj, pdf->stats.subject->data, pdf->stats.subject->meta.length);
            if (out) {
                free(pdf->stats.subject->data);
                pdf->stats.subject->data         = out;
                pdf->stats.subject->meta.length  = strlen(out);
                pdf->stats.subject->meta.success = 1;
            }
        }

        if (pdf->stats.subject->meta.success && cli_isutf8(pdf->stats.subject->data, pdf->stats.subject->meta.length)) {
            PDF_RECORD_JSON(cli_jsonstr(pdfobj, "Subject", pdf->stats.subject->data));
        } else if (pdf->stats.subject->data && pdf->stats.subject->meta.length) {
            char *b64 = cl_base64_encode(pdf->stats.subject->data, pdf->stats.subject->meta.length);
            PDF_RECORD_JSON(cli_jsonstr(pdfobj, "Subject", b64));
            PDF_RECORD_JSON(cli_jsonbool(pdfobj, "Subject_base64", 1));
            free(b64);
        } else {
            PDF_RECORD_JSON(cli_jsonstr(pdfobj, "Subject", ""));
        }
    }
    if (pdf->stats.keywords) {
        if (!pdf->stats.keywords->meta.success) {
            char *out = pdf_finalize_string(pdf, pdf->stats.keywords->meta.obj, pdf->stats.keywords->data, pdf->stats.keywords->meta.length);
            if (out) {
                free(pdf->stats.keywords->data);
                pdf->stats.keywords->data         = out;
                pdf->stats.keywords->meta.length  = strlen(out);
                pdf->stats.keywords->meta.success = 1;
            }
        }

        if (pdf->stats.keywords->meta.success && cli_isutf8(pdf->stats.keywords->data, pdf->stats.keywords->meta.length)) {
            PDF_RECORD_JSON(cli_jsonstr(pdfobj, "Keywords", pdf->stats.keywords->data));
        } else if (pdf->stats.keywords->data && pdf->stats.keywords->meta.length) {
            char *b64 = cl_base64_encode(pdf->stats.keywords->data, pdf->stats.keywords->meta.length);
            PDF_RECORD_JSON(cli_jsonstr(pdfobj, "Keywords", b64));
            PDF_RECORD_JSON(cli_jsonbool(pdfobj, "Keywords_base64", 1));
            free(b64);
        } else {
            PDF_RECORD_JSON(cli_jsonstr(pdfobj, "Keywords", ""));
        }
    }
    if (pdf->stats.ninvalidobjs)
        PDF_RECORD_JSON(cli_jsonint(pdfobj, "InvalidObjectCount", pdf->stats.ninvalidobjs));
    if (pdf->stats.njs)
        PDF_RECORD_JSON(cli_jsonint(pdfobj, "JavaScriptObjectCount", pdf->stats.njs));
    if (pdf->stats.nflate)
        PDF_RECORD_JSON(cli_jsonint(pdfobj, "DeflateObjectCount", pdf->stats.nflate));
    if (pdf->stats.nactivex)
        PDF_RECORD_JSON(cli_jsonint(pdfobj, "ActiveXObjectCount", pdf->stats.nactivex));
    if (pdf->stats.nflash)
        PDF_RECORD_JSON(cli_jsonint(pdfobj, "FlashObjectCount", pdf->stats.nflash));
    if (pdf->stats.ncolors)
        PDF_RECORD_JSON(cli_jsonint(pdfobj, "ColorCount", pdf->stats.ncolors));
    if (pdf->stats.nasciihexdecode)
        PDF_RECORD_JSON(cli_jsonint(pdfobj, "AsciiHexDecodeObjectCount", pdf->stats.nasciihexdecode));
    if (pdf->stats.nascii85decode)
        PDF_RECORD_JSON(cli_jsonint(pdfobj, "Ascii85DecodeObjectCount", pdf->stats.nascii85decode));
    if (pdf->stats.nembeddedfile)
        PDF_RECORD_JSON(cli_jsonint(pdfobj, "EmbeddedFileCount", pdf->stats.nembeddedfile));
    if (pdf->stats.nimage)
        PDF_RECORD_JSON(cli_jsonint(pdfobj, "ImageCount", pdf->stats.nimage));
    if (pdf->stats.nlzw)
        PDF_RECORD_JSON(cli_jsonint(pdfobj, "LZWCount", pdf->stats.nlzw));
    if (pdf->stats.nrunlengthdecode)
        PDF_RECORD_JSON(cli_jsonint(pdfobj, "RunLengthDecodeCount", pdf->stats.nrunlengthdecode));
    if (pdf->stats.nfaxdecode)
        PDF_RECORD_JSON(cli_jsonint(pdfobj, "FaxDecodeCount", pdf->stats.nfaxdecode));
    if (pdf->stats.njbig2decode)
        PDF_RECORD_JSON(cli_jsonint(pdfobj, "JBIG2DecodeCount", pdf->stats.njbig2decode));
    if (pdf->stats.ndctdecode)
        PDF_RECORD_JSON(cli_jsonint(pdfobj, "DCTDecodeCount", pdf->stats.ndctdecode));
    if (pdf->stats.njpxdecode)
        PDF_RECORD_JSON(cli_jsonint(pdfobj, "JPXDecodeCount", pdf->stats.njpxdecode));
    if (pdf->stats.ncrypt)
        PDF_RECORD_JSON(cli_jsonint(pdfobj, "CryptCount", pdf->stats.ncrypt));
    if (pdf->stats.nstandard)
        PDF_RECORD_JSON(cli_jsonint(pdfobj, "StandardCount", pdf->stats.nstandard));
    if (pdf->stats.nsigned)
        PDF_RECORD_JSON(cli_jsonint(pdfobj, "SignedCount", pdf->stats.nsigned));
    if (pdf->stats.nopenaction)
        PDF_RECORD_JSON(cli_jsonint(pdfobj, "OpenActionCount", pdf->stats.nopenaction));
    if (pdf->stats.nlaunch)
        PDF_RECORD_JSON(cli_jsonint(pdfobj, "LaunchCount", pdf->stats.nlaunch));
    if (pdf->stats.npage)
        PDF_RECORD_JSON(cli_jsonint(pdfobj, "PageCount", pdf->stats.npage));
    if (pdf->stats.nrichmedia)
        PDF_RECORD_JSON(cli_jsonint(pdfobj, "RichMediaCount", pdf->stats.nrichmedia));
    if (pdf->stats.nacroform)
        PDF_RECORD_JSON(cli_jsonint(pdfobj, "AcroFormCount", pdf->stats.nacroform));
    if (pdf->stats.nxfa)
        PDF_RECORD_JSON(cli_jsonint(pdfobj, "XFACount", pdf->stats.nxfa));
    if (pdf->flags & (1 << BAD_PDF_VERSION))
        PDF_RECORD_JSON(cli_jsonbool(pdfobj, "BadVersion", 1));
    if (pdf->flags & (1 << BAD_PDF_HEADERPOS))
        PDF_RECORD_JSON(cli_jsonbool(pdfobj, "BadHeaderPosition", 1));
    if (pdf->flags & (1 << BAD_PDF_TRAILER))
        PDF_RECORD_JSON(cli_jsonbool(pdfobj, "BadTrailer", 1));
    if (pdf->flags & (1 << BAD_PDF_TOOMANYOBJS))
        PDF_RECORD_JSON(cli_jsonbool(pdfobj, "TooManyObjects", 1));
    if (pdf->flags & (1 << ENCRYPTED_PDF)) {
        PDF_RECORD_JSON(cli_jsonbool(pdfobj, "Encrypted", 1));
        if (pdf->flags & (1 << DECRYPTABLE_PDF))
            PDF_RECORD_JSON(cli_jsonbool(pdfobj, "Decryptable", 1));
        else
            PDF_RECORD_JSON(cli_jsonbool(pdfobj, "Decryptable", 0));
    }

    for (i = 0; i < pdf->nobjs; i++) {
        if (pdf->objs[i]->flags & (1 << OBJ_TRUNCATED)) {
            json_object *truncobj;

            truncobj = cli_jsonarray(pdfobj, "TruncatedObjects");
            if (!(truncobj)) {
                cli_mark_scan_incomplete(ctx, "PDF metadata JSON array could not be created");
                status = cli_merge_scan_status(status, CL_EMEM);
                continue;
            }

            PDF_RECORD_JSON(cli_jsonint_array(truncobj, pdf->objs[i]->id >> 8));
        }
    }

cleanup:
    pdf_free_stats(pdf);
#undef PDF_RECORD_JSON
    return status;
}
