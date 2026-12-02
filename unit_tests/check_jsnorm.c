/*
 *  Unit tests for JS normalizer.
 *
 *  Copyright (C) 2013-2025 Cisco Systems, Inc. and/or its affiliates. All rights reserved.
 *  Copyright (C) 2008-2013 Sourcefire, Inc.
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

#include <stdio.h>

#include <stdlib.h>
#include <limits.h>
#include <string.h>
#include <check.h>
#include <fcntl.h>
#include <ctype.h>
#include <errno.h>
#include <dirent.h>
#include <sys/stat.h>
#if HAVE_UNISTD_H
#include <unistd.h>
#endif

// libclamav
#include "clamav.h"
#include "others.h"
#include "dconf.h"
#include "htmlnorm.h"
#include "jsparse/js-norm.h"
#include "jsparse/lexglobal.h"
#include "jsparse/textbuf.h"
#include "jsparse/generated/keywords.h"
#include "jsparse/generated/operators.h"

#include "checks.h"

struct test {
    const char *str;
    int is;
};

static struct test kw_test[] = {
    {"new", 1},
    {"eval", 0},
    {"function", 1},
    {"eval1", 0},
    {"ne", 0}};

static struct test op_test[] = {
    {"-", 1},
    {"---", 0}};

START_TEST(test_keywords)
{
    const struct keyword *kw = in_word_set(kw_test[_i].str, strlen(kw_test[_i].str));
    if (kw_test[_i].is) {
        ck_assert_msg(kw && !strcmp(kw->name, kw_test[_i].str), "keyword mismatch");
    } else {
        ck_assert_msg(!kw, "non-keyword detected as keyword");
    }
}
END_TEST

START_TEST(test_operators)
{
    const struct operator* op = in_op_set(op_test[_i].str, strlen(op_test[_i].str));
    if (op_test[_i].is)
        ck_assert_msg(op && !strcmp(op->name, op_test[_i].str), "operator mismatch");
    else
        ck_assert_msg(!op, "non-operator detected as operator");
}
END_TEST

START_TEST(test_token_string)
{
    char str[] = "test";
    yystype tok;
    memset(&tok, 0, sizeof(tok));

    TOKEN_SET(&tok, string, str);
    ck_assert_msg(TOKEN_GET(&tok, string) == str, "token string get/set");
    ck_assert_msg(TOKEN_GET(&tok, cstring) == str, "token string->cstring");
    ck_assert_msg(TOKEN_GET(&tok, scope) == NULL, "token string->scope");
    ck_assert_msg(TOKEN_GET(&tok, ival) == -1, "token string->ival");
}
END_TEST

START_TEST(test_token_cstring)
{
    const char *str = "test";
    yystype tok;
    memset(&tok, 0, sizeof(tok));

    TOKEN_SET(&tok, cstring, str);
    ck_assert_msg(TOKEN_GET(&tok, string) == NULL, "token cstring->string");
    ck_assert_msg(TOKEN_GET(&tok, cstring) == str, "token string->cstring");
    ck_assert_msg(TOKEN_GET(&tok, scope) == NULL, "token string->scope");
    ck_assert_msg(TOKEN_GET(&tok, ival) == -1, "token string->ival");
}
END_TEST

START_TEST(test_token_scope)
{
    struct scope *sc = (struct scope *)(uint64_t)0xdeadbeef;
    yystype tok;
    memset(&tok, 0, sizeof(tok));

    TOKEN_SET(&tok, scope, sc);
    ck_assert_msg(TOKEN_GET(&tok, string) == NULL, "token scope->string");
    ck_assert_msg(TOKEN_GET(&tok, cstring) == NULL, "token scope->cstring");
    ck_assert_msg(TOKEN_GET(&tok, scope) == sc, "token scope->scope");
    ck_assert_msg(TOKEN_GET(&tok, ival) == -1, "token scope->ival");
}
END_TEST

START_TEST(test_token_ival)
{
    int val = 0x1234567;
    yystype tok;
    memset(&tok, 0, sizeof(tok));

    TOKEN_SET(&tok, ival, val);
    ck_assert_msg(TOKEN_GET(&tok, string) == NULL, "token ival->string");
    ck_assert_msg(TOKEN_GET(&tok, cstring) == NULL, "token ival->cstring");
    ck_assert_msg(TOKEN_GET(&tok, scope) == NULL, "token ival->scope");
    ck_assert_msg(TOKEN_GET(&tok, dval) - -1 < 1e-9, "token ival->dval");
    ck_assert_msg(TOKEN_GET(&tok, ival) == val, "token ival->ival");
}
END_TEST

START_TEST(test_token_dval)
{
    double val = 0.12345;
    yystype tok;
    memset(&tok, 0, sizeof(tok));

    TOKEN_SET(&tok, dval, val);
    ck_assert_msg(TOKEN_GET(&tok, string) == NULL, "token dval->string");
    ck_assert_msg(TOKEN_GET(&tok, cstring) == NULL, "token dval->cstring");
    ck_assert_msg(TOKEN_GET(&tok, scope) == NULL, "token dval->scope");
    ck_assert_msg(TOKEN_GET(&tok, dval) - val < 1e-9, "token dval->dval");
    ck_assert_msg(TOKEN_GET(&tok, ival) == -1, "token dval->ival");
}
END_TEST

START_TEST(test_jsnorm_table_size_rejects_overflow)
{
    size_t bytes = 0;

    ck_assert_int_eq(cli_jsnorm_table_size(0, sizeof(char *), &bytes), CL_SUCCESS);
    ck_assert_int_eq(cli_jsnorm_table_size(1, sizeof(char *), &bytes), CL_SUCCESS);
    ck_assert_int_eq(cli_jsnorm_table_size(CLI_MAX_ALLOCATION / sizeof(char *) + 1,
                                           sizeof(char *), &bytes),
                     CL_ERESOURCE);
    ck_assert_int_eq(cli_jsnorm_table_size((size_t)-1, sizeof(char *), &bytes), CL_ERESOURCE);
    ck_assert_int_eq(cli_jsnorm_table_size(1, 0, &bytes), CL_EARG);
}
END_TEST

START_TEST(test_init_destroy)
{
    struct parser_state *state = cli_js_init();
    ck_assert_msg(!!state, "cli_js_init()");
    cli_js_destroy(state);
    cli_js_destroy(NULL);
}
END_TEST

START_TEST(test_init_parse_destroy)
{
    const char buf[]           = "function (p) { return \"anonymous\";}";
    struct parser_state *state = cli_js_init();
    ck_assert_msg(!!state, "cli_js_init()");
    cli_js_process_buffer(state, buf, strlen(buf));
    cli_js_process_buffer(state, buf, strlen(buf));
    cli_js_parse_done(state);
    cli_js_destroy(state);
}
END_TEST

START_TEST(js_begin_end)
{
    char buf[16384] = "</script>";
    size_t p;

    for (p = strlen(buf); p < 8191; p++) {
        buf[p++] = 'a';
        buf[p]   = ' ';
    }
    strncpy(buf + 8192, " stuff stuff <script language='javascript'> function () {}", 8192);
    ck_assert_msg(html_normalise_mem(NULL, (unsigned char *)buf, sizeof(buf), NULL, NULL, dconf) == 1, "normalise");
}
END_TEST

START_TEST(multiple_scripts)
{
    char buf[] = "</script> stuff"
                 "<script language='Javascript'> function foo() {} </script>"
                 "<script language='Javascript'> function bar() {} </script>";

    ck_assert_msg(!!dconf, "failed to init dconf");
    ck_assert_msg(html_normalise_mem(NULL, (unsigned char *)buf, sizeof(buf), NULL, NULL, dconf) == 1, "normalise");
    /* TODO: test that both had been normalized */
}
END_TEST

static struct parser_state *state;
static char *tmpdir = NULL;

#ifdef CLAMAV_TEST_JS_IO_WRAP
extern size_t __real_cli_writen(int fd, const void *buff, size_t count);
extern int __real_close(int fd);
extern int __real_fclose(FILE *stream);
extern FILE *__real_fopen(const char *path, const char *mode);
extern int __real_feof(FILE *stream);
extern int __real_ferror(FILE *stream);
extern char *__real_fgets(char *restrict s, int n, FILE *restrict stream);
extern size_t __real_fread(void *restrict ptr, size_t size, size_t nmemb, FILE *restrict stream);
extern int __real_cl_update_hash(void *ctx, const void *data, size_t sz);
extern int __real_cl_finish_hash(void *ctx, void *buf);
extern int __real_closedir(DIR *dirp);
extern struct dirent *__real_readdir(DIR *dirp);
extern int __real_stat(const char *path, struct stat *buf);
#ifdef HAVE_STAT64
extern int __real_stat64(const char *path, STATBUF *buf);
#endif

static int jsnorm_test_fail_write;
static int jsnorm_test_fail_close;
int clamav_test_fail_write;
int clamav_test_corrupt_write;
int clamav_test_corrupt_write_succeeded;
int clamav_test_fail_close;
int clamav_test_close_tag_fd = -1;
int clamav_test_close_reuse_source_fd = -1;
int clamav_test_close_tag_calls;
int clamav_test_close_inode_enabled;
dev_t clamav_test_close_device;
ino_t clamav_test_close_inode;
int clamav_test_close_inode_calls;
int clamav_test_close_reuse_failed;
int clamav_test_fail_fclose;
int clamav_test_fail_ferror;
int clamav_test_fail_fgets;
int clamav_test_fail_fread;
int clamav_test_fail_update_hash;
int clamav_test_fail_finish_hash;
int clamav_test_finish_hash_calls_before_failure;
int clamav_test_fail_closedir;
int clamav_test_fail_readdir;
int clamav_test_fail_stat;
int clamav_test_short_write;
size_t clamav_test_short_write_count;

/* Test-only passive observer. NULL unless the bounded ZIP extent fixture is
 * actively inside unzip_single_internal. It never replaces/suppresses I/O.
 * before/after bracket the real write, including the existing short-I/O seam. */
void (*clamav_test_zip_write_observer)(int fd, size_t requested,
                                      size_t written, int after) = NULL;

static size_t zip_observed_real_writen(int fd, const void *buff, size_t count)
{
    size_t written;
    int saved_errno = errno;

    if (clamav_test_zip_write_observer != NULL)
        clamav_test_zip_write_observer(fd, count, 0, 0);
    errno = saved_errno;
    written = __real_cli_writen(fd, buff, count);
    saved_errno = errno;
    if (clamav_test_zip_write_observer != NULL)
        clamav_test_zip_write_observer(fd, count, written, 1);
    errno = saved_errno;
    return written;
}

size_t __wrap_cli_writen(int fd, const void *buff, size_t count)
{
    size_t written;

    if (jsnorm_test_fail_write || clamav_test_fail_write)
        return 0;
    if (clamav_test_short_write) {
        size_t short_count = clamav_test_short_write_count < count ? clamav_test_short_write_count : count;
        size_t written = zip_observed_real_writen(fd, buff, short_count);
        return written == short_count ? short_count : written;
    }
    written = zip_observed_real_writen(fd, buff, count);
    if (clamav_test_corrupt_write && written == count && count != 0) {
        const unsigned char replacement = 0x58;
        if (pwrite(fd, &replacement, sizeof(replacement), 0) == (ssize_t)sizeof(replacement))
            clamav_test_corrupt_write_succeeded = 1;
    }
    return written;
}

int __wrap_close(int fd)
{
    /* Match the private lease's independent read-only description before
     * closing it. The caller and admission snapshot remain read/write. */
    struct stat sb;
    int inode_match = clamav_test_close_inode_enabled && fd >= 0 &&
        fstat(fd, &sb) == 0 && sb.st_dev == clamav_test_close_device &&
        sb.st_ino == clamav_test_close_inode &&
        (fcntl(fd, F_GETFL) & O_ACCMODE) == O_RDONLY;
    int ret = __real_close(fd);

    if (inode_match) {
        clamav_test_close_inode_calls++;
        errno = EIO;
        return -1;
    }
    if (fd == clamav_test_close_tag_fd && fd >= 0) {
        clamav_test_close_tag_calls++;
        if (clamav_test_close_reuse_source_fd >= 0 &&
            dup2(clamav_test_close_reuse_source_fd, fd) != fd)
            clamav_test_close_reuse_failed = 1;
        errno = EIO;
        return -1;
    }
    if (jsnorm_test_fail_close || clamav_test_fail_close)
        return -1;
    return ret;
}

/* ZIP swap-metadata proof seam: exact fixed path + exact FILE only. Default
 * off. A real temporary stream supplies synthetic metadata; no swap/residency
 * hardware assertion follows. Fault state is private to this test executable. */
enum zip_swap_read_fault {
    ZIP_SWAP_READ_REAL = 0,
    ZIP_SWAP_READ_ERROR = 1,
    ZIP_SWAP_READ_AMBIGUOUS = 2,
    ZIP_SWAP_READ_ERROR_EOF = 3,
    ZIP_SWAP_READ_DATA_ERROR = 4
};
static struct {
    int active, delivered, closed;
    FILE *stream;
    int fault_call, fault_kind, fault_fired, fail_close, fail_open;
    int opens, reads, closes, real_closes, eof_queries, error_queries, bad_access;
} zip_swap_scope;

void clamav_test_zip_swap_begin(FILE *stream, int fault_call, int fault_kind,
                               int fail_close, int fail_open)
{
    memset(&zip_swap_scope, 0, sizeof(zip_swap_scope));
    zip_swap_scope.active = 1;
    zip_swap_scope.stream = stream;
    zip_swap_scope.fault_call = fault_call;
    zip_swap_scope.fault_kind = fault_kind;
    zip_swap_scope.fail_close = fail_close;
    zip_swap_scope.fail_open = fail_open;
}

void clamav_test_zip_swap_end(int observations[8])
{
    observations[0] = zip_swap_scope.opens;
    observations[1] = zip_swap_scope.reads;
    observations[2] = zip_swap_scope.closes;
    observations[3] = zip_swap_scope.real_closes;
    observations[4] = zip_swap_scope.eof_queries;
    observations[5] = zip_swap_scope.error_queries;
    observations[6] = zip_swap_scope.bad_access;
    observations[7] = zip_swap_scope.delivered;
    memset(&zip_swap_scope, 0, sizeof(zip_swap_scope));
}

static int zip_swap_matches(FILE *stream)
{
    return zip_swap_scope.active && zip_swap_scope.delivered && stream == zip_swap_scope.stream;
}

FILE *__wrap_fopen(const char *path, const char *mode)
{
    if (zip_swap_scope.active && strcmp(path, "/proc/swaps") == 0) {
        zip_swap_scope.opens++;
        if (strcmp(mode, "re") != 0 || zip_swap_scope.delivered || zip_swap_scope.stream == NULL) {
            zip_swap_scope.bad_access++;
            errno = EINVAL;
            return NULL;
        }
        if (zip_swap_scope.fail_open) {
            errno = EACCES;
            return NULL;
        }
        zip_swap_scope.delivered = 1;
        return zip_swap_scope.stream;
    }
    return __real_fopen(path, mode);
}

int __wrap_feof(FILE *stream)
{
    if (zip_swap_matches(stream)) {
        zip_swap_scope.eof_queries++;
        if (zip_swap_scope.closed) {
            zip_swap_scope.bad_access++;
            return 0;
        }
        if (zip_swap_scope.fault_fired)
            return zip_swap_scope.fault_kind == ZIP_SWAP_READ_ERROR_EOF;
    }
    return __real_feof(stream);
}

int __wrap_fclose(FILE *stream)
{
    int ret;
    int scoped = zip_swap_matches(stream);

    if (scoped) {
        zip_swap_scope.closes++;
        if (zip_swap_scope.closed) {
            /* Record a forbidden retry, but do not double-free a consumed FILE.
             * The caller test requires exactly one close attempt/real close. */
            zip_swap_scope.bad_access++;
            errno = EIO;
            return EOF;
        }
        zip_swap_scope.closed = 1;
        zip_swap_scope.real_closes++;
    }
    ret = __real_fclose(stream);
    if (scoped && zip_swap_scope.fail_close) {
        errno = EIO;
        return EOF; /* Actual stream already consumed exactly once. */
    }
    if (clamav_test_fail_fclose)
        return EOF;
    return ret;
}

int __wrap_ferror(FILE *stream)
{
    if (zip_swap_matches(stream)) {
        zip_swap_scope.error_queries++;
        if (zip_swap_scope.closed) {
            zip_swap_scope.bad_access++;
            return 1;
        }
        if (zip_swap_scope.fault_fired)
            return zip_swap_scope.fault_kind != ZIP_SWAP_READ_AMBIGUOUS;
    }
    if (clamav_test_fail_ferror || clamav_test_fail_fgets || clamav_test_fail_fread)
        return 1;
    return __real_ferror(stream);
}

char *__wrap_fgets(char *restrict s, int n, FILE *restrict stream)
{
    if (zip_swap_matches(stream)) {
        zip_swap_scope.reads++;
        if (zip_swap_scope.closed) {
            zip_swap_scope.bad_access++;
            return NULL;
        }
        if (zip_swap_scope.reads == zip_swap_scope.fault_call) {
            zip_swap_scope.fault_fired = 1;
            if (zip_swap_scope.fault_kind == ZIP_SWAP_READ_DATA_ERROR)
                return __real_fgets(s, n, stream);
            if (zip_swap_scope.fault_kind != ZIP_SWAP_READ_AMBIGUOUS)
                errno = EIO;
            return NULL;
        }
    }
    if (clamav_test_fail_fgets)
        return NULL;
    return __real_fgets(s, n, stream);
}

size_t __wrap_fread(void *restrict ptr, size_t size, size_t nmemb, FILE *restrict stream)
{
    if (clamav_test_fail_fread)
        return 0;
    return __real_fread(ptr, size, nmemb, stream);
}

int __wrap_cl_update_hash(void *ctx, const void *data, size_t sz)
{
    if (clamav_test_fail_update_hash)
        return -1;
    return __real_cl_update_hash(ctx, data, sz);
}

int __wrap_cl_finish_hash(void *ctx, void *buf)
{
    int ret = __real_cl_finish_hash(ctx, buf);

    if (clamav_test_fail_finish_hash && clamav_test_finish_hash_calls_before_failure == 0)
        return -1;
    if (clamav_test_fail_finish_hash)
        clamav_test_finish_hash_calls_before_failure--;
    return ret;
}

int __wrap_closedir(DIR *dirp)
{
    int ret = __real_closedir(dirp);

    if (clamav_test_fail_closedir)
        return -1;
    return ret;
}

struct dirent *__wrap_readdir(DIR *dirp)
{
    if (clamav_test_fail_readdir) {
        errno = EIO;
        return NULL;
    }
    return __real_readdir(dirp);
}

int __wrap_stat(const char *path, struct stat *buf)
{
    if (clamav_test_fail_stat) {
        errno = EIO;
        return -1;
    }
    return __real_stat(path, buf);
}

#ifdef HAVE_STAT64
int __wrap_stat64(const char *path, STATBUF *buf)
{
    if (clamav_test_fail_stat) {
        errno = EIO;
        return -1;
    }
    return __real_stat64(path, buf);
}
#endif
#endif

static void jstest_setup(void)
{
    cl_init(CL_INIT_DEFAULT);
    state = cli_js_init();
    ck_assert_msg(!!state, "js init");
    tmpdir = cli_gentemp(NULL);
    ck_assert_msg(!!tmpdir, "js tmp dir");
    ck_assert_msg(mkdir(tmpdir, 0700) == 0, "tempdir mkdir of %s failed: %s", tmpdir, strerror(errno));
}

static void jstest_teardown(void)
{
    if (tmpdir) {
        cli_rmdirs(tmpdir);
        free(tmpdir);
    }
    cli_js_destroy(state);
    state = NULL;
}

static void tokenizer_test(const char *in, const char *expected, int split)
{
    char filename[1024];
    int fd;
    ssize_t len  = strlen(expected);
    size_t inlen = strlen(in);

    if (split) {
        cli_js_process_buffer(state, in, inlen / 2);
        cli_js_process_buffer(state, in + inlen / 2, inlen - inlen / 2);
    } else {
        cli_js_process_buffer(state, in, inlen);
    }

    cli_js_parse_done(state);
    ck_assert_int_eq(cli_js_output(state, tmpdir), CL_SUCCESS);
    snprintf(filename, 1023, "%s/javascript", tmpdir);

    fd = open(filename, O_RDONLY | O_BINARY);
    if (fd < 0) {
        jstest_teardown();
        ck_assert_msg(0, "failed to open output file: %s", filename);
    }

    diff_file_mem(fd, expected, len);
}

START_TEST(test_js_output_open_failure_is_visible)
{
    char missing_dir[1024];

    cli_js_process_buffer(state, "alert(1);", strlen("alert(1);"));
    cli_js_parse_done(state);
    snprintf(missing_dir, sizeof(missing_dir), "%s/missing-output-parent", tmpdir);
    ck_assert_int_ne(cli_js_output(state, missing_dir), CL_SUCCESS);
}
END_TEST

START_TEST(test_js_output_matcher_work_limit_is_fail_visible)
{
    struct cl_engine engine;
    cli_ctx scan_ctx;

    memset(&engine, 0, sizeof(engine));
    memset(&scan_ctx, 0, sizeof(scan_ctx));
    engine.maxmatcherwork = 1;
    scan_ctx.engine = &engine;

    cli_js_process_buffer(state, "alert(1);", strlen("alert(1);"));
    cli_js_parse_done(state);
    ck_assert_int_eq(cli_js_output_ctx(state, tmpdir, &scan_ctx), CL_ERESOURCE);
    ck_assert(scan_ctx.scan_incomplete);
    ck_assert(scan_ctx.limit_exceeded);
    ck_assert_int_eq(scan_ctx.limit_exceeded_result, CL_ERESOURCE);
}
END_TEST

#ifdef CLAMAV_TEST_JS_IO_WRAP
START_TEST(test_js_output_write_and_close_failures_are_visible)
{
    cli_js_process_buffer(state, "alert(1);", strlen("alert(1);"));
    cli_js_parse_done(state);

    jsnorm_test_fail_write = 1;
    ck_assert_int_ne(cli_js_output(state, tmpdir), CL_SUCCESS);
    jsnorm_test_fail_write = 0;

    jsnorm_test_fail_close = 1;
    ck_assert_int_ne(cli_js_output(state, tmpdir), CL_SUCCESS);
    jsnorm_test_fail_close = 0;
}
END_TEST
#endif

static const char jstest_buf0[] =
    "function foo(a, b) {\n"
    "var x = 1.9e2*2*a/ 4.;\n"
    "var y = 'test\\'tst';//var\n"
    "x=b[5],/* multiline\nvar z=6;\nsome*some/other**/"
    "z=x/y;/* multiline oneline */var t=z/a;\n"
    "z=[test;testi];"
    "document.writeln('something\n');}";

static const char jstest_expected0[] =
    "<script>function n000(n001,n002){"
    "var n003=190*2*n001/4;"
    "var n004=\"test\'tst\";"
    "n003=n002[5],"
    "z=n003/n004;var n005=z/n001;"
    "z=[test;testi];"
    "document.writeln(\"something \");}</script>";

static const char jstest_buf1[] =
    "function () { var id\\u1234tx;}";

static const char jstest_expected1[] =
    "<script>function(){var n000;}</script>";

static const char jstest_buf2[] =
    "function () { var tst=\"a\"+'bc'+     'd'; }";

static const char jstest_expected2[] =
    "<script>function(){var n000=\"abcd\";}</script>";

static const char jstest_buf3[] =
    "dF('bmfsu%2639%2638x11u%2638%263%3A%264C1');";

static const char jstest_expected3[] =
    "<script>alert(\"w00t\");</script>";

#define B64 "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

/* TODO: document.write should be normalized too */
static char jstest_buf4[] =
    "qbphzrag.jevgr(harfpncr('%3P%73%63%72%69%70%74%20%6P%61%6R%67%75%61%67%65%3Q%22%6N%61%76%61%73%63%72%69%70%74%22%3R%66%75%6R%63%74%69%6S%6R%20%64%46%28%73%29%7O%76%61%72%20%73%31%3Q%75%6R%65%73%63%61%70%65%28%73%2R%73%75%62%73%74%72%28%30%2P%73%2R%6P%65%6R%67%74%68%2Q%31%29%29%3O%20%76%61%72%20%74%3Q%27%27%3O%66%6S%72%28%69%3Q%30%3O%69%3P%73%31%2R%6P%65%6R%67%74%68%3O%69%2O%2O%29%74%2O%3Q%53%74%72%69%6R%67%2R%66%72%6S%6Q%43%68%61%72%43%6S%64%65%28%73%31%2R%63%68%61%72%43%6S%64%65%41%74%28%69%29%2Q%73%2R%73%75%62%73%74%72%28%73%2R%6P%65%6R%67%74%68%2Q%31%2P%31%29%29%3O%64%6S%63%75%6Q%65%6R%74%2R%77%72%69%74%65%28%75%6R%65%73%63%61%70%65%28%74%29%29%3O%7Q%3P%2S%73%63%72%69%70%74%3R'));riny(qS('tV%285%3O%285%3Nsdwjl%28585%3N7%28586Q%28585%3N7%3P%7P55l%28585%3N7%3P%28585%3N7%28586R%28585%3N8T5%285%3N%285%3P%286R3'));";

static char jstest_expected4[] =
    "<fpevcg>qbphzrag.jevgr(\"<fpevcg ynathntr=\"wninfpevcg\">shapgvba qs(f){ine f1=harfpncr(f.fhofge(0,f.yratgu-1)); ine g='';sbe(v=0;v<f1.yratgu;v++)g+=fgevat.sebzpunepbqr(f1.punepbqrng(v)-f.fhofge(f.yratgu-1,1));qbphzrag.jevgr(harfpncr(g));}</fpevcg>\");riny();nyreg(\"j00g\");</fpevcg>";

static char jstest_buf5[] =
    "shapgvba (c,n,p,x,r,e){}('0(\\'1\\');',2,2,'nyreg|j00g'.fcyvg('|'),0,{});";

static const char jstest_expected5[] =
    "<script>function(n000,n001,n002,n003,n004,n005){}(alert(\"w00t\"););</script>";

static const char jstest_buf6[] =
    "function $(p,a,c,k,e,d){} something(); $('0(\\'1\\');',2,2,'alert|w00t'.split('|'),0,{});";

static const char jstest_expected6[] =
    "<script>function n000(n001,n002,n003,n004,n005,n006){}something();$(alert(\"w00t\"););</script>";

static const char jstest_buf7[] =
    "var z=\"tst" B64 "tst\";";

static const char jstest_expected7[] =
    "<script>var n000=\"tst" B64 "tst\";</script>";

static const char jstest_buf8[] =
    "var z=\'tst" B64 "tst\';";

static const char jstest_expected8[] =
    "<script>var n000=\"tst" B64 "tst\";</script>";

static char jstest_buf9[] =
    "riny(harfpncr('%61%6p%65%72%74%28%27%74%65%73%74%27%29%3o'));";

static const char jstest_expected9[] =
    "<script>alert(\"test\");</script>";

static const char jstest_buf10[] =
    "function $ $() dF(x); function (p,a,c,k,e,r){function $(){}";

static const char jstest_expected10[] =
    "<script>function n000 n000()n001(x);function(n002,n003,n004,n005,n006,n007){function n008(){}</script>";

static const char jstest_buf11[] =
    "var x=123456789 ;";

static const char jstest_expected11[] =
    "<script>var n000=123456789;</script>";

static const char jstest_buf12[] =
    "var x='test\\u0000test';";

static const char jstest_expected12[] =
    "<script>var n000=\"test\x1test\";</script>";

static const char jstest_buf13[] =
    "var x\\s12345";

static const char jstest_expected13[] =
    "<script>var n000</script>";

static const char jstest_buf14[] =
    "document.write(unescape('test%20test";

static const char jstest_expected14[] =
    "<script>document.write(\"test test\")</script>";

static struct {
    const char *in;
    const char *expected;
} js_tests[] = {
    {jstest_buf0, jstest_expected0},
    {jstest_buf1, jstest_expected1},
    {jstest_buf2, jstest_expected2},
    {jstest_buf3, jstest_expected3},
    {jstest_buf4, jstest_expected4},
    {jstest_buf5, jstest_expected5},
    {jstest_buf6, jstest_expected6},
    {jstest_buf7, jstest_expected7},
    {jstest_buf8, jstest_expected8},
    {jstest_buf9, jstest_expected9},
    {jstest_buf10, jstest_expected10},
    {jstest_buf11, jstest_expected11},
    {jstest_buf12, jstest_expected12},
    {jstest_buf13, jstest_expected13},
    {jstest_buf14, jstest_expected14}};

START_TEST(tokenizer_basic)
{
    tokenizer_test(js_tests[_i].in, js_tests[_i].expected, 0);
}
END_TEST

START_TEST(tokenizer_split)
{
    tokenizer_test(js_tests[_i].in, js_tests[_i].expected, 1);
}
END_TEST

START_TEST(js_buffer)
{
    const size_t len   = 512 * 1024;
    const char s[]     = "x=\"";
    const char e[]     = "\"";
    const char s_exp[] = "<script>";
    const char e_exp[] = "</script>";
    char *tst          = malloc(len);

    const size_t explen = len + sizeof(s_exp) + sizeof(e_exp) - 2;
    char *exp           = malloc(len + sizeof(s_exp) + sizeof(e_exp) - 2);

    ck_assert_msg(!!tst, "malloc");
    ck_assert_msg(!!exp, "malloc");

    memset(tst, 'a', len - 1);
    strncpy(tst, s, strlen(s));
    strncpy(tst + len - sizeof(e), e, sizeof(e));
    tst[len - 1] = '\0';

    strncpy(exp, s_exp, len);
    strncpy(exp + sizeof(s_exp) - 1, tst, len - 1);
    strncpy(exp + sizeof(s_exp) + len - 2, e_exp, sizeof(e_exp));
    exp[explen - 1] = '\0';

    tokenizer_test(tst, exp, 1);
    free(exp);
    free(tst);
}
END_TEST

START_TEST(screnc_infloop)
{
    char buf[24700] = "<%@ language='jscript.encode'>";
    size_t p;

    ck_assert_msg(!!dconf, "failed to init dconf");
    for (p = strlen(buf); p < 16384; p++) {
        buf[p] = ' ';
    }
    for (; p < 24625; p++) {
        buf[p] = 'a';
    }
    strncpy(buf + 24626, "#@~^ ", 10);
    ck_assert_msg(html_normalise_mem(NULL, (unsigned char *)buf, sizeof(buf), NULL, NULL, dconf) == 1, "normalise");
}
END_TEST

static void prepare_s(char *s)
{
    char xlat[] = "NOPQRSTUVWXYZABCDEFGHIJKLM[\\]^_`nopqrstuvwxyzabcdefghijklm";
    while (*s) {
        if (isalpha(*s)) {
            *s = xlat[*s - 'A'];
        }
        s++;
    }
}

static void prepare(void)
{
    prepare_s(jstest_buf4);
    prepare_s(jstest_expected4);
    prepare_s(jstest_buf5);
    prepare_s(jstest_buf9);
}

Suite *test_jsnorm_suite(void)
{
    Suite *s = suite_create("jsnorm");
    TCase *tc_jsnorm_gperf, *tc_jsnorm_token, *tc_jsnorm_api,
        *tc_jsnorm_tokenizer, *tc_jsnorm_bugs;

    prepare();
    tc_jsnorm_gperf = tcase_create("jsnorm gperf");
    suite_add_tcase(s, tc_jsnorm_gperf);

    tcase_add_loop_test(tc_jsnorm_gperf, test_keywords, 0, sizeof(kw_test) / sizeof(kw_test[0]));
    tcase_add_loop_test(tc_jsnorm_gperf, test_operators, 0, sizeof(op_test) / sizeof(op_test[0]));

    tc_jsnorm_token = tcase_create("jsnorm token functions");
    suite_add_tcase(s, tc_jsnorm_token);
    tcase_add_test(tc_jsnorm_token, test_token_string);
    tcase_add_test(tc_jsnorm_token, test_token_cstring);
    tcase_add_test(tc_jsnorm_token, test_token_scope);
    tcase_add_test(tc_jsnorm_token, test_token_ival);
    tcase_add_test(tc_jsnorm_token, test_token_dval);
    tcase_add_test(tc_jsnorm_token, test_jsnorm_table_size_rejects_overflow);

    tc_jsnorm_api = tcase_create("jsnorm api functions");
    suite_add_tcase(s, tc_jsnorm_api);
    tcase_add_test(tc_jsnorm_api, test_init_destroy);
    tcase_add_test(tc_jsnorm_api, test_init_parse_destroy);

    tc_jsnorm_tokenizer = tcase_create("jsnorm tokenizer");
    suite_add_tcase(s, tc_jsnorm_tokenizer);
    tcase_add_checked_fixture(tc_jsnorm_tokenizer, jstest_setup, jstest_teardown);

    tcase_add_loop_test(tc_jsnorm_tokenizer, tokenizer_basic, 0, sizeof(js_tests) / sizeof(js_tests[0]));
    tcase_add_loop_test(tc_jsnorm_tokenizer, tokenizer_split, 0, sizeof(js_tests) / sizeof(js_tests[0]));

    tcase_add_test(tc_jsnorm_tokenizer, js_buffer);
    tcase_add_test(tc_jsnorm_tokenizer, test_js_output_open_failure_is_visible);
    tcase_add_test(tc_jsnorm_tokenizer, test_js_output_matcher_work_limit_is_fail_visible);
#ifdef CLAMAV_TEST_JS_IO_WRAP
    tcase_add_test(tc_jsnorm_tokenizer, test_js_output_write_and_close_failures_are_visible);
#endif

    tc_jsnorm_bugs = tcase_create("bugs");
    suite_add_tcase(s, tc_jsnorm_bugs);
    tcase_add_checked_fixture(tc_jsnorm_bugs, dconf_setup, dconf_teardown);
    tcase_add_test(tc_jsnorm_bugs, js_begin_end);
    tcase_add_test(tc_jsnorm_bugs, multiple_scripts);
    tcase_add_test(tc_jsnorm_bugs, screnc_infloop);

    return s;
}
