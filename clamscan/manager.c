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
 *
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#if HAVE_CONFIG_H
#include "clamav-config.h"
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <sys/stat.h>
#include <sys/types.h>
#ifdef HAVE_PWD_H
#include <pwd.h>
#endif
#include <dirent.h>
#ifndef _WIN32
#include <sys/wait.h>
#include <utime.h>
#include <sys/time.h>
#include <sys/resource.h>
#endif
#include <fcntl.h>
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#include <sys/types.h>
#include <signal.h>
#include <errno.h>
#include <math.h>
#include <stdint.h>
#include <inttypes.h>
#include <limits.h>
#include <time.h>
#ifdef C_LINUX
#include <poll.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/vfs.h>
#include <linux/magic.h>
#include "ram_owned_input.h"
#ifdef CLAMAV_RAM_DB_LOAD_ATTESTATION
#include "ram_db_load_attestation.h"
#endif
#include "ram_residency_observer.h"
#include "fmap.h"
#endif

// libclamav
#include "clamav.h"
#include "others.h"
#include "matcher-ac.h"
#include "matcher-pcre.h"
#include "scan_report.h"
#include "str.h"
#include "readdb.h"
#include "default.h"
#include "scanners.h"

// common
#include "optparser.h"
#include "actions.h"
#include "output.h"
#include "misc.h"

#include "manager.h"
#include "global.h"

#ifdef _WIN32 /* scan memory */
#include "scanmem.h"
#endif

#ifdef C_LINUX
dev_t procdev;
#endif

#ifdef _WIN32
/* FIXME: If possible, handle users correctly */
static int checkaccess(const char *path, const char *username, int mode)
{
    return !access(path, mode);
}
#else
static int checkaccess(const char *path, const char *username, int mode)
{
    struct passwd *user;
    int ret = 0, status;

    if (!geteuid()) {
        if (username == NULL) {
            return -1;
        }
        if ((user = getpwnam(username)) == NULL) {
            return -1;
        }

        switch (fork()) {
            case -1:
                return -2;
            case 0:
                if (setgid(user->pw_gid)) {
                    fprintf(stderr, "ERROR: setgid(%d) failed.\n", (int)user->pw_gid);
                    exit(0);
                }

                if (setuid(user->pw_uid)) {
                    fprintf(stderr, "ERROR: setuid(%d) failed.\n", (int)user->pw_uid);
                    exit(0);
                }

                if (access(path, mode))
                    exit(0);
                else
                    exit(1);
            default:
                wait(&status);
                if (WIFEXITED(status) && WEXITSTATUS(status) == 1)
                    ret = 1;
        }
    } else {
        if (!access(path, mode))
            ret = 1;
    }

    return ret;
}
#endif

struct metachain {
    char **chains;
    size_t lastadd;
    size_t lastvir;
    size_t level;
    size_t nchains;
};

struct clamscan_cb_data {
    struct metachain *chain;
    const char *filename;
};

static cl_error_t pre(int fd, const char *type, void *context)
{
    struct metachain *c;
    struct clamscan_cb_data *d;

    UNUSEDPARAM(fd);
    UNUSEDPARAM(type);

    if (!(context))
        return CL_CLEAN;
    d = (struct clamscan_cb_data *)context;
    c = d->chain;
    if (c == NULL)
        return CL_CLEAN;

    c->level++;

    return CL_CLEAN;
}

static int print_chain(struct metachain *c, char *str, size_t len)
{
    size_t i;
    size_t na = 0;

    for (i = 0; i < c->nchains - 1; i++) {
        size_t n = strlen(c->chains[i]);

        if (na)
            str[na++] = '!';

        if (n + na + 2 > len)
            break;

        memcpy(str + na, c->chains[i], n);
        na += n;
    }

    str[na]      = '\0';
    str[len - 1] = '\0';

    return i == c->nchains - 1 ? 0 : 1;
}

static cl_error_t post(int fd, int result, const char *alert_name, void *context)
{
    struct clamscan_cb_data *d = context;
    struct metachain *c        = NULL;
    char str[128];

    UNUSEDPARAM(fd);
    UNUSEDPARAM(result);

    if (d != NULL)
        c = d->chain;

    if (c && c->nchains) {
        print_chain(c, str, sizeof(str));

        if (c->level == c->lastadd && !alert_name)
            free(c->chains[--c->nchains]);

        if (alert_name && !c->lastvir)
            c->lastvir = c->level;
    }

    if (c)
        c->level--;

    return CL_CLEAN;
}

static cl_error_t meta(const char *container_type, unsigned long fsize_container, const char *filename,
                       unsigned long fsize_real, int is_encrypted, unsigned int filepos_container, void *context)
{
    char prev[128];
    struct metachain *c;
    struct clamscan_cb_data *d;
    const char *type;
    size_t n;
    char *chain;
    char **chains;
    int toolong;

    UNUSEDPARAM(fsize_container);
    UNUSEDPARAM(fsize_real);
    UNUSEDPARAM(is_encrypted);
    UNUSEDPARAM(filepos_container);

    if (!(context))
        return CL_CLEAN;
    d = (struct clamscan_cb_data *)context;

    c    = d->chain;
    type = (strncmp(container_type, "CL_TYPE_", 8) == 0 ? container_type + 8 : container_type);
    n    = strlen(type) + strlen(filename) + 2;

    if (!c)
        return CL_CLEAN;

    chain = malloc(n);

    if (!chain)
        return CL_CLEAN;

    if (!strcmp(type, "ANY"))
        snprintf(chain, n, "%s", filename);
    else
        snprintf(chain, n, "%s:%s", type, filename);

    if (c->lastadd != c->level) {
        n = c->nchains + 1;

        chains = realloc(c->chains, n * sizeof(*chains));
        if (!chains) {
            free(chain);
            return CL_CLEAN;
        }

        c->chains  = chains;
        c->nchains = n;
        c->lastadd = c->level;
    } else {
        if (c->nchains > 0)
            free(c->chains[c->nchains - 1]);
    }

    if (c->nchains > 0) {
        c->chains[c->nchains - 1] = chain;
        toolong                   = print_chain(c, prev, sizeof(prev));
        logg(LOGG_DEBUG, "Scanning %s%s!%s\n", prev, toolong ? "..." : "", chain);
    } else {
        free(chain);
    }

    return CL_CLEAN;
}

static void clamscan_virus_found_cb(int fd, const char *alert_name, void *context)
{
    struct clamscan_cb_data *data = (struct clamscan_cb_data *)context;
    const char *filename;

    UNUSEDPARAM(fd);

    if (data == NULL)
        return;
    if (data->filename != NULL)
        filename = data->filename;
    else
        filename = "(filename not set)";
    logg(LOGG_INFO, "%s: %s FOUND\n", filename, alert_name);
    return;
}

#ifdef C_LINUX
static int ram_consumed_requested(const struct optstruct *opts);

#ifdef CLAMAV_RAM_DB_LOAD_ATTESTATION
static int ram_db_load_attestation_log(struct ram_db_load_attestation *state,
                                      unsigned int cl_load_signatures)
{
    unsigned char digest[RAM_DB_LOAD_ATTESTATION_SHA256_BYTES];
    size_t i;
    int complete = ram_db_load_attestation_finish(state, digest);
    int output_ok = 1;

    /* Callback events include file-level records; cl_load_signatures is a
     * different count domain. Report both without claiming they reconcile. */
    if (fprintf(stderr,
                "CLAMAV_RAM_DB_LOAD_ATTESTATION_V2 digest_status=%s callback_events=%" PRIu64
                " cl_load_signatures=%u official_events=%" PRIu64
                " custom_events=%" PRIu64 " digest=",
                complete ? "complete" : "failed", state->callback_count,
                cl_load_signatures, state->official_count, state->custom_count) < 0)
        output_ok = 0;
    if (complete) {
        for (i = 0; i < sizeof(digest); ++i) {
            if (fprintf(stderr, "%02x", digest[i]) < 0)
                output_ok = 0;
        }
    } else if (fputs("unavailable", stderr) == EOF) {
        output_ok = 0;
    }
    if (fputs(" type_events=", stderr) == EOF)
        output_ok = 0;
    if (state->type_count == 0 && fputc('-', stderr) == EOF)
        output_ok = 0;
    for (i = 0; i < state->type_count; ++i) {
        const struct ram_db_load_type_count *type = &state->types[i];
        if (fprintf(stderr, "%s%s:%" PRIu64 ":%" PRIu64,
                    i == 0 ? "" : ",", type->type, type->official, type->custom) < 0)
            output_ok = 0;
    }
    if (fputs(" scope=parsed_sigload_callback_events_only\n", stderr) == EOF)
        output_ok = 0;
    if (fflush(stderr) != 0 || ferror(stderr))
        output_ok = 0;
    return complete && output_ok;
}
#endif
#endif

static int write_structured_scan_report(const struct optstruct *opts, const cl_scan_report_t *report)
{
    const struct optstruct *opt;
    char *json = NULL;
    FILE *stream;
    int status;

    if (NULL == opts || NULL == report)
        return 0;

    opt = optget(opts, "report-json");
    if (NULL == opt || !opt->enabled || NULL == opt->strarg)
        return 0;

    status = cl_scan_report_to_json(report, &json);
    if (status != CL_SUCCESS) {
        logg(LOGG_ERROR, "Can't serialize structured scan report: %s\n", cl_strerror(status));
        return -1;
    }

#ifdef C_LINUX
    if (ram_consumed_requested(opts)) {
        int fd = open(opt->strarg, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        stream = fd < 0 ? NULL : fdopen(fd, "w");
        if (fd >= 0 && stream == NULL) {
            int saved_errno = errno;
            close(fd);
            errno = saved_errno;
        }
    } else
#endif
    {
        stream = fopen(opt->strarg, "ab");
    }
    if (NULL == stream) {
        logg(LOGG_ERROR, "Can't open structured scan report %s: %s\n", opt->strarg, strerror(errno));
        free(json);
        return -1;
    }

    if (fwrite(json, 1, strlen(json), stream) != strlen(json) || fputc('\n', stream) == EOF) {
        logg(LOGG_ERROR, "Can't write structured scan report %s: %s\n", opt->strarg, strerror(errno));
        fclose(stream);
        free(json);
        return -1;
    }

    if (fclose(stream) != 0) {
        logg(LOGG_ERROR, "Can't close structured scan report %s: %s\n", opt->strarg, strerror(errno));
        free(json);
        return -1;
    }
    free(json);
    return 0;
}

/* A clean/trusted verdict is only publishable when every required operation
 * completed. The library keeps legacy return-code behavior for callers, so
 * the CLI must explicitly enforce the structured completion contract before
 * printing or counting an OK result. */
static bool structured_report_has_visible_limit_alert(const cl_scan_report_t *report)
{
    static const char prefix[] = "Heuristics.Limits.Exceeded.";
    const char *last_alert      = NULL;

    return (NULL != report) &&
           (CL_SUCCESS == cl_scan_report_get_last_alert(report, &last_alert)) &&
           (NULL != last_alert) &&
           (0 == strncmp(last_alert, prefix, sizeof(prefix) - 1));
}

static bool alert_exceeds_max_enabled(const struct cl_scan_options *options)
{
    return (NULL != options) &&
           (0 != (options->heuristic & CL_SCAN_HEURISTIC_EXCEEDS_MAX));
}

static void enforce_structured_completion(cl_scan_report_t *report,
                                          cl_error_t *status,
                                          cl_verdict_t *verdict,
                                          bool alert_exceeds_max)
{
    cl_scan_completion_t completion;
    cl_error_t report_status;

    if (NULL == report)
        return;

    if (cli_scan_report_promote_exceeds_max(report, NULL, alert_exceeds_max)) {
        if (NULL != status)
            *status = CL_VIRUS;
        if (NULL != verdict)
            *verdict = CL_VERDICT_POTENTIALLY_UNWANTED;
    }

    if (cl_scan_report_get_completion(report, &completion) != CL_SUCCESS)
        return;

    /* Without an enabled, reportable AlertExceedsMax policy detection, an
     * unrelated PUA must not hide the incomplete scan or suppress exit 2. */
    if ((completion == CL_SCAN_COMPLETION_LIMIT_INCOMPLETE) &&
        (NULL != verdict) &&
        (*verdict == CL_VERDICT_POTENTIALLY_UNWANTED) &&
        (!alert_exceeds_max || !structured_report_has_visible_limit_alert(report)))
        *verdict = CL_VERDICT_NOTHING_FOUND;

    if ((NULL == status) ||
        completion == CL_SCAN_COMPLETION_COMPLETE ||
        completion == CL_SCAN_COMPLETION_DETECTION_TERMINATED)
        return;

    if (cl_scan_report_get_status(report, &report_status) == CL_SUCCESS) {
        *status = (report_status == CL_SUCCESS) ? CL_ERROR : report_status;
    } else if (*status == CL_SUCCESS) {
        *status = CL_ERROR;
    }
}

static int ensure_structured_scan_report(
    const struct optstruct *opts,
    const struct cl_engine *engine,
    const char *filename,
    cl_error_t status,
    cl_verdict_t verdict,
    const char *alert_name,
    cl_scan_report_t **report_out)
{
    const struct optstruct *report_opt;

    if ((NULL == opts) || (NULL == report_out) || (NULL != *report_out))
        return 0;

    report_opt = optget(opts, "report-json");
    if ((NULL == report_opt) || !report_opt->enabled)
        return 0;

    if (cli_scan_report_create(report_out, engine) != CL_SUCCESS)
        return -1;
    cli_scan_report_set_target(*report_out, filename);
    cli_scan_report_finish(*report_out, NULL, status, verdict, alert_name);
    return 0;
}

static int write_input_failure_report(
    const struct optstruct *opts,
    const struct cl_engine *engine,
    const char *filename,
    cl_error_t status)
{
    cl_scan_report_t *report = NULL;
    int result              = 0;

    if (ensure_structured_scan_report(opts, engine, filename, status,
                                      CL_VERDICT_NOTHING_FOUND, NULL,
                                      &report) != 0)
        result = -1;
    enforce_structured_completion(report, &status, NULL, false);
    if (write_structured_scan_report(opts, report) != 0)
        result = -1;
    cl_scan_report_free(report);
    return result;
}

static int write_stdin_failure_report(
    const struct optstruct *opts,
    const struct cl_engine *engine,
    cl_error_t status)
{
    return write_input_failure_report(opts, engine, "stdin", status);
}

#ifdef C_LINUX
#define RAM_CONSUMED_METADATA_CAP ((size_t)1U << 30)

struct ram_consumed_cli {
    int requested;
    int fd;
    int ack_fd;
    int namespace_fd;
    int domain_fd, domain_requested;
    int engine_gate_fd, engine_gate_requested;
    int lease_fd, lease_requested;
    char engine_gate_nonce[65];
    uint64_t lease_expected_dev, lease_expected_ino;
    dev_t empty_device;
    ino_t empty_inode;
    unsigned char domain_record_sha256[32], domain_nonce[32];
    int residency_requested;
    int residency_configured;
    uint64_t namespace_dev, namespace_ino;
    unsigned namespace_cleanup_failures, namespace_cleanup_reported;
    int namespace_close_errno;
    int acknowledged;
    int sealed_identity_recorded;
    dev_t sealed_device;
    ino_t sealed_inode;
    int force_error;
    int report_written;
    uint64_t bytes;
    unsigned char sha256[32];
    const char *display_name;
    cl_error_t failure_status;
    const char *failure_reason;
};

/* Keep retryable cleanup ownership reachable through scanmanager return.
 * These never represent another scan request. Unresolved cleanup forces exit
 * 2; process teardown is not recorded as a successful checked close. */
static fmap_t *ram_consumed_pending_map;
static struct roi_input *ram_consumed_pending_owner;

static int ram_consumed_requested(const struct optstruct *opts)
{
    static const char *names[] = {"ram-consumed-fd", "ram-consumed-bytes",
                                 "ram-consumed-sha256", "ram-consumed-ack-fd",
                                 "ram-residency", "ram-initial-userns-fd",
                                 "ram-initial-userns-dev", "ram-initial-userns-ino",
                                 "ram-stored-view", "ram-terminal-residency", "ram-sealed-input",
                                 "ram-allocation-domain-fd", "ram-allocation-domain-sha256",
                                 "ram-allocation-domain-nonce", "ram-engine-gate-fd",
                                 "ram-engine-gate-nonce", "ram-scan-lease-fd",
                                 "ram-scan-lease-dev", "ram-scan-lease-ino"};
    size_t i;
    for (i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
        const struct optstruct *opt = optget(opts, names[i]);
        if (opt && opt->active)
            return 1;
    }
    return 0;
}

static int ram_consumed_decimal(const char *text, uint64_t maximum, uint64_t *out)
{
    uint64_t value = 0, digit;
    const unsigned char *p;
    if (!text || !*text)
        return 0;
    for (p = (const unsigned char *)text; *p; ++p) {
        if (*p < '0' || *p > '9')
            return 0;
        digit = (uint64_t)(*p - '0');
        if (value > maximum / 10 ||
            (value == maximum / 10 && digit > maximum % 10))
            return 0;
        value = value * 10 + digit;
    }
    *out = value;
    return 1;
}

/* EBADF means no descriptor was received. Other observation errors retain
 * the declared capability for exactly-once cleanup, but never admit it. */
static int ram_consumed_claim_fd(const struct optstruct *opt, int *slot)
{
    uint64_t value;
    if (!opt || !opt->active || !ram_consumed_decimal(opt->strarg, INT_MAX, &value) || value <= 2)
        return 0;
    *slot = (int)value;
    if (fcntl(*slot, F_GETFD) < 0) {
        if (errno == EBADF)
            *slot = -1;
        return 0;
    }
    return 1;
}

static int ram_consumed_digest(const char *text, unsigned char digest[32])
{
    size_t i;
    unsigned int digit;
    if (!text || strlen(text) != 64)
        return 0;
    memset(digest, 0, 32);
    for (i = 0; i < 64; ++i) {
        if (text[i] >= '0' && text[i] <= '9')
            digit = (unsigned int)(text[i] - '0');
        else if (text[i] >= 'a' && text[i] <= 'f')
            digit = (unsigned int)(text[i] - 'a') + 10U;
        else
            return 0;
        digest[i / 2] = (unsigned char)(digest[i / 2] * 16U + digit);
    }
    return 1;
}

static cl_error_t ram_consumed_close_slot(int *slot)
{
    int fd;
    if (*slot < 0)
        return CL_SUCCESS;
    fd = *slot;
    *slot = -1; /* Exactly once, even if close returned EINTR and fd was reused. */
    return close(fd) == 0 ? CL_SUCCESS : CL_EREAD;
}

static cl_error_t ram_consumed_close_descriptors(struct ram_consumed_cli *state)
{
    cl_error_t status, second;
    if (state->fd >= 0 && state->ack_fd == state->fd)
        state->ack_fd = -1; /* Invalid same-fd request still closes only once. */
    status = ram_consumed_close_slot(&state->ack_fd);
    second = ram_consumed_close_slot(&state->engine_gate_fd);
    if (status == CL_SUCCESS) status = second;
    second = ram_consumed_close_slot(&state->fd);
    if (status == CL_SUCCESS) status = second;
    second = ram_consumed_close_slot(&state->domain_fd);
    if (status == CL_SUCCESS) status = second;
    second = ram_consumed_close_slot(&state->lease_fd);
    return status == CL_SUCCESS ? second : status;
}

static void ram_consumed_namespace_close_failed(struct ram_consumed_cli *state, int error)
{
    if (!state->namespace_cleanup_failures)
        state->namespace_close_errno = error ? error : EIO;
    if (state->namespace_cleanup_failures != UINT_MAX)
        ++state->namespace_cleanup_failures;
    state->force_error = 1;
}

/* Duplicated namespace options are invalid. Before any engine/logging work,
 * close each extra distinct syntactically valid declaration once. The first
 * namespace and data/ACK aliases keep their original cleanup owner. There is
 * no allocation/open here; earlier failed closes never grant retry authority. */
static void ram_consumed_reject_extra_namespaces(const struct optstruct *opt,
                                                 struct ram_consumed_cli *state)
{
    const struct optstruct *entry, *prior;
    uint64_t value, earlier;
    if (!opt || !opt->active)
        return;
    for (entry = opt->nextarg; entry; entry = entry->nextarg) {
        int fd, flags, duplicate = 0;
        if (!ram_consumed_decimal(entry->strarg, INT_MAX, &value) || value <= 2)
            continue;
        if ((int)value == state->fd || (int)value == state->ack_fd ||
            (int)value == state->namespace_fd || (int)value == state->domain_fd ||
            (int)value == state->engine_gate_fd || (int)value == state->lease_fd)
            continue;
        for (prior = opt; prior != entry; prior = prior->nextarg) {
            if (ram_consumed_decimal(prior->strarg, INT_MAX, &earlier) && earlier == value) {
                duplicate = 1;
                break;
            }
        }
        if (duplicate)
            continue;
        fd = (int)value;
        flags = fcntl(fd, F_GETFD);
        if (flags < 0 && errno == EBADF)
            continue;
        if (ram_consumed_close_slot(&fd) != CL_SUCCESS)
            ram_consumed_namespace_close_failed(state, errno);
    }
}

/* All scanning and native report capture finish before the final borrowed
 * namespace FD is closed. Bridge-retained duplicates have separate custody. */
static void ram_consumed_finish_namespace(struct ram_consumed_cli *state,
                                          cl_scan_report_t *report)
{
    char reason[160];
    if (state->residency_requested && report)
        cli_scan_report_capture_ram_residency(report);
    if (ram_consumed_close_slot(&state->namespace_fd) != CL_SUCCESS)
        ram_consumed_namespace_close_failed(state, errno);
    if (state->namespace_cleanup_failures) {
        state->force_error = 1;
        snprintf(reason, sizeof(reason), "required initial-userns descriptor close failed (first errno=%d)",
                 state->namespace_close_errno);
        logg(LOGG_ERROR, "%s: %s; no close retry or release claim\n", state->display_name, reason);
        if (report) {
            while (state->namespace_cleanup_reported < state->namespace_cleanup_failures) {
                cli_scan_report_note_required_cleanup_failure(report, CL_EREAD, reason);
                ++state->namespace_cleanup_reported;
            }
        }
    }
}

static int ram_consumed_fail(struct ram_consumed_cli *state, cl_error_t status, const char *reason)
{
    state->failure_status = status;
    state->failure_reason = reason;
    state->force_error = 1;
    return -1;
}

/* Return remaining rounded-up poll milliseconds, or -1 on deadline/error.
 * Used again after poll/read so delayed scheduling cannot admit a late ACK. */
static int ram_consumed_ack_remaining(const struct timespec *start)
{
    struct timespec now;
    int64_t seconds, remaining_ns;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 ||
        now.tv_sec < start->tv_sec || now.tv_nsec < 0 || now.tv_nsec >= 1000000000L ||
        (now.tv_sec == start->tv_sec && now.tv_nsec < start->tv_nsec))
        return -1;
    if (now.tv_sec - start->tv_sec > 10)
        return -1;
    seconds = (int64_t)(now.tv_sec - start->tv_sec);
    remaining_ns = (10 - seconds) * INT64_C(1000000000) + start->tv_nsec - now.tv_nsec;
    if (remaining_ns <= 0)
        return -1;
    return (int)((remaining_ns + 999999) / 1000000);
}

/* No source bytes are read here. Exact framing requires EOF as well as the
 * fixed 19 bytes: the producer must close all write ends after writing ACK.
 * Poll AND read retry paths return to the same monotonic deadline check. */
static cl_error_t ram_consumed_read_ack(int fd)
{
    static const char ack[] = "CLAMAV_ROI_TAKE_V1\n";
    unsigned char received[sizeof(ack)]; /* Space for one forbidden extra byte. */
    size_t used = 0;
    struct timespec start;
    struct pollfd waitfd;
    int flags, result, timeout_ms;
    ssize_t got;

    flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0 ||
        clock_gettime(CLOCK_MONOTONIC, &start) != 0 || start.tv_sec < 0 ||
        start.tv_nsec < 0 || start.tv_nsec >= 1000000000L)
        return CL_EREAD;
    for (;;) {
        timeout_ms = ram_consumed_ack_remaining(&start);
        if (timeout_ms < 0)
            return CL_EREAD;
        waitfd.fd = fd;
        waitfd.events = POLLIN;
        waitfd.revents = 0;
        result = poll(&waitfd, 1, timeout_ms);
        if (result < 0 && errno == EINTR)
            continue;
        if (result <= 0 || (waitfd.revents & (POLLERR | POLLNVAL)))
            return CL_EREAD;
        if (!(waitfd.revents & (POLLIN | POLLHUP)))
            continue;
        if (ram_consumed_ack_remaining(&start) < 0)
            return CL_EREAD;
        got = read(fd, received + used, sizeof(received) - used);
        if (got < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))
            continue;
        if (got < 0 || (got > 0 && (size_t)got > sizeof(received) - used))
            return CL_EREAD;
        if (got == 0)
            return ram_consumed_ack_remaining(&start) >= 0 &&
                           used == sizeof(ack) - 1 && memcmp(received, ack, sizeof(ack) - 1) == 0
                       ? CL_SUCCESS : CL_EREAD;
        used += (size_t)got;
        if (used > sizeof(ack) - 1 || memcmp(received, ack, used) != 0)
            return CL_EARG;
    }
}

/* Preserve early descriptor claims and argument validation before any engine
 * setup. This split is preparatory only: the existing caller still executes
 * all preparation steps consecutively before loading the engine. */
static int ram_consumed_prepare_early(const struct optstruct *opts, struct ram_consumed_cli *state)
{
    static const char *incompatible[] = {
        "file-list", "remove", "move", "copy", "hash-hint", "hash-alg",
        "file-type-hint", "log-hash", "log-file-type", "exclude", "include",
        "exclude-dir", "include-dir", "recursive", "follow-dir-symlinks",
        "follow-file-symlinks", "cross-fs", "max-dir-recursion"
    };
    const struct optstruct *data_opt = optget(opts, "ram-consumed-fd");
    const struct optstruct *ack_opt = optget(opts, "ram-consumed-ack-fd");
    const struct optstruct *bytes_opt = optget(opts, "ram-consumed-bytes");
    const struct optstruct *hash_opt = optget(opts, "ram-consumed-sha256");
    const struct optstruct *domain_opt = optget(opts, "ram-allocation-domain-fd");
    const struct optstruct *domain_hash_opt = optget(opts, "ram-allocation-domain-sha256");
    const struct optstruct *domain_nonce_opt = optget(opts, "ram-allocation-domain-nonce");
    const struct optstruct *backend_opt = optget(opts, "ram-residency");
    const struct optstruct *namespace_opt = optget(opts, "ram-initial-userns-fd");
    const struct optstruct *namespace_dev_opt = optget(opts, "ram-initial-userns-dev");
    const struct optstruct *namespace_ino_opt = optget(opts, "ram-initial-userns-ino");
    const struct optstruct *gate_opt = optget(opts, "ram-engine-gate-fd");
    const struct optstruct *gate_nonce_opt = optget(opts, "ram-engine-gate-nonce");
    const struct optstruct *lease_opt = optget(opts, "ram-scan-lease-fd");
    const struct optstruct *lease_dev_opt = optget(opts, "ram-scan-lease-dev");
    const struct optstruct *lease_ino_opt = optget(opts, "ram-scan-lease-ino");
    size_t i;
    int data_claimed, ack_claimed, namespace_claimed, namespace_alias, domain_claimed, domain_alias;
    int gate_claimed, gate_alias, lease_claimed, lease_alias;
    unsigned char gate_nonce_digest[32];

    state->display_name = opts->filename && opts->filename[0] ? opts->filename[0] : "(consumed RAM)";
    /* Claim syntactically valid non-stdio capabilities before database setup
     * can reuse an invalid number. EBADF claims nothing; an uncertain F_GETFD
     * error retains the declared fd only for cleanup, never for admission.
     * Capture both independently so argument rejection still closes either. */
    data_claimed = ram_consumed_claim_fd(data_opt, &state->fd);
    ack_claimed = ram_consumed_claim_fd(ack_opt, &state->ack_fd);
    namespace_claimed = ram_consumed_claim_fd(namespace_opt, &state->namespace_fd);
    namespace_alias = state->namespace_fd >= 0 &&
        (state->namespace_fd == state->fd || state->namespace_fd == state->ack_fd);
    if (namespace_alias)
        state->namespace_fd = -1; /* Invalid alias still has exactly one close owner. */
    domain_claimed = ram_consumed_claim_fd(domain_opt, &state->domain_fd);
    domain_alias = state->domain_fd >= 0 && (state->domain_fd == state->fd ||
        state->domain_fd == state->ack_fd || state->domain_fd == state->namespace_fd);
    if (domain_alias) state->domain_fd = -1;
    gate_claimed = ram_consumed_claim_fd(gate_opt, &state->engine_gate_fd);
    gate_alias = state->engine_gate_fd >= 0 && (state->engine_gate_fd == state->fd ||
        state->engine_gate_fd == state->ack_fd || state->engine_gate_fd == state->namespace_fd ||
        state->engine_gate_fd == state->domain_fd);
    if (gate_alias) state->engine_gate_fd = -1;
    lease_claimed = ram_consumed_claim_fd(lease_opt, &state->lease_fd);
    lease_alias = state->lease_fd >= 0 &&
        (state->lease_fd == state->fd || state->lease_fd == state->ack_fd ||
         state->lease_fd == state->namespace_fd || state->lease_fd == state->domain_fd ||
         state->lease_fd == state->engine_gate_fd);
    if (lease_alias) state->lease_fd = -1;
    ram_consumed_reject_extra_namespaces(namespace_opt, state);
    ram_consumed_reject_extra_namespaces(domain_opt, state);
    ram_consumed_reject_extra_namespaces(gate_opt, state);
    ram_consumed_reject_extra_namespaces(lease_opt, state);
    state->engine_gate_requested = gate_opt->active || gate_nonce_opt->active;
    if (state->engine_gate_requested) {
        if (!gate_claimed || gate_alias || !gate_opt->active || !gate_nonce_opt->active ||
            gate_opt->nextarg || gate_nonce_opt->nextarg ||
            !ram_consumed_digest(gate_nonce_opt->strarg, gate_nonce_digest) ||
            !optget(opts, "ram-sealed-input")->active || !domain_opt->active ||
            !backend_opt->active)
            return ram_consumed_fail(state, CL_EARG,
                "engine gate requires unique socket and nonce, sealed input, allocation domain and residency");
        memcpy(state->engine_gate_nonce, gate_nonce_opt->strarg, sizeof(state->engine_gate_nonce));
    }
    state->lease_requested = (lease_opt && lease_opt->active) ||
        (lease_dev_opt && lease_dev_opt->active) || (lease_ino_opt && lease_ino_opt->active);
    if (state->lease_requested &&
        (!state->engine_gate_requested || !lease_claimed || lease_alias ||
         !lease_opt || !lease_dev_opt || !lease_ino_opt ||
         !lease_opt->active || !lease_dev_opt->active || !lease_ino_opt->active ||
         lease_opt->nextarg || lease_dev_opt->nextarg || lease_ino_opt->nextarg ||
         !ram_consumed_decimal(lease_dev_opt->strarg, UINT64_MAX, &state->lease_expected_dev) ||
         !ram_consumed_decimal(lease_ino_opt->strarg, UINT64_MAX, &state->lease_expected_ino) ||
         state->lease_expected_ino == 0))
        return ram_consumed_fail(state, CL_EARG,
            "scan lease requires one unique inherited lock fd and exact device/inode pins with the engine gate");
    if (state->engine_gate_requested && !state->lease_requested)
        return ram_consumed_fail(state, CL_EARG,
            "engine gate requires the trusted coordinator's scan lease");
    state->domain_requested = domain_opt->active || domain_hash_opt->active || domain_nonce_opt->active;
    if (state->domain_requested && (!domain_claimed || domain_alias ||
        !domain_opt->active || !domain_hash_opt->active || !domain_nonce_opt->active ||
        domain_opt->nextarg || domain_hash_opt->nextarg || domain_nonce_opt->nextarg ||
        !optget(opts, "ram-sealed-input")->active ||
        !ram_consumed_digest(domain_hash_opt->strarg, state->domain_record_sha256) ||
        !ram_consumed_digest(domain_nonce_opt->strarg, state->domain_nonce)))
        return ram_consumed_fail(state, CL_EARG, "three unique allocation-domain options, sealed mode and distinct metadata fd required");
    state->residency_requested = (backend_opt && backend_opt->active) ||
        (namespace_opt && namespace_opt->active) ||
        (namespace_dev_opt && namespace_dev_opt->active) ||
        (namespace_ino_opt && namespace_ino_opt->active);
    if (state->residency_requested) {
        if (!backend_opt || !namespace_opt || !namespace_dev_opt || !namespace_ino_opt ||
            !backend_opt->active || !namespace_opt->active ||
            !namespace_dev_opt->active || !namespace_ino_opt->active ||
            backend_opt->nextarg || namespace_opt->nextarg ||
            namespace_dev_opt->nextarg || namespace_ino_opt->nextarg ||
            !backend_opt->strarg || strcmp(backend_opt->strarg, "owned-mincore-v1") != 0 ||
            !namespace_claimed || namespace_alias ||
            !ram_consumed_decimal(namespace_dev_opt->strarg, UINT64_MAX, &state->namespace_dev) ||
            !ram_consumed_decimal(namespace_ino_opt->strarg, UINT64_MAX, &state->namespace_ino) ||
            state->namespace_ino == 0)
            return ram_consumed_fail(state, CL_EARG,
                "owned-mincore-v1 requires four unique residency options, strict namespace pins and a distinct inherited namespace fd >2");
    }
    if (optget(opts, "ram-terminal-residency")->active &&
        (optget(opts, "ram-terminal-residency")->nextarg ||
         !optget(opts, "ram-terminal-residency")->strarg ||
         strcmp(optget(opts, "ram-terminal-residency")->strarg, "required") != 0 ||
         !state->residency_requested))
        return ram_consumed_fail(state, CL_EARG, "--ram-terminal-residency requires one required value and owned-mincore-v1");
    if (optget(opts, "ram-sealed-input")->active &&
        (optget(opts, "ram-sealed-input")->nextarg ||
         !optget(opts, "ram-sealed-input")->strarg ||
         strcmp(optget(opts, "ram-sealed-input")->strarg, "required") != 0 ||
         !optget(opts, "ram-terminal-residency")->active))
        return ram_consumed_fail(state, CL_EARG, "--ram-sealed-input requires one required value and terminal residency");
    if (optget(opts, "ram-stored-view")->active &&
        (optget(opts, "ram-stored-view")->nextarg ||
         !optget(opts, "ram-stored-view")->strarg ||
         strcmp(optget(opts, "ram-stored-view")->strarg, "required") != 0))
        return ram_consumed_fail(state, CL_EARG, "--ram-stored-view accepts exactly one value: required");
    if (!optget(opts, "scan-archive")->enabled)
        return ram_consumed_fail(state, CL_EARG, "consumed RAM requires archive scanning enabled");
    /* The consumed profile validates replay eligibility in libclamav; retain
     * the explicit experimental opt-in rather than rejecting it here. */
    if (!data_opt || !ack_opt || !bytes_opt || !hash_opt ||
        !data_opt->active || !ack_opt->active || !bytes_opt->active || !hash_opt->active ||
        data_opt->nextarg || ack_opt->nextarg || bytes_opt->nextarg || hash_opt->nextarg ||
        !data_claimed || !ack_claimed || state->fd == state->ack_fd)
        return ram_consumed_fail(state, CL_EARG, "four unique consumed-RAM options and distinct inherited fds >2 are required");
    if (!opts->filename || !opts->filename[0] || !*opts->filename[0] || opts->filename[1])
        return ram_consumed_fail(state, CL_EARG, "consumed RAM requires exactly one positional display name, not a path list");
    /* Keep the native consumed-input boundary aligned with the dedicated
     * launcher's maximum, including when clamscan is invoked directly. This
     * validates a declaration; the launcher must refuse N+1 before staging. */
    if (!ram_consumed_decimal(bytes_opt->strarg, UINT64_C(34359738368), &state->bytes) || state->bytes == 0 ||
        !ram_consumed_digest(hash_opt->strarg, state->sha256))
        return ram_consumed_fail(state, CL_EARG, "consumed RAM requires 1 through 34359738368 decimal bytes and exactly 64 lowercase SHA256 hex characters");
    for (i = 0; i < sizeof(incompatible) / sizeof(incompatible[0]); ++i) {
        const struct optstruct *opt = optget(opts, incompatible[i]);
        if (opt && opt->active) {
            logg(LOGG_ERROR, "Consumed RAM is incompatible with --%s\n", incompatible[i]);
            return ram_consumed_fail(state, CL_EARG, "incompatible path/action/hash/type-output option for consumed RAM");
        }
    }
    if (action || ram_consumed_pending_map || ram_consumed_pending_owner)
        return ram_consumed_fail(state, CL_EBUSY, "action or earlier consumed-RAM cleanup is still active");
    return 0;
}

/* Validate access, final seals and ACK-pipe type before accepting the handoff.
 * This is not an engine-first admission step. */
static int ram_consumed_prepare_descriptor_types(const struct optstruct *opts, struct ram_consumed_cli *state)
{
    struct stat ack_stat;
    struct stat input_stat;
    int flags;

    flags = fcntl(state->fd, F_GETFL);
    if (flags < 0 || (flags & O_ACCMODE) != O_RDWR)
        return ram_consumed_fail(state, CL_EARG, "consumed RAM input fd must be O_RDWR");
    if (optget(opts, "ram-sealed-input")->active &&
        roi_fd_check_kernel_seals(state->fd) != ROI_OK)
        return ram_consumed_fail(state, CL_EARG, "required kernel input seals absent before ACK");
    if (optget(opts, "ram-sealed-input")->active) {
        if (fstat(state->fd, &input_stat) != 0 || !S_ISREG(input_stat.st_mode) ||
            input_stat.st_size < 0 || (uint64_t)input_stat.st_size != state->bytes)
            return ram_consumed_fail(state, CL_EARG, "sealed input identity or declared size refused before ACK");
        state->sealed_device = input_stat.st_dev;
        state->sealed_inode = input_stat.st_ino;
        state->sealed_identity_recorded = 1;
    }
    flags = fcntl(state->ack_fd, F_GETFL);
    if (flags < 0 || (flags & O_ACCMODE) != O_RDONLY ||
        fstat(state->ack_fd, &ack_stat) != 0 || !S_ISFIFO(ack_stat.st_mode))
        return ram_consumed_fail(state, CL_EARG, "consumed RAM ACK fd must be an inherited read-only pipe");
    return 0;
}

/* Protect every claimed descriptor together before any eventual engine-first
 * initialization. This only prevents exec inheritance; it does not establish
 * backing identity, exclusive custody, or permission to defer validation. */
static int ram_consumed_protect_descriptors(struct ram_consumed_cli *state)
{
    int flags;
    int fds[] = {state->fd, state->ack_fd, state->namespace_fd, state->domain_fd,
                 state->engine_gate_fd};
    size_t i;

    for (i = 0; i < sizeof(fds) / sizeof(fds[0]); ++i) {
        if (fds[i] < 0)
            continue;
        flags = fcntl(fds[i], F_GETFD);
        if (flags < 0 || fcntl(fds[i], F_SETFD, flags | FD_CLOEXEC) != 0)
            return ram_consumed_fail(state, CL_EREAD, "cannot protect consumed descriptor from exec inheritance");
    }
    return 0;
}

static int ram_consumed_prepare_residency_namespace(struct ram_consumed_cli *state)
{
    if (state->residency_requested) {
        /* Pins and initial-namespace/non-idmapped provenance are supplied by the
         * trusted physical-host launcher, never inferred from container procfs.
         * Configure before ACK admission, engine setup or any payload proof. */
        if (!cli_ram_residency_configure_owned(state->namespace_fd,
                                               state->namespace_dev, state->namespace_ino))
            return ram_consumed_fail(state, CL_ERESOURCE, "explicit owned-mincore namespace configuration refused");
        state->residency_configured = 1;
    }
    return 0;
}

/* The current domain record is checked before engine setup. Its provenance
 * cannot be replaced with a mutable placeholder for an engine-first path. */
static int ram_consumed_prepare_domain(struct ram_consumed_cli *state)
{
    if (state->domain_requested) {
        if (roi_check_domain_fd(state->domain_fd, state->bytes, state->sha256,
                state->domain_record_sha256, state->domain_nonce) != ROI_OK)
            return ram_consumed_fail(state, CL_ERESOURCE, "native allocation domain refused before ACK");
    }
    return 0;
}

static int ram_consumed_prepare_ack(struct ram_consumed_cli *state)
{
    cl_error_t status, closed;

    status = ram_consumed_read_ack(state->ack_fd);
    closed = ram_consumed_close_slot(&state->ack_fd);
    if (status != CL_SUCCESS || closed != CL_SUCCESS)
        return ram_consumed_fail(state, status != CL_SUCCESS ? status : closed,
                                 "ACK must be exact CLAMAV_ROI_TAKE_V1 newline plus EOF within 10 seconds, with successful pipe close");
    /* The ACK is the producer's explicit promise that it closed its data fd,
     * removed its locator, and excluded all other aliases/mappings/writers.
     * Neither CLI nor ROI can independently prove physical exclusivity. */
    state->acknowledged = 1;
    return 0;
}

/* Structural separation only: the legacy caller invokes both halves before
 * engine initialization. The first half does not validate an empty backing,
 * establish exclusive custody or authorize engine-first operation. */
static int ram_consumed_prepare_claim(const struct optstruct *opts, struct ram_consumed_cli *state)
{
    if (ram_consumed_prepare_early(opts, state) != 0)
        return -1;
    return ram_consumed_protect_descriptors(state);
}

static int ram_consumed_prepare_handoff(const struct optstruct *opts, struct ram_consumed_cli *state)
{
    if (ram_consumed_prepare_descriptor_types(opts, state) != 0)
        return -1;
    if (ram_consumed_prepare_residency_namespace(state) != 0)
        return -1;
    if (ram_consumed_prepare_domain(state) != 0)
        return -1;
    return ram_consumed_prepare_ack(state);
}

static int ram_consumed_prepare(const struct optstruct *opts, struct ram_consumed_cli *state)
{
    if (ram_consumed_prepare_claim(opts, state) != 0)
        return -1;
    return ram_consumed_prepare_handoff(opts, state);
}

/* Recheck the exact coordinator lock descriptor and its nonblocking exclusive
 * flock. The path and directory are pinned by the trusted producer; the
 * worker verifies that the inherited descriptor is the same protected inode
 * before it publishes READY and again before accepting COMMIT. */
static int ram_engine_gate_lease_check(struct ram_consumed_cli *state)
{
    struct stat lease;
    int flags, descriptor_flags;

    if (!state->lease_requested || state->lease_fd < 0 || geteuid() == 0 ||
        fstat(state->lease_fd, &lease) != 0 || !S_ISREG(lease.st_mode) ||
        lease.st_uid != geteuid() || (lease.st_mode & 0077) != 0 || lease.st_nlink != 1 ||
        lease.st_size != 0 || (uint64_t)lease.st_dev != state->lease_expected_dev ||
        (uint64_t)lease.st_ino != state->lease_expected_ino)
        return ram_consumed_fail(state, CL_EARG,
            "engine gate scan lease is not the pinned protected coordinator-owned lock inode");
    flags = fcntl(state->lease_fd, F_GETFL);
    descriptor_flags = fcntl(state->lease_fd, F_GETFD);
    if (flags < 0 || (flags & O_ACCMODE) != O_RDONLY || descriptor_flags < 0 ||
        fcntl(state->lease_fd, F_SETFD, descriptor_flags | FD_CLOEXEC) != 0 ||
        flock(state->lease_fd, LOCK_EX | LOCK_NB) != 0)
        return ram_consumed_fail(state, CL_EBUSY,
            "engine gate could not acquire or retain the exclusive scan lease");
    return 0;
}

/* Two-phase worker entry validates an empty sealable backing, a private
 * control socket, and the inherited coordinator lease before engine load. */
static int ram_engine_gate_prepare(struct ram_consumed_cli *state)
{
    struct stat input, ack;
    struct statfs fs;
    struct sockaddr_un peer;
    socklen_t peer_len = sizeof(peer), type_len = sizeof(int);
    unsigned char byte;
    int type, flags;
    ssize_t peek;

    if (ram_engine_gate_lease_check(state) != 0)
        return -1;
    flags = fcntl(state->fd, F_GETFL);
    if (flags < 0 || (flags & O_ACCMODE) != O_RDWR ||
        fstat(state->fd, &input) != 0 || !S_ISREG(input.st_mode) ||
        input.st_nlink != 0 || input.st_size != 0 || input.st_blocks != 0 ||
        fstatfs(state->fd, &fs) != 0 || fs.f_type != TMPFS_MAGIC ||
        fcntl(state->fd, F_GET_SEALS) != 0)
        return ram_consumed_fail(state, CL_EARG, "engine gate requires an empty unlinked sealable tmpfs input");
    flags = fcntl(state->ack_fd, F_GETFL);
    if (flags < 0 || (flags & O_ACCMODE) != O_RDONLY ||
        fstat(state->ack_fd, &ack) != 0 || !S_ISFIFO(ack.st_mode))
        return ram_consumed_fail(state, CL_EARG, "engine gate requires a distinct read-only ACK pipe");
    memset(&peer, 0, sizeof(peer));
    if (getsockopt(state->engine_gate_fd, SOL_SOCKET, SO_TYPE, &type, &type_len) != 0 ||
        type_len != sizeof(type) || type != SOCK_SEQPACKET ||
        getpeername(state->engine_gate_fd, (struct sockaddr *)&peer, &peer_len) != 0 ||
        peer.sun_family != AF_UNIX)
        return ram_consumed_fail(state, CL_EARG, "engine gate requires a connected Unix sequenced-packet socket");
    peek = recv(state->engine_gate_fd, &byte, sizeof(byte), MSG_PEEK | MSG_DONTWAIT);
    if (peek >= 0 || (errno != EAGAIN && errno != EWOULDBLOCK))
        return ram_consumed_fail(state, CL_EARG, "engine gate must be live and empty before engine load");
    state->empty_device = input.st_dev;
    state->empty_inode = input.st_ino;
    if (ram_consumed_prepare_residency_namespace(state) != 0 ||
        ram_consumed_prepare_domain(state) != 0)
        return -1;
    return 0;
}

/* This barrier signals that engine and scan options are initialized. The
 * nonce binds messages to a request, but is not peer authentication. The
 * socket must be a trusted private inherited capability. Parent loss, a bad
 * packet, truncation or the absolute monotonic deadline refuses the scan. */
static int ram_engine_gate_commit(const struct optstruct *opts, struct ram_consumed_cli *state)
{
    char ready[128], commit[128], received[128];
    struct timespec start, now;
    struct pollfd waitfd;
    struct stat input;
    int ready_len, commit_len, remaining, rc;
    ssize_t n;
    int64_t elapsed_ms;

    if (ram_engine_gate_lease_check(state) != 0)
        return -1;
    if (fstat(state->fd, &input) != 0 || !S_ISREG(input.st_mode) ||
        input.st_dev != state->empty_device || input.st_ino != state->empty_inode ||
        input.st_nlink != 0 || input.st_size != 0 || input.st_blocks != 0 ||
        fcntl(state->fd, F_GET_SEALS) != 0)
        return ram_consumed_fail(state, CL_EARG, "engine gate input changed before readiness");
    ready_len = snprintf(ready, sizeof(ready), "CLAMAV_ENGINE_READY_V1 %s\n", state->engine_gate_nonce);
    commit_len = snprintf(commit, sizeof(commit), "CLAMAV_ENGINE_COMMIT_V1 %s\n", state->engine_gate_nonce);
    if (ready_len <= 0 || (size_t)ready_len >= sizeof(ready) ||
        commit_len <= 0 || (size_t)commit_len >= sizeof(commit) ||
        clock_gettime(CLOCK_MONOTONIC, &start) != 0 ||
        send(state->engine_gate_fd, ready, (size_t)ready_len, MSG_NOSIGNAL | MSG_DONTWAIT) != ready_len)
        return ram_consumed_fail(state, CL_EREAD, "cannot publish engine-ready gate receipt");
    for (;;) {
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 || now.tv_sec < start.tv_sec ||
            (now.tv_sec == start.tv_sec && now.tv_nsec < start.tv_nsec) ||
            now.tv_sec - start.tv_sec > 7200)
            return ram_consumed_fail(state, CL_EREAD, "engine gate deadline or clock failure");
        elapsed_ms = (int64_t)(now.tv_sec - start.tv_sec) * 1000 +
                     (now.tv_nsec - start.tv_nsec) / 1000000;
        if (elapsed_ms < 0 || elapsed_ms >= 7200000)
            return ram_consumed_fail(state, CL_EREAD, "engine gate deadline exceeded");
        remaining = (int)(7200000 - elapsed_ms);
        waitfd.fd = state->engine_gate_fd;
        waitfd.events = POLLIN;
        waitfd.revents = 0;
        rc = poll(&waitfd, 1, remaining);
        if (rc < 0 && errno == EINTR) continue;
        if (rc <= 0 || (waitfd.revents & (POLLERR | POLLNVAL)) ||
            !(waitfd.revents & (POLLIN | POLLHUP)))
            return ram_consumed_fail(state, CL_EREAD, "engine gate wait failed");
        n = recv(state->engine_gate_fd, received, sizeof(received), MSG_TRUNC | MSG_DONTWAIT);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (n != commit_len || memcmp(received, commit, (size_t)commit_len) != 0)
            return ram_consumed_fail(state, CL_EARG, "engine gate commit packet refused");
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 ||
            now.tv_sec < start.tv_sec || now.tv_sec - start.tv_sec >= 7200)
            return ram_consumed_fail(state, CL_EREAD, "engine gate commit arrived after deadline");
        break;
    }
    if (ram_consumed_close_slot(&state->engine_gate_fd) != CL_SUCCESS ||
        fstat(state->fd, &input) != 0 || input.st_dev != state->empty_device ||
        input.st_ino != state->empty_inode)
        return ram_consumed_fail(state, CL_EREAD, "engine gate input identity or control cleanup failed");
    if (ram_engine_gate_lease_check(state) != 0)
        return -1;
    /* The preallocation attestation remains unchanged; check it again. Final
     * seals, size and ownership ACK retain their original native checks. */
    if (ram_consumed_prepare_descriptor_types(opts, state) != 0 ||
        ram_consumed_prepare_domain(state) != 0 || ram_consumed_prepare_ack(state) != 0)
        return -1;
    return 0;
}

static int ram_consumed_retry_pending(void)
{
    unsigned int attempt;
    int okay = 1;
    if (cli_ram_residency_is_terminal())
        return 0; /* No ordinary retry/retirement of terminal proof custody. */
    for (attempt = 0; attempt < 3 && ram_consumed_pending_map != NULL; ++attempt) {
        if (fmap_close_consumed_ram(&ram_consumed_pending_map) != CL_SUCCESS)
            okay = 0;
    }
    for (attempt = 0; attempt < 3 && ram_consumed_pending_owner != NULL; ++attempt) {
        enum roi_status closed = roi_close(&ram_consumed_pending_owner);
        if (closed == ROI_IO) {
            (void)fmap_consumed_worker_quarantine(FMAP_Q_PENDING_CLOSE);
            return 0; /* No active boundary: do not retry uncertain owner. */
        }
        if (closed != ROI_OK)
            okay = 0;
    }
    if (ram_consumed_pending_map || ram_consumed_pending_owner) {
        logg(LOGG_ERROR, "Consumed RAM cleanup unresolved: owner retained for checked retry; exit 2, no successful close claim\n");
        okay = 0;
    }
    return okay;
}

static cl_error_t ram_consumed_owner_status(enum roi_status status)
{
    switch (status) {
        case ROI_OK: return CL_SUCCESS;
        case ROI_INVALID: return CL_EARG;
        case ROI_RESOURCE: return CL_ERESOURCE;
        case ROI_BUSY: return CL_EBUSY;
        default: return CL_EREAD;
    }
}

static void ram_consumed_make_failure_report(struct cl_engine *engine,
                                             struct ram_consumed_cli *state,
                                             cl_error_t status, cl_scan_report_t **report)
{
    cli_ctx failure = {0};
    if (*report != NULL || cli_scan_report_create(report, engine) != CL_SUCCESS)
        return;
    failure.scan_incomplete = true;
    failure.scan_incomplete_reason = state->failure_reason;
    failure.skipped_operations = 1;
    failure.limit_exceeded_result = CL_ERESOURCE;
    cli_scan_report_set_target(*report, state->display_name);
    cli_scan_report_finish(*report, &failure, status, CL_VERDICT_NOTHING_FOUND, NULL);
}

/* The consumed worker borrows this CLI frame, callback state and owner slots.
 * A terminal proof may leave them live: do not enter ordinary owner cleanup,
 * unwind that frame, or take the old worker _exit(125) path before reporting.
 * Only this explicitly selected CLI input can reach this terminal exit. */
static void ram_consumed_terminal_exit(struct cl_engine *engine, const struct optstruct *opts,
                                       struct ram_consumed_cli *state,
                                       cl_scan_report_t **report,
                                       cl_verdict_t verdict, const char *alert)
{
    cl_error_t closed;
    if (!cli_ram_residency_is_terminal())
        return;
    state->force_error = 1;
    state->failure_status = CL_ERESOURCE;
    state->failure_reason = "owned residency terminal custody retained; no successful cleanup claim";
    if (*report == NULL) {
        ram_consumed_make_failure_report(engine, state, CL_ERESOURCE, report);
        if (*report && (verdict == CL_VERDICT_STRONG_INDICATOR ||
                        verdict == CL_VERDICT_POTENTIALLY_UNWANTED))
            cli_scan_report_finish(*report, NULL, CL_VIRUS, verdict, alert);
    }
    /* These are CLI-owned descriptors only. The bridge retains its own FDs,
     * full typed custody and charge. Never call ROI/fmap cleanup or free engine,
     * callback/report/owner storage on this terminal path. */
    closed = ram_consumed_close_descriptors(state);
    if (closed != CL_SUCCESS && *report)
        cli_scan_report_note_required_cleanup_failure(*report, closed,
                                                       "required terminal consumed descriptor close failed");
    ram_consumed_finish_namespace(state, *report);
    if (*report == NULL || write_structured_scan_report(opts, *report) != 0)
        logg(LOGG_ERROR, "%s: terminal residency report could not be persisted\n", state->display_name);
    state->report_written = 1;
    logg(LOGG_ERROR, "%s: %s; native exit 2\n", state->display_name, state->failure_reason);
    /* The report writer already checked fclose; LOGG_ERROR flushes its private
     * log stream. Flush only the CLI streams, never arbitrary open streams or
     * registered exit handlers (LLVM/iconv/LSan may tear down live state).
     * A flush failure leaves this outcome incomplete with native exit 2.
     * Process exit is containment, NOT checked resource release. */
    (void)fflush(stdout);
    (void)fflush(stderr);
    _exit(2);
}

static int scan_consumed_ram_cli(struct cl_engine *engine, const struct optstruct *opts,
                                 struct cl_scan_options *options, struct ram_consumed_cli *state)
{
    struct roi_input *owner = NULL;
    struct fmap_consumed_worker *worker = NULL;
    struct metachain chain = {0};
    struct clamscan_cb_data data = {0};
    /* This compiled caller's callbacks/context retain no original-input
     * capabilities. Consumed CLI admission excludes action/path/hash/virtual
     * postwork; no callback safety is inferred from arbitrary engine slots. */
    const struct cli_consumed_ram_profile profile = {
        .version = CLI_CONSUMED_RAM_PROFILE_VERSION,
        .fixed_engine = engine,
        .callback_context = &data,
        .no_original_postwork = true,
        .stored_policy = optget(opts, "ram-stored-view")->active
            ? CLI_RAM_STORED_REQUIRE_VIEW : CLI_RAM_STORED_EXISTING,
        .terminal_residency_required = optget(opts, "ram-terminal-residency")->active,
        .kernel_seals_required = optget(opts, "ram-sealed-input")->active,
        .allocation_domain_required = state->domain_requested,
        .cb_virus_found = clamscan_virus_found_cb,
        .cb_meta = meta,
        .cb_pre_cache = pre,
        .cb_post_scan = post,
    };
    cl_scan_report_t *report = NULL;
    cl_verdict_t verdict = CL_VERDICT_NOTHING_FOUND;
    const char *alert = NULL;
    cl_error_t status = CL_ERROR, closed;
    cl_scan_completion_t completion = CL_SCAN_COMPLETION_RESOURCE_FAILURE;
    enum roi_status admitted;
    size_t i;
    int result = 2;

    if (profile.kernel_seals_required) {
        struct stat current;
        if (!state->sealed_identity_recorded || fstat(state->fd, &current) != 0 ||
            !S_ISREG(current.st_mode) || current.st_size < 0 ||
            (uint64_t)current.st_size != state->bytes ||
            current.st_dev != state->sealed_device || current.st_ino != state->sealed_inode ||
            roi_fd_check_kernel_seals(state->fd) != ROI_OK) {
            ram_consumed_fail(state, CL_ERESOURCE, "sealed input identity changed during engine setup");
            goto done;
        }
    }

    if (!state->acknowledged || state->ack_fd >= 0 || ram_consumed_pending_map || ram_consumed_pending_owner ||
        (state->residency_requested && !state->residency_configured)) {
        ram_consumed_fail(state, CL_EARG, "consumed RAM handoff was not exclusively acknowledged");
        goto done;
    }
    if (optget(opts, "archive-verbose")->enabled) {
        chain.chains = calloc(1, sizeof(*chain.chains));
        if (!chain.chains || !(chain.chains[0] = strdup(state->display_name))) {
            status = CL_EMEM;
            ram_consumed_fail(state, status, "consumed RAM display metadata allocation failed");
            goto done;
        }
        chain.nchains = 1;
    }
    data.chain = &chain;
    data.filename = state->display_name;
    status = fmap_consumed_worker_begin(&worker, &profile, &data, &owner,
        &ram_consumed_pending_owner, &ram_consumed_pending_map, &report, &state->fd);
    if (status != CL_SUCCESS) {
        ram_consumed_fail(state, status, "dedicated worker containment scope unavailable");
        goto done; /* BEFORE ROI factory or any matching. */
    }
    admitted = profile.allocation_domain_required
        ? roi_take_fd_domain(&state->fd, &state->domain_fd, state->bytes, state->sha256,
                             state->domain_record_sha256, state->domain_nonce, RAM_CONSUMED_METADATA_CAP, &owner)
        : profile.kernel_seals_required
        ? roi_take_fd_sealed(&state->fd, state->bytes, state->sha256, RAM_CONSUMED_METADATA_CAP, &owner)
        : roi_take_fd(&state->fd, state->bytes, state->sha256, RAM_CONSUMED_METADATA_CAP, &owner);
    if (admitted == ROI_IO && !cli_ram_residency_is_terminal())
        (void)fmap_consumed_worker_quarantine(FMAP_Q_ADMISSION);
    if (admitted != ROI_OK) {
        status = ram_consumed_owner_status(admitted);
        ram_consumed_fail(state, status, "consumed RAM ownership/residency/SHA256 admission failed");
        goto done;
    }
    info.bytes_read += state->bytes;
    logg(LOGG_DEBUG, "Scanning consumed RAM label %s (ROI metadata cap %llu bytes; checked final-reader eligibility)\n",
         state->display_name, (unsigned long long)RAM_CONSUMED_METADATA_CAP);
    status = cli_scan_consumed_ram_profile_ex2(&owner, state->display_name, &verdict, &alert,
                                              &info.bytes_scanned, engine, options, &data,
                                              &profile, &report, &ram_consumed_pending_map);
    if (report == NULL) {
        state->failure_status = status;
        state->failure_reason = "consumed RAM scanner entry failed before report creation";
    }

done:
    /* Establish the failure report before cleanup so a prior rejection cannot
     * hide a separate close failure. Allocation failure still fails closed. */
    ram_consumed_terminal_exit(engine, opts, state, &report, verdict, alert);
    if (report == NULL)
        ram_consumed_make_failure_report(engine, state,
                                         status == CL_SUCCESS ? CL_ERROR : status, &report);
    if (owner != NULL) {
        admitted = roi_close(&owner); /* Rejected scan admission: cleanup, no success claim. */
        ram_consumed_terminal_exit(engine, opts, state, &report, verdict, alert);
        if (admitted == ROI_IO)
            (void)fmap_consumed_worker_quarantine(FMAP_Q_OWNER_CLOSE);
        if (owner != NULL) {
            ram_consumed_pending_owner = owner; /* Move actual custody, no local duplicate. */
            owner = NULL;
        }
        if (admitted != ROI_OK) {
            state->force_error = 1;
            if (report)
                cli_scan_report_note_required_cleanup_failure(report, ram_consumed_owner_status(admitted),
                                                               "required rejected consumed owner close failed");
        }
    }
    if (!ram_consumed_retry_pending()) {
        state->force_error = 1;
        if (report)
            cli_scan_report_note_required_cleanup_failure(report, CL_ERESOURCE,
                                                           "required pending consumed cleanup failed");
    }
    closed = ram_consumed_close_descriptors(state);
    if (closed != CL_SUCCESS) {
        state->force_error = 1;
        if (report)
            cli_scan_report_note_required_cleanup_failure(report, closed, "required consumed descriptor close failed");
    }
    if (worker != NULL) {
        /* End the ownership scope before publishing its terminal report.
         * Retained custody still quarantines the worker without unwinding
         * this live callback context or publishing successful cleanup. */
        closed = fmap_consumed_worker_end(&worker);
        if (closed != CL_SUCCESS) {
            state->force_error = 1;
            if (report)
                cli_scan_report_note_required_cleanup_failure(report, closed,
                                                               "required consumed worker end failed");
        }
    }
    ram_consumed_terminal_exit(engine, opts, state, &report, verdict, alert);
    ram_consumed_finish_namespace(state, report);
    enforce_structured_completion(report, &status, &verdict, alert_exceeds_max_enabled(options));
    /* ExceedsMax promotion can supply an alert in the report after the scan
     * entry returned; keep verbose output tied to that same final outcome. */
    if (alert == NULL && report != NULL)
        (void)cl_scan_report_get_last_alert(report, &alert);
    if (report == NULL || cl_scan_report_get_completion(report, &completion) != CL_SUCCESS ||
        (completion != CL_SCAN_COMPLETION_COMPLETE && completion != CL_SCAN_COMPLETION_DETECTION_TERMINATED))
        state->force_error = 1;
    if (write_structured_scan_report(opts, report) != 0)
        state->force_error = 1;
    state->report_written = 1;

    if (verdict == CL_VERDICT_STRONG_INDICATOR || verdict == CL_VERDICT_POTENTIALLY_UNWANTED) {
        info.files++;
        info.ifiles++;
        if (optget(opts, "archive-verbose")->enabled) {
            char str[128];
            int toolong;
            if (chain.nchains > 1) {
                toolong = print_chain(&chain, str, sizeof(str));
                logg(LOGG_INFO, "%s%s!(%llu)%s: %s FOUND\n", str, toolong ? "..." : "",
                     (long long unsigned)(chain.lastvir - 1), chain.chains[chain.nchains - 1], alert);
            } else if (chain.lastvir) {
                logg(LOGG_INFO, "%s!(%llu): %s FOUND\n", state->display_name,
                     (long long unsigned)(chain.lastvir - 1), alert);
            }
        }
        if (bell)
            fprintf(stderr, "\007");
        result = 1;
    } else if (status == CL_SUCCESS && completion == CL_SCAN_COMPLETION_COMPLETE && !state->force_error) {
        info.files++;
        if (!printinfected && printclean)
            mprintf(LOGG_INFO, "%s: OK\n", state->display_name);
        result = 0;
    } else {
        state->force_error = 1;
    }
    if (state->force_error) {
        info.errors++;
        logg(LOGG_ERROR, "%s: consumed RAM scan or required cleanup incomplete (%s)\n",
             state->display_name, cl_strerror(status));
        result = 2;
    }
    cl_scan_report_free(report);
    for (i = 0; i < chain.nchains; ++i)
        free(chain.chains[i]);
    free(chain.chains);
    return result;
}
#endif

static void scanfile(const char *filename, struct cl_engine *engine, const struct optstruct *opts, struct cl_scan_options *options)
{
    cl_error_t ret = CL_SUCCESS;
    int fd         = -1;
    int included   = 0;
    unsigned i;
    const struct optstruct *opt;
    cl_verdict_t verdict   = CL_VERDICT_NOTHING_FOUND;
    const char *alert_name = NULL;
    STATBUF sb;
    struct metachain chain       = {0};
    struct clamscan_cb_data data = {0};
    const char *hash_hint        = NULL;
    char **hash_out              = NULL;
    char *hash                   = NULL;
    const char *hash_alg         = NULL;
    const char *file_type_hint   = NULL;
    char **file_type_out         = NULL;
    char *file_type              = NULL;
    cl_scan_report_t *report     = NULL;
    action_source_t action_source;
    cl_error_t close_status      = CL_SUCCESS;
    const char *close_reason     = NULL;
    bool have_action_source = false;
    bool have_stat          = false;
    const char *scan_path   = filename;
    char *real_filter_path  = NULL;
    bool clean_scan         = false;

    action_source_init(&action_source);

    if (NULL == filename || NULL == engine || NULL == opts || NULL == options) {
        logg(LOGG_INFO, "scanfile: Invalid args.\n");
        ret = CL_EARG;
        goto done;
    }

    if (CL_SUCCESS == cli_realpath(filename, &real_filter_path)) {
        scan_path = real_filter_path;
    }

    if ((opt = optget(opts, "exclude"))->enabled) {
        while (opt) {
            if (match_regex(scan_path, opt->strarg) == 1) {
                if (!printinfected)
                    logg(LOGG_INFO, "%s: Excluded\n", filename);

                goto done;
            }

            opt = opt->nextarg;
        }
    }

    if ((opt = optget(opts, "include"))->enabled) {
        included = 0;

        while (opt) {
            if (match_regex(scan_path, opt->strarg) == 1) {
                included = 1;
                break;
            }

            opt = opt->nextarg;
        }

        if (!included) {
            if (!printinfected)
                logg(LOGG_INFO, "%s: Excluded\n", filename);

            goto done;
        }
    }

    if (!action && !have_stat && (CLAMSTAT(scan_path, &sb) != -1)) {
        have_stat = true;
    }

#ifdef C_LINUX
    if (action && procdev && (CLAMSTAT(scan_path, &sb) != -1) && (sb.st_dev == procdev)) {
        if (!printinfected)
            logg(LOGG_INFO, "%s: Excluded (/proc)\n", filename);

        goto done;
    }
#endif

    if (action) {
        /*
         * Quarantine actions run on the same opened file object that is
         * submitted to the scanner. Open it before file state checks so those
         * checks describe the same object, including symlink targets on Windows
         * where stat() can report the link entry as an empty file.
         */
        ret = action_source_open_path(filename, scan_path, &action_source);
        if (CL_SUCCESS != ret) {
            logg(LOGG_WARNING, "Can't open file %s for safe quarantine action: %s\n", filename, cl_strerror(ret));
            info.errors++;
            goto done;
        }
        fd                 = action_source.scan_fd;
        have_action_source = true;

        if (action_source.has_stat) {
            sb.st_dev  = action_source.statbuf.st_dev;
            sb.st_size = action_source.statbuf.st_size;
            have_stat  = true;
        }
    }

    if (have_stat) {
        /* argh, don't scan /proc files */
#ifdef C_LINUX
        if (procdev && sb.st_dev == procdev) {
            if (!printinfected)
                logg(LOGG_INFO, "%s: Excluded (/proc)\n", filename);

            goto done;
        }
#endif

        if (!sb.st_size) {
            if (!printinfected)
                logg(LOGG_INFO, "%s: Empty file\n", filename);

            goto done;
        }

        info.bytes_read += sb.st_size;
    }

#ifndef _WIN32
    if (geteuid() && !have_action_source) {
        if (checkaccess(scan_path, NULL, R_OK) != 1) {
            if (!printinfected)
                logg(LOGG_INFO, "%s: Access denied\n", filename);

            ret = CL_EACCES;
            info.errors++;
            goto done;
        }
    }
#endif

    memset(&chain, 0, sizeof(chain));
    if (optget(opts, "archive-verbose")->enabled) {
        chain.chains = malloc(sizeof(char **));
        if (chain.chains) {
            chain.chains[0] = strdup(filename);
            if (!chain.chains[0]) {
                logg(LOGG_INFO, "Unable to allocate memory in scanfile()\n");
                ret = CL_EMEM;
                info.errors++;
                goto done;
            }
            chain.nchains = 1;
        }
    }

    if ((opt = optget(opts, "hash-alg"))->enabled) {
        hash_alg = opt->strarg;
    }
    if ((opt = optget(opts, "hash-hint"))->enabled) {
        hash_hint = opt->strarg;
    }
    if ((opt = optget(opts, "log-hash"))->enabled) {
        hash_out = &hash;
    }
    if ((opt = optget(opts, "file-type-hint"))->enabled) {
        file_type_hint = opt->strarg;
    }
    if ((opt = optget(opts, "log-file-type"))->enabled) {
        file_type_out = &file_type;
    }

    logg(LOGG_DEBUG, "Scanning %s\n", filename);

    if (!action && (fd = safe_open(scan_path, O_RDONLY | O_BINARY)) == -1) {
        logg(LOGG_WARNING, "Can't open file %s: %s\n", filename, strerror(errno));
        ret = CL_EOPEN;
        info.errors++;
        goto done;
    }

    data.chain    = &chain;
    data.filename = filename;

    ret = cl_scandesc_ex2(
        fd,
        filename,
        &verdict,
        &alert_name,
        &info.bytes_scanned,
        engine, options,
        &data,
        hash_hint,
        hash_out,
        hash_alg,
        file_type_hint,
        file_type_out,
        &report);

    enforce_structured_completion(report, &ret, &verdict,
                                  alert_exceeds_max_enabled(options));

    switch (verdict) {
        case CL_VERDICT_NOTHING_FOUND: {
            if (CL_SUCCESS == ret) {
                clean_scan = true;
            } else {
                if (!printinfected)
                    logg(LOGG_INFO, "%s: %s ERROR\n", filename, cl_strerror(ret));

                info.errors++;
            }
        } break;

        case CL_VERDICT_TRUSTED: {
            // TODO: Option to print "TRUSTED" verdict instead of "OK"?
            if (CL_SUCCESS == ret) {
                clean_scan = true;
            } else {
                if (!printinfected)
                    logg(LOGG_INFO, "%s: %s ERROR\n", filename, cl_strerror(ret));
                info.errors++;
            }
        } break;

        case CL_VERDICT_STRONG_INDICATOR:
        case CL_VERDICT_POTENTIALLY_UNWANTED: {
            if (optget(opts, "archive-verbose")->enabled) {
                if (chain.nchains > 1) {
                    char str[128];
                    int toolong = print_chain(&chain, str, sizeof(str));

                    logg(LOGG_INFO, "%s%s!(%llu)%s: %s FOUND\n", str, toolong ? "..." : "", (long long unsigned)(chain.lastvir - 1), chain.chains[chain.nchains - 1], alert_name);
                } else if (chain.lastvir) {
                    logg(LOGG_INFO, "%s!(%llu): %s FOUND\n", filename, (long long unsigned)(chain.lastvir - 1), alert_name);
                }
            }
            info.files++;
            info.ifiles++;

            if (bell) {
                fprintf(stderr, "\007");
            }
        } break;
    }

    if (NULL != hash) {
        if (hash_alg == NULL) {
            // libclamav defaults to sha2-256
            hash_alg = "sha2-256";
        }
        logg(LOGG_INFO, "%s FileHash: %s (%s)\n", filename, hash, hash_alg);
    }

    if (NULL != file_type) {
        logg(LOGG_INFO, "%s FileType: %s\n", filename, file_type);
    }

done:
    /*
     * Run the action callback if the file was infected.
     */
    if (((verdict == CL_VERDICT_STRONG_INDICATOR) || (verdict == CL_VERDICT_POTENTIALLY_UNWANTED)) && action && have_action_source) {
        action(&action_source);
    }

    if (have_action_source) {
        close_status = action_source_close(&action_source);
        close_reason = "action source descriptor could not be closed";
        fd = -1;
    } else if (fd != -1) {
        if (close(fd) != 0)
            close_status = CL_EREAD;
        close_reason = "input descriptor could not be closed";
        fd = -1;
    }

    if (CL_SUCCESS != close_status) {
        if (NULL != report)
            cli_scan_report_note_post_scan_failure(report, close_status, close_reason);
        if ((CL_SUCCESS == ret) || (CL_VERIFIED == ret))
            ret = close_status;
        if (!clean_scan)
            info.errors++;
    }

    if (clean_scan) {
        if (CL_SUCCESS == ret) {
            if (!printinfected && printclean)
                mprintf(LOGG_INFO, "%s: OK\n", filename);
            info.files++;
        } else {
            if (!printinfected)
                logg(LOGG_INFO, "%s: %s ERROR\n", filename, cl_strerror(ret));
            info.errors++;
        }
    }

    if (ensure_structured_scan_report(opts, engine, filename, ret, verdict, alert_name, &report) != 0)
        info.errors++;
    enforce_structured_completion(report, &ret, &verdict,
                                  alert_exceeds_max_enabled(options));
    if (write_structured_scan_report(opts, report) != 0)
        info.errors++;

    if (NULL != hash) {
        free(hash);
    }
    if (NULL != file_type) {
        free(file_type);
    }
    cl_scan_report_free(report);
    if (NULL != real_filter_path) {
        free(real_filter_path);
    }
    if (NULL != chain.chains) {
        for (i = 0; i < chain.nchains; i++) {
            free(chain.chains[i]);
        }
        free(chain.chains);
    }

    return;
}

static void scandirs(const char *dirname, struct cl_engine *engine, const struct optstruct *opts, struct cl_scan_options *options, unsigned int depth, dev_t dev)
{
    DIR *dd;
    struct dirent *dent;
    STATBUF sb;
    char *fname;
#ifdef _WIN32
    char **entries          = NULL;
    size_t entries_count    = 0;
    size_t entries_capacity = 0;
    size_t entry_index;
#endif
    int included;
    bool readdir_failed = false;
    const struct optstruct *opt;
    unsigned int dirlnk, filelnk;

    if ((opt = optget(opts, "exclude-dir"))->enabled) {
        while (opt) {
            if (match_regex(dirname, opt->strarg) == 1) {
                if (!printinfected)
                    logg(LOGG_INFO, "%s: Excluded\n", dirname);

                return;
            }

            opt = opt->nextarg;
        }
    }

    if ((opt = optget(opts, "include-dir"))->enabled) {
        included = 0;
        while (opt) {
            if (match_regex(dirname, opt->strarg) == 1) {
                included = 1;
                break;
            }

            opt = opt->nextarg;
        }

        if (!included) {
            if (!printinfected)
                logg(LOGG_INFO, "%s: Excluded\n", dirname);

            return;
        }
    }

    if (depth > (unsigned int)optget(opts, "max-dir-recursion")->numarg)
        return;

    dirlnk  = optget(opts, "follow-dir-symlinks")->numarg;
    filelnk = optget(opts, "follow-file-symlinks")->numarg;

    if ((dd = opendir(dirname)) != NULL) {
        info.dirs++;
        depth++;
#ifdef _WIN32
        for (;;) {
            char **new_entries;
            char *entry_name;

            errno = 0;
            dent  = readdir(dd);
            if (NULL == dent) {
                if (errno != 0)
                    readdir_failed = true;
                break;
            }

            if (!dent->d_ino) {
                continue;
            }
            if (!strcmp(dent->d_name, ".") || !strcmp(dent->d_name, "..")) {
                continue;
            }

            entry_name = strdup(dent->d_name);
            if (NULL == entry_name) {
                logg(LOGG_ERROR, "scandirs: Memory allocation failed for entry name\n");
                info.errors++;
                break;
            }

            if (entries_count == entries_capacity) {
                size_t new_capacity = (0 == entries_capacity) ? 32 : (entries_capacity * 2);
                new_entries         = realloc(entries, new_capacity * sizeof(*entries));
                if (NULL == new_entries) {
                    logg(LOGG_ERROR, "scandirs: Memory allocation failed for entries list\n");
                    free(entry_name);
                    info.errors++;
                    break;
                }
                entries          = new_entries;
                entries_capacity = new_capacity;
            }

            entries[entries_count++] = entry_name;
        }
        if (readdir_failed)
            logg(LOGG_ERROR, "scandirs: directory enumeration failed: %s\n", strerror(errno));
        if (closedir(dd) != 0) {
            logg(LOGG_ERROR, "scandirs: directory could not be closed: %s\n", strerror(errno));
            info.errors++;
        }
        if (readdir_failed)
            info.errors++;
        dd = NULL;

        for (entry_index = 0; entry_index < entries_count; entry_index++) {
            dent  = NULL;
            fname = malloc(strlen(dirname) + strlen(entries[entry_index]) + 2);
            if (fname == NULL) {
                logg(LOGG_ERROR, "scandirs: Memory allocation failed for fname\n");
                info.errors++;
                continue;
            }

            if (!strcmp(dirname, PATHSEP))
                sprintf(fname, PATHSEP "%s", entries[entry_index]);
            else
                sprintf(fname, "%s" PATHSEP "%s", dirname, entries[entry_index]);

            if (LSTAT(fname, &sb) != -1) {
                if (!optget(opts, "cross-fs")->enabled) {
                    if (sb.st_dev != dev) {
                        if (!printinfected)
                            logg(LOGG_INFO, "%s: Excluded\n", fname);

                        free(fname);
                        continue;
                    }
                }
                if (S_ISLNK(sb.st_mode)) {
                    if (dirlnk != 2 && filelnk != 2) {
                        if (!printinfected)
                            logg(LOGG_INFO, "%s: Symbolic link\n", fname);
                    } else if (CLAMSTAT(fname, &sb) != -1) {
                        if (S_ISREG(sb.st_mode) && filelnk == 2) {
                            scanfile(fname, engine, opts, options);
                        } else if (S_ISDIR(sb.st_mode) && dirlnk == 2) {
                            if (recursion)
                                scandirs(fname, engine, opts, options, depth, dev);
                        } else {
                            if (!printinfected)
                                logg(LOGG_INFO, "%s: Symbolic link\n", fname);
                        }
                    } else {
                        logg(LOGG_ERROR, "scandirs: could not inspect symbolic link %s: %s\n", fname, strerror(errno));
                        info.errors++;
                    }
                } else if (S_ISREG(sb.st_mode)) {
                    scanfile(fname, engine, opts, options);
                } else if (S_ISDIR(sb.st_mode) && recursion) {
                    scandirs(fname, engine, opts, options, depth, dev);
                }
            } else {
                logg(LOGG_ERROR, "scandirs: could not inspect %s: %s\n", fname, strerror(errno));
                info.errors++;
            }

            free(fname);
        }

        for (entry_index = 0; entry_index < entries_count; entry_index++) {
            free(entries[entry_index]);
        }
        free(entries);
#else
        for (;;) {
            errno = 0;
            dent  = readdir(dd);
            if (NULL == dent) {
                if (errno != 0)
                    readdir_failed = true;
                break;
            }

            if (dent->d_ino) {
                if (strcmp(dent->d_name, ".") && strcmp(dent->d_name, "..")) {
                    /* build the full name */
                    fname = malloc(strlen(dirname) + strlen(dent->d_name) + 2);
                    if (fname == NULL) { /* oops, malloc() failed, print warning and return */
                        logg(LOGG_ERROR, "scandirs: Memory allocation failed for fname\n");
                        info.errors++;
                        break;
                    }

                    if (!strcmp(dirname, PATHSEP))
                        sprintf(fname, PATHSEP "%s", dent->d_name);
                    else
                        sprintf(fname, "%s" PATHSEP "%s", dirname, dent->d_name);

                    /* stat the file */
                    if (LSTAT(fname, &sb) != -1) {
                        if (!optget(opts, "cross-fs")->enabled) {
                            if (sb.st_dev != dev) {
                                if (!printinfected)
                                    logg(LOGG_INFO, "%s: Excluded\n", fname);

                                free(fname);
                                continue;
                            }
                        }
                        if (S_ISLNK(sb.st_mode)) {
                            if (dirlnk != 2 && filelnk != 2) {
                                if (!printinfected)
                                    logg(LOGG_INFO, "%s: Symbolic link\n", fname);
                            } else if (CLAMSTAT(fname, &sb) != -1) {
                                if (S_ISREG(sb.st_mode) && filelnk == 2) {
                                    scanfile(fname, engine, opts, options);
                                } else if (S_ISDIR(sb.st_mode) && dirlnk == 2) {
                                    if (recursion)
                                        scandirs(fname, engine, opts, options, depth, dev);
                                } else {
                                    if (!printinfected)
                                        logg(LOGG_INFO, "%s: Symbolic link\n", fname);
                                }
                            } else {
                                logg(LOGG_ERROR, "scandirs: could not inspect symbolic link %s: %s\n", fname, strerror(errno));
                                info.errors++;
                            }
                        } else if (S_ISREG(sb.st_mode)) {
                            scanfile(fname, engine, opts, options);
                        } else if (S_ISDIR(sb.st_mode) && recursion) {
                            scandirs(fname, engine, opts, options, depth, dev);
                        }
                    } else {
                        logg(LOGG_ERROR, "scandirs: could not inspect %s: %s\n", fname, strerror(errno));
                        info.errors++;
                    }

                    free(fname);
                }
            }
        }
        if (readdir_failed)
            logg(LOGG_ERROR, "scandirs: directory enumeration failed: %s\n", strerror(errno));
        if (closedir(dd) != 0) {
            logg(LOGG_ERROR, "scandirs: directory could not be closed: %s\n", strerror(errno));
            info.errors++;
        }
        if (readdir_failed)
            info.errors++;
#endif
    } else {
        if (!printinfected)
            logg(LOGG_INFO, "%s: Can't open directory.\n", dirname);

        if (write_input_failure_report(opts, engine, dirname, CL_EOPEN) != 0)
            info.errors++;
        info.errors++;
    }
}

static int scanstdin(const struct cl_engine *engine, const struct optstruct *opts, struct cl_scan_options *options)
{
    cl_error_t ret;

    uint64_t fsize            = 0;
    uint64_t maxfilesize      = 0;
    uint64_t maxtemporarysize = 0;
    uint64_t staged_size      = 0;
    cl_verdict_t verdict   = CL_VERDICT_NOTHING_FOUND;
    const char *alert_name = NULL;
    const char *tmpdir     = NULL;
    char *filename, buff[FILEBUFF];
    size_t bread;
    FILE *fs;
    struct clamscan_cb_data data;
    const struct optstruct *opt;
    const char *hash_hint      = NULL;
    char **hash_out            = NULL;
    char *hash                 = NULL;
    const char *hash_alg       = NULL;
    const char *file_type_hint = NULL;
    char **file_type_out       = NULL;
    char *file_type            = NULL;
    cl_scan_report_t *report   = NULL;
    bool over_limit_sentinel   = false;

    memset(&data, 0, sizeof(data));
    data.filename = "stdin";
    data.chain    = NULL;

    tmpdir = cl_engine_get_str(engine, CL_ENGINE_TMPDIR, NULL);
    if (NULL == tmpdir) {
        tmpdir = cli_gettmpdir();
    }

    if (access(tmpdir, R_OK | W_OK) == -1) {
        logg(LOGG_ERROR, "Can't write to temporary directory\n");
        if (write_stdin_failure_report(opts, engine, CL_EACCES) != 0)
            info.errors++;
        return 2;
    }

    maxfilesize      = (uint64_t)cl_engine_get_num(engine, CL_ENGINE_MAX_FILESIZE, NULL);
    maxtemporarysize = (uint64_t)cl_engine_get_num(engine, CL_ENGINE_MAX_TEMPORARY_SIZE, NULL);
    if (maxtemporarysize == 0)
        maxtemporarysize = CLI_MAX_TEMPORARY_SIZE;

    if (!(filename = cli_gentemp(tmpdir))) {
        logg(LOGG_ERROR, "Can't generate tempfile name\n");
        if (write_stdin_failure_report(opts, engine, CL_EMEM) != 0)
            info.errors++;
        return 2;
    }

    if (!(fs = fopen(filename, "wb"))) {
        logg(LOGG_ERROR, "Can't open %s for writing\n", filename);
        if (write_stdin_failure_report(opts, engine, CL_ECREAT) != 0)
            info.errors++;
        free(filename);
        return 2;
    }

    while ((bread = fread(buff, 1, FILEBUFF, stdin))) {
        bool size_overflow = UINT64_MAX - fsize < (uint64_t)bread;
        bool file_over_limit = maxfilesize != 0 &&
                               (fsize > maxfilesize || (uint64_t)bread > maxfilesize - fsize);
        bool temporary_over_limit = maxtemporarysize != 0 &&
                                    (fsize > maxtemporarysize || (uint64_t)bread > maxtemporarysize - fsize);

        if (size_overflow || file_over_limit || temporary_over_limit) {
            if (size_overflow || temporary_over_limit) {
                logg(LOGG_ERROR, "stdin exceeds MaxTemporarySize; refusing to stage more input\n");
                ret = CL_ERESOURCE;
            } else {
                logg(LOGG_ERROR, "stdin exceeds MaxFileSize; refusing to scan a partial prefix\n");
                ret = CL_EMAXSIZE;
            }
            if (ret == CL_EMAXSIZE && maxfilesize != 0 && maxfilesize < (uint64_t)INT64_MAX &&
                maxfilesize + 1 <= maxtemporarysize) {
                if (ftruncate(fileno(fs), (off_t)(maxfilesize + 1)) == -1)
                    logg(LOGG_DEBUG, "Unable to materialize the over-limit sentinel: %s\n", strerror(errno));
                else {
                    over_limit_sentinel = true;
                    staged_size = maxfilesize + 1;
                }
            }
            if (fclose(fs) != 0) {
                logg(LOGG_ERROR, "Can't close stdin temporary file: %s\n", strerror(errno));
                if (write_stdin_failure_report(opts, engine, CL_EREAD) != 0)
                    info.errors++;
                unlink(filename);
                free(filename);
                return 2;
            }
            if (over_limit_sentinel) {
                ret = cli_scanfile_ex2_with_temporary_bytes(
                    filename,
                    &verdict,
                    &alert_name,
                    &info.bytes_scanned,
                    engine,
                    options,
                    &data,
                    hash_hint,
                    hash_out,
                    hash_alg,
                    file_type_hint,
                    file_type_out,
                    staged_size,
                    &report);
                enforce_structured_completion(report, &ret, &verdict,
                                              alert_exceeds_max_enabled(options));
                if (ensure_structured_scan_report(opts, engine, "stdin", ret, verdict, alert_name, &report) != 0)
                    info.errors++;
                enforce_structured_completion(report, &ret, &verdict,
                                              alert_exceeds_max_enabled(options));
                if (write_structured_scan_report(opts, report) != 0)
                    info.errors++;
                cl_scan_report_free(report);
            } else if (write_stdin_failure_report(opts, engine, ret) != 0) {
                info.errors++;
            }
            unlink(filename);
            free(filename);
            /* The scanner API keeps the detailed library status in the
             * structured report, but clamscan exposes 1 for a detection and
             * 2 for every incomplete/error result.  This early stdin path
             * used to leak CL_EMAXSIZE (24) to the shell, unlike scanfile().
             * Preserve a real detection if the over-limit sentinel found one;
             * otherwise let scanmanager() publish the CLI error status. */
            if (verdict == CL_VERDICT_STRONG_INDICATOR ||
                verdict == CL_VERDICT_POTENTIALLY_UNWANTED) {
                info.files += 1;
                info.ifiles += 1;
                return 1;
            }
            info.errors++;
            return 2;
        }
        fsize += bread;
        if (fwrite(buff, 1, bread, fs) < bread) {
            logg(LOGG_ERROR, "Can't write to %s\n", filename);
            ret = CL_EWRITE;
            if (fclose(fs) != 0)
                ret = CL_EREAD;
            if (write_stdin_failure_report(opts, engine, ret) != 0)
                info.errors++;
            unlink(filename);
            free(filename);
            return 2;
        }
    }

    if (ferror(stdin)) {
        logg(LOGG_ERROR, "Error reading stdin\n");
        ret = CL_EREAD;
        if (fclose(fs) != 0)
            ret = CL_EREAD;
        if (write_stdin_failure_report(opts, engine, ret) != 0)
            info.errors++;
        unlink(filename);
        free(filename);
        return 2;
    }

    if (fclose(fs) != 0) {
        logg(LOGG_ERROR, "Can't close stdin temporary file: %s\n", strerror(errno));
        if (write_stdin_failure_report(opts, engine, CL_EREAD) != 0)
            info.errors++;
        unlink(filename);
        free(filename);
        return 2;
    }

    if ((opt = optget(opts, "hash-alg"))->enabled) {
        hash_alg = opt->strarg;
    }
    if ((opt = optget(opts, "hash-hint"))->enabled) {
        hash_hint = opt->strarg;
    }
    if ((opt = optget(opts, "log-hash"))->enabled) {
        hash_out = &hash;
    }
    if ((opt = optget(opts, "file-type-hint"))->enabled) {
        file_type_hint = opt->strarg;
    }
    if ((opt = optget(opts, "log-file-type"))->enabled) {
        file_type_out = &file_type;
    }

    logg(LOGG_DEBUG, "Scanning %s\n", filename);

    info.bytes_read += fsize;

    ret = cli_scanfile_ex2_with_temporary_bytes(
        filename,
        &verdict,
        &alert_name,
        &info.bytes_scanned,
        engine,
        options,
        &data,
        hash_hint,
        hash_out,
        hash_alg,
        file_type_hint,
        file_type_out,
        fsize,
        &report);

    enforce_structured_completion(report, &ret, &verdict,
                                  alert_exceeds_max_enabled(options));
    if (ensure_structured_scan_report(opts, engine, "stdin", ret, verdict, alert_name, &report) != 0)
        info.errors++;
    enforce_structured_completion(report, &ret, &verdict,
                                  alert_exceeds_max_enabled(options));
    if (write_structured_scan_report(opts, report) != 0)
        info.errors++;

    switch (verdict) {
        case CL_VERDICT_NOTHING_FOUND: {
            if (CL_SUCCESS == ret) {
                if (!printinfected) {
                    mprintf(LOGG_INFO, "stdin: OK\n");
                }
                info.files++;
            } else {
                if (!printinfected) {
                    logg(LOGG_INFO, "stdin: %s ERROR\n", cl_strerror(ret));
                }
                info.errors++;
            }
        } break;

        case CL_VERDICT_TRUSTED: {
            // TODO: Option to print "TRUSTED" verdict instead of "OK"?
            if (CL_SUCCESS == ret) {
                if (!printinfected) {
                    mprintf(LOGG_INFO, "stdin: OK\n");
                }
                info.files++;
            } else {
                if (!printinfected)
                    logg(LOGG_INFO, "stdin: %s ERROR\n", cl_strerror(ret));
                info.errors++;
            }
        } break;

        case CL_VERDICT_STRONG_INDICATOR:
        case CL_VERDICT_POTENTIALLY_UNWANTED: {
            info.files++;
            info.ifiles++;

            if (bell) {
                fprintf(stderr, "\007");
            }
        } break;
    }

    if (NULL != hash) {
        if (hash_alg == NULL) {
            // libclamav defaults to sha2-256
            hash_alg = "sha2-256";
        }
        logg(LOGG_INFO, "%s FileHash: %s (%s)\n", filename, hash, hash_alg);
    }

    if (NULL != file_type) {
        logg(LOGG_INFO, "%s FileType: %s\n", filename, file_type);
    }

    if (NULL != hash) {
        free(hash);
    }

    if (NULL != file_type) {
        free(file_type);
    }

    cl_scan_report_free(report);

    unlink(filename);
    free(filename);
    return ret;
}

struct sigload_progress {
    time_t startTime;
    time_t lastRunTime;
    uint8_t bComplete;
};

struct engine_compile_progress {
    time_t startTime;
    time_t lastRunTime;
    uint8_t bComplete;
};

struct engine_free_progress {
    time_t startTime;
    time_t lastRunTime;
    uint8_t bComplete;
};

static void print_time(time_t seconds)
{
    if (seconds >= 3600) {
        fprintf(stdout, "%2lldh %02lldm", (long long)seconds / 3600, ((long long)seconds % 3600) / 60);
    } else if (seconds >= 60) {
        fprintf(stdout, "%2lldm %02llds", (long long)seconds / 60, (long long)seconds % 60);
    } else {
        fprintf(stdout, "%3llds", (long long)seconds);
    }
}

static void print_num_sigs(size_t sigs, int bPad)
{
    if (sigs >= (1000 * 1000)) {
        const char *format = bPad ? "%7.02fM" : "%.02fM";
        double megasigs    = sigs / (double)(1000 * 1000);
        fprintf(stdout, format, megasigs);
    } else if (sigs >= 1000) {
        const char *format = bPad ? "%7.02fK" : "%.02fK";
        double kilosigs    = sigs / (double)(1000);
        fprintf(stdout, format, kilosigs);
    } else {
        const char *format = bPad ? "%8zu" : "%zu";
        fprintf(stdout, format, sigs);
    }
}

/**
 * @brief Progress callback for sig-load
 *
 * @param total_items   Total number of items
 * @param now_completed Number of items completed
 * @param context       Opaque application provided data; This maps to sigload_progress
 */
static cl_error_t sigload_callback(size_t total_items, size_t now_completed, void *context)
{
    time_t curtime = 0;
    time_t remtime = 0;

    struct sigload_progress *sigloadProgress = (struct sigload_progress *)context;

    uint32_t i             = 0;
    uint32_t totalNumDots  = 25;
    uint32_t numDots       = 0;
    double fraction_loaded = 0.0;

    if ((total_items <= 0) || (sigloadProgress->bComplete)) {
        return CL_SUCCESS;
    }

    fraction_loaded = (double)now_completed / (double)total_items;
    numDots         = round(fraction_loaded * totalNumDots);

    if (0 == sigloadProgress->startTime) {
        sigloadProgress->startTime = time(0);
    }
    curtime = time(0) - sigloadProgress->startTime;

    sigloadProgress->lastRunTime = curtime;

#ifndef _WIN32
    fprintf(stdout, "\e[?7l");
#endif
    if (fraction_loaded <= 0.0) {
        fprintf(stdout, "Loading:   ");
        print_time(curtime);
        fprintf(stdout, "               ");
    } else {
        remtime = (curtime / fraction_loaded) - curtime;
        fprintf(stdout, "Loading:   ");
        print_time(curtime);
        fprintf(stdout, ", ETA: ");
        print_time(remtime);
        fprintf(stdout, " ");
    }

    fprintf(stdout, "[");
    if (numDots > 0) {
        if (numDots > 1) {
            for (i = 0; i < numDots - 1; i++) {
                fprintf(stdout, "=");
            }
        }
        fprintf(stdout, ">");
        i++;
    }
    for (; i < totalNumDots; i++) {
        fprintf(stdout, " ");
    }

    fprintf(stdout, "] ");

    print_num_sigs(now_completed, 1);
    fprintf(stdout, "/");
    print_num_sigs(total_items, 0);
    fprintf(stdout, " sigs    ");

    if (now_completed < total_items) {
        fprintf(stdout, "\r");
    } else {
        fprintf(stdout, "\n");
        sigloadProgress->bComplete = 1;
    }
#ifndef _WIN32
    fprintf(stdout, "\e[?7h");
#endif
    fflush(stdout);

    return CL_SUCCESS;
}

/**
 * @brief Progress callback for sig-load
 *
 * @param total_items   Total number of items
 * @param now_completed Number of items completed
 * @param context       Opaque application provided data; This maps to engine_compile_progress
 */
static cl_error_t engine_compile_callback(size_t total_items, size_t now_completed, void *context)
{
    time_t curtime = 0;
    time_t remtime = 0;

    struct engine_compile_progress *engineCompileProgress = (struct engine_compile_progress *)context;

    uint32_t i               = 0;
    uint32_t totalNumDots    = 25;
    uint32_t numDots         = 0;
    double fraction_compiled = 0.0;

    if ((total_items <= 0) || (engineCompileProgress->bComplete)) {
        return CL_SUCCESS;
    }

    fraction_compiled = (double)now_completed / (double)total_items;
    numDots           = round(fraction_compiled * totalNumDots);

    if (0 == engineCompileProgress->startTime) {
        engineCompileProgress->startTime = time(0);
    }
    curtime = time(0) - engineCompileProgress->startTime;

    engineCompileProgress->lastRunTime = curtime;

#ifndef _WIN32
    fprintf(stdout, "\e[?7l");
#endif
    if (fraction_compiled <= 0.0) {
        fprintf(stdout, "Compiling: ");
        print_time(curtime);
        fprintf(stdout, "               ");
    } else {
        remtime = (curtime / fraction_compiled) - curtime;
        fprintf(stdout, "Compiling: ");
        print_time(curtime);
        fprintf(stdout, ", ETA: ");
        print_time(remtime);
        fprintf(stdout, " ");
    }

    fprintf(stdout, "[");
    if (numDots > 0) {
        if (numDots > 1) {
            for (i = 0; i < numDots - 1; i++) {
                fprintf(stdout, "=");
            }
        }
        fprintf(stdout, ">");
        i++;
    }
    for (; i < totalNumDots; i++) {
        fprintf(stdout, " ");
    }

    fprintf(stdout, "] ");

    print_num_sigs(now_completed, 1);
    fprintf(stdout, "/");
    print_num_sigs(total_items, 0);
    fprintf(stdout, " tasks ");

    if (now_completed < total_items) {
        fprintf(stdout, "\r");
    } else {
        fprintf(stdout, "\n");
        engineCompileProgress->bComplete = 1;
    }
#ifndef _WIN32
    fprintf(stdout, "\e[?7h");
#endif
    fflush(stdout);

    return CL_SUCCESS;
}

#ifdef ENABLE_ENGINE_FREE_PROGRESSBAR
/**
 * @brief Progress callback for sig-load
 *
 * @param total_items   Total number of items
 * @param now_completed Number of items completed
 * @param context       Opaque application provided data; This maps to engine_free_progress
 */
static cl_error_t engine_free_callback(size_t total_items, size_t now_completed, void *context)
{
    time_t curtime = 0;

    struct engine_free_progress *engineFreeProgress = (struct engine_free_progress *)context;

    uint32_t i            = 0;
    uint32_t totalNumDots = 10;
    uint32_t numDots      = 0;
    double fraction_freed = 0.0;

    if ((total_items <= 0) || (engineFreeProgress->bComplete)) {
        return CL_SUCCESS;
    }

    fraction_freed = (double)now_completed / (double)total_items;
    numDots        = round(fraction_freed * totalNumDots);

    if (0 == engineFreeProgress->startTime) {
        engineFreeProgress->startTime = time(0);
    }
    curtime = time(0) - engineFreeProgress->startTime;

    engineFreeProgress->lastRunTime = curtime;

#ifndef _WIN32
    fprintf(stdout, "\e[?7l");
#endif
    fprintf(stdout, "Unloading");

    if (numDots > 0) {
        if (numDots > 1) {
            for (i = 0; i < numDots - 1; i++) {
                fprintf(stdout, ".");
            }
        }
        i++;
    }
    for (; i < totalNumDots; i++) {
        fprintf(stdout, " ");
    }

    fprintf(stdout, " ");

    print_num_sigs(now_completed, 1);
    fprintf(stdout, "/");
    print_num_sigs(total_items, 0);
    fprintf(stdout, " tasks ");

    if (now_completed < total_items) {
        fprintf(stdout, "\r");
    } else {
        fprintf(stdout, "\n");
        engineFreeProgress->bComplete = 1;
    }
#ifndef _WIN32
    fprintf(stdout, "\e[?7h");
#endif
    fflush(stdout);

    return CL_SUCCESS;
}
#endif

#ifdef _WIN32
static int scan_memory(struct cl_engine *engine, const struct optstruct *opts, struct cl_scan_options *options)
{
    int ret = 0;
    struct mem_info minfo;

    minfo.d             = 0;
    minfo.files         = info.files;
    minfo.ifiles        = info.ifiles;
    minfo.bytes_scanned = info.bytes_scanned;
    minfo.engine        = engine;
    minfo.opts          = opts;
    minfo.options       = options;
    ret                 = scanmem(&minfo);

    info.files         = minfo.files;
    info.ifiles        = minfo.ifiles;
    info.bytes_scanned = minfo.bytes_scanned;

    return ret;
}
#endif

/**
 * @brief Scan the files from the --file-list option, or scan the files listed as individual arguments.
 *
 * If the user uses both --file-list <LISTFILE> AND one or more files, then clam will only
 * scan the files listed in the LISTFILE and emit a warning about not scanning the other file parameters.
 *
 * @param opts
 * @param options
 * @return int
 */
static int scan_files(struct cl_engine *engine, const struct optstruct *opts, struct cl_scan_options *options,
                      unsigned int dirlnk, unsigned int filelnk)
{
    int ret = 0;
    const char *filename;
    char *file;
    STATBUF sb;

    if (optget(opts, "file-list")->enabled && opts->filename) {
        logg(LOGG_WARNING, "Only scanning files from --file-list (files passed at cmdline are ignored)\n");
    }

#ifdef _WIN32
    /* scan first memory if requested */
    if (optget(opts, "memory")->enabled) {
        ret = scan_memory(engine, opts, options);
    }
#endif

    while ((filename = filelist(opts, &ret))) {
        file = strdup(filename);
        if (NULL == file) {
            logg(LOGG_ERROR, "Unable to allocate a scan path for %s\n", filename);
            if (write_input_failure_report(opts, engine, filename, CL_EMEM) != 0)
                info.errors++;
            info.errors++;
            ret = 2;
            continue;
        }
        if (!strcmp(file, "-")) {
            /* scan data from stdin */
            ret = scanstdin(engine, opts, options);
        } else if (LSTAT(file, &sb) == -1) {
            /* Can't access the file */
            perror(file);
            logg(LOGG_WARNING, "%s: Can't access file\n", file);
            if (write_input_failure_report(opts, engine, file, CL_ESTAT) != 0)
                info.errors++;
            info.errors++;
            ret = 2;
        } else {
            /* Can access the file. Now have to identify what type of file it is */
            int i;
            for (i = strlen(file) - 1; i > 0; i--) {
                if (file[i] == *PATHSEP) {
                    file[i] = 0;
                } else {
                    break;
                }
            }

            if (S_ISLNK(sb.st_mode)) {
                /* found a link */
                if (dirlnk == 0 && filelnk == 0) {
                    /* don't follow links */
                    if (!printinfected) {
                        logg(LOGG_INFO, "%s: Symbolic link\n", file);
                    }
                } else if (CLAMSTAT(file, &sb) != -1) {
                    /* maybe follow links */
                    if (S_ISREG(sb.st_mode) && filelnk) {
                        /* follow file links */
                        scanfile(file, engine, opts, options);
                    } else if (S_ISDIR(sb.st_mode) && dirlnk) {
                        /* follow directory links */
                        scandirs(file, engine, opts, options, 1, sb.st_dev);
                    } else {
                        if (!printinfected) {
                            logg(LOGG_INFO, "%s: Symbolic link\n", file);
                        }
                    }
                } else {
                    logg(LOGG_ERROR, "%s: Can't inspect symbolic link target\n", file);
                    if (write_input_failure_report(opts, engine, file, CL_ESTAT) != 0)
                        info.errors++;
                    info.errors++;
                    ret = 2;
                }
            } else if (S_ISREG(sb.st_mode)) {
                /* Found a file, scan it. */
                scanfile(file, engine, opts, options);
            } else if (S_ISDIR(sb.st_mode)) {
                /* Found a directory, scan it. */
                scandirs(file, engine, opts, options, 1, sb.st_dev);
            } else {
                logg(LOGG_WARNING, "%s: Not supported file type\n", file);
                if (write_input_failure_report(opts, engine, file, CL_EARG) != 0)
                    info.errors++;
                info.errors++;
                ret = 2;
            }
        }

        free(file);
    }

    return ret;
}

static int append_pua_category(char **buffer, size_t *used, const char *category)
{
    char *resized;
    size_t category_len, required;

    if (buffer == NULL || used == NULL || category == NULL)
        return -1;

    category_len = strlen(category);
    if (*used > SIZE_MAX - 3 || category_len > SIZE_MAX - *used - 3)
        return -1;

    required = *used + category_len + 3;
    resized  = realloc(*buffer, required);
    if (resized == NULL)
        return -1;

    resized[*used] = '.';
    memcpy(resized + *used + 1, category, category_len);
    *used += category_len + 1;
    resized[*used] = '\0';
    *buffer        = resized;
    return 0;
}

int scanmanager(const struct optstruct *opts)
{
    int ret = 0;
    size_t i;
    struct cl_scan_options options;
    unsigned int dboptions = 0, dirlnk = 1, filelnk = 1;
    struct cl_engine *engine = NULL;
    STATBUF sb;
    char *pua_cats = NULL;
    const struct optstruct *opt;
#ifndef _WIN32
    struct rlimit rlim;
#endif
    struct sigload_progress sigload_progress_ctx               = {0};
    struct engine_compile_progress engine_compile_progress_ctx = {0};
#ifdef ENABLE_ENGINE_FREE_PROGRESSBAR
    struct engine_free_progress engine_free_progress_ctx = {0};
#endif

    char *cvdcertsdir = NULL;
    STATBUF statbuf;
#ifdef C_LINUX
    struct ram_consumed_cli consumed = {0};
#ifdef CLAMAV_RAM_DB_LOAD_ATTESTATION
    struct ram_db_load_attestation database_load_attestation = {0};
#endif
    cl_scan_report_t *consumed_failure_report = NULL;
#endif

    /* Initialize scan options struct */
    memset(&options, 0, sizeof(struct cl_scan_options));
#ifdef C_LINUX
    consumed.fd = -1;
    consumed.ack_fd = -1;
    consumed.namespace_fd = -1;
    consumed.domain_fd = -1;
    consumed.engine_gate_fd = -1;
    consumed.lease_fd = -1;
    consumed.failure_status = CL_ERROR;
    consumed.failure_reason = "consumed RAM CLI engine/options setup failed";
    consumed.requested = ram_consumed_requested(opts);
    if (consumed.requested) {
        if ((optget(opts, "ram-engine-gate-fd")->active ||
             optget(opts, "ram-engine-gate-nonce")->active)
                ? (ram_consumed_prepare_claim(opts, &consumed) != 0 ||
                   ram_engine_gate_prepare(&consumed) != 0)
                : ram_consumed_prepare(opts, &consumed) != 0) {
            ret = 2;
            goto done;
        }
        /* Consumed input requires ZIP child residency guards. The matcher
         * selects its RAM PCRE subject budget from the trusted consumed scan
         * profile and consumed root context; this environment only enables
         * ZIP residency guards.
         * Do not enable VIRTUAL_SCRIPT: normalized output must be materialized.
         * Only this process environment changes, before cl_init/engine/threads;
         * parser options remain unchanged. Direct library entry carries the
         * same trusted profile in its scan context and does not rely on this
         * CLI environment for the PCRE budget. */
        if (setenv("CLAMAV_RAM_RESIDENT_ZIP", "1", 1) != 0) {
            ram_consumed_fail(&consumed, CL_ERESOURCE,
                              "cannot establish process-local consumed RAM ZIP residency guard");
            ret = 2;
            goto done;
        }
    }
#endif

    dirlnk = optget(opts, "follow-dir-symlinks")->numarg;
    if (dirlnk > 2) {
        logg(LOGG_ERROR, "--follow-dir-symlinks: Invalid argument\n");
        ret = 2;
        goto done;
    }

    filelnk = optget(opts, "follow-file-symlinks")->numarg;
    if (filelnk > 2) {
        logg(LOGG_ERROR, "--follow-file-symlinks: Invalid argument\n");
        ret = 2;
        goto done;
    }

    if (optget(opts, "yara-rules")->enabled) {
        char *p = optget(opts, "yara-rules")->strarg;
        if (strcmp(p, "yes")) {
            if (!strcmp(p, "only"))
                dboptions |= CL_DB_YARA_ONLY;
            else if (!strcmp(p, "no"))
                dboptions |= CL_DB_YARA_EXCLUDE;
        }
    }

    if (optget(opts, "phishing-sigs")->enabled)
        dboptions |= CL_DB_PHISHING;

    if (optget(opts, "official-db-only")->enabled)
        dboptions |= CL_DB_OFFICIAL_ONLY;

    if (optget(opts, "phishing-scan-urls")->enabled)
        dboptions |= CL_DB_PHISHING_URLS;

    if (optget(opts, "bytecode")->enabled)
        dboptions |= CL_DB_BYTECODE;

    if ((ret = cl_init(CL_INIT_DEFAULT))) {
        logg(LOGG_ERROR, "Can't initialize libclamav: %s\n", cl_strerror(ret));
        ret = 2;
        goto done;
    }

    if (!(engine = cl_engine_new())) {
        logg(LOGG_ERROR, "Can't initialize antivirus engine\n");
        ret = 2;
        goto done;
    }

    cl_engine_set_clcb_virus_found(engine, clamscan_virus_found_cb);

#ifdef C_LINUX
#ifdef CLAMAV_RAM_DB_LOAD_ATTESTATION
    if (consumed.requested) {
        if (!ram_db_load_attestation_begin(&database_load_attestation)) {
            logg(LOGG_ERROR, "Can't initialize non-filtering database-load attestation\n");
            ret = 2;
            goto done;
        }
        cl_engine_set_clcb_sigload(engine, ram_db_load_attestation_callback,
                                   &database_load_attestation);
    }
#endif
#endif

    if (isatty(fileno(stdout)) &&
        !optget(opts, "debug")->enabled &&
        !optget(opts, "quiet")->enabled &&
        !optget(opts, "infected")->enabled &&
        !optget(opts, "no-summary")->enabled) {
        /* set progress callbacks */
        cl_engine_set_clcb_sigload_progress(engine, sigload_callback, &sigload_progress_ctx);
        cl_engine_set_clcb_engine_compile_progress(engine, engine_compile_callback, &engine_compile_progress_ctx);
#ifdef ENABLE_ENGINE_FREE_PROGRESSBAR
        cl_engine_set_clcb_engine_free_progress(engine, engine_free_callback, &engine_free_progress_ctx);
#endif
    }

    if ((opt = optget(opts, "cache-size"))->enabled)
        cl_engine_set_num(engine, CL_ENGINE_CACHE_SIZE, opt->numarg);
    if (optget(opts, "disable-cache")->enabled)
        cl_engine_set_num(engine, CL_ENGINE_DISABLE_CACHE, 1);

    if (optget(opts, "detect-pua")->enabled) {
        dboptions |= CL_DB_PUA;
        if ((opt = optget(opts, "exclude-pua"))->enabled) {
            dboptions |= CL_DB_PUA_EXCLUDE;
            i = 0;
            while (opt) {
                if (append_pua_category(&pua_cats, &i, opt->strarg) != 0) {
                    logg(LOGG_ERROR, "Can't allocate or represent PUA categories\n");
                    free(pua_cats);
                    ret = 2;
                    goto done;
                }
                opt = opt->nextarg;
            }
            if (append_pua_category(&pua_cats, &i, "") != 0) {
                logg(LOGG_ERROR, "Can't terminate PUA categories\n");
                free(pua_cats);
                ret = 2;
                goto done;
            }
        }

        if ((opt = optget(opts, "include-pua"))->enabled) {
            if (pua_cats) {
                logg(LOGG_ERROR, "--exclude-pua and --include-pua cannot be used at the same time\n");

                free(pua_cats);
                ret = 2;
                goto done;
            }

            dboptions |= CL_DB_PUA_INCLUDE;
            i = 0;
            while (opt) {
                if (append_pua_category(&pua_cats, &i, opt->strarg) != 0) {
                    logg(LOGG_ERROR, "Can't allocate or represent PUA categories\n");
                    free(pua_cats);
                    ret = 2;
                    goto done;
                }
                opt = opt->nextarg;
            }
            if (append_pua_category(&pua_cats, &i, "") != 0) {
                logg(LOGG_ERROR, "Can't terminate PUA categories\n");
                free(pua_cats);
                ret = 2;
                goto done;
            }
        }

        if (pua_cats) {
            if ((ret = cl_engine_set_str(engine, CL_ENGINE_PUA_CATEGORIES, pua_cats))) {
                logg(LOGG_ERROR, "cli_engine_set_str(CL_ENGINE_PUA_CATEGORIES) failed: %s\n", cl_strerror(ret));

                free(pua_cats);
                ret = 2;
                goto done;
            }

            free(pua_cats);
        }
    }

    if (optget(opts, "dev-ac-only")->enabled)
        cl_engine_set_num(engine, CL_ENGINE_AC_ONLY, 1);

    if (optget(opts, "dev-ac-depth")->enabled)
        cl_engine_set_num(engine, CL_ENGINE_AC_MAXDEPTH, optget(opts, "dev-ac-depth")->numarg);

    if (optget(opts, "leave-temps")->enabled) {
        /* Set the engine to keep temporary files */
        cl_engine_set_num(engine, CL_ENGINE_KEEPTMP, 1);
        /* Also set the engine to create temporary directory structure */
        cl_engine_set_num(engine, CL_ENGINE_TMPDIR_RECURSION, 1);
    }

    if (optget(opts, "force-to-disk")->enabled)
        cl_engine_set_num(engine, CL_ENGINE_FORCETODISK, 1);

    if (optget(opts, "bytecode-unsigned")->enabled)
        dboptions |= CL_DB_BYTECODE_UNSIGNED;

    if ((opt = optget(opts, "bytecode-timeout"))->enabled)
        cl_engine_set_num(engine, CL_ENGINE_BYTECODE_TIMEOUT, opt->numarg);

    if (optget(opts, "nocerts")->enabled)
        cl_engine_set_num(engine, CL_ENGINE_DISABLE_PE_CERTS, 1);

    if (optget(opts, "dumpcerts")->enabled)
        cl_engine_set_num(engine, CL_ENGINE_PE_DUMPCERTS, 1);

    if ((opt = optget(opts, "bytecode-mode"))->enabled) {
        enum bytecode_mode mode;

        if (!strcmp(opt->strarg, "ForceJIT"))
            mode = CL_BYTECODE_MODE_JIT;
        else if (!strcmp(opt->strarg, "ForceInterpreter"))
            mode = CL_BYTECODE_MODE_INTERPRETER;
        else if (!strcmp(opt->strarg, "Test"))
            mode = CL_BYTECODE_MODE_TEST;
        else
            mode = CL_BYTECODE_MODE_AUTO;

        cl_engine_set_num(engine, CL_ENGINE_BYTECODE_MODE, mode);
    }

    if ((opt = optget(opts, "statistics"))->enabled) {
        while (opt) {
            if (!strcasecmp(opt->strarg, "bytecode")) {
                dboptions |= CL_DB_BYTECODE_STATS;
            } else if (!strcasecmp(opt->strarg, "pcre")) {
                dboptions |= CL_DB_PCRE_STATS;
            }
            opt = opt->nextarg;
        }
    }

    if (optget(opts, "fips-limits")->enabled) {
        dboptions |= CL_DB_FIPS_LIMITS;
        cl_engine_set_num(engine, CL_ENGINE_FIPS_LIMITS, 1);
    }

    if (optget(opts, "gen-json")->enabled) {
        options.general |= CL_SCAN_GENERAL_COLLECT_METADATA;
    }

    if (optget(opts, "json-store-html-uris")->enabled) {
        options.general |= CL_SCAN_GENERAL_STORE_HTML_URIS;
    }

    if (optget(opts, "json-store-pdf-uris")->enabled) {
        options.general |= CL_SCAN_GENERAL_STORE_PDF_URIS;
    }

    if (optget(opts, "json-store-extra-hashes")->enabled) {
        options.general |= CL_SCAN_GENERAL_STORE_EXTRA_HASHES;
    }

    if ((opt = optget(opts, "tempdir"))->enabled) {
        if ((ret = cl_engine_set_str(engine, CL_ENGINE_TMPDIR, opt->strarg))) {
            logg(LOGG_ERROR, "cli_engine_set_str(CL_ENGINE_TMPDIR) failed: %s\n", cl_strerror(ret));

            ret = 2;
            goto done;
        }
    }

    cvdcertsdir = optget(opts, "cvdcertsdir")->strarg;
    if (NULL != cvdcertsdir) {
        // Command line option must override the engine defaults
        // (which would've used the env var or hardcoded path)
        if (LSTAT(cvdcertsdir, &statbuf) == -1) {
            logg(LOGG_ERROR,
                 "ClamAV CA certificates directory is missing: %s"
                 " - It should have been provided as a part of installation.\n",
                 cvdcertsdir);
            ret = 2;
            goto done;
        }

        if ((ret = cl_engine_set_str(engine, CL_ENGINE_CVDCERTSDIR, cvdcertsdir))) {
            logg(LOGG_ERROR, "cli_engine_set_str(CL_ENGINE_CVDCERTSDIR) failed: %s\n", cl_strerror(ret));
            ret = 2;
            goto done;
        }
    }

    if ((opt = optget(opts, "database"))->active) {
        while (opt) {
            if (optget(opts, "fail-if-cvd-older-than")->enabled) {
                if (LSTAT(opt->strarg, &sb) == -1) {
                    logg(LOGG_ERROR, "Can't access database directory/file: %s\n", opt->strarg);
                    ret = 2;
                    goto done;
                }
                if (!S_ISDIR(sb.st_mode) && !CLI_DBEXT_SIGNATURE(opt->strarg)) {
                    opt = opt->nextarg;
                    continue;
                }
                if (check_if_cvd_outdated(opt->strarg, optget(opts, "fail-if-cvd-older-than")->numarg) != CL_SUCCESS) {
                    ret = 2;
                    goto done;
                }
            }

            if ((ret = cl_load(opt->strarg, engine, &info.sigs, dboptions))) {
                logg(LOGG_ERROR, "%s\n", cl_strerror(ret));

                ret = 2;
                goto done;
            }

            opt = opt->nextarg;
        }
    } else {
        char *dbdir = freshdbdir();

        if (optget(opts, "fail-if-cvd-older-than")->enabled) {
            if (check_if_cvd_outdated(dbdir, optget(opts, "fail-if-cvd-older-than")->numarg) != CL_SUCCESS) {
                ret = 2;
                goto done;
            }
        }

        if ((ret = cl_load(dbdir, engine, &info.sigs, dboptions))) {
            logg(LOGG_ERROR, "%s\n", cl_strerror(ret));

            free(dbdir);
            ret = 2;
            goto done;
        }

        free(dbdir);
    }

#ifdef C_LINUX
#ifdef CLAMAV_RAM_DB_LOAD_ATTESTATION
    if (consumed.requested &&
        !ram_db_load_attestation_log(&database_load_attestation, info.sigs)) {
        logg(LOGG_ERROR, "Database-load attestation failed; refusing consumed-RAM scan\n");
        ret = 2;
        goto done;
    }
#endif
#endif

    /* pcre engine limits - required for cl_engine_compile */
    if ((opt = optget(opts, "pcre-match-limit"))->active) {
        if ((ret = cl_engine_set_num(engine, CL_ENGINE_PCRE_MATCH_LIMIT, opt->numarg))) {
            logg(LOGG_ERROR, "cli_engine_set_num(CL_ENGINE_PCRE_MATCH_LIMIT) failed: %s\n", cl_strerror(ret));
            ret = 2;
            goto done;
        }
    }

    if ((opt = optget(opts, "pcre-recmatch-limit"))->active) {
        if ((ret = cl_engine_set_num(engine, CL_ENGINE_PCRE_RECMATCH_LIMIT, opt->numarg))) {
            logg(LOGG_ERROR, "cli_engine_set_num(CL_ENGINE_PCRE_RECMATCH_LIMIT) failed: %s\n", cl_strerror(ret));
            ret = 2;
            goto done;
        }
    }

    if ((ret = cl_engine_compile(engine)) != 0) {
        logg(LOGG_ERROR, "Database initialization error: %s\n", cl_strerror(ret));
        ret = 2;
        goto done;
    }

    if (isatty(fileno(stdout)) &&
        !optget(opts, "debug")->enabled &&
        !optget(opts, "quiet")->enabled &&
        !optget(opts, "infected")->enabled &&
        !optget(opts, "no-summary")->enabled) {
        /* For a space after the progress bars */
        logg(LOGG_INFO, "\n");
    }

    if (optget(opts, "archive-verbose")->enabled) {
        cl_engine_set_clcb_meta(engine, meta);
        cl_engine_set_clcb_pre_cache(engine, pre);
        cl_engine_set_clcb_post_scan(engine, post);
    }

    /* set limits */

    /* TODO: Remove deprecated option in a future feature release */
    if ((opt = optget(opts, "timelimit"))->active) {
        if ((ret = cl_engine_set_num(engine, CL_ENGINE_MAX_SCANTIME, opt->numarg))) {
            logg(LOGG_ERROR, "cli_engine_set_num(CL_ENGINE_MAX_SCANTIME) failed: %s\n", cl_strerror(ret));
            ret = 2;
            goto done;
        }
    }
    if ((opt = optget(opts, "max-scantime"))->active) {
        if ((ret = cl_engine_set_num(engine, CL_ENGINE_MAX_SCANTIME, opt->numarg))) {
            logg(LOGG_ERROR, "cli_engine_set_num(CL_ENGINE_MAX_SCANTIME) failed: %s\n", cl_strerror(ret));
            ret = 2;
            goto done;
        }
    }

    if ((opt = optget(opts, "max-scansize"))->active) {
        if ((ret = cl_engine_set_num(engine, CL_ENGINE_MAX_SCANSIZE, opt->numarg))) {
            logg(LOGG_ERROR, "cli_engine_set_num(CL_ENGINE_MAX_SCANSIZE) failed: %s\n", cl_strerror(ret));
            ret = 2;
            goto done;
        }
    }

    if ((opt = optget(opts, "max-matcher-work"))->active) {
        if ((ret = cl_engine_set_num(engine, CL_ENGINE_MAX_MATCHER_WORK, opt->numarg))) {
            logg(LOGG_ERROR, "cli_engine_set_num(CL_ENGINE_MAX_MATCHER_WORK) failed: %s\n", cl_strerror(ret));
            ret = 2;
            goto done;
        }
    }

    if ((opt = optget(opts, "max-temporary-size"))->active) {
        if ((ret = cl_engine_set_num(engine, CL_ENGINE_MAX_TEMPORARY_SIZE, opt->numarg))) {
            logg(LOGG_ERROR, "cli_engine_set_num(CL_ENGINE_MAX_TEMPORARY_SIZE) failed: %s\n", cl_strerror(ret));
            ret = 2;
            goto done;
        }
    }

    if ((opt = optget(opts, "max-contiguous-size"))->active) {
        if ((ret = cl_engine_set_num(engine, CL_ENGINE_MAX_CONTIGUOUS_SIZE, opt->numarg))) {
            logg(LOGG_ERROR, "cli_engine_set_num(CL_ENGINE_MAX_CONTIGUOUS_SIZE) failed: %s\n", cl_strerror(ret));
            ret = 2;
            goto done;
        }
    }

    if ((opt = optget(opts, "max-filesize"))->active) {
        if ((ret = cl_engine_set_num(engine, CL_ENGINE_MAX_FILESIZE, opt->numarg))) {
            logg(LOGG_ERROR, "cli_engine_set_num(CL_ENGINE_MAX_FILESIZE) failed: %s\n", cl_strerror(ret));
            ret = 2;
            goto done;
        }
    }

#ifndef _WIN32
    if (getrlimit(RLIMIT_FSIZE, &rlim) == 0) {
        if (rlim.rlim_cur < (rlim_t)cl_engine_get_num(engine, CL_ENGINE_MAX_FILESIZE, NULL))
            logg(LOGG_WARNING, "System limit for file size is lower than engine->maxfilesize\n");
        if (rlim.rlim_cur < (rlim_t)cl_engine_get_num(engine, CL_ENGINE_MAX_SCANSIZE, NULL))
            logg(LOGG_WARNING, "System limit for file size is lower than engine->maxscansize\n");
    } else {
        logg(LOGG_WARNING, "Cannot obtain resource limits for file size\n");
    }
#endif

    if ((opt = optget(opts, "max-files"))->active) {
        if ((ret = cl_engine_set_num(engine, CL_ENGINE_MAX_FILES, opt->numarg))) {
            logg(LOGG_ERROR, "cli_engine_set_num(CL_ENGINE_MAX_FILES) failed: %s\n", cl_strerror(ret));
            ret = 2;
            goto done;
        }
    }

    if ((opt = optget(opts, "max-recursion"))->active) {
        uint32_t opt_value = opt->numarg;
        if ((0 == opt_value) || (opt_value > CLI_MAX_MAXRECLEVEL)) {
            logg(LOGG_ERROR, "max-recursion set to %u, but  cannot be larger than %u, and cannot be 0.\n",
                 opt_value, CLI_MAX_MAXRECLEVEL);
            ret = 2;
            goto done;
        }
        if ((ret = cl_engine_set_num(engine, CL_ENGINE_MAX_RECURSION, opt->numarg))) {
            logg(LOGG_ERROR, "cli_engine_set_num(CL_ENGINE_MAX_RECURSION) failed: %s\n", cl_strerror(ret));
            ret = 2;
            goto done;
        }
    }

    /* Engine max sizes */

    if ((opt = optget(opts, "max-embeddedpe"))->active) {
        if ((ret = cl_engine_set_num(engine, CL_ENGINE_MAX_EMBEDDEDPE, opt->numarg))) {
            logg(LOGG_ERROR, "cli_engine_set_num(CL_ENGINE_MAX_EMBEDDEDPE) failed: %s\n", cl_strerror(ret));
            ret = 2;
            goto done;
        }
    }

    if ((opt = optget(opts, "max-htmlnormalize"))->active) {
        if ((ret = cl_engine_set_num(engine, CL_ENGINE_MAX_HTMLNORMALIZE, opt->numarg))) {
            logg(LOGG_ERROR, "cli_engine_set_num(CL_ENGINE_MAX_HTMLNORMALIZE) failed: %s\n", cl_strerror(ret));
            ret = 2;
            goto done;
        }
    }

    if ((opt = optget(opts, "max-htmlnotags"))->active) {
        if ((ret = cl_engine_set_num(engine, CL_ENGINE_MAX_HTMLNOTAGS, opt->numarg))) {
            logg(LOGG_ERROR, "cli_engine_set_num(CL_ENGINE_MAX_HTMLNOTAGS) failed: %s\n", cl_strerror(ret));
            ret = 2;
            goto done;
        }
    }

    if ((opt = optget(opts, "max-scriptnormalize"))->active) {
        if ((ret = cl_engine_set_num(engine, CL_ENGINE_MAX_SCRIPTNORMALIZE, opt->numarg))) {
            logg(LOGG_ERROR, "cli_engine_set_num(CL_ENGINE_MAX_SCRIPTNORMALIZE) failed: %s\n", cl_strerror(ret));
            ret = 2;
            goto done;
        }
    }

    if ((opt = optget(opts, "max-ziptypercg"))->active) {
        if ((ret = cl_engine_set_num(engine, CL_ENGINE_MAX_ZIPTYPERCG, opt->numarg))) {
            logg(LOGG_ERROR, "cli_engine_set_num(CL_ENGINE_MAX_ZIPTYPERCG) failed: %s\n", cl_strerror(ret));
            ret = 2;
            goto done;
        }
    }

    if ((opt = optget(opts, "max-partitions"))->active) {
        if ((ret = cl_engine_set_num(engine, CL_ENGINE_MAX_PARTITIONS, opt->numarg))) {
            logg(LOGG_ERROR, "cli_engine_set_num(CL_ENGINE_MAX_PARTITIONS) failed: %s\n", cl_strerror(ret));
            ret = 2;
            goto done;
        }
    }

    if ((opt = optget(opts, "max-iconspe"))->active) {
        if ((ret = cl_engine_set_num(engine, CL_ENGINE_MAX_ICONSPE, opt->numarg))) {
            logg(LOGG_ERROR, "cli_engine_set_num(CL_ENGINE_MAX_ICONSPE) failed: %s\n", cl_strerror(ret));
            ret = 2;
            goto done;
        }
    }

    if ((opt = optget(opts, "max-rechwp3"))->active) {
        if ((ret = cl_engine_set_num(engine, CL_ENGINE_MAX_RECHWP3, opt->numarg))) {
            logg(LOGG_ERROR, "cli_engine_set_num(CL_ENGINE_MAX_RECHWP3) failed: %s\n", cl_strerror(ret));
            ret = 2;
            goto done;
        }
    }

    if ((opt = optget(opts, "pcre-max-filesize"))->active) {
        if ((ret = cl_engine_set_num(engine, CL_ENGINE_PCRE_MAX_FILESIZE, opt->numarg))) {
            logg(LOGG_ERROR, "cli_engine_set_num(CL_ENGINE_PCRE_MAX_FILESIZE) failed: %s\n", cl_strerror(ret));
            ret = 2;
            goto done;
        }
    }

    /* set scan options */
    if (optget(opts, "allmatch")->enabled) {
        options.general |= CL_SCAN_GENERAL_ALLMATCHES;
    }

    /* TODO: Remove deprecated option in a future feature release */
    if ((optget(opts, "phishing-ssl")->enabled) ||
        (optget(opts, "alert-phishing-ssl")->enabled))
        options.heuristic |= CL_SCAN_HEURISTIC_PHISHING_SSL_MISMATCH;

    /* TODO: Remove deprecated option in a future feature release */
    if ((optget(opts, "phishing-cloak")->enabled) ||
        (optget(opts, "alert-phishing-cloak")->enabled))
        options.heuristic |= CL_SCAN_HEURISTIC_PHISHING_CLOAK;

    /* TODO: Remove deprecated option in a future feature release */
    if ((optget(opts, "partition-intersection")->enabled) ||
        (optget(opts, "alert-partition-intersection")->enabled))
        options.heuristic |= CL_SCAN_HEURISTIC_PARTITION_INTXN;

    if (optget(opts, "heuristic-scan-precedence")->enabled)
        options.general |= CL_SCAN_GENERAL_HEURISTIC_PRECEDENCE;

    if (optget(opts, "scan-archive")->enabled)
        options.parse |= CL_SCAN_PARSE_ARCHIVE;

    /* TODO: Remove deprecated option in a future feature release */
    if ((optget(opts, "detect-broken")->enabled) ||
        (optget(opts, "alert-broken")->enabled)) {
        options.heuristic |= CL_SCAN_HEURISTIC_BROKEN;
    }

    if (optget(opts, "alert-broken-media")->enabled) {
        options.heuristic |= CL_SCAN_HEURISTIC_BROKEN_MEDIA;
    }

    /* TODO: Remove deprecated option in a future feature release */
    if ((optget(opts, "block-encrypted")->enabled) ||
        (optget(opts, "alert-encrypted")->enabled)) {
        options.heuristic |= CL_SCAN_HEURISTIC_ENCRYPTED_ARCHIVE;
        options.heuristic |= CL_SCAN_HEURISTIC_ENCRYPTED_DOC;
    }

    if (optget(opts, "alert-encrypted-archive")->enabled)
        options.heuristic |= CL_SCAN_HEURISTIC_ENCRYPTED_ARCHIVE;

    if (optget(opts, "alert-encrypted-doc")->enabled)
        options.heuristic |= CL_SCAN_HEURISTIC_ENCRYPTED_DOC;

    /* TODO: Remove deprecated option in a future feature release */
    if ((optget(opts, "block-macros")->enabled) ||
        (optget(opts, "alert-macros")->enabled)) {
        options.heuristic |= CL_SCAN_HEURISTIC_MACROS;
    }

    if (optget(opts, "scan-pe")->enabled)
        options.parse |= CL_SCAN_PARSE_PE;

    if (optget(opts, "scan-elf")->enabled)
        options.parse |= CL_SCAN_PARSE_ELF;

    if (optget(opts, "scan-ole2")->enabled)
        options.parse |= CL_SCAN_PARSE_OLE2;

    if (optget(opts, "scan-pdf")->enabled)
        options.parse |= CL_SCAN_PARSE_PDF;

    if (optget(opts, "scan-swf")->enabled)
        options.parse |= CL_SCAN_PARSE_SWF;

    if (optget(opts, "scan-html")->enabled && optget(opts, "normalize")->enabled)
        options.parse |= CL_SCAN_PARSE_HTML;

    if (optget(opts, "scan-mail")->enabled)
        options.parse |= CL_SCAN_PARSE_MAIL;

    if (optget(opts, "scan-xmldocs")->enabled)
        options.parse |= CL_SCAN_PARSE_XMLDOCS;

    if (optget(opts, "scan-hwp3")->enabled)
        options.parse |= CL_SCAN_PARSE_HWP3;

    if (optget(opts, "scan-onenote")->enabled)
        options.parse |= CL_SCAN_PARSE_ONENOTE;

    if (optget(opts, "scan-image")->enabled)
        options.parse |= CL_SCAN_PARSE_IMAGE;

    if (optget(opts, "scan-image-fuzzy-hash")->enabled)
        options.parse |= CL_SCAN_PARSE_IMAGE_FUZZY_HASH;

    /* TODO: Remove deprecated option in a future feature release */
    if ((optget(opts, "algorithmic-detection")->enabled) && /* && used due to default-yes for both options */
        (optget(opts, "heuristic-alerts")->enabled)) {
        options.general |= CL_SCAN_GENERAL_HEURISTICS;
    }

    /* TODO: Remove deprecated option in a future feature release */
    if ((optget(opts, "block-max")->enabled) ||
        (optget(opts, "alert-exceeds-max")->enabled)) {
        options.heuristic |= CL_SCAN_HEURISTIC_EXCEEDS_MAX;
    }

    if (optget(opts, "dev-performance")->enabled)
        options.dev |= CL_SCAN_DEV_COLLECT_PERFORMANCE_INFO;

    if (optget(opts, "detect-structured")->enabled) {
        options.heuristic |= CL_SCAN_HEURISTIC_STRUCTURED;

        if ((opt = optget(opts, "structured-ssn-format"))->enabled) {
            switch (opt->numarg) {
                case 0:
                    options.heuristic |= CL_SCAN_HEURISTIC_STRUCTURED_SSN_NORMAL;
                    break;
                case 1:
                    options.heuristic |= CL_SCAN_HEURISTIC_STRUCTURED_SSN_STRIPPED;
                    break;
                case 2:
                    options.heuristic |= (CL_SCAN_HEURISTIC_STRUCTURED_SSN_NORMAL | CL_SCAN_HEURISTIC_STRUCTURED_SSN_STRIPPED);
                    break;
                default:
                    logg(LOGG_ERROR, "Invalid argument for --structured-ssn-format\n");
                    ret = 2;
                    goto done;
            }
        } else {
            options.heuristic |= CL_SCAN_HEURISTIC_STRUCTURED_SSN_NORMAL;
        }

        if ((opt = optget(opts, "structured-ssn-count"))->active) {
            if ((ret = cl_engine_set_num(engine, CL_ENGINE_MIN_SSN_COUNT, opt->numarg))) {
                logg(LOGG_ERROR, "cli_engine_set_num(CL_ENGINE_MIN_SSN_COUNT) failed: %s\n", cl_strerror(ret));
                ret = 2;
                goto done;
            }
        }

        if ((opt = optget(opts, "structured-cc-count"))->active) {
            if ((ret = cl_engine_set_num(engine, CL_ENGINE_MIN_CC_COUNT, opt->numarg))) {
                logg(LOGG_ERROR, "cli_engine_set_num(CL_ENGINE_MIN_CC_COUNT) failed: %s\n", cl_strerror(ret));
                ret = 2;
                goto done;
            }
        }

        if ((opt = optget(opts, "structured-cc-mode"))->active) {
            switch (opt->numarg) {
                case 0:
                    break;
                case 1:
                    options.heuristic |= CL_SCAN_HEURISTIC_STRUCTURED_CC;
                    break;
                default:
                    logg(LOGG_ERROR, "Invalid argument for --structured-cc-mode\n");
                    ret = 2;
                    goto done;
            }
        }
    } else {
        options.heuristic &= ~CL_SCAN_HEURISTIC_STRUCTURED;
    }

#ifdef C_LINUX
    procdev = (dev_t)0;
    if (CLAMSTAT("/proc", &sb) != -1 && !sb.st_size) {
        procdev = sb.st_dev;
    }
#endif

#ifdef C_LINUX
    if (consumed.requested) {
        if (consumed.engine_gate_requested && ram_engine_gate_commit(opts, &consumed) != 0) {
            ret = 2;
            goto done;
        }
        /* A display label is NEVER resolved/opened/routed as an input path. */
        ret = scan_consumed_ram_cli(engine, opts, &options, &consumed);
    } else
#endif
    if (optget(opts, "file-list")->enabled || opts->filename) {
        /* scan the files listed in the --file-list, or it that's not specified, then
         * scan the list of file arguments (including data from stdin, if `-` specified) */
        ret = scan_files(engine, opts, &options, dirlnk, filelnk);

#ifdef _WIN32
    } else if (optget(opts, "memory")->enabled) {
        /* scan only memory */
        ret = scan_memory(engine, opts, &options);

#endif
    } else {
        /* No list of files provided to scan, and no request to scan memory,
         * so just scan the current directory. */
        char cwd[1024];

        /* Get the current working directory.
         * we need full path for some reasons (eg. archive handling) */
        if (!getcwd(cwd, sizeof(cwd))) {
            logg(LOGG_ERROR, "Can't get absolute pathname of current working directory\n");
            ret = 2;
        } else {
            CLAMSTAT(cwd, &sb);
            scandirs(cwd, engine, opts, &options, 1, sb.st_dev);
        }
    }

    if ((opt = optget(opts, "statistics"))->enabled) {
        while (opt) {
            if (!strcasecmp(opt->strarg, "bytecode")) {
                cli_sigperf_print();
                cli_sigperf_events_destroy();
            } else if (!strcasecmp(opt->strarg, "pcre")) {
                cli_pcre_perf_print();
                cli_pcre_perf_events_destroy();
            }

            opt = opt->nextarg;
        }
    }

done:
#ifdef C_LINUX
    if (consumed.requested) {
        if (!consumed.report_written)
            ram_consumed_make_failure_report(engine, &consumed, consumed.failure_status,
                                             &consumed_failure_report);
        ram_consumed_terminal_exit(engine, opts, &consumed, &consumed_failure_report,
                                    CL_VERDICT_NOTHING_FOUND, NULL);
        if (ram_consumed_close_descriptors(&consumed) != CL_SUCCESS) {
            consumed.force_error = 1;
            if (consumed_failure_report)
                cli_scan_report_note_required_cleanup_failure(consumed_failure_report, CL_EREAD,
                                                               "required consumed handoff descriptor cleanup failed");
        }
        if (!ram_consumed_retry_pending()) {
            consumed.force_error = 1;
            if (consumed_failure_report)
                cli_scan_report_note_required_cleanup_failure(consumed_failure_report, CL_ERESOURCE,
                                                               "required pending consumed cleanup failed");
        }
        if (!consumed.report_written) {
            consumed.force_error = 1;
            logg(LOGG_ERROR, "%s: %s\n", consumed.display_name, consumed.failure_reason);
            ram_consumed_finish_namespace(&consumed, consumed_failure_report);
            if (write_structured_scan_report(opts, consumed_failure_report) != 0)
                info.errors++;
            cl_scan_report_free(consumed_failure_report);
            info.errors++;
        }
    }
#endif
    /* free the engine */
    cl_engine_free(engine);
#ifdef C_LINUX
#ifdef CLAMAV_RAM_DB_LOAD_ATTESTATION
    ram_db_load_attestation_destroy(&database_load_attestation);
#endif
#endif

    /* Ordinary infection priority is unchanged. Explicit consumed mode must
     * not hide unresolved/required cleanup failure behind a positive verdict. */
#ifdef C_LINUX
    if (consumed.requested && (consumed.force_error || cli_ram_residency_is_terminal() ||
                              info.errors || (ret != 0 && ret != 1)))
        ret = 2;
    else
#endif
    if (info.ifiles)
        ret = 1;
    else if (info.errors)
        ret = 2;

    return ret;
}
