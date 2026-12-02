/*
 *  Unit tests for clamd.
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
#ifndef _WIN32
#include <arpa/inet.h>
#include <netinet/in.h>
#endif
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <limits.h>
#include <signal.h>
#ifdef HAVE_SYS_TYPES_H
#include <sys/types.h>
#endif
#ifdef _WIN32
#include <windows.h>
#include <winsock2.h>
#else
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/time.h>
#include <sys/resource.h>
#endif
#include <sys/stat.h>

#ifdef HAVE_SYS_SELECT_H
#include <sys/select.h>
#endif

#include <check.h>

// libclamav
#include "clamav.h"
#include "default.h"
#include "platform.h"
#include "version.h"
#include "str.h"

// common
#include "clamdcom.h"
#include "fdpassing.h"
#include "getopt.h"
#include "largefile_admission.h"
#include "optparser.h"
#include "output.h"
#include "session.h"

#ifdef CLAMAV_TEST_LARGEFILE_IO_WRAP
extern int __real_fclose(FILE *stream);
int clamav_test_largefile_fail_fclose;

int __wrap_fclose(FILE *stream)
{
    int ret = __real_fclose(stream);

    if (clamav_test_largefile_fail_fclose)
        return EOF;
    return ret;
}
#endif

static int conn_tcp(int port)
{
    struct sockaddr_in server;
    int rc;
    int sd = socket(AF_INET, SOCK_STREAM, 0);
    ck_assert_msg(sd != -1, "Unable to create socket: %s\n", strerror(errno));

    memset(&server, 0, sizeof(server));
    server.sin_family      = AF_INET;
    server.sin_port        = htons(port);
    server.sin_addr.s_addr = inet_addr("127.0.0.1");

    rc = connect(sd, (struct sockaddr *)&server, (socklen_t)sizeof(server));
    ck_assert_msg(rc != -1, "Unable to connect(): %s\n", strerror(errno));
    return sd;
}

START_TEST(test_maxscantime_parser_rejects_narrowing)
{
    const char *valid[]   = {"0", "4294967295"};
    const char *invalid[] = {"4294967296", "999999999999999999999999", "4294967295x", "+1", "-1", " 1", "1 "};
    size_t i;

    for (i = 0; i < sizeof(valid) / sizeof(valid[0]); i++) {
        struct optstruct *opts = optadditem("MaxScanTime", valid[i], 1, OPT_CLAMD, 0, NULL);
        const struct optstruct *option;
        ck_assert_ptr_nonnull(opts);
        option = optget(opts, "MaxScanTime");
        ck_assert_ptr_nonnull(option);
        ck_assert_int_eq(option->numarg, strtoll(valid[i], NULL, 10));
        optfree(opts);
    }

    for (i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        struct optstruct *opts = optadditem("MaxScanTime", invalid[i], 1, OPT_CLAMD, 0, NULL);
        ck_assert_ptr_null(opts);
    }

#ifndef _WIN32
    {
        char config_path[] = "/tmp/clamav-maxscantime-XXXXXX";
        int fd             = mkstemp(config_path);
        FILE *config;
        struct optstruct *opts;
        const struct optstruct *option;
        const char *invalid_config[] = {"4294967296", "999999999999999999999999", "4294967295x", "+1", "-1"};
        size_t invalid_index;
        ck_assert_int_ge(fd, 0);
        config = fdopen(fd, "w");
        ck_assert_ptr_nonnull(config);
        ck_assert_int_gt(fprintf(config, "MaxScanTime 0\n"), 0);
        ck_assert_int_eq(fclose(config), 0);
        opts = optparse(config_path, 0, NULL, 1, OPT_CLAMD, 0, NULL);
        ck_assert_ptr_nonnull(opts);
        option = optget(opts, "MaxScanTime");
        ck_assert_ptr_nonnull(option);
        ck_assert_int_eq(option->numarg, 0);
        optfree(opts);
        unlink(config_path);

        strcpy(config_path, "/tmp/clamav-maxscantime-XXXXXX");
        fd = mkstemp(config_path);
        ck_assert_int_ge(fd, 0);
        config = fdopen(fd, "w");
        ck_assert_ptr_nonnull(config);
        ck_assert_int_gt(fprintf(config, "MaxScanTime 4294967295\n"), 0);
        ck_assert_int_eq(fclose(config), 0);
        opts = optparse(config_path, 0, NULL, 1, OPT_CLAMD, 0, NULL);
        ck_assert_ptr_nonnull(opts);
        option = optget(opts, "MaxScanTime");
        ck_assert_ptr_nonnull(option);
        ck_assert_int_eq(option->numarg, 4294967295LL);
        optfree(opts);
        unlink(config_path);

        for (invalid_index = 0; invalid_index < sizeof(invalid_config) / sizeof(invalid_config[0]); invalid_index++) {
            strcpy(config_path, "/tmp/clamav-maxscantime-XXXXXX");
            fd = mkstemp(config_path);
            ck_assert_int_ge(fd, 0);
            config = fdopen(fd, "w");
            ck_assert_ptr_nonnull(config);
            ck_assert_int_gt(fprintf(config, "MaxScanTime %s\n", invalid_config[invalid_index]), 0);
            ck_assert_int_eq(fclose(config), 0);
            ck_assert_ptr_null(optparse(config_path, 0, NULL, 1, OPT_CLAMD, 0, NULL));
            unlink(config_path);
        }
    }
#endif
}
END_TEST

START_TEST(test_scan_report_json_status_accepts_library_reports)
{
    static const char complete[] =
        "{\"version\":1,\"status\":0,\"verdict\":0,\"completion\":\"COMPLETE\"}";
    static const char detection[] =
        "{\"version\":1,\"status\":0,\"verdict\":2,\"completion\":\"DETECTION_TERMINATED\"}";
    static const char incomplete[] =
        "{\"version\":1,\"status\":35,\"verdict\":0,\"completion\":\"RESOURCE_FAILURE\"}";
    const char *reports[] = {complete, detection, incomplete};
    int expected_infected[] = {0, 1, 0};
    int expected_incomplete[] = {0, 0, 1};
    cl_error_t expected_status[] = {CL_SUCCESS, CL_VIRUS, CL_ERESOURCE};
    size_t i;

    for (i = 0; i < sizeof(reports) / sizeof(reports[0]); i++) {
        int infected = -1;
        int partial = -1;
        cl_error_t status = CL_ERROR;
        ck_assert_int_eq(scan_report_json_status(reports[i], (uint32_t)strlen(reports[i]), &infected, &partial,
                                                 &status),
                         0);
        ck_assert_int_eq(infected, expected_infected[i]);
        ck_assert_int_eq(partial, expected_incomplete[i]);
        ck_assert_int_eq(status, expected_status[i]);
    }
}
END_TEST

START_TEST(test_scan_report_json_id_requires_top_level_unsigned_integer)
{
    static const char top_level[] = "{\"id\":7,\"metadata\":{\"id\":99}}";
    static const char nested_only[] = "{\"metadata\":{\"id\":7}}";
    static const char string_id[] = "{\"last_alert\":\"payload \\\"id\\\": 7\"}";
    static const char negative[] = "{\"id\":-1}";
    static const char too_large[] = "{\"id\":4294967296}";
    static const char wrong_type[] = "{\"id\":\"7\"}";
    static const char malformed[] = "{\"id\":7";
    static const char duplicate_id[] = "{\"id\":7,\"id\":8}";
    static const char escaped_duplicate_id[] = "{\"id\":7,\"\\u0069d\":8}";
    const char *invalid[] = {nested_only, string_id, negative, too_large, wrong_type, malformed,
                             duplicate_id, escaped_duplicate_id};
    unsigned int id = UINT_MAX;
    size_t i;

    ck_assert_int_eq(scan_report_json_id(top_level, (uint32_t)strlen(top_level), &id), 0);
    ck_assert_uint_eq(id, 7);

    for (i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        id = UINT_MAX;
        ck_assert_int_eq(scan_report_json_id(invalid[i], (uint32_t)strlen(invalid[i]), &id), -1);
        ck_assert_uint_eq(id, UINT_MAX);
    }
}
END_TEST

START_TEST(test_clamd_session_id_requires_strict_decimal_prefix)
{
    static const char valid[] = "7: file: OK";
    static const char *invalid[] = {
        "0: file: OK",
        "-1: file: OK",
        "+7: file: OK",
        " 7: file: OK",
        "7garbage: file: OK",
        "7",
        "999999999999999999999999999999999999999999: file: OK",
    };
    unsigned int id = UINT_MAX;
    size_t i;

    ck_assert_int_eq(parse_clamd_session_id(valid, &id), 0);
    ck_assert_uint_eq(id, 7);

    for (i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        id = UINT_MAX;
        ck_assert_int_eq(parse_clamd_session_id(invalid[i], &id), -1);
        ck_assert_uint_eq(id, UINT_MAX);
    }
}
END_TEST

START_TEST(test_clamd_legacy_reply_requires_known_terminal)
{
    static const char clean[]     = "1: fixture: OK";
    static const char excluded[]  = "1: fixture: Excluded";
    static const char detection[] = "1: fixture: Test.Detection FOUND";
    static const char failure[]   = "1: fixture: ERROR";
    static const char unknown[]   = "1: fixture: MAYBE";
    static const char trailing[]  = "1: fixture: OK trailing";
    static const char short_clean[] = "OK";
    static const char short_detection[] = " FOUND";
    static const char short_failure[] = " ERROR";

    ck_assert_int_eq(parse_clamd_legacy_reply(clean, (unsigned int)sizeof(clean)), CL_SUCCESS);
    ck_assert_int_eq(parse_clamd_legacy_reply(excluded, (unsigned int)sizeof(excluded)), CL_SUCCESS);
    ck_assert_int_eq(parse_clamd_legacy_reply(detection, (unsigned int)sizeof(detection)), CL_VIRUS);
    ck_assert_int_eq(parse_clamd_legacy_reply(failure, (unsigned int)sizeof(failure)), CL_ERROR);
    ck_assert_int_eq(parse_clamd_legacy_reply(unknown, (unsigned int)sizeof(unknown)), CL_EPARSE);
    ck_assert_int_eq(parse_clamd_legacy_reply(trailing, (unsigned int)sizeof(trailing)), CL_EPARSE);
    ck_assert_int_eq(parse_clamd_legacy_reply(short_clean, (unsigned int)sizeof(short_clean)), CL_EPARSE);
    ck_assert_int_eq(parse_clamd_legacy_reply(short_detection, (unsigned int)sizeof(short_detection)), CL_EPARSE);
    ck_assert_int_eq(parse_clamd_legacy_reply(short_failure, (unsigned int)sizeof(short_failure)), CL_EPARSE);
    ck_assert_int_eq(parse_clamd_legacy_reply(clean, (unsigned int)sizeof(clean) - 1U), CL_EPARSE);
}
END_TEST

START_TEST(test_scan_report_json_status_accepts_dispatch_failure_fallback)
{
    static const char fallback[] =
        "{\"version\":1,\"id\":7,\"status\":35,\"verdict\":0,\"completion\":\"RESOURCE_FAILURE\","
        "\"file_type\":\"CL_TYPE_BINARY_DATA\",\"root_size\":0,\"logical_bytes\":0,"
        "\"matcher_bytes\":0,\"contiguous_bytes\":0,\"temporary_bytes\":0,\"files_scanned\":0,"
        "\"max_recursion_depth\":0,\"elapsed_ms\":0,\"parser_operations\":0,\"detector_operations\":0,"
        "\"skipped_operations\":1}";
    int infected = -1;
    int incomplete = -1;
    cl_error_t status = CL_SUCCESS;

    ck_assert_int_eq(scan_report_json_status(fallback, (uint32_t)strlen(fallback),
                                             &infected, &incomplete, &status),
                     0);
    ck_assert_int_eq(infected, 0);
    ck_assert_int_eq(incomplete, 1);
    ck_assert_int_eq(status, CL_ERESOURCE);
}
END_TEST

START_TEST(test_scan_report_json_status_preserves_string_incomplete_status)
{
    static const char explicit_status[] = "{\"status\":35,\"verdict\":\"incomplete\"}";
    static const char implicit_status[] = "{\"verdict\":\"incomplete\"}";
    int infected = -1;
    int incomplete = -1;
    cl_error_t status = CL_SUCCESS;

    ck_assert_int_eq(scan_report_json_status(explicit_status, (uint32_t)strlen(explicit_status), &infected,
                                             &incomplete, &status),
                     0);
    ck_assert_int_eq(infected, 0);
    ck_assert_int_eq(incomplete, 1);
    ck_assert_int_eq(status, CL_ERESOURCE);

    infected   = -1;
    incomplete = -1;
    status     = CL_SUCCESS;
    ck_assert_int_eq(scan_report_json_status(implicit_status, (uint32_t)strlen(implicit_status), &infected,
                                             &incomplete, &status),
                     0);
    ck_assert_int_eq(infected, 0);
    ck_assert_int_eq(incomplete, 1);
    ck_assert_int_eq(status, CL_EPARSE);
}
END_TEST

START_TEST(test_scan_report_json_status_requires_version_for_numeric_verdict)
{
    static const char missing_version[] =
        "{\"status\":0,\"verdict\":0,\"completion\":\"COMPLETE\"}";
    static const char wrong_version[] =
        "{\"version\":2,\"status\":0,\"verdict\":0,\"completion\":\"COMPLETE\"}";
    int infected = -1;
    int incomplete = -1;
    cl_error_t status = CL_ERROR;

    ck_assert_int_eq(scan_report_json_status(missing_version, (uint32_t)strlen(missing_version),
                                             &infected, &incomplete, &status),
                     -1);
    ck_assert_int_eq(scan_report_json_status(wrong_version, (uint32_t)strlen(wrong_version),
                                             &infected, &incomplete, &status),
                     -1);
}
END_TEST

START_TEST(test_scan_report_json_status_rejects_legacy_clean_fallback)
{
    static const char fallback[] =
        "{\"version\":1,\"id\":7,\"status_code\":0,\"verdict\":\"clean\",\"completion\":\"COMPLETE\"}";
    int infected = -1;
    int incomplete = -1;
    cl_error_t status = CL_SUCCESS;

    ck_assert_int_eq(scan_report_json_status(fallback, (uint32_t)strlen(fallback), &infected, &incomplete, &status), -1);
}
END_TEST

START_TEST(test_scan_report_fallback_completion_classes)
{
    ck_assert_str_eq(clamd_scan_report_completion(CL_SUCCESS, 0), "COMPLETE");
    ck_assert_str_eq(clamd_scan_report_completion(CL_VIRUS, 0), "DETECTION_TERMINATED");
    ck_assert_str_eq(clamd_scan_report_completion(CL_EMAXSIZE, 0), "LIMIT_INCOMPLETE");
    ck_assert_str_eq(clamd_scan_report_completion(CL_ERESOURCE, 0), "RESOURCE_FAILURE");
    ck_assert_str_eq(clamd_scan_report_completion(CL_EPARSE, 0), "MALFORMED_CONFIRMED");
    ck_assert_str_eq(clamd_scan_report_completion(CL_EFORMAT, 0), "MALFORMED_CONFIRMED");
    ck_assert_str_eq(clamd_scan_report_completion(CL_EUNPACK, 0), "UNSUPPORTED");
    ck_assert_str_eq(clamd_scan_report_completion(CL_EBYTECODE, 0), "UNSUPPORTED");
    ck_assert_str_eq(clamd_scan_report_completion(CL_BREAK, 0), "APPLICATION_ABORT");
    ck_assert_str_eq(clamd_scan_report_completion(CL_EOPEN, 0), "RESOURCE_FAILURE");
    ck_assert_str_eq(clamd_scan_report_completion(CL_EMEM, 0), "RESOURCE_FAILURE");
}
END_TEST

START_TEST(test_scan_report_json_status_rejects_contradictory_reports)
{
    static const char nested[] =
        "{\"metadata\":{\"completion\":\"COMPLETE\"},\"verdict\":0}";
    static const char clean_error[] =
        "{\"status\":35,\"verdict\":0,\"completion\":\"COMPLETE\"}";
    static const char clean_missing_status[] =
        "{\"verdict\":0,\"completion\":\"COMPLETE\"}";
    static const char clean_detection[] =
        "{\"status\":0,\"verdict\":0,\"completion\":\"DETECTION_TERMINATED\"}";
    static const char detected_complete[] =
        "{\"status\":0,\"verdict\":2,\"completion\":\"COMPLETE\"}";
    static const char clean_incomplete[] =
        "{\"status\":0,\"verdict\":0,\"completion\":\"RESOURCE_FAILURE\"}";
    static const char detected_incomplete[] =
        "{\"status\":1,\"verdict\":0,\"completion\":\"RESOURCE_FAILURE\"}";
    static const char invalid_incomplete[] =
        "{\"status\":999,\"verdict\":0,\"completion\":\"RESOURCE_FAILURE\"}";
    static const char detected_unknown_completion[] =
        "{\"status\":0,\"verdict\":2,\"completion\":\"UNKNOWN\"}";
    static const char incomplete_unknown_completion[] =
        "{\"status\":35,\"verdict\":0,\"completion\":\"UNKNOWN\"}";
    static const char string_infected_unknown_completion[] =
        "{\"status\":0,\"verdict\":\"infected\",\"completion\":\"UNKNOWN\"}";
    static const char string_incomplete_detection_completion[] =
        "{\"status\":35,\"verdict\":\"incomplete\",\"completion\":\"DETECTION_TERMINATED\"}";
    static const char duplicate_verdict[] =
        "{\"status\":0,\"verdict\":0,\"verdict\":2,\"completion\":\"COMPLETE\"}";
    static const char escaped_duplicate_status[] =
        "{\"status\":0,\"\\u0073tatus\":35,\"verdict\":0,\"completion\":\"RESOURCE_FAILURE\"}";
    const char *reports[] = {nested, clean_error, clean_missing_status, clean_detection, detected_complete,
                             clean_incomplete, detected_incomplete, invalid_incomplete,
                             detected_unknown_completion, incomplete_unknown_completion,
                             string_infected_unknown_completion, string_incomplete_detection_completion,
                             duplicate_verdict, escaped_duplicate_status};
    size_t i;

    for (i = 0; i < sizeof(reports) / sizeof(reports[0]); i++) {
        int infected = -1;
        int incomplete = -1;
        cl_error_t status = CL_SUCCESS;
        ck_assert_int_eq(scan_report_json_status(reports[i], (uint32_t)strlen(reports[i]),
                                                 &infected, &incomplete, &status),
                         -1);
    }
}
END_TEST

START_TEST(test_scan_report_json_alert_extracts_detection_name)
{
    static const char report[] =
        "{\"last_alert\":\"Heuristics.Test\\/EICAR\"}";
    static const char no_alert[] = "{\"last_alert\":null}";
    static const char nested_alert[] =
        "{\"metadata\":{\"last_alert\":\"not-a-verdict\"}}";
    static const char invalid_alert[] = "{\"last_alert\":5}";
    char *alert = NULL;

    ck_assert_int_eq(scan_report_json_alert(report, (uint32_t)strlen(report), &alert), 0);
    ck_assert_ptr_nonnull(alert);
    ck_assert_str_eq(alert, "Heuristics.Test/EICAR");
    free(alert);

    ck_assert_int_eq(scan_report_json_alert(no_alert, (uint32_t)strlen(no_alert), &alert), 0);
    ck_assert_ptr_null(alert);

    ck_assert_int_eq(scan_report_json_alert(nested_alert, (uint32_t)strlen(nested_alert), &alert), 0);
    ck_assert_ptr_null(alert);
    ck_assert_int_eq(scan_report_json_alert(invalid_alert, (uint32_t)strlen(invalid_alert), &alert), -1);
}
END_TEST

START_TEST(test_scan_report_json_metadata_binds_completion_and_boundaries)
{
    static const char report[] =
        "{\"version\":1,\"status\":0,\"verdict\":2,"
        "\"completion\":\"DETECTION_TERMINATED\",\"root_size\":34359738368,"
        "\"logical_bytes\":34359738368,\"max_scan_size\":68719476736,"
        "\"skipped_operations\":3,\"last_alert_offset\":34359738349}";
    static const char missing_root[] =
        "{\"version\":1,\"status\":0,\"verdict\":0,"
        "\"completion\":\"COMPLETE\",\"skipped_operations\":0}";
    static const char out_of_range_alert[] =
        "{\"version\":1,\"status\":1,\"verdict\":2,"
        "\"completion\":\"DETECTION_TERMINATED\",\"root_size\":10,"
        "\"skipped_operations\":0,\"last_alert_offset\":11}";
    cl_scan_completion_t completion = CL_SCAN_COMPLETION_COMPLETE;
    uint64_t root_size = 0;
    uint64_t logical_bytes = 0;
    uint64_t max_scan_size = 0;
    uint64_t skipped_operations = 0;
    uint64_t last_alert_offset = 0;
    int last_alert_offset_valid = 0;

    ck_assert_int_eq(scan_report_json_metadata(report, (uint32_t)strlen(report),
                                               &completion, &root_size,
                                               &logical_bytes, &max_scan_size,
                                               &skipped_operations,
                                               &last_alert_offset,
                                               &last_alert_offset_valid),
                     0);
    ck_assert_int_eq(completion, CL_SCAN_COMPLETION_DETECTION_TERMINATED);
    ck_assert_uint_eq(root_size, UINT64_C(34359738368));
    ck_assert_uint_eq(logical_bytes, UINT64_C(34359738368));
    ck_assert_uint_eq(max_scan_size, UINT64_C(68719476736));
    ck_assert_uint_eq(skipped_operations, UINT64_C(3));
    ck_assert_uint_eq(last_alert_offset, UINT64_C(34359738349));
    ck_assert_int_eq(last_alert_offset_valid, 1);
    ck_assert_str_eq(scan_report_completion_name(completion), "DETECTION_TERMINATED");

    ck_assert_int_eq(scan_report_json_metadata(missing_root, (uint32_t)strlen(missing_root),
                                               &completion, &root_size,
                                               &logical_bytes, &max_scan_size,
                                               &skipped_operations,
                                               &last_alert_offset,
                                               &last_alert_offset_valid),
                     -1);
    ck_assert_int_eq(scan_report_json_metadata(out_of_range_alert,
                                               (uint32_t)strlen(out_of_range_alert),
                                               &completion, &root_size,
                                               &logical_bytes, &max_scan_size,
                                               &skipped_operations,
                                               &last_alert_offset,
                                               &last_alert_offset_valid),
                     -1);
}
END_TEST

#ifndef _WIN32
START_TEST(test_scan_report_frames_are_bounded_and_fragment_safe)
{
    static const char payload[] =
        "{\"version\":1,\"status\":0,\"verdict\":0,\"completion\":\"COMPLETE\"}";
    int pair[2];
    uint32_t network_length;
    uint32_t json_length = 0;
    char *json = NULL;
    int terminator = 0;
    int frame;

    ck_assert_int_eq(socketpair(AF_UNIX, SOCK_STREAM, 0, pair), 0);
    network_length = htonl((uint32_t)strlen(payload));
    ck_assert_int_eq(send(pair[0], &network_length, 1, 0), 1);
    ck_assert_int_eq(send(pair[0], ((const char *)&network_length) + 1, sizeof(network_length) - 1, 0),
                     (ssize_t)(sizeof(network_length) - 1));
    ck_assert_int_eq(send(pair[0], payload, strlen(payload), 0), (ssize_t)strlen(payload));
    network_length = 0;
    ck_assert_int_eq(send(pair[0], &network_length, sizeof(network_length), 0),
                     (ssize_t)sizeof(network_length));
    frame = recv_scan_report_frame(pair[1], &json, &json_length, &terminator);
    ck_assert_int_eq(frame, 1);
    ck_assert_int_eq(terminator, 0);
    ck_assert_int_eq(json_length, (uint32_t)strlen(payload));
    ck_assert_str_eq(json, payload);
    free(json);
    json = NULL;
    json_length = 0;
    terminator = 0;
    frame = recv_scan_report_frame(pair[1], &json, &json_length, &terminator);
    ck_assert_int_eq(frame, 0);
    ck_assert_int_eq(terminator, 1);
    ck_assert_ptr_null(json);
    close(pair[0]);
    close(pair[1]);

    ck_assert_int_eq(socketpair(AF_UNIX, SOCK_STREAM, 0, pair), 0);
    network_length = 0;
    ck_assert_int_eq(send(pair[0], &network_length, sizeof(network_length), 0),
                     (ssize_t)sizeof(network_length));
    json = NULL;
    json_length = 0;
    terminator = 0;
    frame = recv_scan_report_frame(pair[1], &json, &json_length, &terminator);
    ck_assert_int_eq(frame, 0);
    ck_assert_int_eq(terminator, 1);
    ck_assert_ptr_null(json);
    close(pair[0]);
    close(pair[1]);

    ck_assert_int_eq(socketpair(AF_UNIX, SOCK_STREAM, 0, pair), 0);
    network_length = htonl(CLAMD_SCAN_REPORT_MAX_FRAME + 1U);
    ck_assert_int_eq(send(pair[0], &network_length, sizeof(network_length), 0),
                     (ssize_t)sizeof(network_length));
    json = NULL;
    json_length = 0;
    terminator = 0;
    ck_assert_int_eq(recv_scan_report_frame(pair[1], &json, &json_length, &terminator), -1);
    ck_assert_ptr_null(json);
    close(pair[0]);
    close(pair[1]);
}
END_TEST
#endif

#ifndef _WIN32
static void assert_dsreport_path_request_accepts_sendln_success(int scantype, const char *expected_command,
                                                                const char *report, int expected_result)
{
    int pair[2];
    pid_t child;
    int child_status;
    uint32_t frame_length;
    uint32_t terminator = 0;
    int infected = 0;
    int incomplete = 0;
    int errors = 0;

    ck_assert_int_eq(socketpair(AF_UNIX, SOCK_STREAM, 0, pair), 0);
    child = fork();
    ck_assert_msg(child >= 0, "fork() failed: %s", strerror(errno));
    if (child == 0) {
        char command[128];
        ssize_t received;

        close(pair[0]);
        /* The negative report case intentionally makes dsreport() close its
         * socket as soon as it sees an infected frame without an alert. The
         * child may therefore race that close while sending the terminator;
         * keep the fixture alive long enough to report its protocol result
         * instead of turning the expected peer-close into SIGPIPE. */
        signal(SIGPIPE, SIG_IGN);
        received = recv(pair[1], command, sizeof(command), 0);
        if (received <= 0 || !memchr(command, '\0', (size_t)received) || strcmp(command, expected_command) != 0)
            _exit(1);

        frame_length = htonl((uint32_t)strlen(report));
        if (send(pair[1], &frame_length, sizeof(frame_length), 0) != (ssize_t)sizeof(frame_length) ||
            send(pair[1], report, strlen(report), 0) != (ssize_t)strlen(report) ||
            send(pair[1], &terminator, sizeof(terminator), 0) != (ssize_t)sizeof(terminator))
            _exit(1);
        close(pair[1]);
        _exit(0);
    }

    close(pair[1]);
    ck_assert_int_eq(dsreport(pair[0], scantype, "/tmp/clamav-report-fixture", NULL, false, NULL, &infected,
                              &incomplete, &errors, NULL), expected_result);
    close(pair[0]);
    ck_assert_int_eq(waitpid(child, &child_status, 0), child);
    ck_assert(WIFEXITED(child_status));
    ck_assert_int_eq(WEXITSTATUS(child_status), 0);
    ck_assert_int_eq(infected, expected_result == 0 ? 1 : 0);
    ck_assert_int_eq(incomplete, 0);
    ck_assert_int_eq(errors, 0);
}

START_TEST(test_dsreport_path_request_accepts_sendln_success)
{
    static const struct {
        int scantype;
        const char *command;
    } cases[] = {
        {CONT, "zCONTSCANREPORT /tmp/clamav-report-fixture"},
        {MULTI, "zMULTISCANREPORT /tmp/clamav-report-fixture"},
        {ALLMATCH, "zALLMATCHSCANREPORT /tmp/clamav-report-fixture"},
    };
    static const char detection_report[] =
        "{\"version\":1,\"status\":1,\"verdict\":2,\"completion\":\"DETECTION_TERMINATED\","
        "\"last_alert\":\"Test.Detection\"}";
    static const char missing_alert_report[] =
        "{\"version\":1,\"status\":1,\"verdict\":2,\"completion\":\"DETECTION_TERMINATED\"}";
    char log_path[] = "/tmp/clamav-dsreport-log-XXXXXX";
    const char *old_logg_file = logg_file;
    short old_mprintf_disabled = mprintf_disabled;
    int log_fd = mkstemp(log_path);
    FILE *log_stream;
    char log_contents[2048];
    size_t log_length;
    size_t i;

    close(log_fd);
    logg_close();
    logg_file = log_path;
    mprintf_disabled = 1;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        assert_dsreport_path_request_accepts_sendln_success(cases[i].scantype, cases[i].command,
                                                            detection_report, 0);
        assert_dsreport_path_request_accepts_sendln_success(cases[i].scantype, cases[i].command,
                                                            missing_alert_report, -1);
    }
    logg_close();
    log_stream = fopen(log_path, "rb");
    ck_assert_ptr_nonnull(log_stream);
    log_length = fread(log_contents, 1, sizeof(log_contents) - 1, log_stream);
    ck_assert_int_eq(ferror(log_stream), 0);
    fclose(log_stream);
    log_contents[log_length] = '\0';
    ck_assert_uint_eq((unsigned int)(strstr(log_contents, "/tmp/clamav-report-fixture: Test.Detection FOUND") != NULL), 1);
    ck_assert_ptr_null(strstr(log_contents, "/tmp/clamav-report-fixture: FOUND"));
    unlink(log_path);
    logg_file = old_logg_file;
    mprintf_disabled = old_mprintf_disabled;
}
END_TEST

START_TEST(test_dsreport_rejects_multiple_report_frames)
{
    static const char report[] =
        "{\"version\":1,\"status\":0,\"verdict\":0,\"completion\":\"COMPLETE\"}";
    int pair[2];
    pid_t child;
    int child_status;
    uint32_t frame_length;
    uint32_t terminator = 0;
    int infected = 0;
    int incomplete = 0;
    int errors = 0;
    char command[128];
    ssize_t received;

    ck_assert_int_eq(socketpair(AF_UNIX, SOCK_STREAM, 0, pair), 0);
    child = fork();
    ck_assert_msg(child >= 0, "fork() failed: %s", strerror(errno));
    if (child == 0) {
        close(pair[0]);
        received = recv(pair[1], command, sizeof(command), 0);
        if (received <= 0 || !memchr(command, '\0', (size_t)received) ||
            strcmp(command, "zCONTSCANREPORT /tmp/clamav-report-fixture") != 0)
            _exit(1);

        frame_length = htonl((uint32_t)strlen(report));
        if (send(pair[1], &frame_length, sizeof(frame_length), 0) != (ssize_t)sizeof(frame_length) ||
            send(pair[1], report, strlen(report), 0) != (ssize_t)strlen(report) ||
            send(pair[1], &frame_length, sizeof(frame_length), 0) != (ssize_t)sizeof(frame_length) ||
            send(pair[1], report, strlen(report), 0) != (ssize_t)strlen(report) ||
            send(pair[1], &terminator, sizeof(terminator), 0) != (ssize_t)sizeof(terminator))
            _exit(1);
        close(pair[1]);
        _exit(0);
    }

    close(pair[1]);
    ck_assert_int_eq(dsreport(pair[0], CONT, "/tmp/clamav-report-fixture", NULL, false, NULL,
                              &infected, &incomplete, &errors, NULL), -1);
    close(pair[0]);
    ck_assert_int_eq(waitpid(child, &child_status, 0), child);
    ck_assert(WIFEXITED(child_status));
    ck_assert_int_eq(WEXITSTATUS(child_status), 0);
    ck_assert_int_eq(infected, 0);
    ck_assert_int_eq(incomplete, 0);
    ck_assert_int_eq(errors, 0);
}
END_TEST

static void test_sendln_alarm_handler(int signo)
{
    UNUSEDPARAM(signo);
}

START_TEST(test_sendln_retries_eintr)
{
    int sockets[2];
    int flags;
    int sndbuf = 4096;
    unsigned char filler[4096];
    unsigned char drain[4096];
    const char payload[] = "sendln-eintr-payload";
    size_t filled = 0;
    size_t drained = 0;
    ssize_t sent;
    ssize_t received;
    pid_t child;
    int child_status = 0;
    int send_result;
    struct sigaction action;
    struct sigaction old_action;

    memset(filler, 0xA5, sizeof(filler));
    ck_assert_int_eq(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets), 0);
    ck_assert_int_eq(setsockopt(sockets[0], SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf)), 0);

    flags = fcntl(sockets[0], F_GETFL, 0);
    ck_assert_int_ge(flags, 0);
    ck_assert_int_eq(fcntl(sockets[0], F_SETFL, flags | O_NONBLOCK), 0);
    for (;;) {
        sent = send(sockets[0], filler, sizeof(filler), 0);
        if (sent > 0) {
            filled += (size_t)sent;
            continue;
        }
        ck_assert_int_eq(sent, -1);
        ck_assert(errno == EAGAIN || errno == EWOULDBLOCK);
        break;
    }
    ck_assert_uint_gt(filled, 0);
    ck_assert_int_eq(fcntl(sockets[0], F_SETFL, flags), 0);

    child = fork();
    ck_assert_msg(child >= 0, "fork() failed: %s", strerror(errno));
    if (child == 0) {
        close(sockets[0]);
        sleep(2);
        do {
            received = recv(sockets[1], drain, sizeof(drain), 0);
            if (received > 0)
                drained += (size_t)received;
        } while (received > 0);
        close(sockets[1]);
        _exit(drained == filled + sizeof(payload) - 1 ? 0 : 1);
    }

    close(sockets[1]);
    memset(&action, 0, sizeof(action));
    sigemptyset(&action.sa_mask);
    action.sa_handler = test_sendln_alarm_handler;
    ck_assert_int_eq(sigaction(SIGALRM, &action, &old_action), 0);
    alarm(1);
    send_result = sendln(sockets[0], payload, sizeof(payload) - 1);
    alarm(0);
    ck_assert_int_eq(sigaction(SIGALRM, &old_action, NULL), 0);
    shutdown(sockets[0], SHUT_WR);
    close(sockets[0]);

    ck_assert_int_eq(waitpid(child, &child_status, 0), child);
    ck_assert(WIFEXITED(child_status));
    ck_assert_int_eq(WEXITSTATUS(child_status), 0);
    ck_assert_int_eq(send_result, 0);
}
END_TEST
#endif

START_TEST(test_large_file_size_parser_ceiling)
{
    static const char *const names[] = {"MaxFileSize", "StreamMaxLength", "OnAccessMaxFileSize"};
    size_t i;

    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        struct optstruct *opts = optadditem(names[i], "32G", 1, OPT_CLAMD, 0, NULL);
        const struct optstruct *option;

        ck_assert_ptr_nonnull(opts);
        option = optget(opts, names[i]);
        ck_assert_ptr_nonnull(option);
        ck_assert_int_eq(option->numarg, (long long)CLI_MAX_LARGE_FILESIZE);
        optfree(opts);

        opts = optadditem(names[i], "0", 1, OPT_CLAMD, 0, NULL);
        ck_assert_ptr_nonnull(opts);
        option = optget(opts, names[i]);
        ck_assert_ptr_nonnull(option);
        ck_assert_int_eq(option->numarg, (long long)CLI_MAX_LARGE_FILESIZE);
        optfree(opts);

        ck_assert_ptr_null(optadditem(names[i], "34359738369", 1, OPT_CLAMD, 0, NULL));
    }
}
END_TEST

START_TEST(test_size_parser_rejects_negative_values)
{
    static const char *const names[] = {
        "MaxScanSize",
        "MaxFileSize",
        "StreamMaxLength",
        "OnAccessMaxFileSize",
        "MaxHTMLNormalize",
        "PCREMaxFileSize"};
    static const char *const invalid[] = {"-1", "-1G"};
    size_t i, j;

    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        for (j = 0; j < sizeof(invalid) / sizeof(invalid[0]); j++)
            ck_assert_ptr_null(optadditem(names[i], invalid[j], 1, OPT_CLAMD, 0, NULL));
    }

#ifndef _WIN32
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        char config_path[] = "/tmp/clamav-negative-size-XXXXXX";
        int fd              = mkstemp(config_path);
        FILE *config;

        ck_assert_int_ge(fd, 0);
        config = fdopen(fd, "w");
        ck_assert_ptr_nonnull(config);
        ck_assert_int_gt(fprintf(config, "%s -1\n", names[i]), 0);
        ck_assert_int_eq(fclose(config), 0);
        ck_assert_ptr_null(optparse(config_path, 0, NULL, 1, OPT_CLAMD, 0, NULL));
        unlink(config_path);
    }
#endif
}
END_TEST

START_TEST(test_largefile_build_profile_requires_every_capability)
{
    struct {
        int build_support;
        int certified_platform;
        int fd_passing;
        int file_backed_mapping;
        int accepted;
        const char *reason;
    } cases[] = {
        {1, 1, 1, 1, 1, ""},
        {0, 1, 1, 1, 0, "build does not provide certified large-file support"},
        {1, 0, 1, 1, 0, "certified large-file daemon admission is limited to Linux x86-64"},
        {1, 1, 1, 0, 0, "build does not provide certified file-backed mapping support"},
        {1, 1, 0, 1, 0, "build does not provide the certified FILDES descriptor-passing path"},
    };
    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char reason[128];

        memset(reason, 'x', sizeof(reason));
        reason[sizeof(reason) - 1] = '\0';
        ck_assert_int_eq(
            clamd_largefile_build_profile_check(
                cases[i].build_support,
                cases[i].certified_platform,
                cases[i].fd_passing,
                cases[i].file_backed_mapping,
                reason,
                sizeof(reason)),
            cases[i].accepted);
        ck_assert_str_eq(reason, cases[i].reason);
    }
}
END_TEST

START_TEST(test_largefile_fsize_limit_policy)
{
    struct {
        int query_succeeded;
        int limit_is_infinite;
        uint64_t limit_bytes;
        int accepted;
        const char *reason;
    } cases[] = {
        {1, 1, 0, 1, ""},
        {1, 0, 32ULL * 1024ULL * 1024ULL * 1024ULL, 1, ""},
        {1, 0, 32ULL * 1024ULL * 1024ULL * 1024ULL - 1, 0, "RLIMIT_FSIZE=34359738367 bytes is below required=34359738368 bytes"},
        {0, 0, 0, 0, "RLIMIT_FSIZE could not be read"},
    };
    uint64_t required_bytes;
    size_t i;

    required_bytes = 32ULL * 1024ULL * 1024ULL * 1024ULL;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char reason[128];

        memset(reason, 0, sizeof(reason));
        ck_assert_int_eq(
            clamd_largefile_fsize_limit_check(
                cases[i].query_succeeded,
                cases[i].limit_is_infinite,
                cases[i].limit_bytes,
                required_bytes,
                reason,
                sizeof(reason)),
            cases[i].accepted);
        ck_assert_str_eq(reason, cases[i].reason);
    }
}
END_TEST

START_TEST(test_largefile_temporary_filesystem_policy)
{
    struct {
        int query_succeeded;
        uint64_t filesystem_magic;
        int accepted;
        const char *reason;
    } cases[] = {
        {1, 0x0000ef53ULL, 1, ""},
        {1, 0x01021994ULL, 0, "temporary directory is hosted on tmpfs"},
        {1, 0x858458f6ULL, 0, "temporary directory is hosted on ramfs"},
        {0, 0, 0, "temporary-directory filesystem type could not be measured"},
    };
    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char reason[128];

        memset(reason, 0, sizeof(reason));
        ck_assert_int_eq(
            clamd_largefile_temporary_filesystem_check(
                cases[i].query_succeeded,
                cases[i].filesystem_magic,
                reason,
                sizeof(reason)),
            cases[i].accepted);
        ck_assert_str_eq(reason, cases[i].reason);
    }
}
END_TEST

START_TEST(test_largefile_worker_count_policy)
{
    struct {
        int query_succeeded;
        uint64_t max_threads;
        int accepted;
        const char *reason;
    } cases[] = {
        {1, 1, 1, ""},
        {1, 0, 0, "MaxThreads=0 is outside the certified single-worker profile"},
        {1, 2, 0, "MaxThreads=2 is outside the certified single-worker profile"},
        {0, 0, 0, "MaxThreads could not be read"},
    };
    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char reason[128];

        memset(reason, 0, sizeof(reason));
        ck_assert_int_eq(
            clamd_largefile_worker_count_check(
                cases[i].query_succeeded,
                cases[i].max_threads,
                reason,
                sizeof(reason)),
            cases[i].accepted);
        ck_assert_str_eq(reason, cases[i].reason);
    }
}
END_TEST

START_TEST(test_clamd_queue_limit_arithmetic_is_checked)
{
    uint64_t queue_limit;
    uint64_t effective_queue;

    ck_assert_int_eq(clamd_queue_limit_calculate(1024, 17, 1, 2, &queue_limit, &effective_queue), 1);
    ck_assert_uint_eq(queue_limit, 1002);
    ck_assert_uint_eq(effective_queue, 2);

    ck_assert_int_eq(clamd_queue_limit_calculate(10, 17, 1, 2, &queue_limit, &effective_queue), 1);
    ck_assert_uint_eq(queue_limit, 1);
    ck_assert_uint_eq(effective_queue, 1);

    ck_assert_int_eq(clamd_queue_limit_calculate(
                         UINT64_MAX, 17, (uint64_t)INT_MAX, (uint64_t)INT_MAX,
                         &queue_limit, &effective_queue),
                     1);
    ck_assert_uint_eq(queue_limit, (uint64_t)INT_MAX);
    ck_assert_uint_eq(effective_queue, (uint64_t)INT_MAX);

    ck_assert_int_eq(clamd_queue_limit_calculate(
                         UINT64_MAX, UINT64_MAX, 2, 2, &queue_limit, &effective_queue),
                     0);
    ck_assert_int_eq(clamd_queue_limit_calculate(
                         UINT64_MAX, 1, (uint64_t)INT_MAX + 1, 2, &queue_limit, &effective_queue),
                     0);
    ck_assert_int_eq(clamd_queue_limit_calculate(
                         UINT64_MAX, 1, 1, (uint64_t)INT_MAX + 1, &queue_limit, &effective_queue),
                     0);
}
END_TEST

#if defined(C_LINUX)
static void write_cgroup_fixture_file(const char *path, const char *value)
{
    FILE *stream = fopen(path, "w");

    ck_assert_ptr_nonnull(stream);
    ck_assert_int_ne(fputs(value, stream), EOF);
    ck_assert_int_eq(fclose(stream), 0);
}

START_TEST(test_largefile_cgroup_membership_and_ancestor_headroom)
{
    char root[] = "/tmp/clamav-cgroup-admission-XXXXXX";
    char mount[128];
    char parent[256];
    char leaf[512];
    char alternate[128];
    char alternate_leaf[256];
    char proc_cgroup[128];
    char proc_mountinfo[128];
    char path[1024];
    char line[2048];
    uint64_t headroom;
    int bounded;

    ck_assert_ptr_nonnull(mkdtemp(root));
    ck_assert_int_lt(snprintf(mount, sizeof(mount), "%s/cgroup", root), (int)sizeof(mount));
    ck_assert_int_lt(snprintf(parent, sizeof(parent), "%s/parent", mount), (int)sizeof(parent));
    ck_assert_int_lt(snprintf(leaf, sizeof(leaf), "%s/leaf", parent), (int)sizeof(leaf));
    ck_assert_int_lt(snprintf(proc_cgroup, sizeof(proc_cgroup), "%s/proc-cgroup", root), (int)sizeof(proc_cgroup));
    ck_assert_int_lt(snprintf(proc_mountinfo, sizeof(proc_mountinfo), "%s/mountinfo", root), (int)sizeof(proc_mountinfo));
    ck_assert_int_eq(mkdir(mount, 0700), 0);
    ck_assert_int_eq(mkdir(parent, 0700), 0);
    ck_assert_int_eq(mkdir(leaf, 0700), 0);

#define WRITE_CGROUP_FIXTURE(directory, name, value)                         \
    do {                                                                      \
        ck_assert_int_lt(                                                     \
            snprintf(path, sizeof(path), "%s/%s", directory, name),        \
            (int)sizeof(path));                                               \
        write_cgroup_fixture_file(path, value);                               \
    } while (0)

    WRITE_CGROUP_FIXTURE(mount, "memory.max", "max\n");
    WRITE_CGROUP_FIXTURE(mount, "memory.current", "0\n");
    WRITE_CGROUP_FIXTURE(parent, "memory.max", "1000\n");
    WRITE_CGROUP_FIXTURE(parent, "memory.current", "100\n");
    WRITE_CGROUP_FIXTURE(parent, "memory.stat", "inactive_file 80\n");
    WRITE_CGROUP_FIXTURE(leaf, "memory.max", "800\n");
    WRITE_CGROUP_FIXTURE(leaf, "memory.current", "50\n");
    WRITE_CGROUP_FIXTURE(leaf, "memory.stat", "inactive_file 40\n");
    write_cgroup_fixture_file(proc_cgroup, "0::/parent/leaf\n");
    ck_assert_int_lt(
        snprintf(
            line,
            sizeof(line),
            "29 23 0:26 / %s rw,nosuid,nodev - cgroup2 cgroup rw\n",
            mount),
        (int)sizeof(line));
    write_cgroup_fixture_file(proc_mountinfo, line);

#ifdef CLAMAV_TEST_LARGEFILE_IO_WRAP
    clamav_test_largefile_fail_fclose = 1;
    ck_assert_int_eq(
        clamd_largefile_cgroup_headroom_from_files(
            proc_cgroup, proc_mountinfo, &headroom, &bounded),
        0);
    clamav_test_largefile_fail_fclose = 0;
#endif

    headroom = 0;
    bounded  = 0;
    ck_assert_int_eq(
        clamd_largefile_cgroup_headroom_from_files(
            proc_cgroup, proc_mountinfo, &headroom, &bounded),
        1);
    ck_assert_int_eq(bounded, 1);
    ck_assert_msg(headroom == 790, "unexpected cgroup v2 headroom with inactive file cache: %llu", (unsigned long long)headroom);

    ck_assert_int_lt(snprintf(alternate, sizeof(alternate), "%s/alternate", root), (int)sizeof(alternate));
    ck_assert_int_lt(snprintf(alternate_leaf, sizeof(alternate_leaf), "%s/leaf", alternate), (int)sizeof(alternate_leaf));
    ck_assert_int_eq(mkdir(alternate, 0700), 0);
    ck_assert_int_eq(mkdir(alternate_leaf, 0700), 0);
    WRITE_CGROUP_FIXTURE(alternate, "memory.max", "1000\n");
    WRITE_CGROUP_FIXTURE(alternate, "memory.current", "300\n");
    WRITE_CGROUP_FIXTURE(alternate_leaf, "memory.max", "800\n");
    WRITE_CGROUP_FIXTURE(alternate_leaf, "memory.current", "200\n");
    WRITE_CGROUP_FIXTURE(mount, "memory.max", "500\n");
    ck_assert_int_lt(
        snprintf(
            line,
            sizeof(line),
            "29 23 0:26 / %s rw,nosuid,nodev - cgroup2 cgroup rw\n"
            "30 23 0:27 /parent %s rw,nosuid,nodev - cgroup2 cgroup rw\n",
            mount,
            alternate),
        (int)sizeof(line));
    write_cgroup_fixture_file(proc_mountinfo, line);
    ck_assert_int_eq(
        clamd_largefile_cgroup_headroom_from_files(
            proc_cgroup, proc_mountinfo, &headroom, &bounded),
        1);
    ck_assert_int_eq(bounded, 1);
    ck_assert_msg(headroom == 500, "multiple-mount cgroup hid a visible ancestor limit: %llu", (unsigned long long)headroom);
    ck_assert_int_lt(snprintf(path, sizeof(path), "%s/memory.max", alternate_leaf), (int)sizeof(path));
    ck_assert_int_eq(unlink(path), 0);
    ck_assert_int_lt(snprintf(path, sizeof(path), "%s/memory.current", alternate_leaf), (int)sizeof(path));
    ck_assert_int_eq(unlink(path), 0);
    ck_assert_int_lt(snprintf(path, sizeof(path), "%s/memory.max", alternate), (int)sizeof(path));
    ck_assert_int_eq(unlink(path), 0);
    ck_assert_int_lt(snprintf(path, sizeof(path), "%s/memory.current", alternate), (int)sizeof(path));
    ck_assert_int_eq(unlink(path), 0);
    ck_assert_int_eq(rmdir(alternate_leaf), 0);
    ck_assert_int_eq(rmdir(alternate), 0);
    WRITE_CGROUP_FIXTURE(mount, "memory.max", "max\n");
    ck_assert_int_lt(
        snprintf(
            line,
            sizeof(line),
            "29 23 0:26 / %s rw,nosuid,nodev - cgroup2 cgroup rw\n",
            mount),
        (int)sizeof(line));
    write_cgroup_fixture_file(proc_mountinfo, line);

    WRITE_CGROUP_FIXTURE(leaf, "memory.max", "max\n");
    ck_assert_int_eq(
        clamd_largefile_cgroup_headroom_from_files(
            proc_cgroup, proc_mountinfo, &headroom, &bounded),
        1);
    ck_assert_int_eq(bounded, 1);
    ck_assert_msg(headroom == 980, "unexpected inherited cgroup v2 headroom with inactive file cache: %llu", (unsigned long long)headroom);

    WRITE_CGROUP_FIXTURE(leaf, "memory.max", "40\n");
    ck_assert_int_eq(
        clamd_largefile_cgroup_headroom_from_files(
            proc_cgroup, proc_mountinfo, &headroom, &bounded),
        1);
    ck_assert_int_eq(bounded, 1);
    ck_assert_msg(headroom == 30, "unexpected cgroup v2 headroom after reclaimable inactive file cache: %llu", (unsigned long long)headroom);

    WRITE_CGROUP_FIXTURE(leaf, "memory.stat", "inactive_file 1000\n");
    ck_assert_int_eq(
        clamd_largefile_cgroup_headroom_from_files(
            proc_cgroup, proc_mountinfo, &headroom, &bounded),
        1);
    ck_assert_int_eq(bounded, 1);
    ck_assert_msg(headroom == 40, "inactive file cache was not clamped to current usage: %llu", (unsigned long long)headroom);
    WRITE_CGROUP_FIXTURE(leaf, "memory.stat", "inactive_file malformed\n");
    ck_assert_int_eq(
        clamd_largefile_cgroup_headroom_from_files(
            proc_cgroup, proc_mountinfo, &headroom, &bounded),
        1);
    ck_assert_int_eq(bounded, 1);
    ck_assert_msg(headroom == 0, "malformed inactive file stat did not preserve conservative headroom: %llu", (unsigned long long)headroom);
    WRITE_CGROUP_FIXTURE(leaf, "memory.stat", "inactive_file 40\n");

    ck_assert_int_lt(snprintf(path, sizeof(path), "%s/memory.current", leaf), (int)sizeof(path));
    ck_assert_int_eq(unlink(path), 0);
    ck_assert_int_eq(
        clamd_largefile_cgroup_headroom_from_files(
            proc_cgroup, proc_mountinfo, &headroom, &bounded),
        0);

    WRITE_CGROUP_FIXTURE(mount, "memory.limit_in_bytes", "10000\n");
    WRITE_CGROUP_FIXTURE(mount, "memory.usage_in_bytes", "0\n");
    WRITE_CGROUP_FIXTURE(parent, "memory.limit_in_bytes", "1000\n");
    WRITE_CGROUP_FIXTURE(parent, "memory.usage_in_bytes", "100\n");
    WRITE_CGROUP_FIXTURE(parent, "memory.stat", "total_inactive_file 80\n");
    WRITE_CGROUP_FIXTURE(leaf, "memory.limit_in_bytes", "800\n");
    WRITE_CGROUP_FIXTURE(leaf, "memory.usage_in_bytes", "50\n");
    WRITE_CGROUP_FIXTURE(leaf, "memory.stat", "total_inactive_file 40\n");
    write_cgroup_fixture_file(proc_cgroup, "5:cpu,memory:/parent/leaf\n");
    ck_assert_int_lt(
        snprintf(
            line,
            sizeof(line),
            "29 23 0:26 / %s rw,nosuid,nodev - cgroup cgroup rw,memory\n",
            mount),
        (int)sizeof(line));
    write_cgroup_fixture_file(proc_mountinfo, line);
    ck_assert_int_eq(
        clamd_largefile_cgroup_headroom_from_files(
            proc_cgroup, proc_mountinfo, &headroom, &bounded),
        1);
    ck_assert_int_eq(bounded, 1);
    ck_assert_msg(headroom == 790, "unexpected cgroup v1 headroom with total inactive file cache: %llu", (unsigned long long)headroom);

    ck_assert_int_lt(snprintf(path, sizeof(path), "%s/memory.max", leaf), (int)sizeof(path));
    ck_assert_int_eq(unlink(path), 0);
    ck_assert_int_lt(snprintf(path, sizeof(path), "%s/memory.max", parent), (int)sizeof(path));
    ck_assert_int_eq(unlink(path), 0);
    ck_assert_int_lt(snprintf(path, sizeof(path), "%s/memory.current", parent), (int)sizeof(path));
    ck_assert_int_eq(unlink(path), 0);
    ck_assert_int_lt(snprintf(path, sizeof(path), "%s/memory.max", mount), (int)sizeof(path));
    ck_assert_int_eq(unlink(path), 0);
    ck_assert_int_lt(snprintf(path, sizeof(path), "%s/memory.current", mount), (int)sizeof(path));
    ck_assert_int_eq(unlink(path), 0);
    write_cgroup_fixture_file(proc_cgroup, "0::/parent/leaf\n5:cpu,memory:/parent/leaf\n");
    ck_assert_int_lt(
        snprintf(
            line,
            sizeof(line),
            "29 23 0:26 / %s rw,nosuid,nodev - cgroup2 cgroup rw\n"
            "30 23 0:27 / %s rw,nosuid,nodev - cgroup cgroup rw,memory\n",
            mount,
            mount),
        (int)sizeof(line));
    write_cgroup_fixture_file(proc_mountinfo, line);
    ck_assert_int_eq(
        clamd_largefile_cgroup_headroom_from_files(
            proc_cgroup, proc_mountinfo, &headroom, &bounded),
        1);
    ck_assert_int_eq(bounded, 1);
    ck_assert_msg(headroom == 790, "hybrid cgroup ignored v1 memory headroom or reclaimable cache: %llu", (unsigned long long)headroom);

    ck_assert_int_lt(
        snprintf(
            line,
            sizeof(line),
            "29 23 0:26 /unrelated %s rw,nosuid,nodev - cgroup2 cgroup rw\n"
            "30 23 0:27 / %s rw,nosuid,nodev - cgroup cgroup rw,memory\n",
            mount,
            mount),
        (int)sizeof(line));
    write_cgroup_fixture_file(proc_mountinfo, line);
    ck_assert_int_eq(
        clamd_largefile_cgroup_headroom_from_files(
            proc_cgroup, proc_mountinfo, &headroom, &bounded),
        1);
    ck_assert_int_eq(bounded, 1);
    ck_assert_msg(headroom == 790, "hybrid cgroup without matching v2 mount ignored v1 memory headroom or reclaimable cache: %llu", (unsigned long long)headroom);

    ck_assert_int_lt(snprintf(path, sizeof(path), "%s/memory.limit_in_bytes", leaf), (int)sizeof(path));
    ck_assert_int_eq(unlink(path), 0);
    ck_assert_int_lt(snprintf(path, sizeof(path), "%s/memory.usage_in_bytes", leaf), (int)sizeof(path));
    ck_assert_int_eq(unlink(path), 0);
    ck_assert_int_lt(snprintf(path, sizeof(path), "%s/memory.limit_in_bytes", parent), (int)sizeof(path));
    ck_assert_int_eq(unlink(path), 0);
    ck_assert_int_lt(snprintf(path, sizeof(path), "%s/memory.usage_in_bytes", parent), (int)sizeof(path));
    ck_assert_int_eq(unlink(path), 0);
    ck_assert_int_lt(snprintf(path, sizeof(path), "%s/memory.limit_in_bytes", mount), (int)sizeof(path));
    ck_assert_int_eq(unlink(path), 0);
    ck_assert_int_lt(snprintf(path, sizeof(path), "%s/memory.usage_in_bytes", mount), (int)sizeof(path));
    ck_assert_int_eq(unlink(path), 0);
    ck_assert_int_lt(snprintf(path, sizeof(path), "%s/memory.stat", leaf), (int)sizeof(path));
    ck_assert_int_eq(unlink(path), 0);
    ck_assert_int_lt(snprintf(path, sizeof(path), "%s/memory.stat", parent), (int)sizeof(path));
    ck_assert_int_eq(unlink(path), 0);

    ck_assert_int_eq(unlink(proc_cgroup), 0);
    ck_assert_int_eq(unlink(proc_mountinfo), 0);
    ck_assert_int_eq(rmdir(leaf), 0);
    ck_assert_int_eq(rmdir(parent), 0);
    ck_assert_int_eq(rmdir(mount), 0);
    ck_assert_int_eq(rmdir(root), 0);

#undef WRITE_CGROUP_FIXTURE
}
END_TEST
#endif

START_TEST(test_largefile_admission_accepts_historical_defaults)
{
    struct cl_engine *engine = cl_engine_new();
    char reason[256];

    ck_assert_ptr_nonnull(engine);
    /* CLAMAV_LARGE_FILE_DEFAULTS changes cl_engine_new() to the certified
     * envelope. Explicitly model the historical service defaults here so
     * this regression remains independent of the build profile and host
     * resource availability. */
    ck_assert_int_eq(cl_engine_set_num(engine, CL_ENGINE_MAX_FILESIZE,
                                       100LL * 1024LL * 1024LL), CL_SUCCESS);
    ck_assert_int_eq(cl_engine_set_num(engine, CL_ENGINE_MAX_SCANSIZE,
                                       400LL * 1024LL * 1024LL), CL_SUCCESS);
    ck_assert_int_eq(cl_engine_set_num(engine, CL_ENGINE_PCRE_MAX_FILESIZE,
                                       100LL * 1024LL * 1024LL), CL_SUCCESS);
    memset(reason, 0, sizeof(reason));
    ck_assert_int_eq(clamd_largefile_admission_check(engine, NULL, "/path/that/does/not/exist", reason, sizeof(reason)), 1);
    ck_assert_str_eq(reason, "");
    cl_engine_free(engine);
}
END_TEST

START_TEST(test_largefile_admission_does_not_bypass_large_limits)
{
    struct cl_engine *engine = cl_engine_new();
    char reason[256];

    ck_assert_ptr_nonnull(engine);
    ck_assert_int_eq(cl_engine_set_num(engine, CL_ENGINE_MAX_FILESIZE, (long long)CLI_MAX_LARGE_FILESIZE), CL_SUCCESS);
    ck_assert_int_eq(cl_engine_set_num(engine, CL_ENGINE_MAX_SCANSIZE, (long long)CLI_MAX_LOGICAL_SCAN_SIZE), CL_SUCCESS);
    ck_assert_int_eq(cl_engine_set_num(engine, CL_ENGINE_MAX_TEMPORARY_SIZE, (long long)CLI_MAX_TEMPORARY_SIZE), CL_SUCCESS);
    ck_assert_int_eq(cl_engine_set_num(engine, CL_ENGINE_MAX_CONTIGUOUS_SIZE, (long long)CLI_MAX_CONTIGUOUS_SIZE), CL_SUCCESS);

    memset(reason, 0, sizeof(reason));
    ck_assert_int_eq(clamd_largefile_admission_check(engine, NULL, "/path/that/does/not/exist", reason, sizeof(reason)), 0);
    ck_assert(reason[0] != '\0');
    cl_engine_free(engine);
}
END_TEST

START_TEST(test_largefile_admission_does_not_bypass_large_pcre_subject)
{
    struct cl_engine *engine = cl_engine_new();
    char reason[256];

    ck_assert_ptr_nonnull(engine);
    ck_assert_int_eq(cl_engine_set_num(engine, CL_ENGINE_PCRE_MAX_FILESIZE,
                                       (long long)CLI_MAX_CONTIGUOUS_SIZE),
                     CL_SUCCESS);
    ck_assert_int_eq(cl_engine_set_num(engine, CL_ENGINE_MAX_MATCHER_WORK,
                                       (long long)CLI_MAX_MATCHER_WORK),
                     CL_SUCCESS);

    memset(reason, 0, sizeof(reason));
    ck_assert_int_eq(clamd_largefile_admission_check(engine, NULL, "/path/that/does/not/exist", reason, sizeof(reason)), 0);
    ck_assert(reason[0] != '\0');
    cl_engine_free(engine);
}
END_TEST

START_TEST(test_largefile_admission_rejects_unbounded_logical_budget)
{
    struct cl_engine *engine = cl_engine_new();
    char reason[256];

    ck_assert_ptr_nonnull(engine);
    ck_assert_int_eq(cl_engine_set_num(engine, CL_ENGINE_MAX_SCANSIZE, 0), CL_SUCCESS);
    memset(reason, 0, sizeof(reason));
    ck_assert_int_eq(clamd_largefile_admission_check(engine, NULL, "/tmp", reason, sizeof(reason)), 0);
    ck_assert_str_eq(reason, "MaxScanSize=0 disables the certified 64 GiB logical scan budget");
    ck_assert_int_eq(cl_engine_set_num(engine, CL_ENGINE_MAX_SCANSIZE,
                                       (long long)CLI_MAX_LOGICAL_SCAN_SIZE + 1), CL_SUCCESS);
    memset(reason, 0, sizeof(reason));
    ck_assert_int_eq(clamd_largefile_admission_check(engine, NULL, "/tmp", reason, sizeof(reason)), 0);
    ck_assert_str_eq(reason, "MaxScanSize exceeds the certified 64 GiB daemon logical scan budget");
    cl_engine_free(engine);
}
END_TEST

START_TEST(test_largefile_admission_does_not_bypass_large_frontend_ingress)
{
    static const char *const names[] = {"StreamMaxLength", "OnAccessMaxFileSize"};
    struct cl_engine *engine = cl_engine_new();
    size_t i;
    char reason[256];

    ck_assert_ptr_nonnull(engine);
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        struct optstruct *opts = optadditem(names[i], "32G", 1, OPT_CLAMD, 0, NULL);

        ck_assert_ptr_nonnull(opts);
        memset(reason, 0, sizeof(reason));
        ck_assert_int_eq(clamd_largefile_admission_check(engine, opts, "/path/that/does/not/exist", reason, sizeof(reason)), 0);
        ck_assert(reason[0] != '\0');
        optfree(opts);
    }
    cl_engine_free(engine);
}
END_TEST

START_TEST(test_largefile_admission_zero_frontend_limits_select_ceiling)
{
    static const char *const names[] = {"StreamMaxLength", "OnAccessMaxFileSize"};
    struct cl_engine *engine = cl_engine_new();
    size_t i;
    char reason[256];

    ck_assert_ptr_nonnull(engine);
    ck_assert_int_eq(cl_engine_set_num(engine, CL_ENGINE_MAX_FILESIZE, 100LL * 1024LL * 1024LL), CL_SUCCESS);
    ck_assert_int_eq(cl_engine_set_num(engine, CL_ENGINE_MAX_SCANSIZE, 400LL * 1024LL * 1024LL), CL_SUCCESS);
    ck_assert_int_eq(cl_engine_set_num(engine, CL_ENGINE_PCRE_MAX_FILESIZE, 100LL * 1024LL * 1024LL), CL_SUCCESS);

    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        struct optstruct *opts = optadditem(names[i], "0", 1, OPT_CLAMD, 0, NULL);

        ck_assert_ptr_nonnull(opts);
        memset(reason, 0, sizeof(reason));
        ck_assert_int_eq(clamd_largefile_admission_check(engine, opts, "/path/that/does/not/exist", reason, sizeof(reason)), 0);
        ck_assert(reason[0] != '\0');
        optfree(opts);
    }
    cl_engine_free(engine);
}
END_TEST

START_TEST(test_maxscantime_cli_boundaries)
{
    const char *valid[]   = {"0", "4294967295"};
    const char *invalid[] = {"4294967296", "999999999999999999999999", "4294967295x", "+1", "-1", " 1", "1 "};
    size_t i;
    int saved_opterr = opterr;

    opterr = 0;
    for (i = 0; i < sizeof(valid) / sizeof(valid[0]); i++) {
        char *argv[] = {"clamd", "--max-scantime", (char *)valid[i], NULL};
        struct optstruct *opts;
        const struct optstruct *option;

        optind = 1;
        opts   = optparse(NULL, 3, argv, 0, OPT_CLAMD, 0, NULL);
        ck_assert_ptr_nonnull(opts);
        option = optget(opts, "MaxScanTime");
        ck_assert_ptr_nonnull(option);
        ck_assert_int_eq(option->numarg, strtoll(valid[i], NULL, 10));
        optfree(opts);
    }

    for (i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        char *argv[] = {"clamd", "--max-scantime", (char *)invalid[i], NULL};

        optind = 1;
        ck_assert_ptr_null(optparse(NULL, 3, argv, 0, OPT_CLAMD, 0, NULL));
    }
    opterr = saved_opterr;
}
END_TEST

START_TEST(test_maxscantime_default_matches_engine)
{
    char *argv[] = {"clamd", NULL};
    struct optstruct *opts;
    const struct optstruct *option;
    struct cl_engine *engine;

    optind = 1;
    opts = optparse(NULL, 1, argv, 0, OPT_CLAMD, 0, NULL);
    ck_assert_ptr_nonnull(opts);
    option = optget(opts, "MaxScanTime");
    ck_assert_ptr_nonnull(option);
    ck_assert_int_eq(option->active, 0);
    ck_assert_int_eq(option->numarg, CLI_DEFAULT_TIMELIMIT);

    engine = cl_engine_new();
    ck_assert_ptr_nonnull(engine);
    ck_assert_int_eq(cl_engine_get_num(engine, CL_ENGINE_MAX_SCANTIME, NULL), CLI_DEFAULT_TIMELIMIT);
    cl_engine_free(engine);
    optfree(opts);
}
END_TEST

START_TEST(test_numeric_option_parser_rejects_overflow)
{
    const char *names[] = {"MaxThreads", "MaxQueue", "MaxRecursion"};
    size_t i;

    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        struct optstruct *opts = optadditem(names[i], "9223372036854775807", 1, OPT_CLAMD, 0, NULL);
        const struct optstruct *option;

        ck_assert_ptr_nonnull(opts);
        option = optget(opts, names[i]);
        ck_assert_ptr_nonnull(option);
        ck_assert_int_eq(option->numarg, LLONG_MAX);
        optfree(opts);

        ck_assert_ptr_null(optadditem(names[i], "9223372036854775808", 1, OPT_CLAMD, 0, NULL));
    }
}
END_TEST

START_TEST(test_stream_limit_zero_selects_large_file_ceiling)
{
    struct optstruct stream_limit;

    memset(&stream_limit, 0, sizeof(stream_limit));
    stream_limit.name   = "StreamMaxLength";
    stream_limit.numarg = 0;
    ck_assert_uint_eq(clamd_stream_limit(&stream_limit), CLI_MAX_LARGE_FILESIZE);

    stream_limit.numarg = 4096;
    ck_assert_uint_eq(clamd_stream_limit(&stream_limit), 4096);

    stream_limit.numarg = (long long)CLI_MAX_LARGE_FILESIZE + 1;
    ck_assert_uint_eq(clamd_stream_limit(&stream_limit), CLI_MAX_LARGE_FILESIZE);
}
END_TEST

START_TEST(test_stream_chunk_length_is_wrap_safe)
{
    ck_assert_uint_eq(clamd_stream_chunk_length(0, 1024, 4096), 1024);
    ck_assert_uint_eq(clamd_stream_chunk_length(4, 1024, 16), 16);
    ck_assert_uint_eq(clamd_stream_chunk_length(4, 1024, UINT32_MAX), 1020);
    ck_assert_uint_eq(clamd_stream_chunk_length(1024, 1024, UINT32_MAX), 0);
}
END_TEST

static int sockd;
#ifndef _WIN32
START_TEST(test_stream_client_rejects_over_limit)
{
    struct optstruct stream_limit;
    int sockets[2];
    int pipefd[2];
    FILE *regular;
    const char exact[] = "12345678";
    const char over[]  = "123456789";

    memset(&stream_limit, 0, sizeof(stream_limit));
    stream_limit.name   = "StreamMaxLength";
    stream_limit.numarg = 8;

    regular = tmpfile();
    ck_assert_ptr_nonnull(regular);
    ck_assert_int_eq((int)fwrite(over, 1, sizeof(over) - 1, regular), (int)sizeof(over) - 1);
    ck_assert_int_eq(fflush(regular), 0);
    ck_assert_int_eq(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets), 0);
    ck_assert_int_eq(send_stream_fd(sockets[0], fileno(regular), "regular-over-limit", &stream_limit), 0);
    close(sockets[0]);
    close(sockets[1]);
    fclose(regular);

    regular = tmpfile();
    ck_assert_ptr_nonnull(regular);
    ck_assert_int_eq((int)fwrite(exact, 1, sizeof(exact) - 1, regular), (int)sizeof(exact) - 1);
    ck_assert_int_eq(fflush(regular), 0);
    ck_assert_int_eq(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets), 0);
    ck_assert_int_eq(send_stream_fd(sockets[0], fileno(regular), "regular-at-limit", &stream_limit), 1);
    close(sockets[0]);
    close(sockets[1]);
    fclose(regular);

    /* A zero StreamMaxLength selects the certified 32-GiB ceiling. It must
     * not make the client reject a normal stream as a zero-byte input. */
    stream_limit.numarg = 0;
    regular            = tmpfile();
    ck_assert_ptr_nonnull(regular);
    ck_assert_int_eq((int)fwrite(exact, 1, sizeof(exact) - 1, regular), (int)sizeof(exact) - 1);
    ck_assert_int_eq(fflush(regular), 0);
    ck_assert_int_eq(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets), 0);
    ck_assert_int_eq(send_stream_fd(sockets[0], fileno(regular), "regular-zero-limit", &stream_limit), 1);
    close(sockets[0]);
    close(sockets[1]);
    fclose(regular);

    stream_limit.numarg = 8;
    ck_assert_int_eq(pipe(pipefd), 0);
    ck_assert_int_eq((int)write(pipefd[1], over, sizeof(over) - 1), (int)sizeof(over) - 1);
    close(pipefd[1]);
    ck_assert_int_eq(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets), 0);
    ck_assert_int_eq(send_stream_fd(sockets[0], pipefd[0], "pipe-over-limit", &stream_limit), -1);
    close(pipefd[0]);
    close(sockets[0]);
    close(sockets[1]);
}
END_TEST

START_TEST(test_dsreport_stream_preserves_over_limit_fallback)
{
    struct optstruct stream_limit;
    char path[] = "/tmp/clamav-dsreport-stream-limit-XXXXXX";
    const char payload[] = "123456789";
    int sockets[2];
    int fd;
    int infected = 0;
    int incomplete = 0;
    int errors = 0;
    ssize_t received;

    memset(&stream_limit, 0, sizeof(stream_limit));
    stream_limit.name   = "StreamMaxLength";
    stream_limit.numarg = 8;

    fd = mkstemp(path);
    ck_assert_int_ge(fd, 0);
    ck_assert_int_eq((int)write(fd, payload, sizeof(payload) - 1), (int)sizeof(payload) - 1);
    ck_assert_int_eq(close(fd), 0);
    ck_assert_int_eq(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets), 0);

    ck_assert_int_eq(dsreport(sockets[0], STREAM, path, NULL, false, NULL,
                              &infected, &incomplete, &errors, &stream_limit),
                     -(int)CL_EMAXSIZE);
    received = recv(sockets[1], path, sizeof(path), MSG_DONTWAIT);
    ck_assert_int_eq(received, -1);
    ck_assert(errno == EAGAIN || errno == EWOULDBLOCK);

    close(sockets[0]);
    close(sockets[1]);
    unlink(path);
}
END_TEST

START_TEST(test_stream_client_rewinds_regular_input)
{
    struct optstruct stream_limit;
    int sockets[2];
    FILE *regular;
    const char payload[] = "stream-rewind-payload";
    const size_t command_length = sizeof("zINSTREAM");
    const size_t frame_length   = sizeof(payload) - 1;
    const size_t wire_length    = command_length + sizeof(uint32_t) + frame_length + sizeof(uint32_t);
    unsigned char wire[sizeof("zINSTREAM") + sizeof(uint32_t) + sizeof(payload) - 1 + sizeof(uint32_t)];
    uint32_t network_length;

    memset(&stream_limit, 0, sizeof(stream_limit));
    stream_limit.name   = "StreamMaxLength";
    stream_limit.numarg = 1024;

    regular = tmpfile();
    ck_assert_ptr_nonnull(regular);
    ck_assert_int_eq((int)fwrite(payload, 1, frame_length, regular), (int)frame_length);
    ck_assert_int_eq(fflush(regular), 0);
    ck_assert_int_eq(fseek(regular, 7, SEEK_SET), 0);
    ck_assert_int_eq(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets), 0);

    ck_assert_int_eq(send_stream_fd(sockets[0], fileno(regular), "rewind", &stream_limit), 1);
    ck_assert_int_eq((int)recv(sockets[1], wire, sizeof(wire), MSG_WAITALL), (int)wire_length);
    ck_assert_mem_eq(wire, "zINSTREAM", command_length);

    memcpy(&network_length, wire + command_length, sizeof(network_length));
    ck_assert_uint_eq(ntohl(network_length), frame_length);
    ck_assert_mem_eq(wire + command_length + sizeof(network_length), payload, frame_length);

    memcpy(&network_length, wire + command_length + sizeof(network_length) + frame_length,
           sizeof(network_length));
    ck_assert_uint_eq(network_length, 0);

    close(sockets[0]);
    close(sockets[1]);
    fclose(regular);
}
END_TEST

START_TEST(test_stream_client_rewinds_standard_input_regular)
{
    struct optstruct stream_limit;
    int sockets[2];
    FILE *regular;
    pid_t child;
    int child_status = 0;
    ssize_t received;
    const char payload[] = "stdin-stream-rewind-payload";
    const size_t command_length = sizeof("zINSTREAM");
    const size_t frame_length   = sizeof(payload) - 1;
    const size_t wire_length    = command_length + sizeof(uint32_t) + frame_length + sizeof(uint32_t);
    unsigned char wire[sizeof("zINSTREAM") + sizeof(uint32_t) + sizeof(payload) - 1 + sizeof(uint32_t)];
    uint32_t network_length;

    memset(&stream_limit, 0, sizeof(stream_limit));
    stream_limit.name   = "StreamMaxLength";
    stream_limit.numarg = 1024;

    regular = tmpfile();
    ck_assert_ptr_nonnull(regular);
    ck_assert_int_eq((int)fwrite(payload, 1, frame_length, regular), (int)frame_length);
    ck_assert_int_eq(fflush(regular), 0);
    ck_assert_int_eq(fseek(regular, 9, SEEK_SET), 0);
    ck_assert_int_eq(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets), 0);

    child = fork();
    if (child == 0) {
        int result;

        close(sockets[1]);
        if (dup2(fileno(regular), STDIN_FILENO) < 0)
            _exit(2);
        result = send_stream_fd(sockets[0], STDIN_FILENO, "stdin-rewind", &stream_limit);
        close(sockets[0]);
        fclose(regular);
        _exit(result == 1 ? 0 : 1);
    }

    received = (child < 0) ? -1 : recv(sockets[1], wire, sizeof(wire), MSG_WAITALL);
    if (child >= 0)
        waitpid(child, &child_status, 0);
    close(sockets[0]);
    close(sockets[1]);
    fclose(regular);

    ck_assert_int_ge(child, 0);
    ck_assert(WIFEXITED(child_status));
    ck_assert_int_eq(WEXITSTATUS(child_status), 0);
    ck_assert_int_eq((int)received, (int)wire_length);
    ck_assert_mem_eq(wire, "zINSTREAM", command_length);

    memcpy(&network_length, wire + command_length, sizeof(network_length));
    ck_assert_uint_eq(ntohl(network_length), frame_length);
    ck_assert_mem_eq(wire + command_length + sizeof(network_length), payload, frame_length);

    memcpy(&network_length, wire + command_length + sizeof(network_length) + frame_length,
           sizeof(network_length));
    ck_assert_uint_eq(network_length, 0);
}
END_TEST

START_TEST(test_stream_client_uses_default_limit_without_options)
{
    int sockets[2];
    FILE *regular;
    const char payload[] = "stream-default-options";
    const size_t command_length = sizeof("zINSTREAM");
    const size_t frame_length   = sizeof(payload) - 1;
    const size_t wire_length    = command_length + sizeof(uint32_t) + frame_length + sizeof(uint32_t);
    unsigned char wire[sizeof("zINSTREAM") + sizeof(uint32_t) + sizeof(payload) - 1 + sizeof(uint32_t)];
    uint32_t network_length;

    regular = tmpfile();
    ck_assert_ptr_nonnull(regular);
    ck_assert_int_eq((int)fwrite(payload, 1, frame_length, regular), (int)frame_length);
    ck_assert_int_eq(fflush(regular), 0);
    ck_assert_int_eq(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets), 0);

    ck_assert_int_eq(send_stream_fd(sockets[0], fileno(regular), "default-options", NULL), 1);
    ck_assert_int_eq((int)recv(sockets[1], wire, sizeof(wire), MSG_WAITALL), (int)wire_length);
    ck_assert_mem_eq(wire, "zINSTREAM", command_length);

    memcpy(&network_length, wire + command_length, sizeof(network_length));
    ck_assert_uint_eq(ntohl(network_length), frame_length);
    ck_assert_mem_eq(wire + command_length + sizeof(network_length), payload, frame_length);

    memcpy(&network_length, wire + command_length + sizeof(network_length) + frame_length,
           sizeof(network_length));
    ck_assert_uint_eq(network_length, 0);

    close(sockets[0]);
    close(sockets[1]);
    fclose(regular);
}
END_TEST

START_TEST(test_stream_client_rejects_invalid_descriptor_before_command)
{
    struct optstruct stream_limit;
    int sockets[2];
    unsigned char command;

    memset(&stream_limit, 0, sizeof(stream_limit));
    stream_limit.name   = "StreamMaxLength";
    stream_limit.numarg = 1024;
    ck_assert_int_eq(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets), 0);

    ck_assert_int_eq(send_stream_fd(sockets[0], INT_MAX, "invalid", &stream_limit), -1);
    ck_assert_int_eq(recv(sockets[1], &command, sizeof(command), MSG_DONTWAIT), -1);
    ck_assert(errno == EAGAIN || errno == EWOULDBLOCK);

    close(sockets[0]);
    close(sockets[1]);
}
END_TEST

START_TEST(test_stream_client_rejects_read_error_before_terminator)
{
    struct optstruct stream_limit;
    int input[2];
    int output[2];
    int flags;
    unsigned char wire[sizeof("zINSTREAM") + sizeof(uint32_t)];
    ssize_t received;

    memset(&stream_limit, 0, sizeof(stream_limit));
    stream_limit.name   = "StreamMaxLength";
    stream_limit.numarg = 1024;

    ck_assert_int_eq(socketpair(AF_UNIX, SOCK_STREAM, 0, input), 0);
    flags = fcntl(input[0], F_GETFL, 0);
    ck_assert_int_ge(flags, 0);
    ck_assert_int_eq(fcntl(input[0], F_SETFL, flags | O_NONBLOCK), 0);
    ck_assert_int_eq(socketpair(AF_UNIX, SOCK_STREAM, 0, output), 0);

    /* No input is available, so the nonblocking descriptor makes read()
     * fail after the INSTREAM command but before a protocol terminator. */
    ck_assert_int_eq(send_stream_fd(output[0], input[0], "read-error", &stream_limit), -1);
    received = recv(output[1], wire, sizeof(wire), MSG_DONTWAIT);
    ck_assert_int_eq(received, (ssize_t)sizeof("zINSTREAM"));
    ck_assert_mem_eq(wire, "zINSTREAM", sizeof("zINSTREAM"));
    ck_assert_int_eq(recv(output[1], wire, sizeof(wire), MSG_DONTWAIT), -1);
    ck_assert(errno == EAGAIN || errno == EWOULDBLOCK);

    close(input[0]);
    close(input[1]);
    close(output[0]);
    close(output[1]);
}
END_TEST
#endif
#if defined(HAVE_FD_PASSING) && !defined(_WIN32)
START_TEST(test_fildes_client_rejects_over_limit)
{
    struct optstruct file_limit;
    cl_error_t failure_status = CL_SUCCESS;
    uint64_t size_out = 0;
    int sockets[2];
    FILE *regular;
    const char over[]  = "123456789";
    const char exact[] = "12345678";

    memset(&file_limit, 0, sizeof(file_limit));
    file_limit.name   = "MaxFileSize";
    file_limit.numarg = 8;

    regular = tmpfile();
    ck_assert_ptr_nonnull(regular);
    ck_assert_int_eq((int)fwrite(over, 1, sizeof(over) - 1, regular), (int)sizeof(over) - 1);
    ck_assert_int_eq(fflush(regular), 0);
    ck_assert_int_eq(clamd_fdpass_size_preflight(
                         fileno(regular), "regular-over-limit", &file_limit,
                         &failure_status, &size_out), 0);
    ck_assert_int_eq(failure_status, CL_EMAXSIZE);
    ck_assert_uint_eq(size_out, sizeof(over) - 1);
    ck_assert_int_eq(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets), 0);
    ck_assert_int_eq(send_fdpass_fd_checked(sockets[0], fileno(regular), "regular-over-limit", &file_limit), 0);
    close(sockets[0]);
    close(sockets[1]);
    fclose(regular);

    regular = tmpfile();
    ck_assert_ptr_nonnull(regular);
    ck_assert_int_eq((int)fwrite(exact, 1, sizeof(exact) - 1, regular), (int)sizeof(exact) - 1);
    ck_assert_int_eq(fflush(regular), 0);
    ck_assert_int_eq(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets), 0);
    ck_assert_int_eq(send_fdpass_fd_checked(sockets[0], fileno(regular), "regular-at-limit", &file_limit), 1);
    close(sockets[0]);
    close(sockets[1]);
    fclose(regular);
}
END_TEST

START_TEST(test_fildes_legacy_client_enforces_large_file_ceiling)
{
#if SIZE_MAX > UINT32_MAX
    int sockets[2];
    FILE *regular;
    unsigned char wire[sizeof("zFILDES")];
    off_t exact_size = (off_t)CLI_MAX_LARGE_FILESIZE;
    off_t over_size  = exact_size + 1;

    regular = tmpfile();
    ck_assert_ptr_nonnull(regular);
    ck_assert_int_eq(ftruncate(fileno(regular), over_size), 0);
    ck_assert_int_eq(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets), 0);
    ck_assert_int_eq(send_fdpass_fd(sockets[0], fileno(regular)), 0);
    ck_assert_int_eq(recv(sockets[1], wire, sizeof(wire), MSG_DONTWAIT), -1);
    ck_assert(errno == EAGAIN || errno == EWOULDBLOCK);
    close(sockets[0]);
    close(sockets[1]);
    fclose(regular);

    regular = tmpfile();
    ck_assert_ptr_nonnull(regular);
    ck_assert_int_eq(ftruncate(fileno(regular), exact_size), 0);
    ck_assert_int_eq(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets), 0);
    ck_assert_int_eq(send_fdpass_fd(sockets[0], fileno(regular)), 1);
    ck_assert_int_eq(recv(sockets[1], wire, sizeof(wire), 0), (ssize_t)sizeof("zFILDES"));
    ck_assert_mem_eq(wire, "zFILDES", sizeof("zFILDES"));
    close(sockets[0]);
    close(sockets[1]);
    fclose(regular);
#endif
}
END_TEST
#endif
#ifndef _WIN32
START_TEST(test_dsresult_error_updates_error_counter)
{
    int sockets[2];
    int printok = 1;
    int errors   = 0;
    int infected;
    static const char response[] = "input: ERROR";

    ck_assert_int_eq(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets), 0);
    ck_assert_int_eq((int)send(sockets[1], response, sizeof(response), 0), (int)sizeof(response));
    ck_assert_int_eq(shutdown(sockets[1], SHUT_WR), 0);

    infected = dsresult(sockets[0], CONT, "input", NULL, false, &printok, &errors, NULL);

    ck_assert_int_eq(infected, 0);
    ck_assert_int_eq(printok, 0);
    ck_assert_int_eq(errors, 1);
    close(sockets[0]);
    close(sockets[1]);
}
END_TEST

START_TEST(test_dsresult_path_request_uses_bounded_command)
{
    int sockets[2];
    pid_t child;
    int child_status;
    int printok = 1;
    int errors = 0;
    int infected;
    static const char expected_command[] = "zCONTSCAN /tmp/clamav-dsresult-fixture";
    static const char response[] = "input: OK";

    ck_assert_int_eq(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets), 0);
    child = fork();
    ck_assert_msg(child >= 0, "fork() failed: %s", strerror(errno));
    if (child == 0) {
        char command[sizeof(expected_command)];
        size_t received_total = 0;

        close(sockets[0]);
        while (received_total < sizeof(command)) {
            ssize_t received = recv(sockets[1], command + received_total,
                                    sizeof(command) - received_total, 0);
            if (received <= 0)
                _exit(1);
            received_total += (size_t)received;
        }
        if (memcmp(command, expected_command, sizeof(expected_command)) != 0)
            _exit(1);
        if (send(sockets[1], response, sizeof(response), 0) != (ssize_t)sizeof(response))
            _exit(1);
        close(sockets[1]);
        _exit(0);
    }

    close(sockets[1]);
    infected = dsresult(sockets[0], CONT, "/tmp/clamav-dsresult-fixture", NULL, false,
                        &printok, &errors, NULL);
    close(sockets[0]);
    ck_assert_int_eq(waitpid(child, &child_status, 0), child);
    ck_assert(WIFEXITED(child_status));
    ck_assert_int_eq(WEXITSTATUS(child_status), 0);
    ck_assert_int_eq(infected, 0);
    ck_assert_int_eq(printok, 1);
    ck_assert_int_eq(errors, 0);
}
END_TEST
#endif
#ifndef _WIN32
#define SOCKET "clamd-test.socket"
static void conn_setup_mayfail(int may)
{
    int rc;
    struct sockaddr_un nixsock;
    memset((void *)&nixsock, 0, sizeof(nixsock));
    nixsock.sun_family = AF_UNIX;
    strncpy(nixsock.sun_path, SOCKET, sizeof(nixsock.sun_path));

    sockd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (sockd == -1 && (may && (errno == EMFILE || errno == ENFILE)))
        return;
    ck_assert_msg(sockd != -1, "Unable to create socket: %s\n", strerror(errno));

    rc = connect(sockd, (struct sockaddr *)&nixsock, (socklen_t)sizeof(nixsock));
    if (rc == -1 && (may && (errno == ECONNREFUSED))) {
        close(sockd);
        sockd = -1;
        return;
    }
    ck_assert_msg(rc != -1, "Unable to connect(): %s: %s\n", strerror(errno), SOCKET);

    signal(SIGPIPE, SIG_IGN);
}
#else
#define PORT 3319
static void conn_setup_mayfail(int may)
{
    sockd = conn_tcp(PORT);
    if (sockd == -1 && (may && (errno == ECONNREFUSED)))
        return;
    ck_assert_msg(sockd != -1, "Unable to connect(): %s\n", strerror(errno));
}
#endif

static void conn_setup(void)
{
    conn_setup_mayfail(0);
}

static void conn_teardown(void)
{
    if (sockd != -1)
#ifndef _WIN32
        close(sockd);
#else
        closesocket(sockd);
#endif
}

#ifndef REPO_VERSION
#define REPO_VERSION VERSION
#endif

#define SCANFILE OBJDIR PATHSEP "input" PATHSEP "clamav_hdb_scanfiles" PATHSEP "clam.exe"
#define FOUNDREPLY "clam.exe: ClamAV-Test-File.UNOFFICIAL FOUND"

/* some clean file */
#define CLEANFILE SRCDIR PATHSEP "CMakeLists.txt"
#define CLEANREPLY CLEANFILE ": OK"
#define UNKNOWN_REPLY "UNKNOWN COMMAND"

#define NONEXISTENT PATHSEP "nonexistentfilename"

#define NONEXISTENT_REPLY NONEXISTENT ": File path check failure: No such file or directory. ERROR"

static int isroot = 0;

static void commands_setup(void)
{
#ifndef _WIN32
    const char *nonempty = "NONEMPTYFILE";
#endif

    /*
     * Verify that our NONEXISTENT filepath indeed does not exist.
     */
    int fd = open(NONEXISTENT, O_RDONLY | O_BINARY);
    if (fd != -1) close(fd);
    ck_assert_msg(fd == -1, "Nonexistent file exists!\n");

#ifndef _WIN32
    /* Prepare the "isroot" global so we can skip some tests when run as root */
    if (!geteuid()) {
        isroot = 1;
    }
#endif
}

static void commands_teardown(void)
{
}

#define VERSION_REPLY "ClamAV " REPO_VERSION "" VERSION_SUFFIX

#define VCMDS_REPLY VERSION_REPLY "| COMMANDS: SCANREPORT CONTSCANREPORT MULTISCANREPORT ALLMATCHSCANREPORT FILDESREPORT INSTREAMREPORT SCAN QUIT RELOAD PING CONTSCAN VERSIONCOMMANDS VERSION END SHUTDOWN MULTISCAN FILDES STATS IDSESSION INSTREAM DETSTATSCLEAR DETSTATS ALLMATCHSCAN"

enum idsession_support {
    IDS_OK, /* accepted */
    IDS_REJECT,
    /* after sending this message, clamd will reply,  then accept
     * no further commands, but still reply to all active commands */
    IDS_END /* the END command */
};

static struct basic_test {
    const char *command;
    const char *extra;
    const char *reply;
    int support_old;
    int skiproot;
    enum idsession_support ids;
} basic_tests[] = {
    {"PING", NULL, "PONG", 1, 0, IDS_OK},
    {"RELOAD", NULL, "RELOADING", 1, 0, IDS_REJECT},
    {"VERSION", NULL, VERSION_REPLY, 1, 0, IDS_OK},
    {"VERSIONCOMMANDS", NULL, VCMDS_REPLY, 0, 0, IDS_REJECT},
    {"SCAN " SCANFILE, NULL, FOUNDREPLY, 1, 0, IDS_OK},
    {"SCAN " CLEANFILE, NULL, CLEANREPLY, 1, 0, IDS_OK},
    {"CONTSCAN " SCANFILE, NULL, FOUNDREPLY, 1, 0, IDS_REJECT},
    {"CONTSCAN " CLEANFILE, NULL, CLEANREPLY, 1, 0, IDS_REJECT},
    {"MULTISCAN " SCANFILE, NULL, FOUNDREPLY, 1, 0, IDS_REJECT},
    {"MULTISCAN " CLEANFILE, NULL, CLEANREPLY, 1, 0, IDS_REJECT},
    /* unknown commands */
    {"RANDOM", NULL, UNKNOWN_REPLY, 1, 0, IDS_REJECT},
    /* commands invalid as first */
    {"END", NULL, UNKNOWN_REPLY, 1, 0, IDS_END},
    /* commands for nonexistent files */
    {"SCAN " NONEXISTENT, NULL, NONEXISTENT_REPLY, 1, 0, IDS_OK},
    {"CONTSCAN " NONEXISTENT, NULL, NONEXISTENT_REPLY, 1, 0, IDS_REJECT},
    {"MULTISCAN " NONEXISTENT, NULL, NONEXISTENT_REPLY, 1, 0, IDS_REJECT},
    /* commands with invalid/missing arguments */
    {"SCAN", NULL, UNKNOWN_REPLY, 1, 0, IDS_REJECT},
    {"SCANfoo", NULL, UNKNOWN_REPLY, 1, 0, IDS_REJECT},
    {"CONTSCAN", NULL, UNKNOWN_REPLY, 1, 0, IDS_REJECT},
    {"MULTISCAN", NULL, UNKNOWN_REPLY, 1, 0, IDS_REJECT},
    /* commands with invalid data */
    {"INSTREAM", "\xff\xff\xff\xff", "INSTREAM size limit exceeded. ERROR", 0, 0, IDS_REJECT}, /* too big chunksize */
    {"FILDES", "X", "No file descriptor received. ERROR", 1, 0, IDS_REJECT},                   /* FILDES w/o ancillary data */
};

static void *recvpartial(int sd, size_t *len, int partial)
{
    char *buf       = NULL;
    size_t buf_size = 0;
    size_t off      = 0;
    ssize_t bread;

    *len = 0;

    do {
        if (off + BUFSIZ > buf_size) {
            buf_size += BUFSIZ + 1;
            buf = realloc(buf, buf_size);
            ck_assert_msg(!!buf, "Cannot realloc buffer\n");
        }
        bread = recv(sd, buf + off, BUFSIZ, 0);
        ck_assert_msg(bread != -1, "recv() failed: %s\n", strerror(errno));

        off += bread;
    } while (bread && (!partial || !memchr(buf, '\0', off)));

    // Make sure the response buffer is NULL terminated.
    // But note that off-1 will likely be a '\n' newline character, and we don't want to overwrite that.
    buf[MIN(off, buf_size - 1)] = '\0';

    *len = off;
    return buf;
}

static void *recvfull(int sd, size_t *len)
{
    return recvpartial(sd, len, 0);
}

static void test_command(const char *cmd, size_t len, const char *extra, const char *expect, size_t expect_len)
{
    char *recvdata;
    ssize_t rc;
    char *expected_string_offset = NULL;

    rc = send(sockd, cmd, len, 0);
    ck_assert_msg((size_t)rc == len, "Unable to send(): %s\n", strerror(errno));

    if (extra) {
        rc = send(sockd, extra, strlen(extra), 0);
        ck_assert_msg((size_t)rc == strlen(extra), "Unable to send() extra for %s: %s\n", cmd, strerror(errno));
    }
#ifdef _WIN32
    shutdown(sockd, SD_SEND);
#else
    shutdown(sockd, SHUT_WR);
#endif
    recvdata = (char *)recvfull(sockd, &len);

    // The path which comes back may be an absolute real path, not a relative path with symlinks ...
    // ... so this length check isn't really meaningful anymore.
    // For the same reasons, we can't expect the path to match exactly, so we'll
    // just make sure expect is found in recvdata and use the basename instead of the full path.
    expected_string_offset = CLI_STRNSTR(recvdata, expect, len);
    ck_assert_msg(expected_string_offset != NULL, "Wrong reply for command %s.\nReceived: \n%s\nExpected: \n%s\n", cmd, recvdata, expect);
    free(recvdata);
}

START_TEST(test_basic_commands)
{
    struct basic_test *test = &basic_tests[_i];
    char nsend[BUFSIZ], nreply[BUFSIZ];

    if (test->skiproot && isroot)
        return;
    /* send nCOMMAND */
    snprintf(nreply, sizeof(nreply), "%s\n", test->reply);
    snprintf(nsend, sizeof(nsend), "n%s\n", test->command);
    conn_setup();
    test_command(nsend, strlen(nsend), test->extra, nreply, strlen(nreply));
    conn_teardown();

    /* send zCOMMAND */
    snprintf(nsend, sizeof(nsend), "z%s", test->command);
    conn_setup();
    test_command(nsend, strlen(nsend) + 1, test->extra, test->reply, strlen(test->reply) + 1);
    conn_teardown();
}
END_TEST

START_TEST(test_compat_commands)
{
    /* test sending the command the "old way" */
    struct basic_test *test = &basic_tests[_i];
    char nsend[BUFSIZ], nreply[BUFSIZ];

    if (test->skiproot && isroot)
        return;

    if (!test->support_old) {
        snprintf(nreply, sizeof(nreply), "UNKNOWN COMMAND\n");
        test->extra = NULL;
    } else {
        snprintf(nreply, sizeof(nreply), "%s\n", test->reply);
    }
    /* one command = one packet, no delimiter */
    if (!test->extra) {
        conn_setup();
        test_command(test->command, strlen(test->command), test->extra, nreply, strlen(nreply));
        conn_teardown();
    }

    /* one packet, \n delimited command, followed by "extra" if needed */
    snprintf(nsend, sizeof(nsend), "%s\n", test->command);
    conn_setup();
    test_command(nsend, strlen(nsend), test->extra, nreply, strlen(nreply));
    conn_teardown();

    if (!test->extra) {
        /* FILDES won't support this, because it expects
         * strlen("FILDES\n") characters, then 1 character and the FD. */
        /* one packet, \r\n delimited command, followed by "extra" if needed */
        snprintf(nsend, sizeof(nsend), "%s\r\n", test->command);
        conn_setup();
        test_command(nsend, strlen(nsend), test->extra, nreply, strlen(nreply));
        conn_teardown();
    }
}
END_TEST

#define EXPECT_INSTREAM "stream: ClamAV-Test-File.UNOFFICIAL FOUND\n"
#define EXPECT_INSTREAM0 "stream: ClamAV-Test-File.UNOFFICIAL FOUND"

#define STATS_REPLY "POOLS: 1\n\nSTATE: VALID PRIMARY\n"
START_TEST(test_stats)
{
    char *recvdata;
    size_t len = strlen("nSTATS\n");
    int rc;

    conn_setup();
    rc = send(sockd, "nSTATS\n", len, 0);
    ck_assert_msg((size_t)rc == len, "Unable to send(): %s\n", strerror(errno));

    recvdata = (char *)recvfull(sockd, &len);

    ck_assert_msg(len > strlen(STATS_REPLY), "Reply has wrong size: %lu, minimum %lu, reply: %s\n",
                  len, strlen(STATS_REPLY), recvdata);

    if (len > strlen(STATS_REPLY))
        len = strlen(STATS_REPLY);
    rc = strncmp(recvdata, STATS_REPLY, len);

    ck_assert_msg(rc == 0, "Wrong reply: %s\n", recvdata);
    free(recvdata);
    conn_teardown();
}
END_TEST

static size_t prepare_instream(char *buf, size_t off, size_t buflen)
{
    STATBUF stbuf;
    int fd, nread;
    uint32_t chunk;
    ck_assert_msg(CLAMSTAT(SCANFILE, &stbuf) != -1, "stat failed for %s: %s", SCANFILE, strerror(errno));

    fd = open(SCANFILE, O_RDONLY | O_BINARY);
    ck_assert_msg(fd != -1, "open failed: %s\n", strerror(errno));

    chunk = htonl(stbuf.st_size);
    memcpy(&buf[off], &chunk, sizeof(chunk));
    off += 4;
    nread = read(fd, &buf[off], buflen - off - 4);
    ck_assert_msg(nread == stbuf.st_size, "read failed: %d != " STDi64 ", %s\n", nread, (int64_t)stbuf.st_size, strerror(errno));
    off += nread;
    buf[off++] = 0;
    buf[off++] = 0;
    buf[off++] = 0;
    buf[off++] = 0;
    close(fd);
    return off;
}

START_TEST(test_instream)
{
    char *recvdata;
    size_t len, expect_len;
    char buf[4096] = "nINSTREAM\n";
    size_t off     = strlen(buf);
    int rc;

    off = prepare_instream(buf, off, sizeof(buf));

    conn_setup();
    ck_assert_msg((size_t)send(sockd, buf, off, 0) == off, "send() failed: %s\n", strerror(errno));

    recvdata = (char *)recvfull(sockd, &len);

    expect_len = strlen(EXPECT_INSTREAM);
    ck_assert_msg(len == expect_len, "Reply has wrong size: %lu, expected %lu, reply: %s\n",
                  len, expect_len, recvdata);

    rc = memcmp(recvdata, EXPECT_INSTREAM, expect_len);
    ck_assert_msg(!rc, "Wrong reply for command INSTREAM:\nReceived: \n%s\nExpected: \n%s\n", recvdata, EXPECT_INSTREAM);
    free(recvdata);

    conn_teardown();
}
END_TEST

START_TEST(test_instream_report)
{
    char *recvdata;
    char buf[4096] = "zINSTREAMREPORT";
    size_t len;
    size_t off = sizeof("zINSTREAMREPORT");
    uint32_t frame_length;
    uint32_t terminator;

    off = prepare_instream(buf, off, sizeof(buf));

    conn_setup();
    ck_assert_msg((size_t)send(sockd, buf, off, 0) == off, "send() failed: %s\n", strerror(errno));

    recvdata = (char *)recvfull(sockd, &len);
    ck_assert_msg(len >= (sizeof(frame_length) + sizeof(terminator)),
                  "Structured INSTREAM reply is shorter than its framing fields");
    memcpy(&frame_length, recvdata, sizeof(frame_length));
    frame_length = ntohl(frame_length);
    ck_assert_msg((uint64_t)frame_length + sizeof(frame_length) + sizeof(terminator) == len,
                  "Structured INSTREAM reply has an invalid frame length");
    memcpy(&terminator, recvdata + sizeof(frame_length) + frame_length, sizeof(terminator));
    ck_assert_uint_eq(terminator, 0);
    ck_assert_ptr_nonnull(CLI_STRNSTR(recvdata + sizeof(frame_length),
                                      "\"completion\":\"DETECTION_TERMINATED\"",
                                      frame_length));

    free(recvdata);
    conn_teardown();
}
END_TEST

#ifndef _WIN32
START_TEST(test_scan_report_empty_directory_is_complete)
{
    char dirname[] = "/tmp/clamd-empty-report-XXXXXX";
    char command[sizeof(dirname) + sizeof("zSCANREPORT ")];
    char *json       = NULL;
    uint32_t length  = 0;
    int terminator   = 0;
    int frame;
    int infected     = -1;
    int incomplete   = -1;
    cl_error_t status = CL_ERROR;

    ck_assert_ptr_nonnull(mkdtemp(dirname));
    ck_assert_int_lt(snprintf(command, sizeof(command), "zSCANREPORT %s", dirname), (int)sizeof(command));

    conn_setup();
    ck_assert_int_eq(send(sockd, command, strlen(command) + 1, 0), (ssize_t)(strlen(command) + 1));
    frame = recv_scan_report_frame(sockd, &json, &length, &terminator);
    ck_assert_int_eq(frame, 1);
    ck_assert_int_eq(terminator, 0);
    ck_assert_int_eq(scan_report_json_status(json, length, &infected, &incomplete, &status), 0);
    ck_assert_int_eq(infected, 0);
    ck_assert_int_eq(incomplete, 0);
    ck_assert_int_eq(status, CL_SUCCESS);
    ck_assert_ptr_nonnull(CLI_STRNSTR(json, "\"completion\":\"COMPLETE\"", length));
    ck_assert_ptr_nonnull(CLI_STRNSTR(json, "\"files_scanned\":0", length));
    free(json);
    json = NULL;
    length = 0;
    terminator = 0;
    frame = recv_scan_report_frame(sockd, &json, &length, &terminator);
    ck_assert_int_eq(frame, 0);
    ck_assert_int_eq(terminator, 1);
    ck_assert_ptr_null(json);
    conn_teardown();
    ck_assert_int_eq(rmdir(dirname), 0);
}
END_TEST
#endif

#ifndef _WIN32
static int sendmsg_fd(int sockd, const char *mesg, size_t msg_len, int fd, int singlemsg)
{
    struct msghdr msg;
    struct cmsghdr *cmsg;
    unsigned char fdbuf[CMSG_SPACE(sizeof(int))];
    char dummy[BUFSIZ];
    struct iovec iov[1];
    int rc;

    if (!singlemsg) {
        /* send FILDES\n and then a single character + ancillary data */
        dummy[0]        = '\0';
        iov[0].iov_base = dummy;
        iov[0].iov_len  = 1;
    } else {
        /* send single message with ancillary data */
        ck_assert_msg(msg_len < sizeof(dummy) - 1, "message too large");
        memcpy(dummy, mesg, msg_len);
        dummy[msg_len]  = '\0';
        iov[0].iov_base = dummy;
        iov[0].iov_len  = msg_len + 1;
    }

    memset(&msg, 0, sizeof(msg));
    msg.msg_control    = fdbuf;
    msg.msg_iov        = iov;
    msg.msg_iovlen     = 1;
    msg.msg_controllen = CMSG_LEN(sizeof(int));

    cmsg                    = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_len          = CMSG_LEN(sizeof(int));
    cmsg->cmsg_level        = SOL_SOCKET;
    cmsg->cmsg_type         = SCM_RIGHTS;
    *(int *)CMSG_DATA(cmsg) = fd;

    if (!singlemsg) {
        rc = send(sockd, mesg, msg_len, 0);
        if (rc == -1)
            return rc;
    }

    return sendmsg(sockd, &msg, 0);
}

static void tst_fildes(const char *cmd, size_t len, int fd,
                       const char *expect, size_t expect_len, int closefd, int singlemsg)
{
    char *recvdata, *p;
    int rc;

    conn_setup();
    ck_assert_msg(sendmsg_fd(sockd, cmd, len, fd, singlemsg) != -1,
                  "Failed to sendmsg: %s\n", strerror(errno));

    if (closefd)
        close(fd);

    recvdata = (char *)recvfull(sockd, &len);
    p        = strchr(recvdata, ':');

    ck_assert_msg(!!p, "Reply doesn't contain ':' : %s\n", recvdata);
    *p++ = '\0';

    ck_assert_msg(sscanf(recvdata, "fd[%u]", &rc) == 1, "Reply doesn't contain fd: %s\n", recvdata);

    len -= p - recvdata;
    ck_assert_msg(len == expect_len, "Reply has wrong size: %lu, expected %lu, reply: %s, expected: %s\n",
                  len, expect_len, p, expect);

    rc = memcmp(p, expect, expect_len);
    ck_assert_msg(!rc, "Wrong reply for command %s:\nReceived: \n%s\nExpected: \n%s\n", cmd, p, expect);
    free(recvdata);
    conn_teardown();
}

#define FOUNDFDREPLY " ClamAV-Test-File.UNOFFICIAL FOUND"
#define CLEANFDREPLY " OK"

static struct cmds {
    const char *cmd;
    const char term;
    const char *file;
    const char *reply;
} fildes_cmds[] =
    {
        {"FILDES", '\n', SCANFILE, FOUNDFDREPLY},
        {"nFILDES", '\n', SCANFILE, FOUNDFDREPLY},
        {"zFILDES", '\0', SCANFILE, FOUNDFDREPLY},
        {"FILDES", '\n', CLEANFILE, CLEANFDREPLY},
        {"nFILDES", '\n', CLEANFILE, CLEANFDREPLY},
        {"zFILDES", '\0', CLEANFILE, CLEANFDREPLY}};

START_TEST(test_fildes)
{
    char nreply[BUFSIZ], nsend[BUFSIZ];
    int fd;
    int closefd   = 0;
    int singlemsg = 0;
    const struct cmds *cmd;
    size_t nreply_len, nsend_len;

    switch (_i & 3) {
        case 0:
            closefd   = 0;
            singlemsg = 0;
            break;
        case 1:
            closefd   = 1;
            singlemsg = 0;
            break;
        case 2:
            closefd   = 0;
            singlemsg = 1;
            break;
        case 3:
            closefd   = 1;
            singlemsg = 1;
            break;
    }

    cmd        = &fildes_cmds[_i / 4];
    nreply_len = snprintf(nreply, sizeof(nreply), "%s%c", cmd->reply, cmd->term);
    nsend_len  = snprintf(nsend, sizeof(nsend), "%s%c", cmd->cmd, cmd->term);

    fd = open(cmd->file, O_RDONLY);
    ck_assert_msg(fd != -1, "Failed to open: %s\n", strerror(errno));

    tst_fildes(nsend, nsend_len, fd, nreply, nreply_len, closefd, singlemsg);

    if (!closefd) {
        /* closefd:
         *  1 - close fd right after sending
         *  0 - close fd after receiving reply */
        close(fd);
    }
}
END_TEST

START_TEST(test_fildes_many)
{
    const char idsession[] = "zIDSESSION";
    const char fildes[]    = "zFILDES";
    const char end[]       = "zEND";
    const char ping[]      = "zPING";

    int dummyfd, i, killed = 0;
    conn_setup();
    dummyfd = open(SCANFILE, O_RDONLY);
    ck_assert_msg(dummyfd != -1, "failed to open %s: %s\n", SCANFILE, strerror(errno));

    ck_assert_msg(send(sockd, idsession, sizeof(idsession), 0) == sizeof(idsession), "send IDSESSION failed\n");
    for (i = 0; i < 1024; i++) {
        if (sendmsg_fd(sockd, fildes, sizeof(fildes), dummyfd, 1) == -1) {
            killed = 1;
            break;
        }
    }
    close(dummyfd);
    if (send(sockd, end, sizeof(end), 0) == -1) {
        killed = 1;
    }
    conn_teardown();

    conn_setup();
    test_command(ping, sizeof(ping), NULL, "PONG", 5);
    conn_teardown();
}
END_TEST

START_TEST(test_fildes_unwanted)
{
    char *recvdata;
    size_t len;
    int dummyfd;
    const char idsession[] = "zIDSESSION";
    conn_setup();
    dummyfd = open(SCANFILE, O_RDONLY);

    /* send a 'zVERSION\0' including the ancillary data.
     * The \0 is from the extra char needed when sending ancillary data */
    ck_assert_msg(sendmsg_fd(sockd, idsession, sizeof(idsession), dummyfd, 1) != -1,
                  "sendmsg failed: %s\n", strerror(errno));

    recvdata = (char *)recvfull(sockd, &len);

    ck_assert_msg(!strcmp(recvdata, "1: PROTOCOL ERROR: ancillary data sent without FILDES. ERROR"),
                  "Wrong reply: %s\n", recvdata);

    free(recvdata);
    close(dummyfd);
    conn_teardown();
}
END_TEST
#endif

START_TEST(test_idsession_stress)
{
    char buf[BUFSIZ];
    size_t i;
    char *data, *p;
    size_t len;
    const char idsession[] = "zIDSESSION";
    const char version[]   = "zVERSION";

    conn_setup();

    ck_assert_msg(send(sockd, idsession, sizeof(idsession), 0) == sizeof(idsession),
                  "send() failed: %s\n", strerror(errno));
    for (i = 0; i < 1024; i++) {
        snprintf(buf, sizeof(buf), "%u", (unsigned)(i + 1));
        ck_assert_msg(send(sockd, version, sizeof(version), 0) == sizeof(version),
                      "send failed: %s\n", strerror(errno));
        data = recvpartial(sockd, &len, 1);
        p    = strchr(data, ':');
        ck_assert_msg(!!p, "wrong VERSION reply (%zu): %s\n", i, data);
        *p++ = '\0';
        ck_assert_msg(*p == ' ', "wrong VERSION reply (%zu): %s\n", i, p);
        *p++ = '\0';

        ck_assert_msg(!strcmp(p, VERSION_REPLY), "wrong VERSION reply: %s\n", data);
        ck_assert_msg(!strcmp(data, buf), "wrong IDSESSION id: %s\n", data);

        free(data);
    }

    conn_teardown();
}
END_TEST

#define TIMEOUT_REPLY "TIMED OUT WAITING FOR COMMAND\n"

#ifndef _WIN32
/*
 * Test that we can still interact with clamd when it has a lot of active connections.
 *
 * Porting this test to work on Windows is too tedious at present.
 * I suspect it should be rewritten using threads. For now, skip on Windows.
 */
START_TEST(test_connections)
{
    int rc;
    int i;
    struct rlimit rlim;
    int *sock;
    int num_fds, maxfd = 0;
    ck_assert_msg(getrlimit(RLIMIT_NOFILE, &rlim) != -1,
                  "Failed to get RLIMIT_NOFILE: %s\n", strerror(errno));

    num_fds = MIN(rlim.rlim_cur - 5, 250);

    sock = malloc(sizeof(int) * num_fds);
    memset(sock, -1, sizeof(int) * num_fds);

    ck_assert_msg(!!sock, "malloc failed\n");

    for (i = 0; i < num_fds; i++) {
        /* just open connections, and let them time out */
        conn_setup_mayfail(1);
        if (sockd == -1) {
            /* close the previous one, to leave space for one more connection */
            i--;
            if (sock[i] > 0) {
                close(sock[i]);
                sock[i] = -1;
            }

            num_fds = i;
            break;
        }
        sock[i] = sockd;
        if (sockd > maxfd)
            maxfd = sockd;
    }

    rc = fork();
    ck_assert_msg(rc != -1, "fork() failed: %s\n", strerror(errno));
    if (rc == 0) {
        /* Child */
        char dummy;
        int ret;
        fd_set rfds;
        FD_ZERO(&rfds);
        for (i = 0; i < num_fds; i++) {
            FD_SET(sock[i], &rfds);
        }
        while (1) {
            ret = select(maxfd + 1, &rfds, NULL, NULL, NULL);
            if (ret < 0)
                break;
            for (i = 0; i < num_fds; i++) {
                if (FD_ISSET(sock[i], &rfds)) {
                    if (recv(sock[i], &dummy, 1, 0) == 0) {
                        close(sock[i]);
                        FD_CLR(sock[i], &rfds);
                    }
                }
            }
        }
        free(sock);
        exit(0);
    } else {
        /* Parent */
        for (i = 0; i < num_fds; i++) {
            close(sock[i]);
        }
        free(sock);
        /* now see if clamd is able to do anything else */
        for (i = 0; i < 10; i++) {
            conn_setup();
            test_command("RELOAD", sizeof("RELOAD") - 1, NULL, "RELOADING\n", sizeof("RELOADING\n") - 1);
            conn_teardown();
        }
        /* Ok we're done, kill the child process if it's still up, else it might hang the test framework */
        kill(rc, SIGKILL);
    }
}
END_TEST
#endif

#define END_CMD "zEND"
#define INSTREAM_CMD "zINSTREAM"
static void test_idsession_commands(int split, int instream)
{
    char buf[20480];
    size_t i, len = 0, j = 0;
    char *recvdata;
    char *p = buf;
    const char *replies[2 + sizeof(basic_tests) / sizeof(basic_tests[0])];

    /* test all commands that must be accepted inside an IDSESSION */
    for (i = 0; i < sizeof(basic_tests) / sizeof(basic_tests[0]); i++) {
        const struct basic_test *test = &basic_tests[i];
        if (test->skiproot && isroot)
            continue;
        if (test->ids == IDS_OK) {
            ck_assert_msg(p + strlen(test->command) + 2 < buf + sizeof(buf), "Buffer too small");
            *p++ = 'z';
            strcpy(p, test->command);
            p += strlen(test->command);
            *p++ = '\0';
            if (test->extra) {
                ck_assert_msg(p + strlen(test->extra) < buf + sizeof(buf), "Buffer too small");
                strcpy(p, test->extra);
                p += strlen(test->extra);
            }
            replies[j++] = test->reply;
        }
        if (instream && test->ids == IDS_END) {
            uint32_t chunk;
            /* IDS_END - in middle of other commands, perfect for inserting
             * INSTREAM */
            ck_assert_msg(p + sizeof(INSTREAM_CMD) + 544 < buf + sizeof(buf), "Buffer too small");
            memcpy(p, INSTREAM_CMD, sizeof(INSTREAM_CMD));
            p += sizeof(INSTREAM_CMD);
            p += prepare_instream(p, 0, 552);
            replies[j++] = EXPECT_INSTREAM0;
            ck_assert_msg(p + sizeof(INSTREAM_CMD) + 16388 < buf + sizeof(buf), "Buffer too small");
            memcpy(p, INSTREAM_CMD, sizeof(INSTREAM_CMD));
            p += sizeof(INSTREAM_CMD);
            chunk = htonl(16384);
            memcpy(p, &chunk, 4);
            p += 4;
            memset(p, 0x5a, 16384);
            p += 16384;
            *p++         = '\0';
            *p++         = '\0';
            *p++         = '\0';
            *p++         = '\0';
            replies[j++] = "stream: OK";
        }
    }
    ck_assert_msg(p + sizeof(END_CMD) < buf + sizeof(buf), "Buffer too small");
    memcpy(p, END_CMD, sizeof(END_CMD));
    p += sizeof(END_CMD);

    if (split) {
        /* test corner-cases: 1-byte sends */
        for (i = 0; i < (size_t)(p - buf); i++)
            ck_assert_msg((size_t)send(sockd, &buf[i], 1, 0) == 1, "send() failed: %zu, %s\n", i, strerror(errno));
    } else {
        ck_assert_msg(send(sockd, buf, p - buf, 0) == p - buf, "send() failed: %s\n", strerror(errno));
    }
    recvdata = (char *)recvfull(sockd, &len);
    p        = recvdata;
    for (i = 0; i < sizeof(basic_tests) / sizeof(basic_tests[0]); i++) {
        const struct basic_test *test = &basic_tests[i];
        if (test->skiproot && isroot)
            continue;
        if (test->ids == IDS_OK) {
            unsigned id;
            char *q = strchr(p, ':');
            ck_assert_msg(!!q, "No ID in reply: %s\n", p);
            *q = '\0';
            ck_assert_msg(sscanf(p, "%u", &id) == 1, "Wrong ID in reply: %s\n", p);
            ck_assert_msg(id > 0, "ID cannot be zero");
            ck_assert_msg(id <= j, "ID too big: %u, max: %zu\n", id, j);
            q += 2;
            ck_assert_msg(NULL != strstr(q, replies[id - 1]),
                          "Wrong ID reply for ID %u:\nReceived: \n%s\nExpected: \n%s\n",
                          id,
                          q, replies[id - 1]);
            p = q + strlen(q) + 1;
        }
    }
    free(recvdata);
    conn_teardown();
}

#define ID_CMD "zIDSESSION"
START_TEST(test_idsession)
{
    conn_setup();
    ck_assert_msg((size_t)send(sockd, ID_CMD, sizeof(ID_CMD), 0) == sizeof(ID_CMD),
                  "send() failed: %s\n", strerror(errno));
    test_idsession_commands(0, 0);
    conn_setup();
    ck_assert_msg((size_t)send(sockd, ID_CMD, sizeof(ID_CMD), 0) == sizeof(ID_CMD),
                  "send() failed: %s\n", strerror(errno));
    test_idsession_commands(1, 0);
    conn_setup();
    ck_assert_msg((size_t)send(sockd, ID_CMD, sizeof(ID_CMD), 0) == sizeof(ID_CMD),
                  "send() failed: %s\n", strerror(errno));
    test_idsession_commands(0, 1);
}
END_TEST

static Suite *test_clamd_suite(void)
{
    Suite *s = suite_create("clamd");
    TCase *tc_parser, *tc_commands, *tc_stress;
    tc_parser = tcase_create("option parser");
    suite_add_tcase(s, tc_parser);
    tcase_add_test(tc_parser, test_maxscantime_parser_rejects_narrowing);
    tcase_add_test(tc_parser, test_scan_report_json_status_accepts_library_reports);
    tcase_add_test(tc_parser, test_scan_report_json_id_requires_top_level_unsigned_integer);
    tcase_add_test(tc_parser, test_clamd_session_id_requires_strict_decimal_prefix);
    tcase_add_test(tc_parser, test_clamd_legacy_reply_requires_known_terminal);
    tcase_add_test(tc_parser, test_scan_report_json_status_accepts_dispatch_failure_fallback);
    tcase_add_test(tc_parser, test_scan_report_json_status_preserves_string_incomplete_status);
    tcase_add_test(tc_parser, test_scan_report_json_status_requires_version_for_numeric_verdict);
    tcase_add_test(tc_parser, test_scan_report_json_status_rejects_legacy_clean_fallback);
    tcase_add_test(tc_parser, test_scan_report_fallback_completion_classes);
    tcase_add_test(tc_parser, test_scan_report_json_status_rejects_contradictory_reports);
    tcase_add_test(tc_parser, test_scan_report_json_alert_extracts_detection_name);
    tcase_add_test(tc_parser, test_scan_report_json_metadata_binds_completion_and_boundaries);
#ifndef _WIN32
    tcase_add_test(tc_parser, test_scan_report_frames_are_bounded_and_fragment_safe);
    tcase_add_test(tc_parser, test_dsreport_path_request_accepts_sendln_success);
    tcase_add_test(tc_parser, test_dsreport_rejects_multiple_report_frames);
#endif
    tcase_add_test(tc_parser, test_maxscantime_cli_boundaries);
    tcase_add_test(tc_parser, test_maxscantime_default_matches_engine);
    tcase_add_test(tc_parser, test_numeric_option_parser_rejects_overflow);
    tcase_add_test(tc_parser, test_stream_limit_zero_selects_large_file_ceiling);
    tcase_add_test(tc_parser, test_stream_chunk_length_is_wrap_safe);
    tcase_add_test(tc_parser, test_large_file_size_parser_ceiling);
    tcase_add_test(tc_parser, test_size_parser_rejects_negative_values);
    tcase_add_test(tc_parser, test_largefile_build_profile_requires_every_capability);
    tcase_add_test(tc_parser, test_largefile_fsize_limit_policy);
    tcase_add_test(tc_parser, test_largefile_temporary_filesystem_policy);
    tcase_add_test(tc_parser, test_largefile_worker_count_policy);
    tcase_add_test(tc_parser, test_clamd_queue_limit_arithmetic_is_checked);
#if defined(C_LINUX)
    tcase_add_test(tc_parser, test_largefile_cgroup_membership_and_ancestor_headroom);
#endif
    tcase_add_test(tc_parser, test_largefile_admission_accepts_historical_defaults);
    tcase_add_test(tc_parser, test_largefile_admission_does_not_bypass_large_limits);
    tcase_add_test(tc_parser, test_largefile_admission_does_not_bypass_large_pcre_subject);
    tcase_add_test(tc_parser, test_largefile_admission_rejects_unbounded_logical_budget);
    tcase_add_test(tc_parser, test_largefile_admission_does_not_bypass_large_frontend_ingress);
    tcase_add_test(tc_parser, test_largefile_admission_zero_frontend_limits_select_ceiling);
#ifndef _WIN32
    TCase *tc_client;

    tc_client = tcase_create("clamd client stream accounting");
    suite_add_tcase(s, tc_client);
#ifndef _WIN32
    tcase_add_test(tc_client, test_dsresult_error_updates_error_counter);
    tcase_add_test(tc_client, test_dsresult_path_request_uses_bounded_command);
#endif
    tcase_add_test(tc_client, test_stream_client_rejects_over_limit);
    tcase_add_test(tc_client, test_dsreport_stream_preserves_over_limit_fallback);
    tcase_add_test(tc_client, test_sendln_retries_eintr);
    tcase_add_test(tc_client, test_stream_client_rewinds_regular_input);
    tcase_add_test(tc_client, test_stream_client_rewinds_standard_input_regular);
    tcase_add_test(tc_client, test_stream_client_uses_default_limit_without_options);
    tcase_add_test(tc_client, test_stream_client_rejects_invalid_descriptor_before_command);
    tcase_add_test(tc_client, test_stream_client_rejects_read_error_before_terminator);
#if defined(HAVE_FD_PASSING)
    tcase_add_test(tc_client, test_fildes_client_rejects_over_limit);
    tcase_add_test(tc_client, test_fildes_legacy_client_enforces_large_file_ceiling);
#endif
#endif
    tc_commands = tcase_create("clamd commands");
    suite_add_tcase(s, tc_commands);
    tcase_add_unchecked_fixture(tc_commands, commands_setup, commands_teardown);

    tcase_add_loop_test(tc_commands, test_basic_commands, 0, sizeof(basic_tests) / sizeof(basic_tests[0]));
    tcase_add_loop_test(tc_commands, test_compat_commands, 0, sizeof(basic_tests) / sizeof(basic_tests[0]));
#ifndef _WIN32 // Disabled on Windows because fd-passing not supported on Windows
    tcase_add_loop_test(tc_commands, test_fildes, 0, 4 * sizeof(fildes_cmds) / sizeof(fildes_cmds[0]));
#endif

    tcase_add_test(tc_commands, test_stats);
    tcase_add_test(tc_commands, test_instream);
    tcase_add_test(tc_commands, test_instream_report);
#ifndef _WIN32
    tcase_add_test(tc_commands, test_scan_report_empty_directory_is_complete);
#endif
    tcase_add_test(tc_commands, test_idsession);

#ifndef _WIN32 // Disabled because fd-passing not supported on Windows
    tc_stress = tcase_create("clamd stress test");
    suite_add_tcase(s, tc_stress);
    tcase_set_timeout(tc_stress, 20);
    tcase_add_test(tc_stress, test_fildes_many);
    tcase_add_test(tc_stress, test_idsession_stress);
    tcase_add_test(tc_stress, test_fildes_unwanted);
#ifndef C_BSD
    /* FreeBSD and Darwin: connect() says connection refused on both
     * tcp/unix sockets, if I too quickly connect ~193 times, even if
     * listen backlog is higher.
     * Don't run this test on BSD for now */
    tcase_add_test(tc_stress, test_connections); // Disabled on Windows because test uses fork() instead of threads, and needs to be rewritten.
#endif
#endif
    return s;
}

int main(int argc, char **argv)
{
    int num_fds;
    const char *run_suite;
    const char *run_case;

    UNUSEDPARAM(argc);
    UNUSEDPARAM(argv);

#ifdef _WIN32
    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != NO_ERROR) {
        fprintf(stderr, "Error at WSAStartup(): %d\n", WSAGetLastError());
        return EXIT_FAILURE;
    }
#endif

    Suite *s    = test_clamd_suite();
    SRunner *sr = srunner_create(s);
    srunner_set_log(sr, OBJDIR PATHSEP "test-clamd.log");
    run_suite = getenv("CK_RUN_SUITE");
    run_case  = getenv("CK_RUN_CASE");
    if (run_suite != NULL || run_case != NULL)
        srunner_run(sr, run_suite, run_case, CK_NORMAL);
    else
        srunner_run_all(sr, CK_NORMAL);
    num_fds = srunner_ntests_failed(sr);
    srunner_free(sr);
    return (num_fds == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
