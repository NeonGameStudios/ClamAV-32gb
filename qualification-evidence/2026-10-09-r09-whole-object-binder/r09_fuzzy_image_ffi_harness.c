/*
 * Post-freeze, production-linked direct FFI harness for R09.
 * It calls the exact frozen-R5 Rust export through ClamAV's C ABI; it does not
 * invoke clamscan or load a signature database/CVD.
 */

#include <clamav.h>
#include <fmap.h>
#include <others.h>
#include <clamav_rust.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static const void *(*saved_need)(fmap_t *, size_t, size_t, int);
static size_t fail_read_at;
static unsigned int passed;

static int fail(const char *case_id, const char *detail)
{
    fprintf(stderr, "FAIL %s: %s\n", case_id, detail);
    return 1;
}

static int check_status(const char *case_id, cl_error_t actual, cl_error_t expected)
{
    if (actual != expected) {
        fprintf(stderr, "FAIL %s: got %s (%d), expected %s (%d)\n",
                case_id, cl_strerror(actual), actual, cl_strerror(expected), expected);
        return 1;
    }
    passed++;
    printf("PASS %s status=%s\n", case_id, cl_strerror(actual));
    return 0;
}

static int check_false(const char *case_id, bool actual)
{
    if (actual)
        return fail(case_id, "FFI unexpectedly accepted an invalid argument");
    passed++;
    printf("PASS %s result=false\n", case_id);
    return 0;
}

static int check_error(const char *case_id, FFIError **error)
{
    const char *message;

    if (NULL == error || NULL == *error)
        return fail(case_id, "expected a typed FFI error");
    message = ffierror_fmt(*error);
    if (NULL == message || '\0' == message[0])
        return fail(case_id, "typed FFI error had no diagnostic text");
    ffierror_free(*error);
    *error = NULL;
    return 0;
}

static int check_released(const char *case_id, const cli_ctx *ctx, int expected_peak)
{
    if (0 != ctx->contiguous_bytes)
        return fail(case_id, "contiguous reservation remained charged after return");
    if (expected_peak && 0 == ctx->contiguous_peak)
        return fail(case_id, "decoder failed before a contiguous reservation was made");
    passed++;
    printf("PASS %s contiguous_current=%llu contiguous_peak=%llu\n", case_id,
           (unsigned long long)ctx->contiguous_bytes,
           (unsigned long long)ctx->contiguous_peak);
    return 0;
}

static unsigned char *read_fixture(const char *path, size_t *length)
{
    FILE *stream = NULL;
    unsigned char *bytes = NULL;
    long size;

    stream = fopen(path, "rb");
    if (NULL == stream)
        return NULL;
    if (0 != fseek(stream, 0, SEEK_END) || (size = ftell(stream)) <= 0 ||
        0 != fseek(stream, 0, SEEK_SET))
        goto done;
    bytes = (unsigned char *)malloc((size_t)size);
    if (NULL == bytes || fread(bytes, 1, (size_t)size, stream) != (size_t)size) {
        free(bytes);
        bytes = NULL;
        goto done;
    }
    *length = (size_t)size;

done:
    fclose(stream);
    return bytes;
}

static const void *failing_need(fmap_t *map, size_t at, size_t length, int lock)
{
    if (at >= fail_read_at)
        return NULL;
    return saved_need(map, at, length, lock);
}

static int exercise_r09_case(const char *case_name, const char *fixture_path,
                             unsigned int sample_hold_ms)
{
    cl_error_t status;
    int get_error = CL_SUCCESS;
    int failures = 0;
    long long original_limit;
    struct cl_engine *engine = NULL;
    FFIError *error = NULL;
    cli_ctx ctx;
    cli_ac_data matcher_data;
    fuzzyhashmap_t hashmap = NULL;
    image_fuzzy_hash_t image_hash;
    uint8_t hash[8] = {0};
    size_t fixture_size = 0;
    unsigned char *fixture = NULL;
    fmap_t *map = NULL;

    if (0 != strcmp(case_name, "behavior") && 0 != strcmp(case_name, "failure"))
        return fail("r09_case_mode", "expected behavior or failure");
    if (CL_SUCCESS != cl_init(CL_INIT_DEFAULT))
        return fail("runtime_init", "cl_init failed");
    engine = cl_engine_new();
    if (NULL == engine)
        return fail("engine_init", "cl_engine_new returned NULL");
    original_limit = cl_engine_get_num(engine, CL_ENGINE_MAX_CONTIGUOUS_SIZE, &get_error);
    if (CL_SUCCESS != get_error || original_limit <= 0) {
        cl_engine_free(engine);
        return fail("engine_limit", "could not read the configured contiguous limit");
    }

    fixture = read_fixture(fixture_path, &fixture_size);
    if (NULL == fixture) {
        cl_engine_free(engine);
        return fail("fixture_read", strerror(errno));
    }
    map = fmap_open_memory(fixture, fixture_size, "r09-fuzzy-image-ffi-case.png");
    if (NULL == map) {
        free(fixture);
        cl_engine_free(engine);
        return fail("fixture_map", "fmap_open_memory returned NULL");
    }

    memset(&ctx, 0, sizeof(ctx));
    ctx.engine = engine;
    if (0 == strcmp(case_name, "behavior")) {
        char hash_hex[17] = {0};
        char signature[sizeof("fuzzy_img##0") + 16] = {0};
        uint32_t matched_subsig = 0;
        uint32_t *subsig_counts = &matched_subsig;

        status = fuzzy_hash_calculate_image_fmap(map, &ctx, hash, sizeof(hash), &error);
        failures += check_status("r09_behavior_image_hash", status, CL_SUCCESS);
        if (NULL != error) {
            failures += check_error("r09_behavior_image_hash", &error);
            failures += fail("r09_behavior_image_hash", "success returned an error object");
        }
        failures += check_released("r09_behavior_image_hash", &ctx, 1);

        for (size_t i = 0; i < sizeof(hash); i++)
            (void)snprintf(hash_hex + i * 2, 3, "%02x", hash[i]);
        (void)snprintf(signature, sizeof(signature), "fuzzy_img#%s#0", hash_hex);
        hashmap = fuzzy_hashmap_new();
        if (NULL == hashmap) {
            failures += fail("r09_behavior_hashmap", "fuzzy_hashmap_new returned NULL");
        } else {
            error = NULL;
            if (!fuzzy_hash_load_subsignature(hashmap, signature, 0, 0, &error)) {
                failures += check_error("r09_behavior_hashmap_load", &error);
                failures += fail("r09_behavior_hashmap_load", "valid signature was rejected");
            } else if (NULL != error) {
                failures += check_error("r09_behavior_hashmap_load", &error);
                failures += fail("r09_behavior_hashmap_load", "success returned an error object");
            } else {
                passed++;
                printf("PASS r09_behavior_hashmap_load result=true\n");
            }

            memset(&matcher_data, 0, sizeof(matcher_data));
            matcher_data.lsigcnt = &subsig_counts;
            memcpy(image_hash.hash, hash, sizeof(hash));
            if (!fuzzy_hash_check(hashmap, &matcher_data, image_hash)) {
                failures += fail("r09_behavior_hashmap_match", "FFI hashmap check returned false");
            } else if (matched_subsig != 1) {
                failures += fail("r09_behavior_hashmap_match", "subsignature count was not incremented once");
            } else {
                passed++;
                printf("PASS r09_behavior_hashmap_match subsig_count=%u\n", matched_subsig);
            }
            fuzzy_hash_free_hashmap(hashmap);
            hashmap = NULL;
        }

        failures += check_false(
            "r09_behavior_hashmap_null_map",
            fuzzy_hash_check(NULL, NULL, image_hash));
        if (failures == 0) {
            printf("R09_FFI_CASE case_id=matcher:rust-fuzzy-image-ffi-admission:required-behavior "
                   "operation_status=CL_SUCCESS completion=COMPLETE normalized_exit_code=0\n");
        }
    } else {
        if (CL_SUCCESS != cl_engine_set_num(
                              engine, CL_ENGINE_MAX_CONTIGUOUS_SIZE, 1024 * 1024)) {
            failures += fail("r09_failure_resource_limit", "could not set the isolated 1-MiB test limit");
        } else {
            status = fuzzy_hash_calculate_image_fmap(map, &ctx, hash, sizeof(hash), &error);
            failures += check_status("r09_failure_resource_admission", status, CL_ERESOURCE);
            failures += check_error("r09_failure_resource_admission", &error);
            failures += check_released("r09_failure_resource_admission", &ctx, 0);
            if (CL_SUCCESS != cl_engine_set_num(
                                  engine, CL_ENGINE_MAX_CONTIGUOUS_SIZE, original_limit))
                failures += fail("r09_failure_resource_limit", "could not restore the engine limit");
        }
        if (failures == 0) {
            printf("R09_FFI_CASE case_id=matcher:rust-fuzzy-image-ffi-admission:required-failure "
                   "operation_status=CL_ERESOURCE completion=RESOURCE_FAILURE normalized_exit_code=2\n");
        }
    }

    if (sample_hold_ms > 0) {
        struct timespec remaining = {
            .tv_sec = sample_hold_ms / 1000,
            .tv_nsec = (long)(sample_hold_ms % 1000) * 1000000L,
        };

        printf("INFO r09_process_sample_hold_ms=%u\n", sample_hold_ms);
        (void)fflush(stdout);
        while (0 != nanosleep(&remaining, &remaining)) {
            if (EINTR != errno)
                return fail("r09_process_sample_hold", strerror(errno));
        }
    }

    fmap_free(map);
    free(fixture);
    cl_engine_free(engine);
    if (failures != 0)
        return 1;
    printf("SUMMARY passed=%u failed=0\n", passed);
    return 0;
}

static int exercise(const char *fixture_path)
{
    cl_error_t status;
    cl_error_t init_status;
    int get_error = CL_SUCCESS;
    int failures = 0;
    long long original_limit;
    struct cl_engine *engine = NULL;
    FFIError *error = NULL;
    fuzzyhashmap_t hashmap = NULL;
    image_fuzzy_hash_t empty_image_hash;
    cli_ctx ctx;
    uint8_t hash[8] = {0};
    size_t fixture_size = 0;
    unsigned char *fixture = NULL;
    fmap_t *map = NULL;

    init_status = cl_init(CL_INIT_DEFAULT);
    if (CL_SUCCESS != init_status)
        return fail("runtime_init", cl_strerror(init_status));
    engine = cl_engine_new();
    if (NULL == engine)
        return fail("engine_init", "cl_engine_new returned NULL");
    original_limit = cl_engine_get_num(engine, CL_ENGINE_MAX_CONTIGUOUS_SIZE, &get_error);
    if (CL_SUCCESS != get_error || original_limit <= 0) {
        cl_engine_free(engine);
        return fail("engine_limit", "could not read the configured contiguous limit");
    }

    fixture = read_fixture(fixture_path, &fixture_size);
    if (NULL == fixture) {
        cl_engine_free(engine);
        return fail("fixture_read", strerror(errno));
    }
    map = fmap_open_memory(fixture, fixture_size, "r09-fuzzy-image-ffi.png");
    if (NULL == map) {
        free(fixture);
        cl_engine_free(engine);
        return fail("fixture_map", "fmap_open_memory returned NULL");
    }

    memset(&ctx, 0, sizeof(ctx));
    ctx.engine = engine;

    memset(&empty_image_hash, 0, sizeof(empty_image_hash));
    failures += check_false(
        "hashmap_check_null_map",
        fuzzy_hash_check(NULL, NULL, empty_image_hash));
    hashmap = fuzzy_hashmap_new();
    if (NULL == hashmap) {
        failures += fail("hashmap_init", "fuzzy_hashmap_new returned NULL");
    } else {
        failures += check_false(
            "hashmap_check_null_matcher_data",
            fuzzy_hash_check(hashmap, NULL, empty_image_hash));
        error = NULL;
        failures += check_false(
            "hashmap_load_null_error_pointer",
            fuzzy_hash_load_subsignature(
                hashmap, "fuzzy_img#0000000000000000#0", 0, 0, NULL));
        error = NULL;
        failures += check_false(
            "hashmap_load_null_signature",
            fuzzy_hash_load_subsignature(hashmap, NULL, 0, 0, &error));
        failures += check_error("hashmap_load_null_signature", &error);
        fuzzy_hash_free_hashmap(hashmap);
        hashmap = NULL;
    }
    error = NULL;
    failures += check_false(
        "hashmap_load_null_map",
        fuzzy_hash_load_subsignature(
            NULL, "fuzzy_img#0000000000000000#0", 0, 0, &error));
    failures += check_error("hashmap_load_null_map", &error);

    {
        unsigned char invalid_image[] = "not an image";
        fmap_t *invalid_map = fmap_open_memory(
            invalid_image, sizeof(invalid_image) - 1, "r09-invalid-image");
        memset(&ctx, 0, sizeof(ctx));
        ctx.engine = engine;
        error = NULL;
        if (NULL == invalid_map) {
            failures += fail("malformed_reader_input", "fmap_open_memory returned NULL");
        } else {
            status = fuzzy_hash_calculate_image_fmap(
                invalid_map, &ctx, hash, sizeof(hash), &error);
            failures += check_status("malformed_reader_input", status, CL_EPARSE);
            failures += check_error("malformed_reader_input", &error);
            failures += check_released("malformed_reader_input", &ctx, 0);
            fmap_free(invalid_map);
        }
    }

    status = fuzzy_hash_calculate_image_fmap(NULL, NULL, NULL, 0, NULL);
    failures += check_status("null_error_pointer", status, CL_ENULLARG);

    status = fuzzy_hash_calculate_image_fmap(map, &ctx, NULL, sizeof(hash), &error);
    failures += check_status("null_hash_output", status, CL_ENULLARG);
    failures += check_error("null_hash_output", &error);

    status = fuzzy_hash_calculate_image_fmap(map, &ctx, hash, sizeof(hash) - 1, &error);
    failures += check_status("short_hash_output", status, CL_EARG);
    failures += check_error("short_hash_output", &error);

    status = fuzzy_hash_calculate_image_fmap(NULL, &ctx, hash, sizeof(hash), &error);
    failures += check_status("null_fmap", status, CL_ENULLARG);
    failures += check_error("null_fmap", &error);

    status = fuzzy_hash_calculate_image_fmap(map, NULL, hash, sizeof(hash), &error);
    failures += check_status("null_scan_context", status, CL_ENULLARG);
    failures += check_error("null_scan_context", &error);

    status = fuzzy_hash_calculate_image_fmap(map, &ctx, hash, sizeof(hash), &error);
    failures += check_status("valid_reader_backed_png", status, CL_SUCCESS);
    if (NULL != error) {
        failures += check_error("valid_reader_backed_png", &error);
        failures += fail("valid_reader_backed_png", "success returned an error object");
    }
    failures += check_released("valid_reader_backed_png", &ctx, 1);

    memset(&ctx, 0, sizeof(ctx));
    ctx.engine = engine;
    if (CL_SUCCESS != cl_engine_set_num(
                          engine, CL_ENGINE_MAX_CONTIGUOUS_SIZE, 1024 * 1024)) {
        failures += fail("resource_admission", "could not set the isolated 1-MiB test limit");
    } else {
        status = fuzzy_hash_calculate_image_fmap(map, &ctx, hash, sizeof(hash), &error);
        failures += check_status("resource_admission", status, CL_ERESOURCE);
        failures += check_error("resource_admission", &error);
        failures += check_released("resource_admission", &ctx, 0);
        if (CL_SUCCESS != cl_engine_set_num(
                              engine, CL_ENGINE_MAX_CONTIGUOUS_SIZE, original_limit))
            failures += fail("resource_admission", "could not restore the original engine limit");
    }

    memset(&ctx, 0, sizeof(ctx));
    ctx.engine = engine;
    ctx.monotonic_time_limit_ns = 1;
    ctx.monotonic_time_limit_set = true;
    status = fuzzy_hash_calculate_image_fmap(map, &ctx, hash, sizeof(hash), &error);
    failures += check_status("expired_scan_deadline", status, CL_ETIMEOUT);
    failures += check_error("expired_scan_deadline", &error);
    failures += check_released("expired_scan_deadline", &ctx, 0);

    memset(&ctx, 0, sizeof(ctx));
    ctx.engine = engine;
    if (fixture_size > 16384) {
        fail_read_at = 8192;
        saved_need = map->need;
        map->need = failing_need;
        status = fuzzy_hash_calculate_image_fmap(map, &ctx, hash, sizeof(hash), &error);
        map->need = saved_need;
        saved_need = NULL;
        failures += check_status("backing_read_failure", status, CL_EREAD);
        failures += check_error("backing_read_failure", &error);
        failures += check_released("backing_read_failure", &ctx, 1);
    } else {
        failures += fail("backing_read_failure", "fixture is too small for bounded read fault injection");
    }

    fmap_free(map);
    free(fixture);
    cl_engine_free(engine);

    if (failures != 0)
        return 1;
    printf("SUMMARY passed=%u failed=0\n", passed);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 4 && 0 == strcmp(argv[1], "--case"))
        return exercise_r09_case(argv[2], argv[3], 0);
    if (argc == 6 && 0 == strcmp(argv[1], "--case") &&
        0 == strcmp(argv[3], "--sample-hold-ms")) {
        char *end = NULL;
        unsigned long sample_hold_ms;

        errno = 0;
        sample_hold_ms = strtoul(argv[4], &end, 10);
        if (errno != 0 || end == argv[4] || '\0' != *end || sample_hold_ms > 5000) {
            fprintf(stderr, "invalid --sample-hold-ms (expected 0..5000)\n");
            return 2;
        }
        return exercise_r09_case(argv[2], argv[5], (unsigned int)sample_hold_ms);
    }
    if (argc != 2) {
        fprintf(stderr, "usage: %s [--case behavior|failure [--sample-hold-ms 0..5000]] FROZEN_R5_PNG_FIXTURE\n", argv[0]);
        return 2;
    }
    return exercise(argv[1]);
}
