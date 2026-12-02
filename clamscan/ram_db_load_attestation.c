#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "ram_db_load_attestation.h"

#include <string.h>

#define RAM_DB_LOAD_ATTESTATION_NAME_LIMIT (1U << 20)

static int digest_update(struct ram_db_load_attestation *state,
                         const void *data, size_t length)
{
    if (EVP_DigestUpdate(state->digest_context, data, length) != 1) {
        state->failed = 1;
        return 0;
    }
    return 1;
}

static int digest_length(struct ram_db_load_attestation *state, uint64_t length)
{
    unsigned char encoded[8];
    size_t i;

    for (i = 0; i < sizeof(encoded); ++i) {
        encoded[sizeof(encoded) - 1 - i] = (unsigned char)(length & 0xffU);
        length >>= 8;
    }
    return digest_update(state, encoded, sizeof(encoded));
}

static struct ram_db_load_type_count *type_count(struct ram_db_load_attestation *state,
                                                  const char *type, size_t length)
{
    size_t i;

    if (length == 0 || length >= RAM_DB_LOAD_ATTESTATION_TYPE_BYTES) {
        state->failed = 1;
        return NULL;
    }

    for (i = 0; i < state->type_count; ++i) {
        if (strlen(state->types[i].type) == length &&
            memcmp(state->types[i].type, type, length) == 0) {
            return &state->types[i];
        }
    }

    if (state->type_count >= RAM_DB_LOAD_ATTESTATION_MAX_TYPES) {
        state->failed = 1;
        return NULL;
    }

    struct ram_db_load_type_count *entry = &state->types[state->type_count++];
    memcpy(entry->type, type, length);
    entry->type[length] = '\0';
    return entry;
}

int ram_db_load_attestation_begin(struct ram_db_load_attestation *state)
{
    static const unsigned char domain[] = "ClamAV-RAM-DB-SIGNATURE-LOAD-v1";

    if (state == NULL) {
        return 0;
    }
    memset(state, 0, sizeof(*state));
    state->digest_context = EVP_MD_CTX_new();
    if (state->digest_context == NULL ||
        EVP_DigestInit_ex(state->digest_context, EVP_sha256(), NULL) != 1 ||
        EVP_DigestUpdate(state->digest_context, domain, sizeof(domain)) != 1) {
        state->failed = 1;
        return 0;
    }
    return 1;
}

int ram_db_load_attestation_callback(const char *type, const char *name,
                                     unsigned int custom, void *context)
{
    struct ram_db_load_attestation *state = context;
    struct ram_db_load_type_count *family;
    size_t type_length, name_length;
    unsigned char custom_flag = custom != 0;
    static const unsigned char event_tag = 1;

    /* LibClamAV interprets nonzero as "skip this signature". Never do that. */
    if (state == NULL) {
        return 0;
    }
    if (state->digest_context == NULL || state->failed || state->finalized ||
        type == NULL || name == NULL) {
        state->failed = 1;
        return 0;
    }

    type_length = strnlen(type, RAM_DB_LOAD_ATTESTATION_TYPE_BYTES);
    name_length = strnlen(name, RAM_DB_LOAD_ATTESTATION_NAME_LIMIT + 1U);
    if (type_length == 0 || type_length >= RAM_DB_LOAD_ATTESTATION_TYPE_BYTES ||
        name_length == 0 || name_length > RAM_DB_LOAD_ATTESTATION_NAME_LIMIT) {
        state->failed = 1;
        return 0;
    }

    family = type_count(state, type, type_length);
    if (family == NULL || state->callback_count == UINT64_MAX ||
        (custom_flag ? state->custom_count : state->official_count) == UINT64_MAX ||
        (custom_flag ? family->custom : family->official) == UINT64_MAX) {
        state->failed = 1;
        return 0;
    }

    if (!digest_update(state, &event_tag, sizeof(event_tag)) ||
        !digest_length(state, (uint64_t)type_length) ||
        !digest_update(state, type, type_length) ||
        !digest_length(state, (uint64_t)name_length) ||
        !digest_update(state, name, name_length) ||
        !digest_update(state, &custom_flag, sizeof(custom_flag))) {
        return 0;
    }

    ++state->callback_count;
    if (custom_flag) {
        ++state->custom_count;
        ++family->custom;
    } else {
        ++state->official_count;
        ++family->official;
    }
    return 0;
}

int ram_db_load_attestation_finish(struct ram_db_load_attestation *state,
                                   unsigned char digest[RAM_DB_LOAD_ATTESTATION_SHA256_BYTES])
{
    unsigned int length = 0;

    if (state == NULL || digest == NULL || state->digest_context == NULL ||
        state->failed || state->finalized) {
        return 0;
    }
    state->finalized = 1;
    if (EVP_DigestFinal_ex(state->digest_context, digest, &length) != 1 ||
        length != RAM_DB_LOAD_ATTESTATION_SHA256_BYTES) {
        state->failed = 1;
        return 0;
    }
    return 1;
}

void ram_db_load_attestation_destroy(struct ram_db_load_attestation *state)
{
    if (state == NULL) {
        return;
    }
    EVP_MD_CTX_free(state->digest_context);
    memset(state, 0, sizeof(*state));
}
