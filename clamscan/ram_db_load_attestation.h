#ifndef CLAMSCAN_RAM_DB_LOAD_ATTESTATION_H
#define CLAMSCAN_RAM_DB_LOAD_ATTESTATION_H

#include <openssl/evp.h>

#include <stddef.h>
#include <stdint.h>

#define RAM_DB_LOAD_ATTESTATION_SHA256_BYTES 32
#define RAM_DB_LOAD_ATTESTATION_MAX_TYPES 32
#define RAM_DB_LOAD_ATTESTATION_TYPE_BYTES 32

struct ram_db_load_type_count {
    char type[RAM_DB_LOAD_ATTESTATION_TYPE_BYTES];
    uint64_t official;
    uint64_t custom;
};

struct ram_db_load_attestation {
    EVP_MD_CTX *digest_context;
    uint64_t callback_count;
    uint64_t official_count;
    uint64_t custom_count;
    struct ram_db_load_type_count types[RAM_DB_LOAD_ATTESTATION_MAX_TYPES];
    size_t type_count;
    int failed;
    int finalized;
};

int ram_db_load_attestation_begin(struct ram_db_load_attestation *state);

/* LibClamAV's callback must always return zero: an evidence failure must never
 * turn into a signature filter. The caller checks state->failed after cl_load. */
int ram_db_load_attestation_callback(const char *type, const char *name,
                                     unsigned int custom, void *context);

int ram_db_load_attestation_finish(struct ram_db_load_attestation *state,
                                   unsigned char digest[RAM_DB_LOAD_ATTESTATION_SHA256_BYTES]);
void ram_db_load_attestation_destroy(struct ram_db_load_attestation *state);

#endif
