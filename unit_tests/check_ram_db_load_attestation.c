#include "ram_db_load_attestation.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

static void require(int condition, const char *message)
{
    if (!condition) {
        fprintf(stderr, "ram DB load attestation test failed: %s\n", message);
        exit(1);
    }
}

static int run_sequence(const char *first_name, unsigned int second_custom,
                        unsigned char digest[RAM_DB_LOAD_ATTESTATION_SHA256_BYTES],
                        struct ram_db_load_attestation *result)
{
    if (!ram_db_load_attestation_begin(result)) {
        return 0;
    }
    if (ram_db_load_attestation_callback("ndb", first_name, 0, result) != 0 ||
        ram_db_load_attestation_callback("ldb", "Local.Positive", second_custom, result) != 0 ||
        !ram_db_load_attestation_finish(result, digest)) {
        ram_db_load_attestation_destroy(result);
        return 0;
    }
    return 1;
}

int main(void)
{
    struct ram_db_load_attestation first = {0}, repeat = {0}, changed = {0}, invalid = {0};
    unsigned char first_digest[RAM_DB_LOAD_ATTESTATION_SHA256_BYTES];
    unsigned char repeat_digest[RAM_DB_LOAD_ATTESTATION_SHA256_BYTES];
    unsigned char changed_digest[RAM_DB_LOAD_ATTESTATION_SHA256_BYTES];
    unsigned char invalid_digest[RAM_DB_LOAD_ATTESTATION_SHA256_BYTES];

    require(run_sequence("Win.Test.Official", 9, first_digest, &first), "first sequence completes");
    require(run_sequence("Win.Test.Official", 1, repeat_digest, &repeat), "repeat sequence completes");
    require(memcmp(first_digest, repeat_digest, sizeof(first_digest)) == 0,
            "custom is canonicalized to the documented nonzero flag");
    require(first.callback_count == 2 && first.official_count == 1 && first.custom_count == 1,
            "official and custom callback counts");
    require(first.type_count == 2 && strcmp(first.types[0].type, "ndb") == 0 &&
                first.types[0].official == 1 && first.types[0].custom == 0 &&
                strcmp(first.types[1].type, "ldb") == 0 && first.types[1].official == 0 &&
                first.types[1].custom == 1,
            "per-type official/custom counts");

    require(run_sequence("Win.Test.Changed", 1, changed_digest, &changed),
            "changed sequence completes");
    require(memcmp(first_digest, changed_digest, sizeof(first_digest)) != 0,
            "signature-name change changes digest");

    require(ram_db_load_attestation_begin(&invalid), "invalid case initializes");
    require(ram_db_load_attestation_callback(NULL, "bad", 0, &invalid) == 0,
            "invalid evidence never filters a signature");
    require(invalid.failed && !ram_db_load_attestation_finish(&invalid, invalid_digest),
            "invalid callback input fails attestation");

    ram_db_load_attestation_destroy(&first);
    ram_db_load_attestation_destroy(&repeat);
    ram_db_load_attestation_destroy(&changed);
    ram_db_load_attestation_destroy(&invalid);
    puts("ram DB load attestation controls passed");
    return 0;
}
