/* External qualification driver: include the exact frozen test translation
 * unit, but register only its existing bounded ZipCrypto regression. */
#ifndef CLAMAV_FROZEN_CHECK_CLAMAV_SOURCE
#error "Define CLAMAV_FROZEN_CHECK_CLAMAV_SOURCE to the frozen test source"
#endif
#define main clamav_unselected_full_suite_main
#include CLAMAV_FROZEN_CHECK_CLAMAV_SOURCE
#undef main

int main(void)
{
    Suite *suite;
    TCase *test_case;
    SRunner *runner;
    int failed;
    int executed;

    cl_initialize_crypto();
    cl_debug();
    suite = suite_create("ram_zipcrypto_focused");
    test_case = tcase_create("decrypted_attribute");
    tcase_add_checked_fixture(test_case, cl_setup, cl_teardown);
    tcase_set_timeout(test_case, 120);
    tcase_add_test(test_case, test_zip_stream_zipcrypto_stored_is_bounded);
    suite_add_tcase(suite, test_case);
    runner = srunner_create(suite);
    srunner_set_log(runner, "/evidence/focused-check.log");
    srunner_run_all(runner, CK_NORMAL);
    failed = srunner_ntests_failed(runner);
    executed = srunner_ntests_run(runner);
    printf("RAM_ZIPCRYPTO_FOCUSED executed=%d failed=%d\n", executed, failed);
    srunner_free(runner);
    xmlCleanupParser();
    return failed == 0 && executed == 1 ? EXIT_SUCCESS : EXIT_FAILURE;
}
