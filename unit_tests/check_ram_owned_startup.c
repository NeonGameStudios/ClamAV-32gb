/* R28 SOURCE ONLY / UNCOMPILED / UNRUN.
 * Minimal startup transport probe: no fixtures, ROI calls or scanner.
 * A work marker proves only that this declared code path returned from the
 * barrier. It does not authenticate a binary, cover ELF constructors or late
 * loading, or establish cleanup, cancellation safety or qualification.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "ROI startup probe line %d: %s\n", __LINE__, #condition); \
        exit(2); \
    } \
} while (0)
#define ROI_STARTUP_REQUIRE(condition) CHECK(condition)
#include "ram_owned_startup.h"

int main(void)
{
    roi_test_startup_barrier(); /* First main operation, before work output. */
    CHECK(fputs("{\"protocol\":\"ROI-STARTUP-PROBE-WORK-v1\",\"work_reached\":true}\n",
                stdout) >= 0);
    CHECK(fflush(stdout) == 0 && !ferror(stdout));
    return 0;
}

