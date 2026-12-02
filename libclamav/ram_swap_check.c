#include "ram_swap_check.h"
#include <errno.h>
#if defined(__linux__)
#include <stdio.h>
#include <string.h>
#endif

int cli_ram_swap_check(struct cli_ram_swap_result *out)
{
    struct cli_ram_swap_result result = {0};
    int saved = errno;
    int success;
    if (!out)
        return 0;
#if defined(__linux__)
    {
        /* Linux fopen mode e preserves atomic close-on-exec admission. */
        FILE *stream = fopen("/proc/swaps", "re");
        FILE *to_close;
        char line[256];
        char columns[6][16];
        if (stream == NULL) {
            result.open_errno = errno;
        } else {
            result.opened = 1;
            /* The sixth bounded column rejects extra header fields.
             * No missing/truncated header may stand for an empty table. */
            if (fgets(line, sizeof(line), stream) != NULL &&
                strchr(line, '\n') != NULL && !ferror(stream) &&
                sscanf(line, "%15s %15s %15s %15s %15s %15s",
                       columns[0], columns[1], columns[2], columns[3],
                       columns[4], columns[5]) == 5 &&
                strcmp(columns[0], "Filename") == 0 &&
                strcmp(columns[1], "Type") == 0 &&
                strcmp(columns[2], "Size") == 0 &&
                strcmp(columns[3], "Used") == 0 &&
                strcmp(columns[4], "Priority") == 0) {
                result.table_absent = fgets(line, sizeof(line), stream) == NULL &&
                    feof(stream) && !ferror(stream);
            }
            /* Clear the owned slot before the only close attempt. A failure
             * is reported separately and never authorizes a numeric-FD retry. */
            to_close = stream;
            stream = NULL;
            result.close_attempted = 1;
            if (fclose(to_close) != 0) {
                result.close_failed = 1;
                result.close_errno = errno;
            }
        }
    }
#else
    result.unsupported = 1;
#endif
    success = result.table_absent && result.close_attempted && !result.close_failed;
    *out = result;
    errno = saved;
    return success;
}
