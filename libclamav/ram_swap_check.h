/* Internal momentary Linux swap-table observation, not a sustained guarantee. */
#ifndef CLAMAV_RAM_SWAP_CHECK_H
#define CLAMAV_RAM_SWAP_CHECK_H
struct cli_ram_swap_result {
    int table_absent;
    int opened;
    int close_attempted;
    int close_failed;
    int unsupported;
    int open_errno;
    int close_errno;
};
/* Read only the fixed /proc/swaps path. Require a complete five-column header,
 * a separate confirmed EOF without error, and one successful fclose.
 * Linux mode re requests atomic O_CLOEXEC; target libc binding needs validation.
 * Return 1 only when all hold; otherwise return 0 with initialized metadata.
 * table_absent describes the observation BEFORE close, so a cleanup failure
 * cannot erase the distinction between unknown table state and failed cleanup.
 * out==NULL refuses without opening. errno is preserved on ordinary return.
 *
 * No payload read, fixture, host change or caller-FD mutation. The helper owns
 * its FILE through one close attempt; it never retries the stream/descriptor.
 * Caller must prevent cancellation/nonlocal exit while surrounding resources
 * and this call are live. No whole-scan cancellation or ongoing no-swap claim.
 * Uncompiled/untested R28 source; runtime stdio binding still needs validation. */
int cli_ram_swap_check(struct cli_ram_swap_result *out);
#endif
