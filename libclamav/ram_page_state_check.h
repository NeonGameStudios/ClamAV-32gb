/* Draft helper: callers hold the owning input mutex throughout the check. */
#ifndef RAM_PAGE_STATE_CHECK_H
#define RAM_PAGE_STATE_CHECK_H
#include <stddef.h>
#include <stdint.h>
#include <limits.h>
#include <string.h>

typedef char roi_state_byte_width_check[(CHAR_BIT == 8) ? 1 : -1];
/* Return the first byte other than 0 or 1, or count if all are valid. */
static size_t roi_first_invalid_state(const unsigned char *states, size_t count)
{
    size_t pos = 0;
    while (count - pos >= sizeof(uint64_t)) {
        uint64_t word;
        size_t stop = pos + sizeof(word);
        memcpy(&word, states + pos, sizeof(word));
        if ((word & UINT64_C(0xfefefefefefefefe)) != 0) {
            for (; pos < stop; ++pos)
                if (states[pos] != 0 && states[pos] != 1)
                    return pos;
        } else {
            pos = stop;
        }
    }
    for (; pos < count; ++pos)
        if (states[pos] != 0 && states[pos] != 1)
            return pos;
    return count;
}
#endif
