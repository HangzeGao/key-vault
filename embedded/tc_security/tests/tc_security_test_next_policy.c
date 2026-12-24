/* Host test policy for the fixed non-operational Next vector. */
#if defined(__sparc__) || defined(__BM3883Y__)
#error "Host-only test policy"
#endif

#include "next_validation.h"
#include <string.h>

int tcsec_mission_next_command_allowed(uint8_t vcid, uint16_t apid,
                                       const uint8_t *body, size_t length)
{
    static const uint8_t marker[] = "DEMO ONLY!";
    return vcid == 1u && apid == 0x345u && length == sizeof(marker) - 1u &&
           memcmp(body, marker, length) == 0;
}
