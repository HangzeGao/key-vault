/* Integration builds only. No Next command is authorized without mission rules. */
#include "next_validation.h"

#ifndef TCSEC_INTEGRATION
#error "Provide an approved MISSION_POLICY for this build"
#endif

int tcsec_mission_next_command_allowed(uint8_t vcid, uint16_t apid,
                                       const uint8_t *body, size_t body_length)
{
    (void)vcid;
    (void)apid;
    (void)body;
    (void)body_length;
    return 0;
}
