/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "key.h"
#ifndef U2C_COMMON_APP
int recovery_mode;
#endif
void session_reset(void) { ctap_reset_session(); }
void update_enter(void) { recovery_mode=1;wipe(&state,sizeof(state)); }
unsigned update_request(const uint8_t *in,unsigned n,uint8_t *out) {
    if(n==1 && in[0]==0x10) { out[0]=0;return 1+hardware_health(out+1); }
    if(n==1 && in[0]==0) { out[0]=0;out[1]=2;out[2]=1;out[3]=1;putle32(out+4,APP_BASE);putle32(out+8,APP_SIZE);return 12; }
    if(n==1 && in[0]==6) {
#ifndef HOST_TEST
        analog_write(0x38,0xa6);start_reboot();
#endif
        out[0]=0;return 1;
    }out[0]=0x27;return 1;
}
int verified_boot(void) { return 1; }

#ifdef HOST_TEST
void update_host_reset(void) {}
#endif
