/* SPDX-License-Identifier: GPL-3.0-or-later. Production crypto through canonical Lab CDC; no USB replacement. */
#include "key.h"
#if DIAG_MODE==1
#error "Use the standalone Ed25519 HID profile; the Lab RPC configuration is not qualified for this path"
#endif
#include "plugin.h"
#include "monocypher-ed25519.h"
#include "monocypher.h"
#include "mbedtls/ccm.h"
extern uint8_t _data_load,_data_start,_data_end,_bss_start,_bss_end;
static unsigned ready,top;static uint8_t input[244];
#if DIAG_MODE==3
static crypto_sha512_ctx sha512;static unsigned sha_position,sha_active;
#endif
void platform_poll(void) { wd_clear(); }
static unsigned watermark(void) { volatile uint8_t *p=&_bss_end;unsigned n=0;while((unsigned)p<top && *p++==0xa5) n++;return n; }
static unsigned commands(const uint8_t *p,unsigned n,uint8_t *out) { out[0]=2;if(!n) return 1;unsigned op=*p++;n--;
#include "crypto_commands.inc"
return 1; }
__attribute__((section(".text.rpc_entry"))) unsigned rpc_entry(struct lab_call *c) {
    if(c->arg==0) {
        c->api->flash_read((unsigned)&_data_load,&_data_end-&_data_start,&_data_start);for(uint8_t *p=&_bss_start;p<&_bss_end;p++) *p=0;unsigned sp;__asm__ volatile("tmov %0,r13":"=r"(sp));top=sp-256;for(volatile uint8_t *p=&_bss_end;(unsigned)p<top;p++) *p=0xa5;
        ready=(hardware_secure_state() && crypto_init())?0x38504352:0;c->length=16;unsigned v[]={ready,DIAG_MODE,(unsigned)&_bss_end,watermark()};memcpy(c->data,v,16);return ready?0:-5;
    }
    if(ready!=0x38504352) return -7;
    if(c->arg==2) { unsigned v[]={ready,DIAG_MODE,(unsigned)&_bss_end,watermark(),crypto_fault};memcpy(c->data,v,20);c->length=20;return 0; }
    if(c->arg!=1 || c->length>sizeof(input)) return -2;unsigned n=c->length;memcpy(input,c->data,n);c->length=commands(input,n,c->data);wipe(input,sizeof(input));return c->length<=248?0:-2;
}
