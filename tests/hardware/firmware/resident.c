/* SPDX-License-Identifier: GPL-3.0-or-later. Isolate USB using known-working Lab call/stack instead of destructive startup. */
#include "plugin.h"
#define main resident_poll
#include "diagnostic.c"
void resident_program(unsigned,const uint8_t *,unsigned);
extern unsigned char _data_load,_data_start,_data_end,_bss_start,_bss_end;
__attribute__((section(".text.rpc_entry"),noreturn)) unsigned resident_entry(struct lab_call *c) {
    c->api->flash_read((unsigned)resident_program&~1u,512,(uint8_t *)0x846000);c->api->flash_read((unsigned)&_data_load,&_data_end-&_data_start,&_data_start);for(unsigned char *p=&_bss_start;p<&_bss_end;p++) *p=0;resident_poll();for(;;) {}
}
