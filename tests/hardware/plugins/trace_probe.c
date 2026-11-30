/* SPDX-License-Identifier: GPL-3.0-or-later. Observe volatile marker retention separately from durable trace. */
#include "runtime.h"
#include "../firmware/trace.h"
uint32_t entry(struct lab_call *c) {
    if(!lab_ready(c,16) || c->length || c->arg>1) return LAB_RANGE;TRACE_FLASH(c->arg?0xef:0xee);
    if(c->arg) { analog_write(0x38,0x5e);*(volatile unsigned *)0x847900=0x3952544d;*(volatile unsigned *)0x847904=0xa6715ec3;c->api->watchdog(250);for(;;) __asm__ volatile("tnop"); }
    uint8_t p[4];c->api->flash_read(TRACE_FLASH_BASE+4*(0xee&63),4,p);lab_word(c,0,p[0]|(p[1]<<8)|(p[2]<<16)|(p[3]<<24));lab_word(c,1,analog_read(0x38));lab_word(c,2,*(volatile unsigned *)0x847900);lab_word(c,3,read_reg16(0x60c));c->length=16;return p[0]==0x54 && p[1]==0xee && p[2]==0x11 && p[3]==0xa5?0:LAB_VERIFY;
}
