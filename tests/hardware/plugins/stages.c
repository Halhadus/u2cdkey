/* SPDX-License-Identifier: GPL-3.0-or-later. Reversible SRAM boundary/entry and raw SPI-copy probes. */
#include "runtime.h"
#define R8(a) (*(volatile unsigned char *)(0x800000u+(a)))
#define SEND(v) do { R8(0x0c)=(v);while(R8(0x0d)&16) {} } while(0)
static void raw(unsigned a,unsigned n,uint8_t *p) { R8(0x0d)=1;R8(0x0d)=0;SEND(3);SEND(a>>16);SEND(a>>8);SEND(a);SEND(0);R8(0x0d)=0x0a;while(R8(0x0d)&16) {}while(n--) { *p++=R8(0x0c);while(R8(0x0d)&16) {} }R8(0x0d)=1; }
uint32_t entry(struct lab_call *c) {
    if(!lab_ready(c,216) || read_reg16(0x60c)!=0x7170 || read_reg16(0x63e)) return LAB_STATE;
    if(c->arg==0 && !c->length) { unsigned old=read_reg16(0x60c);*(volatile unsigned *)0x847400=0x0770a05a;c->api->watchdog(500);write_reg16(0x60c,0x8080);unsigned actual=((unsigned (*)(void))0x7401)();write_reg16(0x60c,old);for(volatile unsigned *p=(void *)0x847000;p<(volatile unsigned *)0x847100;p++) *p=0;c->api->watchdog(2000);lab_word(c,0,old);lab_word(c,1,actual);lab_word(c,2,read_reg16(0x60c));c->length=12;return actual==90?0:LAB_VERIFY; }
    if(c->arg==1 && c->length==8) { unsigned a=lab_arg(c,0,0),n=lab_arg(c,1,0);if(a<0x14000 || a>=0x1e000 || !n || n>96 || n>0x1e000-a) return LAB_RANGE;uint8_t expected[96],actual[96];c->api->flash_read(a,n,expected);raw(a,n,actual);unsigned different=0;for(unsigned i=0;i<n;i++) { different|=expected[i]^actual[i];c->data[i]=actual[i];c->data[n+i]=expected[i]; }c->length=2*n;return different?LAB_VERIFY:0; }
    return LAB_RANGE;
}
