/* SPDX-License-Identifier: GPL-3.0-or-later. Actual XIP instruction call; public stubs in temporary workspace. */
#include "runtime.h"
static void invalidate(void) { volatile unsigned *p=(void *)0x847000;for(unsigned i=0;i<64;i++) p[i]=0; }
uint32_t entry(struct lab_call *c) {
    if(!lab_ready(c,48) || c->length!=4 || read_reg16(0x60c)!=0x7170) return LAB_STATE;unsigned base=lab_arg(c,0,0);if(base!=0 && base!=0x80 && base!=0x90) return LAB_RANGE;
    unsigned original=read_reg16(0x63e);uint8_t irq=irq_disable();c->api->watchdog(500);write_reg16(0x63e,base);invalidate();unsigned readback=read_reg16(0x63e);unsigned value=((unsigned (*)(void))0x14001)();uint8_t data[16];volatile uint8_t *p=(void *)0x7100;for(unsigned i=0;i<16;i++) data[i]=p[i];write_reg16(0x63e,original);invalidate();unsigned restored=read_reg16(0x63e);irq_restore(irq);c->api->watchdog(2000);lab_word(c,0,original);lab_word(c,1,readback);lab_word(c,2,value);lab_word(c,3,restored);for(unsigned i=0;i<16;i++) c->data[16+i]=data[i];c->length=32;return 0;
}
