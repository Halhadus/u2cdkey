/* SPDX-License-Identifier: GPL-3.0-or-later. Lab ABI7 SRAM-only cache diagnostic; no Flash writes. */
#include "runtime.h"
static void invalidate(void) { volatile uint32_t *tags=(void *)0x847000;for(unsigned i=0;i<64;i++) tags[i]=0; }
uint32_t entry(struct lab_call *c) {
    if(!lab_ready(c,136)) return LAB_LENGTH;unsigned boundary=read_reg16(0x60c);if(boundary!=0x7170) return LAB_VERIFY;uint8_t previous=irq_disable();unsigned original=read_reg16(0x63e),bases[3]={0,0x8000,0x9000};uint8_t result[120];
    for(unsigned pass=0;pass<2;pass++) for(unsigned k=0;k<3;k++) { write_reg16(0x63e,bases[k]>>8);if(pass) invalidate();unsigned at=(pass*3+k)*20,observed=read_reg16(0x63e);for(unsigned i=0;i<4;i++) result[at+i]=observed>>(8*i);volatile uint8_t *p=(void *)0x7100;for(unsigned i=0;i<16;i++) result[at+4+i]=p[i]; }
    write_reg16(0x63e,original);invalidate();unsigned restored=read_reg16(0x63e);irq_restore(previous);lab_word(c,0,original);lab_word(c,1,boundary);lab_word(c,2,0x847000);lab_word(c,3,restored);for(unsigned i=0;i<120;i++) c->data[16+i]=result[i];c->length=136;return 0;
}
