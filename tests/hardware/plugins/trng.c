/* SPDX-License-Identifier: GPL-3.0-or-later. SDK 0x4400 RBG path, bounded and clock/reset restored. */
#include "runtime.h"
uint32_t entry(struct lab_call *c) {
    if(!lab_ready(c,208)) return LAB_LENGTH;unsigned start=clock_time(),done=0,ones=0,previous=0,health=1;unsigned char rst=read_reg8(0x62),clk=read_reg8(0x65);write_reg8(0x62,rst&~8);write_reg8(0x65,clk|8);write_reg8(0x4400,0x1e);write_reg32(0x4404,0);write_reg8(0x4400,0x1f);
    while(done<192 && !clock_time_exceed(start,200000)) { if(read_reg32(0x4408)&1) { unsigned value=read_reg32(0x440c);if(!value || value==0xffffffffu || (done && value==previous)) health=0;previous=value;lab_word(c,4+done/4,value);done+=4;for(unsigned j=0;j<32;j++) ones+=(value>>j)&1; }wd_clear(); }
    write_reg8(0x4400,0x1e);write_reg8(0x65,clk);write_reg8(0x62,rst);lab_word(c,0,done);lab_word(c,1,ones);lab_word(c,2,health && done==192 && ones>512 && ones<1024);lab_word(c,3,0x4400);c->length=16+done;return 0;
}
