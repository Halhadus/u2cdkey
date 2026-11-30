/* SPDX-License-Identifier: GPL-3.0-or-later. Volatile Swire-disable readback, not permanent debug-lock proof. */
#include "runtime.h"
uint32_t entry(struct lab_call *c) {
    if(!lab_ready(c,32) || c->length) return LAB_LENGTH;if(c->arg==1) { lab_word(c,0,efuse_get_adc_calib_value());lab_word(c,1,read_reg16(0x7e));lab_word(c,2,read_reg8(0xb1));c->length=12;return 0; }if(c->arg) return LAB_RANGE;unsigned before=read_reg8(0xb1);dp_through_swire_en(0);unsigned disabled=read_reg8(0xb1);write_reg8(0xb1,before);unsigned after=read_reg8(0xb1);lab_word(c,0,before);lab_word(c,1,disabled);lab_word(c,2,after);lab_word(c,3,read_reg32(0x60));lab_word(c,4,read_reg16(0x64));lab_word(c,5,read_reg8(0x72));c->length=24;return (disabled&128) || after!=before?LAB_VERIFY:0;
}
