/* SPDX-License-Identifier: GPL-3.0-or-later. Read-only factory/Flash observations; no fuse, OTP or status programming. */
#include "runtime.h"
extern unsigned int pm_get_info0(void);
extern unsigned int pm_get_info1(void);
extern void flash_mspi_read_ram(unsigned char,unsigned long,unsigned char,unsigned char,unsigned char *,unsigned long);
uint32_t entry(struct lab_call *c) {
    if(!lab_ready(c,112) || c->length || c->arg>1 || flash_read_mid()!=0x1160c8) return LAB_STATE;
    if(!c->arg) { unsigned selector=read_reg8(0x74);if(selector) return LAB_STATE;unsigned a=pm_get_info0(),b=pm_get_info1(),cal=efuse_get_adc_calib_value();lab_word(c,0,a);lab_word(c,1,b);lab_word(c,2,cal);lab_word(c,3,read_reg8(0x74));c->length=16;return read_reg8(0x74)==selector?0:LAB_VERIFY; }
    uint8_t status,after;flash_mspi_read_ram(5,0,0,0,&status,1);if(status&3) return LAB_STATE;lab_word(c,0,flash_read_mid());lab_word(c,1,status);
    flash_mspi_read_ram(0x4b,0,1,1,c->data+16,16);flash_mspi_read_ram(0x5a,0,1,1,c->data+32,16);
    flash_mspi_read_ram(0x48,0,1,1,c->data+48,16);flash_mspi_read_ram(0x48,0x1000,1,1,c->data+64,16);flash_mspi_read_ram(0x48,0x2000,1,1,c->data+80,16);flash_mspi_read_ram(0x48,0x3000,1,1,c->data+96,16);
    flash_mspi_read_ram(5,0,0,0,&after,1);unsigned mid=flash_read_mid();lab_word(c,2,mid);lab_word(c,3,after);c->length=112;return mid==0x1160c8 && status==after?0:LAB_VERIFY;
}
