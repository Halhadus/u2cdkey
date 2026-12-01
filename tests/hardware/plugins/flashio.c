/* SPDX-License-Identifier: GPL-3.0-or-later. Test workspace only; OEM root/Lab/calibration never writable. */
#include "runtime.h"
#include "flash/flash_mid1160c8.h"
#ifndef FLASH_WORKSPACE_START
#define FLASH_WORKSPACE_START 0x14000u
#endif
#if FLASH_WORKSPACE_START!=0x14000u && FLASH_WORKSPACE_START!=0x10000u
#error "Only the diagnostic workspace or Lab restore range may be programmed"
#endif
uint32_t entry(struct lab_call *c) {
    if(!lab_ready(c,24) || flash_read_mid()!=0x1160c8) return LAB_STATE;unsigned address=lab_arg(c,0,0),n=c->length>=4?c->length-4:0,before=flash_read_status_mid1160c8(),bp=before&FLASH_WRITE_STATUS_BP_MID1160C8;uint8_t check[16];
    if(c->arg==0) { lab_word(c,0,before);lab_word(c,1,read_reg8(0xb1));lab_word(c,2,read_reg16(0x63e));lab_word(c,3,read_reg16(0x60c));c->length=16;return 0; }
    if(c->arg==4) { if(c->length!=4 || (address!=0 && address!=4 && address!=8 && address!=12 && address!=16 && address!=28)) return LAB_RANGE;unsigned ok=flash_lock_mid1160c8(address);lab_word(c,0,before);lab_word(c,1,flash_read_status_mid1160c8());c->length=8;return ok==1?0:LAB_VERIFY; }
    if(c->arg==3) {
        if(c->length) return LAB_LENGTH;uint8_t value=0,initial;flash_read_page(0x1dff0,1,&initial);if(initial!=255) return LAB_STATE;unsigned ok=flash_lock_mid1160c8(FLASH_LOCK_ALL_128K_MID1160C8)==1,locked=flash_read_status_mid1160c8();if(ok) flash_write_page(0x1dff0,1,&value);flash_read_page(0x1dff0,1,check);unsigned unchanged=check[0]==initial,restored=flash_lock_mid1160c8(bp)==1,after=flash_read_status_mid1160c8();lab_word(c,0,before);lab_word(c,1,locked);lab_word(c,2,unchanged);lab_word(c,3,after);lab_word(c,4,restored);c->length=20;return ok && unchanged && restored?0:LAB_VERIFY;
    }
    if(address<FLASH_WORKSPACE_START || address>=0x1e000 || n>0x1e000-address || (c->arg==1 && (c->length!=4 || (address&4095))) || (c->arg==2 && (!n || n>240 || n>256-(address&255))) || (c->arg!=1 && c->arg!=2)) return LAB_RANGE;
    if(flash_unlock_mid1160c8()!=1) return LAB_VERIFY;if(c->arg==1) flash_erase_sector(address);else flash_write_page(address,n,c->data+4);unsigned ok=flash_lock_mid1160c8(bp)==1;c->length=0;return ok?0:LAB_VERIFY;
}
