/* SPDX-License-Identifier: GPL-3.0-or-later. Runs in the existing Lab SRAM arena. */
#include "runtime.h"
#include "flash/flash_mid1160c8.h"
uint32_t entry(struct lab_call *c) {
    if(!lab_ready(c,16) || c->length<4) return LAB_LENGTH;unsigned address=lab_arg(c,0,0),n=c->length-4;
    if(address>=0x1e000 || n>0x1e000-address) return LAB_RANGE;
    unsigned previous=flash_read_status_mid1160c8()&FLASH_WRITE_STATUS_BP_MID1160C8;
    if(flash_read_mid()!=0x1160c8 || flash_unlock_mid1160c8()!=1) return LAB_VERIFY;
    if(c->arg==1 && c->length==4 && !(address&4095)) flash_erase_sector(address);
    else if(c->arg==2 && n && n<=252 && n<=256-(address&255)) flash_write_page(address,n,c->data+4);
    else { flash_lock_mid1160c8(previous);return LAB_RANGE; }
    int ok=flash_lock_mid1160c8(previous)==1;c->length=0;return ok?0:LAB_VERIFY;
}
