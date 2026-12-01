/* SPDX-License-Identifier: GPL-3.0-or-later. Read-only Flash configuration audit; no WREN or status/OTP writes. */
#include "runtime.h"
extern void flash_mspi_read_ram(unsigned char,unsigned long,unsigned char,unsigned char,unsigned char *,unsigned long);
uint32_t entry(struct lab_call *c) { if(!lab_ready(c,16) || c->length || c->arg || flash_read_mid()!=0x1160c8) return LAB_STATE;uint8_t status[3];flash_mspi_read_ram(5,0,0,0,status,1);flash_mspi_read_ram(0x35,0,0,0,status+1,1);flash_mspi_read_ram(0x15,0,0,0,status+2,1);lab_word(c,0,status[0]);lab_word(c,1,status[1]);lab_word(c,2,status[2]);c->length=12;return flash_read_mid()==0x1160c8?0:LAB_VERIFY; }
