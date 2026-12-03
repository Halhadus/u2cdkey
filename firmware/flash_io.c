/* SPDX-License-Identifier: GPL-3.0-or-later. Physical 128 KiB Flash bounds and reversible BP transactions. */
#include "key.h"
#ifndef HOST_TEST
#include "flash/flash_mid1160c8.h"
#endif
#if !defined(HOST_TEST) || defined(FLASH_MODEL)
#ifdef FULL_FLASH_AGENT
#define FLASH_LOW 0u
#define FLASH_HIGH 0x20000u
#else
#ifdef DIAGNOSTIC_ROOT
#define FLASH_LOW 0x1b000u
#define FLASH_HIGH 0x1e000u
#else
#define FLASH_LOW MANIFEST_A
#define FLASH_HIGH 0x1e000u
#endif
#endif
RAM int flash_read_safe(unsigned a,void *p,unsigned n) { if(a>0x20000 || n>0x20000-a) return 0;if(n) flash_read_page(a,n,p);return 1; }
#ifdef DIAGNOSTIC_ROOT
unsigned diagnostic_erases,diagnostic_programs;
#endif
static RAM int flash_open(unsigned a,unsigned *old) {
    unsigned sr=flash_read_status_mid1160c8();*old=sr&FLASH_WRITE_STATUS_BP_MID1160C8;if(sr&3) return 0;
    if(*old>0x10 && *old!=0x1c) return 0;unsigned limit=*old==0x1c?0x20000:*old?0x20000-(0x1000u<<(*old>>2)):0;
    if(a<limit && flash_unlock_mid1160c8()!=1) { flash_lock_mid1160c8(*old);return 0; }return 1;
}
RAM int flash_erase_safe(unsigned a) {
    if(a<FLASH_LOW || a>=FLASH_HIGH || (a&4095)) return 0;unsigned old;if(!flash_open(a,&old)) return 0;
#ifdef DIAGNOSTIC_ROOT
    diagnostic_erases++;
#endif
    flash_erase_sector(a);int ok=1;uint8_t check[64];for(unsigned o=0;o<4096;o+=64) { flash_read_page(a+o,64,check);for(unsigned j=0;j<64;j++) if(check[j]!=255) ok=0;wd_clear(); }wipe(check,sizeof(check));if(flash_lock_mid1160c8(old)!=1) ok=0;return ok;
}
RAM int flash_write_safe(unsigned a,const void *p,unsigned n) {
    if(a<FLASH_LOW || a>=FLASH_HIGH || n>FLASH_HIGH-a) return 0;if(!n) return 1;unsigned old;if(!flash_open(a,&old)) return 0;
#ifdef DIAGNOSTIC_ROOT
    diagnostic_programs++;
#endif
    const uint8_t *v=p;uint8_t check[32];int ok=1;while(n && ok) { unsigned z=256-(a&255);if(z>n) z=n;
#ifdef U2C_TARGET_DRIVERS
    flash_page_program(a,z,(uint8_t *)v);
#else
    flash_write_page(a,z,(uint8_t *)v);
#endif
    for(unsigned o=0;o<z;o+=32) { unsigned k=z-o;if(k>32) k=32;flash_read_page(a+o,k,check);for(unsigned j=0;j<k;j++) if(check[j]!=v[o+j]) ok=0; }a+=z;v+=z;n-=z;wd_clear(); }
    wipe(check,sizeof(check));if(flash_lock_mid1160c8(old)!=1) ok=0;return ok;
}
#endif
