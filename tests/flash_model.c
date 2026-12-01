/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <string.h>
#include "flash_model.h"
static uint8_t bytes[0x20000];static unsigned status,unlocks,locks,bad,corrupt;
void model_reset(unsigned sr) { memset(bytes,255,sizeof(bytes));status=sr;unlocks=locks=bad=corrupt=0; }
unsigned model_status(void) { return status; }unsigned model_unlocks(void) { return unlocks; }unsigned model_locks(void) { return locks; }unsigned model_bad(void) { return bad; }void model_corrupt(unsigned value) { corrupt=value; }
unsigned flash_read_status_mid1160c8(void) { return status; }
int flash_unlock_mid1160c8(void) { unlocks++;status&=~28;return 1; }
int flash_lock_mid1160c8(unsigned bp) { if((status&28)!=bp) locks++;status=(status&~28)|bp;return 1; }
static unsigned limit(void) { unsigned bp=status&28;return bp==28?0x20000:bp?0x20000-(0x1000u<<(bp>>2)):0; }
void flash_read_page(unsigned a,unsigned n,void *out) { if(a>sizeof(bytes) || n>sizeof(bytes)-a) { bad++;return; }memcpy(out,bytes+a,n); }
void flash_erase_sector(unsigned a) { if((a&4095) || a>sizeof(bytes)-4096 || a<limit()) { bad++;return; }memset(bytes+a,255,4096);if(corrupt) bytes[a]=0; }
void flash_write_page(unsigned a,unsigned n,uint8_t *p) { if(a>sizeof(bytes) || n>sizeof(bytes)-a || n>256-(a&255) || a<limit()) { bad++;return; }for(unsigned i=0;i<n;i++) bytes[a+i]&=p[i];if(corrupt && n) bytes[a]^=1; }
void wd_clear(void) {}void wipe(void *p,unsigned n) { volatile uint8_t *v=p;while(n--) *v++=0; }
