#include "runtime.h"
#ifndef MODEL_START
#define MODEL_START 0x14000
#endif
static unsigned char flash[0x20000],status;static unsigned violations,writes;
void model_reset(void) { memset(flash,255,sizeof(flash));status=0x80;violations=writes=0; }
unsigned model_violations(void) { return violations; }
unsigned model_writes(void) { return writes; }
unsigned model_status(void) { return status; }
unsigned flash_read_mid(void) { return 0x1160c8; }
unsigned char flash_read_status_mid1160c8(void) { return status; }
unsigned char flash_lock_mid1160c8(unsigned bits) { if(bits&~28) return 2;status=(status&~28)|bits;return 1; }
unsigned char flash_unlock_mid1160c8(void) { return flash_lock_mid1160c8(0); }
unsigned read_reg8(unsigned a) { (void)a;return 0; }
unsigned read_reg16(unsigned a) { (void)a;return 0; }
void flash_read_page(unsigned a,unsigned n,unsigned char *p) { if(a+n>sizeof(flash)) { violations++;return; }memcpy(p,flash+a,n); }
void flash_write_page(unsigned a,unsigned n,const unsigned char *p) { if(a<MODEL_START || a+n>0x1e000) { violations++;return; }writes++;if((status&28)==28) return;for(unsigned i=0;i<n;i++) flash[a+i]&=p[i]; }
void flash_erase_sector(unsigned a) { if(a<MODEL_START || a+4096>0x1e000) { violations++;return; }writes++;if((status&28)!=28) memset(flash+a,255,4096); }
