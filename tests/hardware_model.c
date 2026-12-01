/* SPDX-License-Identifier: GPL-3.0-or-later. Register model for the production hardening implementation. */
#include <stdint.h>
#include <string.h>
static uint8_t registers[0x4500];
static unsigned failed=0xffffffffu,unexpected;
unsigned model_read(unsigned a,unsigned n) { uint32_t value=0;if(a>sizeof(registers) || n>sizeof(registers)-a) { unexpected++;return 0; }memcpy(&value,registers+a,n);return value; }
void model_write(unsigned a,unsigned value,unsigned n) { if(a>sizeof(registers) || n>sizeof(registers)-a) { unexpected++;return; }if(a!=failed) memcpy(registers+a,&value,n); }
void model_reset(void) { memset(registers,0xa5,sizeof(registers));failed=0xffffffffu;unexpected=0; }
void model_fail(unsigned a) { failed=a; }
unsigned model_unexpected(void) { return unexpected; }

unsigned boot_status;int crypto_fault,storage_ok;void putle32(uint8_t *p,uint32_t x) { for(unsigned i=0;i<4;i++) p[i]=x>>(8*i); }
