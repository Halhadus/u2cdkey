/* SPDX-License-Identifier: GPL-3.0-or-later. Returned-stack public markers only. */
#include "runtime.h"
#undef __INT32_TYPE__
#undef __UINT32_TYPE__
#define __INT32_TYPE__ int
#define __UINT32_TYPE__ unsigned int
#include "../../../firmware/hardware.c"
static volatile uint8_t *marker;
__attribute__((noinline)) static void seed(void) { volatile uint8_t local[256];for(unsigned i=0;i<256;i++) local[i]=0xa5;marker=local;__asm__ volatile("" ::: "memory"); }
uint32_t entry(struct lab_call *c) { if(!lab_ready(c,16) || c->length || c->arg) return LAB_LENGTH;seed();unsigned address=(unsigned)marker;if(address<0x846000 || address+128>0x848000) return LAB_RANGE;stack_clear_unused();unsigned cleared=0;for(unsigned i=0;i<128;i++) cleared+=marker[i]==0;lab_word(c,0,address);lab_word(c,1,cleared);c->length=8;return cleared==128?0:LAB_VERIFY; }
