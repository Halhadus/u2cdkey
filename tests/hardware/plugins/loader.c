/* SPDX-License-Identifier: GPL-3.0-or-later. Stage-2 RAM handoff; no Flash writes. */
#include "runtime.h"
#include "../firmware/trace.h"
#define R8(a) (*(volatile unsigned char *)(0x800000u+(a)))
#define R16(a) (*(volatile unsigned short *)(0x800000u+(a)))
#define SEND(v) do { R8(0x0c)=(v);while(R8(0x0d)&16) {} } while(0)
__attribute__((section(".text.island"),noinline,noreturn)) static void island(unsigned address,unsigned size,unsigned expected) {
    TRACE_FLASH(0xb2);R8(0xb8)=0x38;R8(0xb9)=0xb2;R8(0xba)=0x60;while(R8(0xba)&1) {}R8(0xba)=0;
    R8(0x60c)=0x80;R8(0x60d)=0x80;R8(0x0d)=1;R8(0x0d)=0;SEND(3);SEND(address>>16);SEND(address>>8);SEND(address);SEND(0);R8(0x0d)=0x0a;while(R8(0x0d)&16) {}
    volatile unsigned char *dst=(void *)0x840000;unsigned crc=~0u;for(unsigned i=0;i<size;i++) { unsigned v=R8(0x0c);dst[i]=v;crc^=dst[i];for(unsigned k=0;k<8;k++) crc=(crc>>1)^((0u-(crc&1))&0xedb88320u);while(R8(0x0d)&16) {} }R8(0x0d)=1;
    TRACE_FLASH(~crc==expected?0xb3:0xe1);R8(0xb8)=0x38;R8(0xb9)=~crc==expected?0xb3:0xe1;R8(0xba)=0x60;while(R8(0xba)&1) {}R8(0xba)=0;if(~crc!=expected) for(;;) {}__asm__ volatile("tmov r0,#1\n\ttjex r0" ::: "r0");for(;;) {}
}
uint32_t entry(struct lab_call *c) {
    if(!lab_ready(c,4) || c->length!=12) return LAB_LENGTH;unsigned address=lab_arg(c,0,0),size=lab_arg(c,1,0),crc=lab_arg(c,2,0);if(address!=0x14000 || size<256 || size>0x6800 || (size&255) || read_reg16(0x63e)) return LAB_RANGE;
    unsigned sp;__asm__ volatile("tmov %0,r13":"=r"(sp));if(sp<0x847c80) return LAB_STATE;unsigned start=(unsigned)island&~1u;/* Function order is not assumed; copy fixed verified 2048-byte island closure. */
    const uint8_t *source=(const void *)(0x840000+start);volatile uint8_t *dest=(void *)0x847400;for(unsigned i=0;i<2048;i++) dest[i]=source[i];irq_disable();c->api->watchdog(3000);TRACE_FLASH(0xb1);analog_write(0x38,0xb1);usb_dp_pullup_en(0);R8(0x60c)=0x80;R8(0x60d)=0x80;((void (*)(unsigned,unsigned,unsigned))0x7401)(address,size,crc);return LAB_STATE;
}
