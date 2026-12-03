/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "key.h"
#ifndef HOST_TEST
#define R8(a) (*(volatile unsigned char *)(0x800000u+(a)))
#define R16(a) (*(volatile unsigned short *)(0x800000u+(a)))
#define SEND(v) do { R8(0x0c)=(v);while(R8(0x0d)&16) {} } while(0)
__attribute__((section(".handoff"),used,noinline,noreturn)) static void transfer(unsigned address,unsigned size) {
    R8(0x60c)=0x80;R8(0x60d)=0x80;R8(0x0d)=1;R8(0x0d)=0;SEND(3);SEND(address>>16);SEND(address>>8);SEND(address);SEND(0);R8(0x0d)=0x0a;while(R8(0x0d)&16) {}
    volatile unsigned char *dst=(void *)0x840000;for(unsigned i=0;i<size;i++) { dst[i]=R8(0x0c);while(R8(0x0d)&16) {} }R8(0x0d)=1;
    /* XIP/data addresses are linked at their physical Flash base; IC offset stays zero. */
    __asm__ volatile("tmov r0, #1\n\ttjex r0" ::: "r0");for(;;) {}
}
HANDOFF_RAM void boot_handoff(unsigned address,unsigned size) {
#ifdef DIAGNOSTIC_ROOT
    extern void trace_emit(unsigned);trace_emit(0xd5);
#endif
    extern unsigned char _handoff_load[],_handoff_end[],_handoff_start[];irq_disable();wd_clear();if(!hardware_secure_state()) { start_reboot();for(;;) {} }usb_dp_pullup_en(0);
    if(size<32 || size>0x7000 || read_reg16(0x63e)) { start_reboot();for(;;) {} }
    unsigned n=_handoff_end-_handoff_start;volatile unsigned char *dst=(void *)0x847c00;for(unsigned i=0;i<n;i++) dst[i]=_handoff_load[i];/* Make the SRAM island executable before branching above the old RAM boundary. */
    R8(0x60c)=0x80;R8(0x60d)=0x80;((void (*)(unsigned,unsigned))0x7c01)(address,size);for(;;) {}
}
#endif
