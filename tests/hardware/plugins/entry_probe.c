/* SPDX-License-Identifier: GPL-3.0-or-later. Reversible execution probes; no Flash writes. */
#include "runtime.h"
#define R8(a) (*(volatile unsigned char *)(0x800000u+(a)))
#define SEND(v) do { R8(0x0c)=(v);while(R8(0x0d)&16) {} } while(0)
extern unsigned invoke_target(unsigned);
__asm__(".section .text.invoke_target,\"ax\"\n.code 16\n.balign 4\n.global invoke_target\n.thumb_func\n.type invoke_target,%function\ninvoke_target:\ntpush {r14}\ntmov r3,r0\ntjl 1f\ntpop {r15}\n1: tjex r3\n.size invoke_target,.-invoke_target\n");
__attribute__((section(".text.literal_probe"),aligned(4),noinline)) static unsigned literal_probe(void) { return *(volatile unsigned short *)0x80063e ^ 0x51ca7e29u; }
static __attribute__((always_inline)) inline void raw_copy(unsigned address,unsigned n,volatile uint8_t *dst) { R8(0x0d)=1;R8(0x0d)=0;SEND(3);SEND(address>>16);SEND(address>>8);SEND(address);SEND(0);R8(0x0d)=0x0a;while(R8(0x0d)&16) {}while(n--) { *dst++=R8(0x0c);while(R8(0x0d)&16) {} }R8(0x0d)=1; }
__attribute__((section(".text.copy_probe"),aligned(4),noinline)) static unsigned copy_probe(unsigned address,unsigned n,unsigned backup) { raw_copy(address,n,(void *)0x840000);unsigned crc=~0u;for(unsigned i=0;i<n;i++) { crc^=*(volatile uint8_t *)(0x840000+i);for(unsigned j=0;j<8;j++) crc=(crc>>1)^((0u-(crc&1))&0xedb88320u); }raw_copy(backup,n,(void *)0x840000);return ~crc; }
uint32_t entry(struct lab_call *c) {
    if(!lab_ready(c,32) || read_reg16(0x60c)!=0x7170 || read_reg16(0x63e)) return LAB_STATE;unsigned old=read_reg16(0x60c),actual=0,sp;__asm__ volatile("tmov %0,r13":"=r"(sp));irq_disable();c->api->watchdog(2000);
    if(c->arg==0 && !c->length) { unsigned a=(unsigned)literal_probe&~1u;for(unsigned i=0;i<128;i++) *(volatile uint8_t *)(0x847400+i)=*(const uint8_t *)(0x840000+a+i);write_reg16(0x60c,0x8080);actual=((unsigned (*)(void))0x7401)(); }
    else if(c->arg==1 && !c->length) { uint8_t saved[32];for(unsigned i=0;i<32;i++) saved[i]=*(volatile uint8_t *)(0x840000+i);*(volatile unsigned *)0x840000=0x0770a05a;actual=invoke_target(1);for(unsigned i=0;i<32;i++) *(volatile uint8_t *)(0x840000+i)=saved[i]; }
    else if(c->arg==2 && c->length==12) { unsigned n=lab_arg(c,0,0),backup=lab_arg(c,1,0),expected=lab_arg(c,2,0),a=(unsigned)copy_probe&~1u;if(n<256 || n>0x4000 || (n&255) || backup!=0x18000) return LAB_RANGE;for(unsigned i=0;i<1024;i++) *(volatile uint8_t *)(0x847400+i)=*(const uint8_t *)(0x840000+a+i);write_reg16(0x60c,0x8080);actual=((unsigned (*)(unsigned,unsigned,unsigned))0x7401)(0x14000,n,backup);if(actual!=expected) { write_reg16(0x60c,old);return LAB_VERIFY; } }
    else return LAB_RANGE;
    /* Return to the original low-SRAM caller before restoring the old execution boundary. */
    write_reg16(0x60c,old);for(volatile unsigned *p=(void *)0x847000;p<(volatile unsigned *)0x847100;p++) *p=0;lab_word(c,0,0x39585045);lab_word(c,1,c->arg);lab_word(c,2,actual);lab_word(c,3,read_reg16(0x60c));lab_word(c,4,sp);c->length=20;return 0;
}
