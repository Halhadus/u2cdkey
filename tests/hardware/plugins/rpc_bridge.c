/* SPDX-License-Identifier: GPL-3.0-or-later. Call fixed-address Flash diagnostic on its own bounded stack. */
#include "runtime.h"
extern unsigned invoke_stack(struct lab_call *,unsigned,unsigned);
__asm__(".section .text.invoke_stack,\"ax\"\n.code 16\n.balign 4\n.global invoke_stack\n.thumb_func\n.type invoke_stack,%function\ninvoke_stack:\ntpush {r4,r5,r6,r14}\ntmov r4,r13\ntmov r3,r1\ntmov r13,r2\ntjl 1f\ntmov r13,r4\ntpop {r4,r5,r6,r15}\n1: tjex r3\n.size invoke_stack,.-invoke_stack\n");
uint32_t entry(struct lab_call *c) {
    if(!lab_ready(c,248) || c->length>244 || c->arg>2 || read_reg16(0x60c)!=0x7170 || read_reg16(0x63e)) return LAB_STATE;c->api->watchdog(3000);volatile unsigned *tag=(void *)0x847000;for(unsigned i=0;i<64;i++) tag[i]=0;return invoke_stack(c,0x14001,0x847000);
}
