/* SPDX-License-Identifier: GPL-3.0-or-later. Public signed workspace fixture, not FIDO firmware. */
#include "key.h"
void trace_emit(unsigned);
static volatile unsigned initialized=0x51ca7e29,zeroed;
RAM void irq_handler(void) { reg_irq_src=reg_irq_src; }
int main(void) { irq_disable();trace_emit(initialized==0x51ca7e29 && zeroed==0?0xd3:0xe3);wd_stop();reg_tmr_ctrl16&=~(FLD_TMR2_EN|FLD_TMR2_MODE);reg_tmr2_capt=0;wd_set_interval_ms(250,24000);wd_start();for(;;) __asm__ volatile("tnop"); }
