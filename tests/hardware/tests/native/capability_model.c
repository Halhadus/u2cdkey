/* SPDX-License-Identifier: GPL-3.0-or-later. Read-only command controls for the real diagnostic plugin. */
#include "runtime.h"
static unsigned calls,invalid,mode;
void model_reset(void) { calls=invalid=mode=0; }
void model_mode(unsigned value) { mode=value; }
unsigned model_calls(void) { return calls; }
unsigned model_invalid(void) { return invalid; }
unsigned flash_read_mid(void) { return mode==1?0:0x1160c8; }
unsigned read_reg8(unsigned a) { return a==0x74 && mode==2?1:0; }
unsigned pm_get_info0(void) { return 0; }
unsigned pm_get_info1(void) { return 1; }
unsigned efuse_get_adc_calib_value(void) { return 0x418; }
void flash_mspi_read_ram(unsigned char cmd,unsigned long a,unsigned char addr,unsigned char dummy,unsigned char *p,unsigned long n) {
    calls++;if(!((cmd==5 && !a && !addr && !dummy && n==1) || ((cmd==0x4b || cmd==0x5a) && !a && addr==1 && dummy==1 && n==16) || (cmd==0x48 && !(a&0xfff) && a<=0x3000 && addr==1 && dummy==1 && n==16))) invalid++;
    memset(p,0,n);if(cmd==5) p[0]=mode==3?2:mode==4 && calls>1?0:0x80;
}
