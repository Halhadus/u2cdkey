/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "key.h"
#include "trace.h"
unsigned diagnostic_data_crc,diagnostic_bss_nonzero;
extern uint8_t _retention_data_start_,_end_data_,_start_bss_,_end_bss_;
RAM void diagnostic_startup_capture(void) {
    unsigned crc=~0u,bss=0;for(volatile uint8_t *p=&_retention_data_start_;p<&_end_data_;p++) { crc^=*p;for(unsigned i=0;i<8;i++) crc=(crc>>1)^((0u-(crc&1))&0xedb88320u); }for(volatile uint8_t *p=&_start_bss_;p<&_end_bss_;p++) bss|=*p;diagnostic_data_crc=~crc;diagnostic_bss_nonzero=bss;
}
#ifdef DIAG_RESIDENT
#define TRACE_PROGRAM_ATTR __attribute__((section(".text.resident_program"),aligned(4),noinline))
#define TRACE_PROGRAM_NAME resident_program
#else
#define TRACE_PROGRAM_ATTR __attribute__((section(".ram_code.trace_program"),noinline))
#define TRACE_PROGRAM_NAME trace_program
#endif
TRACE_PROGRAM_ATTR void TRACE_PROGRAM_NAME(unsigned a,const uint8_t *p,unsigned n) {
    if(a<TRACE_FLASH_BASE || n>256 || a-TRACE_FLASH_BASE>256-n) return;TR8(0x0d)=1;TR8(0x0d)=0;TR_SEND(6);TR8(0x0d)=1;TR8(0x0d)=0;TR_SEND(2);TR_SEND(a>>16);TR_SEND(a>>8);TR_SEND(a);while(n--) TR_SEND(*p++);TR8(0x0d)=1;TR8(0x0d)=0;TR_SEND(5);TR_SEND(0);TR8(0x0d)=0x0a;while(TR8(0x0d)&16) {}unsigned busy;do { busy=TR8(0x0c);while(TR8(0x0d)&16) {} }while(busy&1);TR8(0x0d)=1;
}
#ifdef DIAG_RESIDENT
static void resident_write(unsigned address,const uint8_t *p,unsigned n) { ((void (*)(unsigned,const uint8_t *,unsigned))0x6001)(address,p,n); }
RAM void trace_emit(unsigned phase) { uint8_t v[4]={0x54,phase,~phase,0xa5};resident_write(TRACE_FLASH_BASE+4*(phase&63),v,4); }
#else
#define resident_write trace_program
RAM void trace_emit(unsigned phase) { TRACE_FLASH(phase); }
#endif

#ifdef DIAGNOSTIC_USB
extern unsigned usb_diag[4];
RAM void trace_usb_snapshot(void) {
    unsigned v[8]={0x39534255,usb_diag[0],usb_diag[1],usb_diag[2],usb_diag[3],read_reg32(0x60),read_reg16(0x60c),read_reg8(0xb1)};unsigned a=TRACE_FLASH_BASE+0x20;
#ifdef DIAG_RESIDENT
    resident_write(a,(const uint8_t *)v,sizeof(v));
#else
    TR8(0x0d)=1;TR8(0x0d)=0;TR_SEND(6);TR8(0x0d)=1;TR8(0x0d)=0;TR_SEND(2);TR_SEND(a>>16);TR_SEND(a>>8);TR_SEND(a);for(unsigned i=0;i<sizeof(v);i++) TR_SEND(((uint8_t *)v)[i]);TR8(0x0d)=1;TR8(0x0d)=0;TR_SEND(5);TR_SEND(0);TR8(0x0d)=0x0a;while(TR8(0x0d)&16) {}unsigned busy;do { busy=TR8(0x0c);while(TR8(0x0d)&16) {} }while(busy&1);TR8(0x0d)=1;
#endif
}
#endif

__attribute__((section(".ram_code.identity_snapshot"),noinline)) void diagnostic_identity_snapshot(unsigned chip) {
    unsigned before=read_reg32(0x740),delta;for(volatile unsigned i=0;i<2048;i++) {}delta=read_reg32(0x740)-before;unsigned v[8]={0x33444952,chip,diagnostic_data_crc,diagnostic_bss_nonzero,read_reg32(0x60),read_reg32(0x64),delta,~0u};resident_write(TRACE_FLASH_BASE+0x60,(const uint8_t *)v,sizeof(v));
}
__attribute__((section(".ram_code.mid_snapshot"),noinline)) void diagnostic_mid_snapshot(unsigned mid) { resident_write(TRACE_FLASH_BASE+0x7c,(const uint8_t *)&mid,4); }

RAM unsigned diagnostic_clock_health(uint8_t *out) {
    unsigned before=clock_time();for(volatile unsigned i=0;i<8192;i++) {}unsigned after=clock_time();unsigned v[]={before,after,after-before,read_reg8(0x61),read_reg8(0x64),read_reg8(0x74a)};memcpy(out,v,sizeof(v));return sizeof(v);
}
