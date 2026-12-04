/* SPDX-License-Identifier: GPL-3.0-or-later. B87 documented volatile controls and measured crypto operand banks. */
#include "key.h"
#ifndef U2C_COMMON_APP
#if defined(HOST_TEST) && !defined(HARDWARE_MODEL)
int hardware_harden(void) { return 1; }
int hardware_crypto_clear(void) { return 1; }
#else
#ifdef HARDWARE_MODEL
extern unsigned model_read(unsigned,unsigned);
extern void model_write(unsigned,unsigned,unsigned);
#define R8(a) model_read(a,1)
#define R32(a) model_read(a,4)
#define W8(a,v) model_write(a,v,1)
#define W32(a,v) model_write(a,v,4)
#else
#define R8(a) read_reg8(a)
#define R32(a) read_reg32(a)
#define W8(a,v) write_reg8(a,v)
#define W32(a,v) write_reg32(a,v)
#endif
#define UNUSED_INTERFACES 0xb7u /* SPI, I2C, UART, SWire, PWM, QDEC; preserve MSPI/USB. */
#define UNUSED_RF 0x94u /* Idle DMA/AES/PKE; keep the shared modem/STimer clock domain. */
#define TIMER_DOMAINS 3u
#define UNUSED_AUDIO 15u /* Audio interface/audio/DFIFO off; entropy enables RBG bit 3 only while sampling. */
int hardware_harden(void) {
    W8(0xb1,R8(0xb1)&~0x80u);W8(0x60,R8(0x60)|UNUSED_INTERFACES);W8(0x63,R8(0x63)&~UNUSED_INTERFACES);
    W8(0x61,(R8(0x61)&~TIMER_DOMAINS)|UNUSED_RF);W8(0x64,(R8(0x64)|TIMER_DOMAINS)&~UNUSED_RF);W8(0x62,R8(0x62)|UNUSED_AUDIO);W8(0x65,R8(0x65)&~UNUSED_AUDIO);
    return (R8(0x61)&(UNUSED_RF|TIMER_DOMAINS))==UNUSED_RF && (R8(0x64)&(UNUSED_RF|TIMER_DOMAINS))==TIMER_DOMAINS && (R8(0x62)&UNUSED_AUDIO)==UNUSED_AUDIO && !(R8(0x65)&UNUSED_AUDIO) && !(R8(0xb1)&0x80u) && (R8(0x60)&UNUSED_INTERFACES)==UNUSED_INTERFACES && !(R8(0x63)&UNUSED_INTERFACES);
}
RAM int hardware_crypto_clear(void) {
    unsigned rst=R8(0x61),clk=R8(0x64),bad=0;W8(0x64,clk|0x90u);W8(0x61,rst|0x10u);for(volatile unsigned i=0;i<128;i++) {}W8(0x61,rst&~0x90u);
    for(unsigned i=0;i<16;i++) W8(0x550+i,0);
    for(unsigned i=0;i<16;i++) bad|=R8(0x550+i);
    for(unsigned bank=0;bank<2;bank++) { unsigned a=bank?0x3000u:0x2400u;for(unsigned i=0;i<80;i++) { W32(a,0);bad|=R32(a);a+=(i&7)==7?8:4; } }
    W8(0x61,rst);W8(0x64,clk);return !bad;
}
#endif

int hardware_secure_state(void) { int ok=hardware_harden();return hardware_crypto_clear() && ok; }

int hardware_aes128(const uint8_t key[16],const uint8_t in[16],uint8_t out[16]) {
#if defined(HOST_TEST) && !defined(HARDWARE_MODEL)
    uint8_t iv[16]={0};return aes_cbc_key(1,key,128,iv,in,16,out);
#elif defined(HARDWARE_MODEL)
    (void)key;(void)in;(void)out;return 0;
#else
    unsigned rst=read_reg8(0x61),clk=read_reg8(0x64),start=clock_time(),words=0,polls=0;write_reg8(0x64,clk|16);write_reg8(0x61,rst|16);write_reg8(0x61,rst&~16);reg_aes_ctrl&=~FLD_AES_CTRL_CODEC_TRIG;for(unsigned i=0;i<16;i++) reg_aes_key(i)=key[i];
    while((reg_aes_ctrl&FLD_AES_CTRL_DATA_FEED) && words<4 && !clock_time_exceed(start,1000) && polls++<10000) { reg_aes_data=le32(in+4*words);words++; }
    while(!(reg_aes_ctrl&FLD_AES_CTRL_CODEC_FINISHED) && !clock_time_exceed(start,1000) && polls++<20000) {}int ok=words==4 && (reg_aes_ctrl&FLD_AES_CTRL_CODEC_FINISHED);if(ok) for(unsigned i=0;i<4;i++) putle32(out+4*i,reg_aes_data);if(!hardware_crypto_clear()) ok=0;write_reg8(0x61,rst);write_reg8(0x64,clk);if(!ok) wipe(out,16);return ok;
#endif
}
#if defined(U2C_COMMON_ROOT) && !defined(HOST_TEST)
extern unsigned char _end_bss_[];
unsigned shared_stack_floor=(unsigned)_end_bss_;
#endif
RAM void stack_clear_unused(void) {
#if !defined(HOST_TEST) && !defined(DIAGNOSTIC_TRACE) && !defined(DIAG_RESIDENT) && !defined(U2C_DIAGNOSTIC)
    extern unsigned char _end_bss_[];unsigned sp;__asm__ volatile("tmov %0,r13":"=r"(sp));if(sp>0x848000u || sp<0x840040u) return;
#ifdef U2C_COMMON_ROOT
    volatile unsigned char *bottom=(void *)shared_stack_floor;
#else
    volatile unsigned char *bottom=_end_bss_;
#endif
    for(volatile unsigned char *p=bottom;(unsigned)p<sp-32;p++) *p=0;
#endif
}

#endif
unsigned hardware_health(uint8_t *out) {
    unsigned fields[14]={0x48443255,1,
#ifdef HOST_TEST
        1,
#else
        0,
#endif
        boot_status,(unsigned)!!crypto_fault,0};
#ifndef ROOT_FIRMWARE
    fields[5]=!!storage_ok;
#endif
#ifndef HOST_TEST
    fields[6]=read_reg8(0x60);fields[7]=read_reg8(0x63);fields[8]=read_reg8(0x61);fields[9]=read_reg8(0x64);fields[10]=read_reg8(0x62);fields[11]=read_reg8(0x65);fields[12]=read_reg8(0xb1);fields[13]=analog_read(0x44);
#endif
    for(unsigned i=0;i<14;i++) putle32(out+4*i,fields[i]);
#if defined(U2C_COMMON_APP) && !defined(HOST_TEST)
    extern unsigned ed_scalar_status;putle32(out+56,ed_scalar_status);return 60;
#else
    return sizeof(fields);
#endif
}
