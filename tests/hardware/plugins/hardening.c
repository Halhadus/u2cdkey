/* SPDX-License-Identifier: GPL-3.0-or-later. Fixed workspace probes; factory storage and boot code remain untouched. */
#include "runtime.h"
#undef __INT32_TYPE__
#undef __UINT32_TYPE__
#define __INT32_TYPE__ int
#define __UINT32_TYPE__ unsigned int
#define U2C_DIAGNOSTIC
#define MANIFEST_A 0x17000u
#include "../../../firmware/hardware.c"
#include "../../../firmware/flash_io.c"
uint32_t le32(const uint8_t *p) { return p[0]|((unsigned)p[1]<<8)|((unsigned)p[2]<<16)|((unsigned)p[3]<<24); }
void putle32(uint8_t *p,uint32_t x) { for(unsigned i=0;i<4;i++) p[i]=x>>(8*i); }
void wipe(void *p,unsigned n) { volatile uint8_t *v=p;while(n--) *v++=0; }
uint32_t entry(struct lab_call *c) {
    if(!lab_ready(c,36) || c->length || c->arg>3) return LAB_LENGTH;
    if(c->arg==2) { uint8_t key[16],plain[16],out[16];static const uint8_t expected[16]={0x69,0xc4,0xe0,0xd8,0x6a,0x7b,4,0x30,0xd8,0xcd,0xb7,0x80,0x70,0xb4,0xc5,0x5a};for(unsigned i=0;i<16;i++) { key[i]=i;plain[i]=17*i; }int ok=hardware_aes128(key,plain,out) && !memcmp(out,expected,16);lab_word(c,0,ok);c->length=4;return ok?0:LAB_VERIFY; }
    if(c->arg==1) {
        unsigned old=flash_read_status_mid1160c8(),ok=1,count=0;uint8_t b[32],got[32];memset(b,0x69,32);
        for(unsigned bp=0;bp<6;bp++) { unsigned protection=bp==5?28:bp*4;if(flash_lock_mid1160c8(protection)!=1) { ok=0;break; }
            for(unsigned a=0x17000;a<=0x19000;a+=0x2000) { ok=ok && flash_erase_safe(a) && flash_write_safe(a+249,b,32) && flash_read_safe(a+249,got,32) && !memcmp(b,got,32) && (flash_read_status_mid1160c8()&28)==protection;count++;c->api->poll(); }
        }
        unsigned denied=!flash_read_safe(0x20000,got,1) && !flash_read_safe(0xfffffff0u,got,32) && !flash_erase_safe(0x16000) && !flash_erase_safe(0x1e000) && !flash_write_safe(0x1dff0,b,32),restored=flash_lock_mid1160c8(old&28)==1 && flash_read_status_mid1160c8()==old;
        lab_word(c,0,ok);lab_word(c,1,count);lab_word(c,2,denied);lab_word(c,3,restored);c->length=16;return ok && count==12 && denied && restored?0:LAB_VERIFY;
    }
    unsigned rst=read_reg8(0x60),clk=read_reg8(0x63),usb=read_reg8(0xb1),r1=read_reg8(0x61),c1=read_reg8(0x64),r2=read_reg8(0x62),c2=read_reg8(0x65),ok=1;write_reg8(0x64,c1|0x90);write_reg8(0x61,r1&~0x90);
    for(unsigned i=0;i<16;i++) write_reg8(0x550+i,0xa5);
    for(unsigned bank=0;bank<2;bank++) for(unsigned i=0;i<80;i++) write_reg32((bank?0x3000:0x2400)+36*(i/8)+4*(i%8),0xa5a50000u+i);
    unsigned legacy=~0u;if(c->arg==3) { write_reg8(0x61,read_reg8(0x61)|0x95);write_reg8(0x64,read_reg8(0x64)&~0x95);unsigned before=clock_time();for(volatile unsigned i=0;i<8192;i++) {}legacy=clock_time()-before; }
    ok=hardware_harden();unsigned applied=(read_reg8(0x60)&0xb7)==0xb7 && !(read_reg8(0x63)&0xb7) && !(read_reg8(0xb1)&0x80) && (read_reg8(0x61)&0x97)==0x94 && (read_reg8(0x64)&0x97)==3 && (read_reg8(0x62)&15)==15 && !(read_reg8(0x65)&15);c->api->poll();unsigned cleared=hardware_crypto_clear(),elapsed=0;if(c->arg==3) { unsigned before=clock_time();for(volatile unsigned i=0;i<8192;i++) {}elapsed=clock_time()-before; }
    write_reg8(0x62,r2);write_reg8(0x65,c2);write_reg8(0x61,r1);write_reg8(0x64,c1);write_reg8(0x60,rst);write_reg8(0x63,clk);write_reg8(0xb1,usb);unsigned restored=read_reg8(0x60)==rst && read_reg8(0x63)==clk && read_reg8(0xb1)==usb && read_reg8(0x61)==r1 && read_reg8(0x64)==c1;
    lab_word(c,0,ok);lab_word(c,1,applied);lab_word(c,2,cleared);lab_word(c,3,restored);lab_word(c,4,16);lab_word(c,5,160);c->length=24;if(c->arg==3) { lab_word(c,6,elapsed);lab_word(c,7,read_reg8(0xf02));lab_word(c,8,legacy);c->length=36; }return ok && applied && cleared && restored?0:LAB_VERIFY;
}
