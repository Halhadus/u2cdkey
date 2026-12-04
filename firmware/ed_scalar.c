/* SPDX-License-Identifier: GPL-3.0-or-later. RFC8032 scalar arithmetic over the B87 256-bit multiplier/adder. */
#include "key.h"
#ifndef HOST_TEST
#include "lib/include/pke/pke.h"
#endif
unsigned ed_scalar_status;
static const unsigned order[8]={0x5cf5d3ed,0x5812631a,0xa2f79cd6,0x14def9de,0,0,0,0x10000000};
static const unsigned radix[8]={0x8d98951d,0xd6ec3174,0x737dcf70,0xc6ef5bf4,0xfffffffe,0xffffffff,0xffffffff,0x0fffffff};
/* The loop count and memory addresses do not depend on the scalar. */
static void canonical(unsigned a[8]) {
    unsigned d[8];for(unsigned round=0;round<16;round++) { unsigned borrow=0;for(unsigned i=0;i<8;i++) { unsigned x=a[i],y=order[i],t=x-y,b=((~x&y)|(~(x^y)&t))>>31;d[i]=t-borrow;borrow=b|(((~t&borrow)|(~(t^borrow)&d[i]))>>31); }unsigned mask=borrow-1;for(unsigned i=0;i<8;i++) a[i]=(d[i]&mask)|(a[i]&~mask); }wipe(d,sizeof(d));
}
static void load_scalar(unsigned a[8],const uint8_t in[32]) { for(unsigned i=0;i<8;i++) a[i]=le32(in+4*i);canonical(a); }
#ifndef ED_SCALAR_MODEL
static int command(unsigned code,unsigned start) {
    write_reg32(0x2010,code);write_reg32(0x2020,read_reg32(0x2020)&~1u);write_reg32(0x2000,read_reg32(0x2000)|1u);
    for(unsigned limit=0;limit<10000;limit++) { if(read_reg32(0x2020)&1) { unsigned status=read_reg32(0x2024)&15;if(status) ed_scalar_status=(code<<8)|status;return !status; }if((unsigned)(clock_time()-start)>=8000u) { ed_scalar_status=code==0x18?1:2;return 0; } }ed_scalar_status=4;return 0;
}
#endif
static int multiply_add(unsigned out[8],const unsigned a[8],const unsigned b[8],const unsigned c[8]) {
    if(crypto_fault) { wipe(out,32);return 0; }
#ifdef ED_SCALAR_MODEL
    extern int scalar_model_mul_add(const unsigned *,const unsigned *,const unsigned *,const unsigned *,unsigned *);int ok=scalar_model_mul_add(order,a,b,c,out);
#else
    static const unsigned mont[8]={0x449c0f01,0xa40611e3,0x68859347,0xd00e1ba7,0x17f5be65,0xceec73d2,0x7c309a3d,0x0399411b};unsigned start=clock_time();ed_scalar_status=0;write_reg8(0x64,read_reg8(0x64)|0x84);write_reg8(0x61,read_reg8(0x61)&~0x84);write_reg32(0x2004,(read_reg32(0x2004)&0xf800ffffu)|0x02080000u);write_reg32(0x2050,0x15);
    for(unsigned i=0;i<8;i++) { write_reg32(0x306c+4*i,order[i]);write_reg32(0x246c+4*i,mont[i]);write_reg32(0x2400+4*i,a[i]);write_reg32(0x3000+4*i,b[i]); }write_reg32(0x308c,0);write_reg32(0x248c,0);write_reg32(0x2420,0);write_reg32(0x3020,0);write_reg32(0x3090,0x12547e1b);
    int ok=command(0x18,start);if(ok) { for(unsigned i=0;i<8;i++) write_reg32(0x3000+4*i,c[i]);ok=command(0x20,start); }if(ok) for(unsigned i=0;i<8;i++) out[i]=read_reg32(0x2400+4*i);unsigned elapsed=clock_time()-start;
    /* Public, fixed operation slot; reject hardware errors and an exceeded slot. */
    if(elapsed>8000u) { ed_scalar_status|=8;ok=0; }unsigned limit=0;while((unsigned)(clock_time()-start)<8000u && limit++<10000) {}if(limit>=10000) { ed_scalar_status|=4;ok=0; }if(!hardware_secure_state()) { ed_scalar_status|=16;ok=0; }
#endif
    if(!ok) { crypto_fault=1;wipe(out,32); }return ok;
}
void crypto_eddsa_reduce(uint8_t out[32],const uint8_t in[64]) {
    unsigned lo[8],hi[8],r[8];load_scalar(lo,in);load_scalar(hi,in+32);int ok=multiply_add(r,hi,radix,lo);for(unsigned i=0;i<8;i++) putle32(out+4*i,r[i]);wipe(lo,32);wipe(hi,32);wipe(r,32);if(!ok || crypto_fault) wipe(out,32);
}
void crypto_eddsa_mul_add(uint8_t out[32],const uint8_t a[32],const uint8_t b[32],const uint8_t c[32]) {
    unsigned x[8],y[8],z[8],r[8];load_scalar(x,a);load_scalar(y,b);load_scalar(z,c);int ok=multiply_add(r,x,y,z);for(unsigned i=0;i<8;i++) putle32(out+4*i,r[i]);wipe(x,32);wipe(y,32);wipe(z,32);wipe(r,32);if(!ok || crypto_fault) wipe(out,32);
}
