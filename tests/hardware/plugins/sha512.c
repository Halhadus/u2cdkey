/* SPDX-License-Identifier: GPL-3.0-or-later. Actual TC32 SHA-512/64-bit compiler path used by Ed25519. */
#include "runtime.h"
#undef __INT32_TYPE__
#undef __UINT32_TYPE__
#define __INT32_TYPE__ int
#define __UINT32_TYPE__ unsigned int
#define u8 mono_u8
#define u64 mono_u64
#include "../../../third_party/monocypher/monocypher-ed25519.c"
void crypto_wipe(void *p,size_t n) { volatile unsigned char *v=p;while(n--) *v++=0; }
uint64_t __ashldi3(uint64_t value,int bits) { union { uint64_t wide;uint32_t word[2]; } v;v.wide=value;if(bits>=32) { v.word[1]=v.word[0]<<(bits-32);v.word[0]=0; }else if(bits) { v.word[1]=(v.word[1]<<bits)|(v.word[0]>>(32-bits));v.word[0]<<=bits; }return v.wide; }
uint32_t entry(struct lab_call *c) { if(!lab_ready(c,192) || c->length!=192) return LAB_LENGTH;crypto_sha512_ctx ctx;load64_be_buf(ctx.hash,c->data,8);load64_be_buf(ctx.input,c->data+64,16);sha512_compress(&ctx);for(unsigned i=0;i<8;i++) store64_be(c->data+8*i,ctx.hash[i]);c->length=64;return 0; }
