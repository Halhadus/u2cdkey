/* SPDX-License-Identifier: GPL-3.0-or-later. TC32 GCC 64-bit compiler ABI; fixed-operation unsigned limb arithmetic. */
#include "key.h"
#if !defined(HOST_TEST) || defined(COMPILER_RUNTIME_TEST)
uint64_t __ashldi3(uint64_t value,int bits) { union { uint64_t wide;uint32_t word[2]; } v;v.wide=value;if(bits>=32) { v.word[1]=v.word[0]<<(bits-32);v.word[0]=0; }else if(bits) { v.word[1]=(v.word[1]<<bits)|(v.word[0]>>(32-bits));v.word[0]<<=bits; }return v.wide; }
uint64_t __muldi3(uint64_t a,uint64_t b) {
    union { uint64_t wide;uint32_t word[2]; } x,y,z;x.wide=a;y.wide=b;uint32_t al=x.word[0]&65535,ah=x.word[0]>>16,bl=y.word[0]&65535,bh=y.word[0]>>16,t=al*bl,w0=t&65535,k=t>>16;t=ah*bl+k;uint32_t w1=t&65535,w2=t>>16;t=al*bh+w1;z.word[0]=(t<<16)+w0;z.word[1]=ah*bh+w2+(t>>16)+x.word[1]*y.word[0]+x.word[0]*y.word[1];return z.wide;
}
uint64_t __lshrdi3(uint64_t value,int bits) { union { uint64_t wide;uint32_t word[2]; } v;v.wide=value;if(bits>=32) { v.word[0]=v.word[1]>>(bits-32);v.word[1]=0; }else if(bits) { v.word[0]=(v.word[0]>>bits)|(v.word[1]<<(32-bits));v.word[1]>>=bits; }return v.wide; }
int64_t __ashrdi3(int64_t value,int bits) { union { int64_t wide;uint32_t word[2]; } v;v.wide=value;if(bits>=32) { v.word[0]=(uint32_t)((int32_t)v.word[1]>>(bits-32));v.word[1]=0u-(v.word[1]>>31); }else if(bits) { v.word[0]=(v.word[0]>>bits)|(v.word[1]<<(32-bits));v.word[1]=(uint32_t)((int32_t)v.word[1]>>bits); }return v.wide; }
#endif
