/* SPDX-License-Identifier: GPL-3.0-or-later. Public vectors through the production XIP service table. */
#include "runtime.h"
#include "lib/include/pke/ecdsa.h"
#include "lib/include/pke/ecdh.h"
#undef __INT32_TYPE__
#undef __UINT32_TYPE__
#define __INT32_TYPE__ int
#define __UINT32_TYPE__ unsigned int
#include "tinycrypt/hmac.h"
#define SHARED_API_ADDRESS 0x1cf80u
#include "../../../firmware/key.h"
#include "../../../firmware/shared_runtime.h"
#define SHARED_WITNESS ((volatile unsigned *)0x846ffcu)
uint32_t entry(struct lab_call *c) {
    unsigned op=c?c->arg:0,needed=op==3?160:op==4?96:64;
    if(!lab_ready(c,80) || c->length>c->capacity || op<1 || op>6 || c->length!=needed || shared_api->magic!=SHARED_API_MAGIC || shared_api->version!=SHARED_API_VERSION || shared_api->size!=sizeof(SharedRuntime)) return LAB_STATE;
    memset((void *)0x846ff0,0,12);struct tc_hmac_state_struct hc;uint8_t out[64]={0},nonce[32]={0};unsigned k[8],x[8]={0},y[8]={0},size=32,status=0;nonce[31]=2;
    unsigned rst=read_reg8(0x61),clk=read_reg8(0x64);c->api->watchdog(3000);*SHARED_WITNESS=0x53520000u|op;unsigned start=c->api->tick();write_reg8(0x64,clk|0x84);write_reg8(0x61,rst&~0x84);
    if(op==1) {
        for(unsigned i=0;i<8;i++) k[7-i]=((unsigned)c->data[4*i]<<24)|((unsigned)c->data[4*i+1]<<16)|((unsigned)c->data[4*i+2]<<8)|c->data[4*i+3];status=shared_api->point_mul(secp256r1,k,secp256r1->eccp_Gx,secp256r1->eccp_Gy,x,y);size=64;
        if(!status) for(unsigned i=0;i<8;i++) for(unsigned j=0;j<4;j++) { out[4*i+j]=x[7-i]>>(24-8*j);out[32+4*i+j]=y[7-i]>>(24-8*j); }
    } else if(op==2) { status=shared_api->ecdsa_sign(secp256r1,c->data+32,32,nonce,c->data,out);size=64; }
    else if(op==3) { status=shared_api->ecdsa_verify(secp256r1,c->data+64,32,c->data,c->data+96);size=0; }
    else if(op==4) status=shared_api->ecdh(secp256r1,c->data,c->data+32,out,32,0);
    else if(op==5) status=shared_api->sha_hash(c->data,64,out,0);
    else { status=!(shared_api->hmac_key(&hc,c->data,32) && shared_api->hmac_init(&hc) && shared_api->hmac_update(&hc,c->data+32,32) && shared_api->hmac_final(out,32,&hc));memset(&hc,0,sizeof(hc)); }
    unsigned elapsed=c->api->tick()-start;*SHARED_WITNESS=0x53520100u|op;
    for(unsigned bank=0;bank<2;bank++) for(unsigned i=0;i<80;i++) write_reg32((bank?0x3000:0x2400)+36*(i/8)+4*(i%8),0);write_reg8(0x61,rst);write_reg8(0x64,clk);c->api->watchdog(2000);
    memset(k,0,sizeof(k));memset(x,0,sizeof(x));memset(y,0,sizeof(y));memset(nonce,0,sizeof(nonce));memset(c->data,0,c->length);lab_word(c,0,0x53525043u);lab_word(c,1,op);lab_word(c,2,status);lab_word(c,3,elapsed);memcpy(c->data+16,out,size);memset(out,0,sizeof(out));c->length=16+size;return 0;
}
