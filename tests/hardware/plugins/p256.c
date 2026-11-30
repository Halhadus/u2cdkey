/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "runtime.h"
#include "lib/include/pke/pke.h"
uint32_t entry(struct lab_call *c) {
    if(!lab_ready(c,68) || c->length!=32) return LAB_LENGTH;unsigned k[8],x[8],y[8];for(unsigned i=0;i<8;i++) { unsigned off=4*i;k[7-i]=((unsigned)c->data[off]<<24)|((unsigned)c->data[off+1]<<16)|((unsigned)c->data[off+2]<<8)|c->data[off+3]; }c->api->watchdog(1000);unsigned status=pke_eccp_point_mul(secp256r1,k,secp256r1->eccp_Gx,secp256r1->eccp_Gy,x,y);lab_word(c,0,status);
    for(unsigned i=0;i<8;i++) for(unsigned j=0;j<4;j++) { c->data[4+4*i+j]=x[7-i]>>(24-8*j);c->data[36+4*i+j]=y[7-i]>>(24-8*j); }c->length=68;return 0;
}
