/* SPDX-License-Identifier: GPL-3.0-or-later. Public test scalar only; no key storage/Flash writes. */
#include "runtime.h"
#include "lib/include/pke/x25519.h"
#include "ed_curve.h"
uint32_t entry(struct lab_call *c) {
    if(!lab_ready(c,104) || c->length!=32) return LAB_LENGTH;unsigned k[8],x[8],y[8];for(unsigned i=0;i<8;i++) k[i]=lab_arg(c,i,0);c->api->watchdog(1000);
    edward_curve_t curve={255,c25519->p,c25519->p_h,c25519->p_n1,ed_d,ed_x,ed_y,c25519->n,c25519->n_h,c25519->n_n1,c25519->h};unsigned status=pke_ed25519_point_mul(&curve,k,ed_x,ed_y,x,y);
    lab_word(c,0,status);for(unsigned i=0;i<8;i++) { lab_word(c,1+i,y[i]);lab_word(c,9+i,x[i]); }c->data[35]=(c->data[35]&127)|((x[0]&1)<<7);c->length=68;return 0;
}
