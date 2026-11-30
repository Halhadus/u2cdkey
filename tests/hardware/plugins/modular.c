/* SPDX-License-Identifier: GPL-3.0-or-later. PKE multiplication/inversion used by ECDSA; public test inputs. */
#include "runtime.h"
#include "lib/include/pke/pke.h"
uint32_t entry(struct lab_call *c) {
    if(!lab_ready(c,68) || c->length!=96) return LAB_LENGTH;unsigned p[8],a[8],b[8],r[8],s[8];for(unsigned i=0;i<8;i++) { p[i]=lab_arg(c,i,0);a[i]=lab_arg(c,8+i,0);b[i]=lab_arg(c,16+i,0); }c->api->watchdog(1000);unsigned status=pke_mod_mul(p,a,b,r,8);if(!status) status=pke_mod_inv(p,a,s,8,8);lab_word(c,0,status);for(unsigned i=0;i<8;i++) { lab_word(c,1+i,r[i]);lab_word(c,9+i,s[i]); }c->length=68;return 0;
}
