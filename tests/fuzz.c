/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "key.h"
#include <assert.h>
#include <stdio.h>
void host_init(void);
void host_reboot(void);
static unsigned rng=0x2568355;static unsigned next(void) { rng^=rng<<13;rng^=rng>>17;rng^=rng<<5;return rng; }
static void storage_exercise(void) {
    Credential c,opened;uint8_t q[64],old[64];
    for(unsigned i=0;i<FIDO_SLOTS;i++) { wipe(&c,sizeof(c));c.rp_len=snprintf((char *)c.rp_id,sizeof(c.rp_id),"r%u.example",i);hash256(c.rp_id,c.rp_len,c.rp);c.algorithm=i&1;c.user_len=32;memset(c.user,i,32);c.resident=c.has_hmac=c.has_large=c.protection=1;assert(credential_create(&c,q) && credential_save(i,&c)); }
    for(unsigned i=0;i<500;i++) { unsigned slot=i%FIDO_SLOTS;assert(credential_read(slot,&c));memcpy(old,c.id,64);assert(credential_open(old,64,c.rp,&opened));assert(credential_delete(slot));assert(!credential_open(old,64,c.rp,&opened));assert(credential_create(&c,q) && credential_save(slot,&c));if(!(i%8)) { uint8_t sig[72];assert(credential_sign(&c,"sanitized assertion",19,sig));wipe(sig,sizeof(sig)); }state.sign_counter=i*64;assert(storage_commit());if(!(i%32)) host_reboot();assert(storage_ok && credential_count()==FIDO_SLOTS); }
    wipe(&c,sizeof(c));wipe(&opened,sizeof(opened));
}
int main(void) { uint8_t in[1024],out[1200];host_init();storage_exercise();for(unsigned i=0;i<100000;i++) { unsigned n=next()%1025;for(unsigned j=0;j<n;j++) in[j]=next();if(i%2) ctap_request(in,n,out);else u2f_request(in,n,out); }return 0; }
