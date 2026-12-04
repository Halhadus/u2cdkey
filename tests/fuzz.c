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
static void import_exercise(void) {
    Credential c;uint8_t q[64],id[1023];host_init();wipe(&c,sizeof(c));memset(id,0x73,sizeof(id));c.external=c.resident=c.has_hmac=c.has_large=c.protection=1;c.rp_len=253;c.rp_name_len=c.user_len=c.name_len=c.display_len=c.blob_len=64;memset(c.rp_id,'r',253);hash256(c.rp_id,253,c.rp);memset(c.rp_name,'s',64);memset(c.user,1,64);memset(c.user_name,'u',64);memset(c.display_name,'d',64);memset(c.blob,2,64);memset(c.secret,3,64);memset(c.large_key,4,32);state.exportable=1;assert(storage_commit());
    for(unsigned i=0;i<2;i++) { id[0]=i;assert(credential_create(&c,q) && storage_import_begin() && credential_save_external(i,&c,id,sizeof(id)) && storage_import_finish());host_reboot();assert(storage_ok && credential_count()==i+1); }
    for(unsigned i=0;i<2;i++) { id[0]=i;assert(credential_read(i,&c) && credential_match(i,id,sizeof(id)) && c.id_len==sizeof(id) && c.user_len==64 && c.rp_len==253); }
    wipe(&c,sizeof(c));wipe(id,sizeof(id));wipe(q,sizeof(q));
}
int main(void) { uint8_t in[MAX_MSG],out[MAX_MSG+80];host_init();storage_exercise();import_exercise();for(unsigned i=0;i<100000;i++) { unsigned n=next()%(MAX_MSG+1);for(unsigned j=0;j<n;j++) in[j]=next();if(i%2) ctap_request(in,n,out);else u2f_request(in,n,out); }return 0; }
