/* SPDX-License-Identifier: GPL-3.0-or-later. Opaque credential IDs: AES-256-CCM, RFC3610/RFC5116. */
#include "key.h"
#include "mbedtls/ccm.h"
/* HKDF-SHA256 extract/expand (RFC5869), a single 32-byte output block. */
static void derive(const char *label,const uint8_t *context,unsigned n,uint8_t out[32]) { hkdf256(state.master_key,label,context,n,out); }
static int envelope(int encrypt,const uint8_t rp[32],const uint8_t id[64],const uint8_t *input,uint8_t *output,uint8_t tag[16]) { uint8_t key[32];derive("U2C-v3-wrap",0,0,key);int ok=credential_ccm(encrypt,key,rp,id,input,output,tag);wipe(key,32);return ok; }

void credential_secrets(Credential *c) {
    uint8_t info[48];memcpy(info,c->rp,32);memcpy(info+32,c->id+4,12);info[44]=c->id[2];
    if(c->has_hmac) { info[45]=0;derive("U2C-v3-hmac-secret",info,46,c->secret);info[45]=1;derive("U2C-v3-hmac-secret",info,46,c->secret+32); }else wipe(c->secret,64);
    if(c->has_large) derive("U2C-v3-large-blob",info,45,c->large_key);else wipe(c->large_key,32);wipe(info,sizeof(info));
}
int credential_create(Credential *c,uint8_t q[64]) {
    c->created=0;c->id[0]='U';c->id[1]=3;c->id[2]=(c->resident?1:0)|(c->has_hmac?2:0)|(c->has_large?4:0)|(c->algorithm?8:0)|(c->has_payment?16:0);c->id[3]=c->protection;
    if(!(c->algorithm?(random_bytes(c->private_key,32) && ed_public(c->private_key,q)):p256_generate(c->private_key,q)) || !random_bytes(c->id+4,12) || !envelope(1,c->rp,c->id,c->private_key,c->id+16,c->id+48)) return 0;c->used=1;credential_secrets(c);return 1;
}
int credential_decode(const uint8_t *id,unsigned n,const uint8_t rp[32],Credential *c) {
    if(n!=64 || id[0]!='U' || id[1]!=3 || (id[2]&~31) || id[3]<1 || id[3]>3 || ((id[2]&4) && !(id[2]&1))) return 0;
    uint8_t d[32],tag[16];memcpy(tag,id+48,16);if(!envelope(0,rp,id,id+16,d,tag) || (!(id[2]&8) && !p256_valid(d))) { wipe(d,32);return 0; }
    memcpy(c->id,id,64);memcpy(c->private_key,d,32);memcpy(c->rp,rp,32);c->algorithm=!!(id[2]&8);c->has_payment=!!(id[2]&16);c->resident=id[2]&1;c->has_hmac=!!(id[2]&2);c->has_large=!!(id[2]&4);c->protection=id[3];c->used=1;credential_secrets(c);wipe(d,32);wipe(tag,16);return 1;
}
int credential_open(const uint8_t *id,unsigned n,const uint8_t rp[32],Credential *c) {
    wipe(c,sizeof(*c));if(n!=64) return 0;if(!(id[2]&1)) return credential_decode(id,n,rp,c);
    for(unsigned i=0;i<FIDO_SLOTS;i++) if(credential_used(i) && equal(credential_rp(i),rp,32) && credential_id_matches(i,id)) return credential_read(i,c);return 0;
}
