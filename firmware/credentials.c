/* SPDX-License-Identifier: GPL-3.0-or-later. Opaque credential IDs: AES-256-CCM, RFC3610/RFC5116. */
#include "key.h"
#include "mbedtls/ccm.h"
/* HKDF-SHA256 extract/expand (RFC5869), a single 32-byte output block. */
static void derive(const char *label,const uint8_t *context,unsigned n,uint8_t out[32]) { hkdf256(state.master_key,label,context,n,out); }
static int envelope(int encrypt,const uint8_t rp[32],const uint8_t id[64],const uint8_t *input,uint8_t *output,uint8_t tag[16]) { uint8_t key[32];derive("U2C-wrap",0,0,key);int ok=credential_ccm(encrypt,key,rp,id,input,output,tag);wipe(key,32);return ok; }

void credential_secrets(Credential *c) {
    uint8_t info[48];memcpy(info,c->rp,32);memcpy(info+32,c->id+4,12);info[44]=c->id[2];
    if(c->external) return;if(c->has_hmac) { info[45]=0;derive("U2C-hmac-secret",info,46,c->secret);info[45]=1;derive("U2C-hmac-secret",info,46,c->secret+32); }else wipe(c->secret,64);
    if(c->has_large) derive("U2C-large-blob",info,45,c->large_key);else wipe(c->large_key,32);wipe(info,sizeof(info));
}
int credential_wrap(Credential *c) {
    c->created=0;c->id_len=64;c->id[0]='U';c->id[1]=1;c->id[2]=(c->resident?1:0)|(c->has_hmac?2:0)|(c->has_large?4:0)|(c->algorithm?8:0)|(c->has_payment?16:0)|(c->resident && state.exportable?32:0)|(c->external?64:0);c->id[3]=c->protection;
    if(!random_bytes(c->id+4,12) || !envelope(1,c->rp,c->id,c->private_key,c->id+16,c->id+48)) return 0;c->used=1;credential_secrets(c);return 1;
}
int credential_create(Credential *c,uint8_t q[64]) { if(!(c->algorithm?(random_bytes(c->private_key,32) && ed_public(c->private_key,q)):p256_generate(c->private_key,q))) return 0;return credential_wrap(c); }
int credential_decode(const uint8_t *id,unsigned n,const uint8_t rp[32],Credential *c) {
    if(n!=64 || id[0]!='U' || id[1]!=1 || (id[2]&~127) || id[3]<1 || id[3]>3 || ((id[2]&4) && !(id[2]&1))) return 0;
    uint8_t d[32],tag[16];memcpy(tag,id+48,16);if(!envelope(0,rp,id,id+16,d,tag) || (!(id[2]&8) && !p256_valid(d))) { wipe(d,32);return 0; }
    memcpy(c->id,id,64);memcpy(c->private_key,d,32);memcpy(c->rp,rp,32);c->algorithm=!!(id[2]&8);c->has_payment=!!(id[2]&16);c->resident=id[2]&1;c->has_hmac=!!(id[2]&2);c->has_large=!!(id[2]&4);c->protection=id[3];c->used=1;c->id_len=64;c->external=!!(id[2]&64);credential_secrets(c);wipe(d,32);wipe(tag,16);return 1;
}
int credential_open(const uint8_t *id,unsigned n,const uint8_t rp[32],Credential *c) {
    wipe(c,sizeof(*c));if(!n || n>1023) return 0;for(unsigned i=0;i<FIDO_SLOTS;i++) if(credential_used(i) && equal(credential_rp(i),rp,32) && credential_match(i,id,n)) return credential_read(i,c);
    if(n==64 && !(id[2]&1)) return credential_decode(id,n,rp,c);return 0;
}
void credential_write_id(Writer *w,const Credential *c) { unsigned n=c->id_len?c->id_len:64;cb_head(w,2,n);uint8_t part[64];for(unsigned at=0;at<n;at+=sizeof(part)) { unsigned z=n-at;if(z>sizeof(part)) z=sizeof(part);if(!credential_id_read(c,at,part,z)) { w->bad=1;break; }cb_copy(w,part,z); }wipe(part,sizeof(part)); }
