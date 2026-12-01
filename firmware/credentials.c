/* SPDX-License-Identifier: GPL-3.0-or-later. Opaque credential IDs: AES-256-CCM, RFC3610/RFC5116. */
#include "key.h"
#include "mbedtls/ccm.h"
/* HKDF-SHA256 extract/expand (RFC5869), a single 32-byte output block. */
static void derive(const char *label,const uint8_t *context,unsigned n,uint8_t out[32]) {
    uint8_t salt[32]={0},prk[32],info[128];unsigned len=strlen(label);hmac256(salt,32,state.master_key,32,prk);memcpy(info,label,len);if(n) memcpy(info+len,context,n);info[len+n]=1;hmac256(prk,32,info,len+n+1,out);wipe(prk,32);wipe(info,sizeof(info));
}
static int envelope(int encrypt,const uint8_t rp[32],const uint8_t id[64],const uint8_t *input,uint8_t *output,uint8_t tag[16]) {
    uint8_t key[32],aad[36];derive("U2C-v3-wrap",0,0,key);memcpy(aad,id,4);memcpy(aad+4,rp,32);mbedtls_ccm_context ctx;mbedtls_ccm_init(&ctx);int status=mbedtls_ccm_setkey(&ctx,MBEDTLS_CIPHER_ID_AES,key,256);
    if(!status) status=encrypt?mbedtls_ccm_encrypt_and_tag(&ctx,32,id+4,12,aad,sizeof(aad),input,output,tag,16):mbedtls_ccm_auth_decrypt(&ctx,32,id+4,12,aad,sizeof(aad),input,output,tag,16);
    mbedtls_ccm_free(&ctx);wipe(key,32);wipe(aad,sizeof(aad));return !status;
}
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
    wipe(c,sizeof(*c));if(!credential_decode(id,n,rp,c)) return 0;
    if(c->resident) { for(unsigned i=0;i<FIDO_SLOTS;i++) if(credential_used(i) && equal(credential_rp(i),rp,32)) { Credential stored;if(credential_read(i,&stored) && equal(stored.id,id,64)) { memcpy(c,&stored,sizeof(*c));wipe(&stored,sizeof(stored));return 1; }wipe(&stored,sizeof(stored)); }wipe(c,sizeof(*c));return 0; }return 1;
}
