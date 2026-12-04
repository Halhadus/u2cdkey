/* SPDX-License-Identifier: GPL-3.0-or-later. Fixed RFC3610 profile, constant-time BearSSL AES. */
#include "key.h"
#include "inner.h"
typedef struct { uint32_t sk[120];unsigned rounds; } CcmAes;
static void block(const CcmAes *c,uint8_t b[16]) { uint32_t q[8]={0};for(unsigned i=0;i<4;i++) q[2*i]=le32(b+4*i);br_aes_ct_ortho(q);br_aes_ct_bitslice_encrypt(c->rounds,c->sk,q);br_aes_ct_ortho(q);for(unsigned i=0;i<4;i++) putle32(b+4*i,q[2*i]);wipe(q,sizeof(q)); }
static int init(CcmAes *c,const uint8_t key[32]) { uint32_t compact[60];c->rounds=br_aes_ct_keysched(compact,key,32);br_aes_ct_skey_expand(c->sk,c->rounds,compact);wipe(compact,sizeof(compact));return c->rounds==14; }
static void mac(const CcmAes *c,uint8_t y[16],const uint8_t b[16]) { for(unsigned i=0;i<16;i++) y[i]^=b[i];block(c,y); }
int credential_ccm(int encrypt,const uint8_t key[32],const uint8_t rp[32],const uint8_t id[64],const uint8_t input[32],uint8_t output[32],uint8_t tag[16]) {
    CcmAes c;uint8_t y[16]={0x7a},counter[16]={2},stream[16],aad[48]={0},expected[16];int ok=init(&c,key);if(!ok) goto done;
    memcpy(y+1,id+4,12);y[15]=32;block(&c,y);aad[1]=36;memcpy(aad+2,id,4);memcpy(aad+6,rp,32);for(unsigned i=0;i<48;i+=16) mac(&c,y,aad+i);memcpy(counter+1,id+4,12);
    for(unsigned at=0;at<32;at+=16) { if(encrypt) mac(&c,y,input+at);counter[15]=1+at/16;memcpy(stream,counter,16);block(&c,stream);for(unsigned j=0;j<16;j++) output[at+j]=input[at+j]^stream[j];if(!encrypt) mac(&c,y,output+at); }
    counter[15]=0;block(&c,counter);for(unsigned i=0;i<16;i++) expected[i]=y[i]^counter[i];if(encrypt) memcpy(tag,expected,16);else ok=equal(tag,expected,16);
done: if(!ok) wipe(output,32);wipe(&c,sizeof(c));wipe(y,16);wipe(counter,16);wipe(stream,16);wipe(aad,sizeof(aad));wipe(expected,16);return ok;
}

#include "mbedtls/ccm.h"
int ccm_bytes(int enc,const uint8_t key[32],const void *nonce,unsigned nn,const void *aad,unsigned an,const void *input,unsigned n,void *output,uint8_t tag[16]) { mbedtls_ccm_context ctx;mbedtls_ccm_init(&ctx);int status=mbedtls_ccm_setkey(&ctx,MBEDTLS_CIPHER_ID_AES,key,256);if(!status) status=enc?mbedtls_ccm_encrypt_and_tag(&ctx,n,nonce,nn,aad,an,input,output,tag,16):mbedtls_ccm_auth_decrypt(&ctx,n,nonce,nn,aad,an,input,output,tag,16);mbedtls_ccm_free(&ctx);if(status && !enc) wipe(output,n);return !status; }
