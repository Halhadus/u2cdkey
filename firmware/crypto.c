/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "key.h"
#include "mbedtls/sha1.h"
#include "mbedtls/sha256.h"
#include "mbedtls/sha512.h"
#include "mbedtls/aes.h"
#include "tinycrypt/hmac_prng.h"
#ifndef HOST_TEST
#include "lib/include/pke/ecdsa.h"
#include "lib/include/pke/ecdh.h"
#endif
#ifndef U2C_COMMON_APP
int crypto_fault;
#endif
static struct tc_hmac_prng_struct drbg;
static const uint8_t order[32]={0xff,0xff,0xff,0xff,0,0,0,0,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xbc,0xe6,0xfa,0xad,0xa7,0x17,0x9e,0x84,0xf3,0xb9,0xca,0xc2,0xfc,0x63,0x25,0x51};
void mbedtls_platform_zeroize(void *p,size_t n) { wipe(p,n); }
void hash256(const void *p,unsigned n,uint8_t out[32]) { if(mbedtls_sha256_ret(p,n,out,0)) crypto_fault=1; }
void hmac256(const void *k,unsigned kn,const void *p,unsigned n,uint8_t out[32]) {
    struct tc_hmac_state_struct h;if(!tc_hmac_set_key(&h,k,kn) || !tc_hmac_init(&h) || !tc_hmac_update(&h,p,n) || !tc_hmac_final(out,32,&h)) crypto_fault=1;wipe(&h,sizeof(h));
}
void hkdf256(const uint8_t key[32],const char *label,const void *context,unsigned n,uint8_t out[32]) {
    uint8_t zero[32]={0},prk[32],info[128];unsigned z=strlen(label);if(z>=sizeof(info) || n>=sizeof(info)-z) { crypto_fault=1;wipe(out,32);return; }hmac256(zero,32,key,32,prk);memcpy(info,label,z);if(n) memcpy(info+z,context,n);info[z+n]=1;hmac256(prk,32,info,z+n+1,out);wipe(prk,32);wipe(info,sizeof(info));
}
int aes_cbc_key(int enc,const uint8_t *key,unsigned bits,const uint8_t initial_iv[16],const void *in,unsigned n,void *out) {
    if(n%16 || n>MAX_MSG) return 0;mbedtls_aes_context ctx;uint8_t iv[16];memcpy(iv,initial_iv,16);mbedtls_aes_init(&ctx);
    int s=enc?mbedtls_aes_setkey_enc(&ctx,key,bits):mbedtls_aes_setkey_dec(&ctx,key,bits);if(!s) s=mbedtls_aes_crypt_cbc(&ctx,enc?MBEDTLS_AES_ENCRYPT:MBEDTLS_AES_DECRYPT,n,iv,in,out);mbedtls_aes_free(&ctx);wipe(iv,16);return !s;
}
int aes_cbc_iv(int enc,const uint8_t key[32],const uint8_t iv[16],const void *in,unsigned n,void *out) { return aes_cbc_key(enc,key,256,iv,in,n,out); }
int aes_cbc(int enc,const uint8_t key[32],const void *in,unsigned n,void *out) { uint8_t iv[16]={0};return aes_cbc_iv(enc,key,iv,in,n,out); }
static int less32(const uint8_t a[32],const uint8_t b[32]) { unsigned less=0,greater=0;for(unsigned i=0;i<32;i++) { unsigned undecided=1^(less|greater);less|=undecided&(a[i]<b[i]);greater|=undecided&(a[i]>b[i]); }return less; }
int p256_valid(const uint8_t d[32]) { unsigned any=0;for(unsigned i=0;i<32;i++) any|=d[i];return any && less32(d,order); }
int p256_point_canonical(const uint8_t q[64]) {
    static const uint8_t prime[32]={255,255,255,255,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,255,255,255,255,255,255,255,255,255,255,255,255};unsigned any=0;for(unsigned i=0;i<64;i++) any|=q[i];return any && less32(q,prime) && less32(q+32,prime);
}
#ifndef HOST_TEST
static int entropy(uint8_t out[48]) {
    static uint32_t previous_word;static unsigned have_previous;uint8_t raw[192];uint32_t prev=previous_word,start=clock_time();unsigned ones=0,done=0,polls=0;
    uint8_t rst=read_reg8(0x62),clk=read_reg8(0x65);write_reg8(0x62,rst&~8);write_reg8(0x65,clk|8);write_reg8(0x4400,0x1e);write_reg32(0x4404,0);write_reg8(0x4400,0x1f);
    while(done<sizeof(raw) && polls++<1000000u) { if(read_reg32(0x4408)&1) { uint32_t v=read_reg32(0x440c);if(((done || have_previous) && v==prev) || v==0 || v==0xffffffffu) break;prev=v;previous_word=v;have_previous=1;memcpy(raw+done,&v,4);done+=4;for(unsigned j=0;j<32;j++) ones+=(v>>j)&1; }
        else if(clock_time_exceed(start,200000)) break;wd_clear(); }
    write_reg8(0x4400,0x1e);write_reg8(0x65,clk);write_reg8(0x62,rst);
    int ok=done==sizeof(raw) && ones>512 && ones<1024;
    if(ok) { hash256(raw,128,out);uint8_t h[32];hash256(raw+128,64,h);memcpy(out+32,h,16);wipe(h,32); }wipe(raw,sizeof(raw));return ok;
}
int crypto_init(void) { uint8_t seed[48];int r=entropy(seed) && tc_hmac_prng_init(&drbg,(const uint8_t *)"U2C-KEY-RBG-1",13) && tc_hmac_prng_reseed(&drbg,seed,48,0,0);wipe(seed,48);if(!r) { crypto_fault=1;wipe(&drbg,sizeof(drbg)); }return r && !crypto_fault; }
int random_bytes(void *p,unsigned n) { if(!n || n>=65536) return 0;if(crypto_fault) { wipe(p,n);return 0; }static unsigned calls;if(!(calls++&63)) { uint8_t seed[48];if(!entropy(seed) || !tc_hmac_prng_reseed(&drbg,seed,48,0,0)) crypto_fault=1;wipe(seed,48); }
    if(crypto_fault || tc_hmac_prng_generate(p,n,&drbg)!=1) { crypto_fault=1;wipe(p,n);wipe(&drbg,sizeof(drbg));return 0; }return 1; }
static RAM void pke_enable(void) { write_reg8(0x64,read_reg8(0x64)|0x84);write_reg8(0x61,read_reg8(0x61)&~0x84); }
static RAM void from_be(const uint8_t *p,unsigned *w) { pke_enable();for(unsigned i=0;i<8;i++) w[7-i]=be32(p+4*i); }
static void to_be(const unsigned *w,uint8_t *p) { for(unsigned i=0;i<8;i++) putbe32(p+4*i,w[7-i]); }
static int finish_crypto(int ok) { if(!hardware_secure_state()) crypto_fault=1;stack_clear_unused();platform_poll();return ok && !crypto_fault; }
int p256_public(const uint8_t d[32],uint8_t q[64]) {
    unsigned k[8],x[8],y[8];if(crypto_fault || !p256_valid(d)) { wipe(q,64);return 0; }from_be(d,k);int s=pke_eccp_point_mul(secp256r1,k,secp256r1->eccp_Gx,secp256r1->eccp_Gy,x,y);
    if(!s) { to_be(x,q);to_be(y,q+32); }wipe(k,32);wipe(x,32);wipe(y,32);int ok=finish_crypto(!s);if(!ok) wipe(q,64);return ok;
}
int p256_generate(uint8_t d[32],uint8_t q[64]) { for(unsigned i=0;i<32;i++) { if(!random_bytes(d,32)) return 0;if(p256_valid(d)) return p256_public(d,q); }wipe(d,32);return 0; }
int p256_sign(const uint8_t d[32],const uint8_t digest[32],uint8_t signature[64]) {
    uint8_t k[32],q[64];int ok=0;if(crypto_fault || !p256_valid(d)) { wipe(signature,64);return 0; }
    for(unsigned i=0;i<16;i++) { if(!random_bytes(k,32)) break;if(!p256_valid(k)) continue;pke_enable();
        if(!ecdsa_sign(secp256r1,(uint8_t *)digest,32,k,(uint8_t *)d,signature) && p256_public(d,q) && p256_verify(q,digest,signature)) { ok=1;break; } }
    wipe(k,32);wipe(q,64);ok=finish_crypto(ok);if(!ok) wipe(signature,64);return ok;
}
int p256_ecdh(const uint8_t d[32],const uint8_t q[64],uint8_t secret[32]) {
    int ok=0;if(!crypto_fault && p256_valid(d) && p256_point_canonical(q)) { pke_enable();ok=!ecdh_compute_key(secp256r1,(uint8_t *)d,(uint8_t *)q,secret,32,0); }unsigned any=0;if(ok) for(unsigned i=0;i<32;i++) any|=secret[i];ok=finish_crypto(ok && any);if(!ok) wipe(secret,32);return ok;
}
int p256_verify(const uint8_t q[64],const uint8_t digest[32],const uint8_t signature[64]) {
    int ok=0;if(!crypto_fault && p256_point_canonical(q) && p256_valid(signature) && p256_valid(signature+32)) { pke_enable();ok=!ecdsa_verify(secp256r1,(uint8_t *)digest,32,(uint8_t *)q,(uint8_t *)signature); }return finish_crypto(ok);
}
#endif
unsigned signature_der(const uint8_t raw[64],uint8_t out[72]) {
    uint8_t b[72];unsigned z=2;for(unsigned j=0;j<2;j++) { unsigned start=j*32,end=start+32;while(start<end-1 && !raw[start]) start++;unsigned pad=!!(raw[start]&128);b[z++]=2;b[z++]=end-start+pad;if(pad) b[z++]=0;while(start<end) b[z++]=raw[start++]; }b[0]=0x30;b[1]=z-2;memcpy(out,b,z);wipe(b,72);return z;
}
