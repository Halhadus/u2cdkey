/* SPDX-License-Identifier: GPL-3.0-or-later. RFC8032 PureEd25519; Monocypher scalar/SHA-512 and B87 Edwards PKE. */
#include "key.h"
#include "monocypher.h"
#include "monocypher-ed25519.h"

#ifndef HOST_TEST
#include "lib/include/pke/x25519.h"
#include "ed_curve.h"
void crypto_eddsa_scalarbase(uint8_t out[32],const uint8_t scalar[32]) {
    if(crypto_fault) { wipe(out,32);return; }unsigned k[8],x[8],y[8];uint8_t expanded[64]={0},reduced[32];memcpy(expanded,scalar,32);crypto_eddsa_reduce(reduced,expanded);for(unsigned i=0;i<8;i++) k[i]=le32(reduced+4*i);wipe(expanded,64);wipe(reduced,32);if(crypto_fault) { wipe(k,32);wipe(out,32);return; }
    unsigned any=0;for(unsigned i=0;i<8;i++) any|=k[i];unsigned identity=((any|(0u-any))>>31)^1u;k[0]|=identity;
    edward_curve_t curve={255,c25519->p,c25519->p_h,c25519->p_n1,ed_d,ed_x,ed_y,c25519->n,c25519->n_h,c25519->n_n1,c25519->h};
    write_reg8(0x64,read_reg8(0x64)|0x84);write_reg8(0x61,read_reg8(0x61)&~0x84);int status=pke_ed25519_point_mul(&curve,k,ed_x,ed_y,x,y);if(status) { crypto_fault=1;wipe(out,32); }else { for(unsigned i=0;i<8;i++) putle32(out+4*i,y[i]);out[31]=(out[31]&127)|((x[0]&1)<<7);unsigned mask=0u-identity;for(unsigned i=0;i<32;i++) out[i]=(out[i]&~mask)|((i==0?1u:0u)&mask); }wipe(k,32);wipe(x,32);wipe(y,32);if(!hardware_secure_state()) { crypto_fault=1;wipe(out,32); }platform_poll();
}
#endif
int ed_public(const uint8_t seed[32],uint8_t q[32]) { uint8_t copy[32],key[64];memcpy(copy,seed,32);crypto_ed25519_key_pair(key,q,copy);wipe(key,64);wipe(copy,32);stack_clear_unused();if(crypto_fault) wipe(q,32);return !crypto_fault; }
int ed_sign(const uint8_t seed[32],const void *message,unsigned n,uint8_t signature[64]) {
    uint8_t copy[32],key[64],q[32],check[64];memcpy(copy,seed,32);crypto_ed25519_key_pair(key,q,copy);crypto_ed25519_sign(signature,key,message,n);crypto_ed25519_sign(check,key,message,n);int ok=!crypto_fault && equal(signature,check,64);if(!ok) wipe(signature,64);wipe(key,64);wipe(q,32);wipe(copy,32);wipe(check,64);stack_clear_unused();return ok;
}
int credential_public(const Credential *c,uint8_t q[64]) { if(c->algorithm) { wipe(q,64);return ed_public(c->private_key,q); }return p256_public(c->private_key,q); }
unsigned credential_sign(const Credential *c,const void *p,unsigned n,uint8_t signature[72]) { if(c->algorithm) return ed_sign(c->private_key,p,n,signature)?64:0;uint8_t h[32],raw[64];hash256(p,n,h);int ok=p256_sign(c->private_key,h,raw);unsigned len=ok?signature_der(raw,signature):0;wipe(h,32);wipe(raw,64);return len; }

int ed_selftest(void) {
    static const uint8_t seed[32]={0x9d,0x61,0xb1,0x9d,0xef,0xfd,0x5a,0x60,0xba,0x84,0x4a,0xf4,0x92,0xec,0x2c,0xc4,0x44,0x49,0xc5,0x69,0x7b,0x32,0x69,0x19,0x70,0x3b,0xac,0x3,0x1c,0xae,0x7f,0x60};
    static const uint8_t public_key[32]={0xd7,0x5a,0x98,0x1,0x82,0xb1,0xa,0xb7,0xd5,0x4b,0xfe,0xd3,0xc9,0x64,0x7,0x3a,0xe,0xe1,0x72,0xf3,0xda,0xa6,0x23,0x25,0xaf,0x2,0x1a,0x68,0xf7,0x7,0x51,0x1a};
    static const uint8_t expected[64]={0xe5,0x56,0x43,0x0,0xc3,0x60,0xac,0x72,0x90,0x86,0xe2,0xcc,0x80,0x6e,0x82,0x8a,0x84,0x87,0x7f,0x1e,0xb8,0xe5,0xd9,0x74,0xd8,0x73,0xe0,0x65,0x22,0x49,0x1,0x55,0x5f,0xb8,0x82,0x15,0x90,0xa3,0x3b,0xac,0xc6,0x1e,0x39,0x70,0x1c,0xf9,0xb4,0x6b,0xd2,0x5b,0xf5,0xf0,0x59,0x5b,0xbe,0x24,0x65,0x51,0x41,0x43,0x8e,0x7a,0x10,0xb};
    uint8_t q[32],sig[64];int ok=ed_public(seed,q) && equal(q,public_key,32) && ed_sign(seed,"",0,sig) && equal(sig,expected,64);wipe(q,32);wipe(sig,64);return ok;
}
