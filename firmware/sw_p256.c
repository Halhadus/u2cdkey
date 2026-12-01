/* SPDX-License-Identifier: GPL-3.0-or-later. BearSSL prime i15, RFC6979 ECDSA. */
#include "key.h"
#include "bearssl_ec.h"
#include "bearssl_hash.h"
__attribute__((section(".text.shared_sw_p256_public"))) int sw_p256_public(const uint8_t d[32],uint8_t q[64],void (*poll)(void)) { uint8_t point[65];unsigned n=br_ec_prime_i15.mulgen(point,d,32,BR_EC_secp256r1,poll);if(n==65) memcpy(q,point+1,64);else wipe(q,64);wipe(point,sizeof(point));return n==65; }
__attribute__((section(".text.shared_sw_p256_sign"))) int sw_p256_sign(const uint8_t d[32],const uint8_t h[32],uint8_t sig[64],void (*poll)(void)) { br_ec_private_key key={BR_EC_secp256r1,(unsigned char *)d,32};return br_ecdsa_i15_sign_raw(&br_ec_prime_i15,&br_sha256_vtable,h,&key,sig,poll)==64; }
__attribute__((section(".text.shared_sw_p256_verify"))) int sw_p256_verify(const uint8_t q[64],const uint8_t h[32],const uint8_t sig[64],void (*poll)(void)) { uint8_t point[65];point[0]=4;memcpy(point+1,q,64);br_ec_public_key key={BR_EC_secp256r1,point,65};return br_ecdsa_i15_vrfy_raw(&br_ec_prime_i15,h,32,&key,sig,64,poll); }
__attribute__((section(".text.shared_sw_p256_ecdh"))) int sw_p256_ecdh(const uint8_t d[32],const uint8_t q[64],uint8_t out[32],void (*poll)(void)) { uint8_t point[65];point[0]=4;memcpy(point+1,q,64);int ok=br_ec_prime_i15.mul(point,65,d,32,BR_EC_secp256r1,poll);if(ok) memcpy(out,point+1,32);else wipe(out,32);wipe(point,65);return ok; }
