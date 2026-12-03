/* SPDX-License-Identifier: GPL-3.0-or-later. Caller-owned contexts and a linker-reserved SDK scratch block. */
#include "key.h"
#include "shared_runtime.h"
#include "lib/include/pke/ecdsa.h"
#include "tinycrypt/hmac.h"
#include "lib/include/pke/ecdh.h"
#ifndef U2C_COMMON_APP
unsigned char __wrap_pke_eccp_point_mul(eccp_curve_t *c,unsigned *k,unsigned *x,unsigned *y,unsigned *qx,unsigned *qy) { return shared_api->point_mul(c,k,x,y,qx,qy); }
unsigned char __wrap_pke_eccp_point_verify(eccp_curve_t *c,unsigned *x,unsigned *y) { return shared_api->point_verify(c,x,y); }
unsigned char __wrap_ecdsa_sign(eccp_curve_t *c,unsigned char *h,unsigned n,unsigned char *k,unsigned char *d,unsigned char *s) { return shared_api->ecdsa_sign(c,h,n,k,d,s); }
unsigned char __wrap_ecdsa_verify(eccp_curve_t *c,unsigned char *h,unsigned n,unsigned char *q,unsigned char *s) { return shared_api->ecdsa_verify(c,h,n,q,s); }
unsigned char __wrap_ecdh_compute_key(eccp_curve_t *c,unsigned char *d,unsigned char *q,unsigned char *s,unsigned n,KDF_FUNC kdf) { return shared_api->ecdh(c,d,q,s,n,kdf); }
unsigned char __wrap_pke_ed25519_point_mul(edward_curve_t *c,unsigned *k,unsigned *x,unsigned *y,unsigned *qx,unsigned *qy) { return shared_api->edwards_mul(c,k,x,y,qx,qy); }
int __wrap_tc_hmac_set_key(TCHmacState_t c,const uint8_t *k,unsigned n) { return shared_api->hmac_key(c,k,n); }
int __wrap_tc_hmac_init(TCHmacState_t c) { return shared_api->hmac_init(c); }
int __wrap_tc_hmac_update(TCHmacState_t c,const void *p,unsigned n) { return shared_api->hmac_update(c,p,n); }
int __wrap_tc_hmac_final(uint8_t *out,unsigned n,TCHmacState_t c) { return shared_api->hmac_final(out,n,c); }
#endif
int shared_runtime_ready(void) { extern unsigned _ramcode_size_align_256_;return shared_api->magic==SHARED_API_MAGIC && shared_api->version==SHARED_API_VERSION && shared_api->size==sizeof(SharedRuntime) && shared_api->ram_limit==SHARED_RAM_LIMIT && (unsigned)&_ramcode_size_align_256_<=SHARED_RAM_LIMIT; }
#ifndef U2C_COMMON_APP
void mbedtls_sha256_init(mbedtls_sha256_context *c) { shared_api->sha_init(c); }
void mbedtls_sha256_free(mbedtls_sha256_context *c) { shared_api->sha_free(c); }
int mbedtls_sha256_starts_ret(mbedtls_sha256_context *c,int a) { return shared_api->sha_start(c,a); }
int mbedtls_sha256_update_ret(mbedtls_sha256_context *c,const unsigned char *p,size_t n) { return shared_api->sha_update(c,p,n); }
int mbedtls_sha256_finish_ret(mbedtls_sha256_context *c,unsigned char *p) { return shared_api->sha_finish(c,p); }
int mbedtls_sha256_ret(const unsigned char *p,size_t n,unsigned char *o,int a) { return shared_api->sha_hash(p,n,o,a); }

#endif
