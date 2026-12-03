/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "key.h"
#include "shared_runtime.h"
#include "lib/include/pke/ecdsa.h"
#include "tinycrypt/hmac.h"
#include "lib/include/pke/ecdh.h"
static unsigned char point_mul(void *c,unsigned *k,unsigned *x,unsigned *y,unsigned *qx,unsigned *qy) { return pke_eccp_point_mul(c,k,x,y,qx,qy); }
static unsigned char point_verify(void *c,unsigned *x,unsigned *y) { return pke_eccp_point_verify(c,x,y); }
static unsigned char sign_raw(void *c,unsigned char *h,unsigned n,unsigned char *k,unsigned char *d,unsigned char *s) { return k?ecdsa_sign(c,h,n,k,d,s):1; }
static unsigned char verify_raw(void *c,unsigned char *h,unsigned n,unsigned char *q,unsigned char *s) { return ecdsa_verify(c,h,n,q,s); }
static unsigned char agree(void *c,unsigned char *d,unsigned char *q,unsigned char *s,unsigned n,void *kdf) { return ecdh_compute_key(c,d,q,s,n,kdf); }
static unsigned char edwards_mul(void *c,unsigned *k,unsigned *x,unsigned *y,unsigned *qx,unsigned *qy) { return pke_ed25519_point_mul(c,k,x,y,qx,qy); }
static int hmac_key(void *c,const uint8_t *k,unsigned n) { return tc_hmac_set_key(c,k,n); }
static int hmac_init(void *c) { return tc_hmac_init(c); }
static int hmac_update(void *c,const void *p,unsigned n) { return tc_hmac_update(c,p,n); }
static int hmac_final(uint8_t *out,unsigned n,void *c) { return tc_hmac_final(out,n,c); }
__attribute__((section(".shared_api"),used)) const SharedRuntime root_shared_runtime={SHARED_API_MAGIC,SHARED_API_VERSION,sizeof(SharedRuntime),SHARED_RAM_LIMIT,point_mul,point_verify,sign_raw,verify_raw,agree,edwards_mul,hmac_key,hmac_init,hmac_update,hmac_final,mbedtls_sha256_init,mbedtls_sha256_free,mbedtls_sha256_starts_ret,mbedtls_sha256_update_ret,mbedtls_sha256_finish_ret,mbedtls_sha256_ret};

#ifdef U2C_COMMON_ROOT
__attribute__((section(".shared_id"),used)) const volatile uint8_t root_shared_id[32]={0};
#include "lib/include/pke/x25519.h"
__attribute__((section(".shared_exports"),used)) void *const shared_curve_anchor=&c25519;
#endif
