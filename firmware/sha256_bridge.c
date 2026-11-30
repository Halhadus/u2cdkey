/* SPDX-License-Identifier: GPL-3.0-or-later. TinyCrypt SHA ABI backed by Mbed TLS. */
#include "key.h"
#include "tinycrypt/sha256.h"
#include "mbedtls/sha256.h"
typedef char sha_state_size_check[(sizeof(struct tc_sha256_state_struct)>=sizeof(mbedtls_sha256_context))?1:-1];
int tc_sha256_init(TCSha256State_t s) { if(!s) return 0;mbedtls_sha256_init(&s->backend);return !mbedtls_sha256_starts_ret(&s->backend,0); }
int tc_sha256_update(TCSha256State_t s,const uint8_t *p,size_t n) { return s && (!n || p) && !mbedtls_sha256_update_ret(&s->backend,p,n); }
int tc_sha256_final(uint8_t *out,TCSha256State_t s) { if(!s || !out) return 0;int ok=!mbedtls_sha256_finish_ret(&s->backend,out);mbedtls_sha256_free(&s->backend);return ok; }
