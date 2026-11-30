/* SPDX-License-Identifier: GPL-3.0-or-later. Allocation-free AES backend for unmodified Mbed TLS CCM. */
#include "key.h"
#include "mbedtls/aes.h"
#include "mbedtls/cipher.h"
static mbedtls_aes_context context;
static unsigned busy;
static const mbedtls_cipher_info_t aes256={MBEDTLS_CIPHER_AES_256_ECB,MBEDTLS_MODE_ECB,256,"AES-256-ECB",0,0,16,0};
const mbedtls_cipher_info_t *mbedtls_cipher_info_from_values(mbedtls_cipher_id_t id,int bits,mbedtls_cipher_mode_t mode) { return id==MBEDTLS_CIPHER_ID_AES && bits==256 && mode==MBEDTLS_MODE_ECB?&aes256:0; }
void mbedtls_cipher_free(mbedtls_cipher_context_t *ctx) { if(ctx && ctx->cipher_ctx==&context) { mbedtls_aes_free(&context);busy=0; }if(ctx) wipe(ctx,sizeof(*ctx)); }
int mbedtls_cipher_setup(mbedtls_cipher_context_t *ctx,const mbedtls_cipher_info_t *info) { if(!ctx || info!=&aes256 || busy) return MBEDTLS_ERR_CIPHER_BAD_INPUT_DATA;mbedtls_aes_init(&context);busy=1;ctx->cipher_info=info;ctx->cipher_ctx=&context;return 0; }
int mbedtls_cipher_setkey(mbedtls_cipher_context_t *ctx,const unsigned char *key,int bits,mbedtls_operation_t op) { if(ctx->cipher_ctx!=&context || bits!=256 || op!=MBEDTLS_ENCRYPT) return MBEDTLS_ERR_CIPHER_BAD_INPUT_DATA;ctx->key_bitlen=bits;ctx->operation=op;return mbedtls_aes_setkey_enc(&context,key,bits); }
int mbedtls_cipher_update(mbedtls_cipher_context_t *ctx,const unsigned char *in,size_t n,unsigned char *out,size_t *written) { if(ctx->cipher_ctx!=&context || !busy || n!=16) return MBEDTLS_ERR_CIPHER_BAD_INPUT_DATA;*written=16;return mbedtls_aes_crypt_ecb(&context,MBEDTLS_AES_ENCRYPT,in,out); }
