/* SPDX-License-Identifier: GPL-3.0-or-later. Mode adapters only; AES/key schedule/CBC are unmodified BearSSL. */
#include "key.h"
#include "mbedtls/aes.h"
void mbedtls_aes_init(mbedtls_aes_context *ctx) { wipe(ctx,sizeof(*ctx)); }
void mbedtls_aes_free(mbedtls_aes_context *ctx) { if(ctx) wipe(ctx,sizeof(*ctx)); }
int mbedtls_aes_setkey_enc(mbedtls_aes_context *ctx,const unsigned char *key,unsigned bits) { if(bits!=128 && bits!=192 && bits!=256) return MBEDTLS_ERR_AES_INVALID_KEY_LENGTH;br_aes_ct_cbcenc_init(&ctx->enc,key,bits/8);return 0; }
int mbedtls_aes_setkey_dec(mbedtls_aes_context *ctx,const unsigned char *key,unsigned bits) { if(bits!=128 && bits!=192 && bits!=256) return MBEDTLS_ERR_AES_INVALID_KEY_LENGTH;br_aes_ct_cbcdec_init(&ctx->dec,key,bits/8);return 0; }
int mbedtls_aes_crypt_cbc(mbedtls_aes_context *ctx,int mode,size_t n,unsigned char iv[16],const unsigned char *in,unsigned char *out) { if(n&15) return MBEDTLS_ERR_AES_INVALID_INPUT_LENGTH;if(mode!=MBEDTLS_AES_ENCRYPT && mode!=MBEDTLS_AES_DECRYPT) return MBEDTLS_ERR_AES_BAD_INPUT_DATA;if(in!=out) memcpy(out,in,n);if(mode==MBEDTLS_AES_ENCRYPT) br_aes_ct_cbcenc_run(&ctx->enc,iv,out,n);else br_aes_ct_cbcdec_run(&ctx->dec,iv,out,n);return 0; }
int mbedtls_aes_crypt_ecb(mbedtls_aes_context *ctx,int mode,const unsigned char in[16],unsigned char out[16]) { uint8_t iv[16]={0};int status=mbedtls_aes_crypt_cbc(ctx,mode,16,iv,in,out);wipe(iv,16);return status; }
