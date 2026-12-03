/* SPDX-License-Identifier: GPL-3.0-or-later. Versioned XIP driver services with reserved SDK scratch. */
#pragma once
#include "mbedtls/sha256.h"
#ifndef SHARED_API_ADDRESS
#define SHARED_API_ADDRESS 0x2c00u
#endif
#define SHARED_API_VERSION 3u
#define SHARED_RAM_LIMIT SHARED_API_ADDRESS
#define SHARED_API_MAGIC 0x31523255u
typedef struct {
    unsigned magic,version,size,ram_limit;
    unsigned char (*point_mul)(void *,unsigned *,unsigned *,unsigned *,unsigned *,unsigned *);
    unsigned char (*point_verify)(void *,unsigned *,unsigned *);
    unsigned char (*ecdsa_sign)(void *,unsigned char *,unsigned,unsigned char *,unsigned char *,unsigned char *);
    unsigned char (*ecdsa_verify)(void *,unsigned char *,unsigned,unsigned char *,unsigned char *);
    unsigned char (*ecdh)(void *,unsigned char *,unsigned char *,unsigned char *,unsigned,void *);
    unsigned char (*edwards_mul)(void *,unsigned *,unsigned *,unsigned *,unsigned *,unsigned *);
    int (*hmac_key)(void *,const uint8_t *,unsigned);
    int (*hmac_init)(void *);
    int (*hmac_update)(void *,const void *,unsigned);
    int (*hmac_final)(uint8_t *,unsigned,void *);
    void (*sha_init)(mbedtls_sha256_context *);
    void (*sha_free)(mbedtls_sha256_context *);
    int (*sha_start)(mbedtls_sha256_context *,int);
    int (*sha_update)(mbedtls_sha256_context *,const unsigned char *,size_t);
    int (*sha_finish)(mbedtls_sha256_context *,unsigned char *);
    int (*sha_hash)(const unsigned char *,size_t,unsigned char *,int);
} SharedRuntime;
#define shared_api ((const SharedRuntime *)SHARED_API_ADDRESS)
int shared_runtime_ready(void);
