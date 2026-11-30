/* SPDX-License-Identifier: GPL-3.0-or-later. BearSSL constant-time AES through Mbed TLS ALT API. */
#pragma once
#include "bearssl_block.h"
typedef union { br_aes_ct_cbcenc_keys enc;br_aes_ct_cbcdec_keys dec; } mbedtls_aes_context;
