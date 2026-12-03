/* SPDX-License-Identifier: GPL-3.0-or-later. Shared diagnostic crypto dispatcher, production backends. */
#if DIAG_MODE==0
    if(op==1 && n==64) { int ok=p256_public(p,out+1) && p256_sign(p,p+32,out+65);out[0]=ok?0:0x7f;return ok?129:1; }
    if(op==2 && n==160) { out[0]=0;out[1]=p256_verify(p,p+64,p+96);return 2; }
    if(op==3 && n==96) { int ok=p256_ecdh(p,p+32,out+1);out[0]=ok?0:0x7f;return ok?33:1; }
    if(op==12 && n>64) { out[0]=0;out[1]=cose_verify(p+64,n-64,p,owner_public_key);return 2; }
#elif DIAG_MODE==1
    if(op==1 && n>=32 && n<=288) { int ok=ed_public(p,out+1) && ed_sign(p,p+32,n-32,out+33);out[0]=ok?0:0x7f;return ok?97:1; }
    if(op==2 && !n) { out[0]=0;out[1]=ed_selftest();return 2; }
    if(op==3 && n==16) { extern uint64_t __muldi3(uint64_t,uint64_t);uint64_t a,b,z;memcpy(&a,p,8);memcpy(&b,p+8,8);z=__muldi3(a,b);memcpy(out+1,&z,8);out[0]=0;return 9; }
    if(op==7 && n==8) { unsigned a=le32(p),b=le32(p+4);int x=(int)a,y=(int)b;if(!b || (a==0x80000000u && b==0xffffffffu)) return 1;out[0]=0;putle32(out+1,a/b);putle32(out+5,a%b);putle32(out+9,(unsigned)(x/y));putle32(out+13,(unsigned)(x%y));return 17; }
    if(op==5 && n==64) { crypto_eddsa_reduce(out+1,p);out[0]=0;return 33; }
    if(op==6 && n==96) { crypto_eddsa_mul_add(out+1,p,p+32,p+64);out[0]=0;return 33; }
#elif DIAG_MODE==2
    if((op==10 || op==11) && n>=64 && n<=560 && !((n-48)&15)) { int ok=aes_cbc_iv(op==10,p,p+32,p+48,n-48,out+1);out[0]=ok?0:0x7f;return ok?n-47:1; }
    if((op==12 && n==108) || (op==13 && n==124)) { mbedtls_ccm_context ctx;mbedtls_ccm_init(&ctx);int status=mbedtls_ccm_setkey(&ctx,MBEDTLS_CIPHER_ID_AES,p,256);if(!status) status=op==12?mbedtls_ccm_encrypt_and_tag(&ctx,32,p+32,12,p+44,32,p+76,out+1,out+33,16):mbedtls_ccm_auth_decrypt(&ctx,32,p+32,12,p+44,32,p+76,out+5,p+108,16);mbedtls_ccm_free(&ctx);out[0]=0;if(op==13) { putle32(out+1,status);return 37; }if(status) { out[0]=0x7f;return 1; }return 49; }
    if((op==14 && n==160) || (op==15 && n==176)) { uint8_t tag[16];if(op==15) memcpy(tag,p+160,16);int ok=credential_ccm(op==14,p,p+32,p+64,p+128,out+(op==14?1:5),tag);out[0]=0;if(op==14) { memcpy(out+33,tag,16);wipe(tag,16);return ok?49:1; }putle32(out+1,ok?0:1);wipe(tag,16);return 37; }
#elif DIAG_MODE==3
    if(op==20 && !n) { crypto_sha512_init(&sha512);sha_position=0;sha_active=1;out[0]=0;return 1; }
    if(op==21 && n>=4 && sha_active && le32(p)==sha_position && n-4<=512 && sha_position<=1048576-(n-4)) { crypto_sha512_update(&sha512,p+4,n-4);sha_position+=n-4;out[0]=0;return 1; }
    if(op==22 && !n && sha_active) { crypto_sha512_final(&sha512,out+1);sha_active=0;out[0]=0;return 65; }
    if(op==23 && n<=512) { hash256(p,n,out+1);out[0]=0;return 33; }
    if(op==24 && n>=32 && n<=544) { hmac256(p,32,p+32,n-32,out+1);out[0]=0;return 33; }
    if(op==25 && !n) { int ok=random_bytes(out+1,64);out[0]=ok?0:0x7f;return ok?65:1; }
#endif
