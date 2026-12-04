/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#ifndef HOST_TEST
#include "driver.h"
#define RAM __attribute__((section(".ram_code"), noinline))
#else
#define RAM
#endif
#include "release.h"
#define FIDO_SLOTS 64
#define CREDENTIAL_ID_SIZE 64
#ifdef FULL_FLASH_AGENT
#define MAX_MSG 576
#else
#define MAX_MSG 2048
#endif
#ifndef APP_BASE
#define APP_BASE 0x9000u
#endif
#ifndef FIDO_BASE
#define FIDO_BASE 0x9000u
#endif
#ifndef APP_SIZE
#define APP_SIZE 0xd000u
#endif
#ifndef FIDO_SIZE
#define FIDO_SIZE APP_SIZE
#endif
#define STORE_BASE 0x16000u
#define STORE_END 0x1e000u
#define STORE_SECTORS 6u
#define SCRATCH 0x7000u
#ifndef MANIFEST_A
#define MANIFEST_A 0x7000u
#endif
#ifndef MANIFEST_B
#define MANIFEST_B 0x8000u
#endif
#define STORE_SIZE 4096u
typedef struct { uint8_t id[CREDENTIAL_ID_SIZE], rp[32], private_key[32], user[64], secret[64], rp_id[253], rp_name[64], user_name[64], display_name[64], blob[64], large_key[32]; uint8_t user_len, resident, used, has_hmac, protection, blob_len, rp_len, name_len, display_len, has_large, rp_name_len,algorithm,has_payment; uint32_t created;uint16_t id_len,source;uint8_t external,backed_up; } Credential;
typedef struct { uint8_t serial[8], fido_pin[16], fido_pin_set, fido_retries, always_uv, min_pin, pin_len, force_change; uint8_t min_rps[8][32], min_rp_count; uint32_t sign_counter; uint8_t master_key[32],persistent_tokens[2][32],device_id[16],store_state[16]; uint8_t pin_complexity,metadata_protocol,exportable;  uint32_t large_len; } KeyState;
extern KeyState state;
extern uint8_t io[MAX_MSG+80];
extern int storage_ok, crypto_fault, usb_configured, recovery_mode, application_ready;
extern unsigned boot_status;
void wipe(void *p, unsigned n);
int equal(const void *a, const void *b, unsigned n);
uint16_t be16(const uint8_t *p);
uint32_t be32(const uint8_t *p);
uint32_t le32(const uint8_t *p);
void putbe32(uint8_t *p, uint32_t n);
void putle32(uint8_t *p, uint32_t n);
RAM uint32_t crc32_update(uint32_t c, const void *p, unsigned n);
uint32_t ticks(void);
void platform_poll(void);
int random_bytes(void *p, unsigned n);
int crypto_init(void);
void hash256(const void *p, unsigned n, uint8_t out[32]);
int credential_ccm(int,const uint8_t[32],const uint8_t[32],const uint8_t[64],const uint8_t[32],uint8_t[32],uint8_t[16]);
void hkdf256(const uint8_t key[32],const char *label,const void *context,unsigned n,uint8_t out[32]);
void hmac256(const void *k, unsigned kn, const void *p, unsigned n, uint8_t out[32]);
void hmac1(const void *k, unsigned kn, const void *p, unsigned n, uint8_t out[20]);
void hmac512(const void *k, unsigned kn, const void *p, unsigned n, uint8_t out[64]);
void pbkdf2(const void *p, unsigned n, const uint8_t salt[16], uint8_t out[32]);
int aes_cbc(int enc, const uint8_t key[32], const void *in, unsigned n, void *out);
int p256_generate(uint8_t d[32], uint8_t q[64]);
int p256_public(const uint8_t d[32], uint8_t q[64]);
int p256_sign(const uint8_t d[32], const uint8_t digest[32], uint8_t signature[64]);
int p256_verify(const uint8_t q[64], const uint8_t digest[32], const uint8_t signature[64]);
int p256_ecdh(const uint8_t d[32], const uint8_t q[64], uint8_t secret[32]);
int p256_valid(const uint8_t d[32]);
int p256_point_canonical(const uint8_t q[64]);
int hardware_aes128(const uint8_t key[16],const uint8_t in[16],uint8_t out[16]);
unsigned hardware_health(uint8_t *out);
RAM void stack_clear_unused(void);
int hardware_harden(void);
int hardware_secure_state(void);
RAM int hardware_crypto_clear(void);
unsigned signature_der(const uint8_t raw[64], uint8_t out[72]);
int storage_load(void);
int storage_commit(void);
int credential_counter(uint32_t *counter);
int storage_reset(void);
RAM int flash_read_safe(unsigned a, void *p, unsigned n);
RAM int flash_erase_safe(unsigned a);
RAM int flash_write_safe(unsigned a, const void *p, unsigned n);
void session_reset(void);
void ctap_reset_session(void);
unsigned ctap_request(const uint8_t *in, unsigned n, uint8_t *out);
unsigned u2f_request(const uint8_t *in, unsigned n, uint8_t *out);
unsigned apdu_request(const uint8_t *in, unsigned n, uint8_t *out);
RAM void usb_init_key(void);
RAM void usb_poll_key(void);
void usb_prepare_suspend(void);
int usb_is_executing(void);
void power_poll(void);
void key_watchdog(unsigned ms);
void update_enter(void);
unsigned update_request(const uint8_t *in, unsigned n, uint8_t *out);
int verified_boot(void);
int signed_manifest(const uint8_t *p, unsigned n, uint8_t digest[32], unsigned *version);
int manifest_digest(const uint8_t *p, unsigned n, uint8_t digest[32], unsigned *version);
int owner_key_enabled(void);
extern uint8_t owner_public_key[64];
/* Definite-length CBOR; type 8 represents an unsigned 64-bit scalar without truncation. */
typedef struct { const uint8_t *p, *end; unsigned type, size; const uint8_t *data; } Cbor;
int cbor_read(Cbor *c);
int cbor_skip(Cbor *c, unsigned depth);
int cbor_find(const uint8_t *p, unsigned n, int key, Cbor *v);
int cbor_text_find(const uint8_t *p, unsigned n, const char *key, Cbor *v);
typedef struct { uint8_t *p, *end; int bad; } Writer;
void cb_copy(Writer *w,const void *p,unsigned n);
void cb_head(Writer *w, unsigned type, unsigned n);
void cb_int(Writer *w, int n);
void cb_bytes(Writer *w, const void *p, unsigned n);
void cb_text(Writer *w, const char *p);
void cb_bool(Writer *w, int n);
unsigned tlv_put(uint8_t *p, unsigned tag, const void *v, unsigned n);
int tlv_find(const uint8_t *p, unsigned n, unsigned tag, const uint8_t **v, unsigned *len);

int aes_cbc_key(int enc,const uint8_t *key,unsigned bits,const uint8_t initial_iv[16],const void *in,unsigned n,void *out);
int aes_cbc_iv(int enc,const uint8_t key[32],const uint8_t iv[16],const void *in,unsigned n,void *out);
#ifdef U2C_COMMON_ROOT
#define HANDOFF_RAM __attribute__((section(".root_ram"),noinline))
#else
#define HANDOFF_RAM RAM
#endif
HANDOFF_RAM void boot_handoff(unsigned address,unsigned size);
int root_manifest(unsigned *version,uint8_t digest[32],unsigned *address);

int credential_used(unsigned slot);
unsigned credential_rp_index(unsigned slot);
int credential_id_matches(unsigned slot,const uint8_t id[64]);
const uint8_t *credential_rp(unsigned slot);
int credential_read(unsigned slot,Credential *out);
int credential_wrap(Credential *c);
int credential_match(unsigned slot,const void *id,unsigned n);
int credential_id_read(const Credential *c,unsigned offset,void *out,unsigned n);
void credential_write_id(Writer *w,const Credential *c);
int credential_save_external(unsigned slot,const Credential *c,const void *id,unsigned n);
int credential_reserved(unsigned slot);
int storage_import_begin(void);
int storage_import_finish(void);
void storage_import_abort(void);
int ccm_bytes(int enc,const uint8_t key[32],const void *nonce,unsigned nn,const void *aad,unsigned an,const void *input,unsigned n,void *output,uint8_t tag[16]);
int credential_save(unsigned slot,const Credential *value);
int credential_delete(unsigned slot);
unsigned credential_count(void);
unsigned credential_remaining(void);
unsigned credential_remaining_worst(void);
int credential_create(Credential *c,uint8_t public_key[64]);
int credential_open(const uint8_t *id,unsigned n,const uint8_t rp[32],Credential *c);
void credential_secrets(Credential *c);
unsigned storage_free_bytes(void);
int storage_credential_state(uint8_t out[16]);
unsigned storage_live_bytes(void);

extern int storage_full;

unsigned utf8_copy(uint8_t *out,unsigned cap,const uint8_t *in,unsigned n);

int ed_public(const uint8_t seed[32],uint8_t q[32]);
int ed_sign(const uint8_t seed[32],const void *message,unsigned n,uint8_t sig[64]);
int credential_public(const Credential *c,uint8_t q[64]);
unsigned credential_sign(const Credential *c,const void *message,unsigned n,uint8_t signature[72]);
unsigned credential_created(unsigned slot);
int cbor_validate(const uint8_t *p,unsigned n);
int operation_commit(void);
int operation_cancelled(void);

int manifest_generation(const uint8_t *p,unsigned n,unsigned *generation);
unsigned root_generation(unsigned address);

int ed_selftest(void);

void ctap_channel(unsigned cid);
void ctap_poll(uint32_t now);

typedef struct { unsigned version,agent_size,preserve;uint8_t image[32],agent[32],sectors[32]; } FullManifest;
int cose_parts(const uint8_t *p,unsigned n,const uint8_t **body,unsigned *size,const uint8_t **sig);
int cose_verify(const uint8_t *p,unsigned n,const uint8_t sig[64],const uint8_t key[64]);
int full_manifest(const uint8_t *p,unsigned n,FullManifest *out);
int full_pending(void);
int full_equal(const FullManifest *a,const FullManifest *b);
int full_latest(FullManifest *out,unsigned *address);
int full_record(unsigned address,FullManifest *out);
unsigned full_update_request(const uint8_t *p,unsigned n,uint8_t *out);

#define LARGE_BLOB_SIZE 4096u
#define BLOB_BASE 0x1c000u
extern unsigned storage_blob_staging;
int storage_blob_reload(void);
int storage_blob_begin(unsigned total);
int storage_blob_write(unsigned offset,const void *p,unsigned n);
int storage_blob_finish(void);
void storage_blob_abort(void);
int storage_blob_read(unsigned offset,void *out,unsigned n);
