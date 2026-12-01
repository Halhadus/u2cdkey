/* SPDX-License-Identifier: GPL-3.0-or-later. COSE_Sign1 / ES256 signed manifests. */
#include "key.h"
#include "mbedtls/sha256.h"
#include "owner_key.h"
#include "delegation.inc"
RAM int owner_key_enabled(void) { unsigned any=0;for(unsigned i=0;i<64;i++) any|=owner_public_key[i];return !!any; }
static int parse_manifest(const uint8_t *p,unsigned n,uint8_t digest[32],unsigned *version,const uint8_t **body,unsigned *body_len,const uint8_t **sig) {
    if(n>512) return 0;Cbor c={p,p+n,0,0,0};if(!cbor_read(&c) || c.type!=4 || c.size!=4) return 0;
    if(!cbor_read(&c) || c.type!=2 || c.size!=3 || c.data[0]!=0xa1 || c.data[1]!=1 || c.data[2]!=0x26) return 0;
    if(!cbor_read(&c) || c.type!=5 || c.size) return 0;
    if(!cbor_read(&c) || c.type!=2) return 0;const uint8_t *payload=c.data;unsigned payload_len=c.size;
    if(!cbor_read(&c) || c.type!=2 || c.size!=64 || c.p!=c.end) return 0;*sig=c.data;*body=payload;*body_len=payload_len;Cbor v;
    if(!cbor_find(payload,payload_len,1,&v) || v.type || v.size!=1 || !cbor_find(payload,payload_len,2,&v) || v.type || !v.size) return 0;*version=v.size;
    if(!cbor_find(payload,payload_len,3,&v) || v.type || v.size!=APP_BASE || !cbor_find(payload,payload_len,4,&v) || v.type || v.size!=APP_SIZE || !cbor_find(payload,payload_len,5,&v) || v.type!=2 || v.size!=32) return 0;memcpy(digest,v.data,32);
    if(APP_BASE==0x9000 && (!cbor_find(payload,payload_len,7,&v) || v.type || v.size!=2 || !cbor_find(payload,payload_len,8,&v) || v.type || v.size<32 || v.size>0x2800 || (v.size&255))) return 0;
    return 1;
}
int manifest_digest(const uint8_t *p,unsigned n,uint8_t digest[32],unsigned *version) { const uint8_t *body,*sig;unsigned size;return parse_manifest(p,n,digest,version,&body,&size,&sig); }
int signed_manifest(const uint8_t *p,unsigned n,uint8_t digest[32],unsigned *version) {
    const uint8_t *payload,*signature;unsigned payload_len;if(!owner_key_enabled() || !parse_manifest(p,n,digest,version,&payload,&payload_len,&signature)) return 0;
    uint8_t key[64];if(!manifest_signer(payload,payload_len,key)) return 0;int ok=cose_verify(payload,payload_len,signature,key);wipe(key,64);return ok;
}
int root_manifest(unsigned *version,uint8_t digest[32],unsigned *address) {
    unsigned best=0,where=0,best_generation=0;uint8_t h[8],record[512],d[32];for(unsigned a=MANIFEST_A;a<=MANIFEST_B;a+=4096) {
        unsigned v,generation;if(!flash_read_safe(a,h,8) || !equal(h,"SIG2",4)) continue;unsigned n=le32(h+4);
        if(n>512 || !flash_read_safe(a+8,record,n) || !signed_manifest(record,n,d,&v) || !manifest_generation(record,n,&generation)) continue;
        if(!where || generation>best_generation || (generation==best_generation && v>best)) { best_generation=generation;best=v;where=a;memcpy(digest,d,32); }
    }wipe(record,sizeof(record));wipe(d,32);if(!where) return 0;*version=best;*address=where;return 1;
}
static int image_header(unsigned address,unsigned limit) { uint8_t h[32];if(!flash_read_safe(address,h,32) || !equal(h+8,"KNLT",4) || h[0]!=0x0e || h[1]!=0x80) return 0;unsigned copy=(le32(h+12)&65535)*16,size=le32(h+24);return (le32(h+12)&0xffff0000)==0x880000 && copy>=32 && copy<=0x7000 && copy<=size && (APP_BASE!=0x9000 || copy<=0x2800) && size<=limit; }
int verified_boot(void) {
    uint8_t expected[32],actual[32],b[128];unsigned version,address;if(!root_manifest(&version,expected,&address)) return 0;
    mbedtls_sha256_context sha;mbedtls_sha256_init(&sha);mbedtls_sha256_starts_ret(&sha,0);for(unsigned a=0;a<APP_SIZE;a+=128) { if(!flash_read_safe(APP_BASE+a,b,128)) return 0;mbedtls_sha256_update_ret(&sha,b,128);platform_poll(); }
    mbedtls_sha256_finish_ret(&sha,actual);mbedtls_sha256_free(&sha);int ok=equal(actual,expected,32);wipe(expected,32);wipe(actual,32);wipe(b,128);return ok && image_header(APP_BASE,APP_SIZE);
}

unsigned root_generation(unsigned address) { uint8_t h[8],record[512];unsigned gen=0;if(flash_read_safe(address,h,8) && le32(h+4)<=512 && flash_read_safe(address+8,record,le32(h+4))) manifest_generation(record,le32(h+4),&gen);wipe(record,sizeof(record));return gen; }
