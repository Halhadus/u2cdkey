/* SPDX-License-Identifier: GPL-3.0-or-later. Authenticate/stage a RAM-only full-Flash rewriter before replacing root. */
#include "key.h"
#include "mbedtls/sha256.h"
RAM int root_stage_data(unsigned,const uint8_t *,unsigned,unsigned);
static FullManifest pending;
static unsigned offset,receiving,pending_address;
int full_pending(void) { FullManifest m;unsigned address;return full_latest(&m,&address)!=0; }
#ifdef HOST_TEST
void full_host_reset(void) { receiving=offset=pending_address=0;wipe(&pending,sizeof(pending)); }
#endif
unsigned full_update_request(const uint8_t *p,unsigned n,uint8_t *out) {
    out[0]=0x27;
    if(n>1 && p[0]==7) {
        FullManifest m,old;unsigned floor,address;uint8_t digest[32];if(!full_manifest(p+1,n-1,&m) || (root_manifest(&floor,digest,&address) && m.version<floor)) return 1;
        unsigned pending_where;int have=full_latest(&old,&pending_where);if(have && (m.version<old.version || (m.version==old.version && (have<0 || !full_equal(&m,&old))))) return 1;
        unsigned target=have?(pending_where==MANIFEST_A?MANIFEST_B:MANIFEST_A):root_manifest(&floor,digest,&address) && address==MANIFEST_A?MANIFEST_B:MANIFEST_A;uint8_t h[8];memcpy(h,"FUL5",4);putle32(h+4,n-1);receiving=0;
        if(!flash_erase_safe(target) || !flash_write_safe(target+8,p+1,n-1) || !flash_write_safe(target,h,8)) { out[0]=0x7f;return 1; }
        memcpy(&pending,&m,sizeof(m));pending_address=target;offset=0;
        for(unsigned a=APP_BASE;a<APP_BASE+m.agent_size;a+=4096) { if(!flash_erase_safe(a)) { out[0]=0x7f;return 1; }platform_poll(); }receiving=1;out[0]=0;return 1;
    }
    if(n>5 && n<=261 && p[0]==8 && receiving && le32(p+1)==offset && n-5<=pending.agent_size-offset) { if(!root_stage_data(offset,p+5,n-5,pending.agent_size)) { receiving=0;out[0]=0x7f;return 1; }offset+=n-5;out[0]=0;return 1; }
    if(n==1 && p[0]==9 && receiving && offset==pending.agent_size) {
        uint8_t b[128],digest[32],h[32];mbedtls_sha256_context sha;mbedtls_sha256_init(&sha);mbedtls_sha256_starts_ret(&sha,0);
        for(unsigned i=0;i<offset;i+=128) { unsigned z=offset-i;if(z>128) z=128;if(!flash_read_safe(APP_BASE+i,b,z)) return 1;mbedtls_sha256_update_ret(&sha,b,z);platform_poll(); }mbedtls_sha256_finish_ret(&sha,digest);mbedtls_sha256_free(&sha);
        if(!equal(digest,pending.agent,32) || !flash_read_safe(APP_BASE,h,32) || !equal(h+8,"KNLT",4) || le32(h+24)!=pending.agent_size || le32(h+12)<0x880002 || le32(h+12)>0x880700 || (le32(h+12)&65535)*16>pending.agent_size) return 1;
        FullManifest persisted;if(!full_record(pending_address,&persisted) || !full_equal(&persisted,&pending)) return 1;receiving=0;out[0]=0;
#ifndef HOST_TEST
        boot_handoff(APP_BASE,(le32(h+12)&65535)*16);
#endif
        return 1;
    }return 1;
}
