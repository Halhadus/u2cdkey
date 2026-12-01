/* SPDX-License-Identifier: GPL-3.0-or-later. Entire executable/constant/data closure resides in SRAM. */
#include "key.h"
#include "mbedtls/sha256.h"
#include "owner_key.h"
#include "delegation.inc"
static FullManifest manifest;
static uint8_t sector[4096],hashes[1024],header[32],state_hash[32];
static unsigned phase,hash_offset,position,progress,current,bound;
int recovery_mode=1,application_ready=1;unsigned boot_status;
RAM int owner_key_enabled(void) { unsigned n=0;for(unsigned i=0;i<64;i++) n|=owner_public_key[i];return !!n; }
void session_reset(void) {}
void ctap_reset_session(void) {}
unsigned ctap_request(const uint8_t *p,unsigned n,uint8_t *out) { (void)p;(void)n;out[0]=1;return 1; }
unsigned u2f_request(const uint8_t *p,unsigned n,uint8_t *out) { (void)p;(void)n;out[0]=0x6d;out[1]=0;return 2; }
RAM void update_enter(void) {}
static unsigned scheduled(unsigned step) { return step<24?step+8:step<31?step-23:0; }
static int launch_authority(const FullManifest *m) {
    FullManifest issued;unsigned address;if(full_latest(&issued,&address)!=1 || !full_equal(m,&issued)) return 0;
    uint8_t b[128],h[32];mbedtls_sha256_context sha;mbedtls_sha256_init(&sha);mbedtls_sha256_starts_ret(&sha,0);for(unsigned a=0;a<m->agent_size;a+=128) { unsigned z=m->agent_size-a;if(z>128) z=128;if(!flash_read_safe(APP_BASE+a,b,z)) return 0;mbedtls_sha256_update_ret(&sha,b,z);platform_poll(); }mbedtls_sha256_finish_ret(&sha,h);mbedtls_sha256_free(&sha);return equal(h,m->agent,32);
}
static int image_hash(uint8_t digest[32],int virtual_header) {
    uint8_t b[128];mbedtls_sha256_context sha;mbedtls_sha256_init(&sha);mbedtls_sha256_starts_ret(&sha,0);
    for(unsigned a=0;a<0x20000;a+=128) { if(!flash_read_safe(a,b,128)) return 0;if(manifest.preserve && a>=STORE_BASE && a<STORE_END) memset(b,255,128);if(!a && virtual_header) memcpy(b,header,32);mbedtls_sha256_update_ret(&sha,b,128);platform_poll(); }mbedtls_sha256_finish_ret(&sha,digest);mbedtls_sha256_free(&sha);wipe(b,sizeof(b));return 1;
}
static int store_hash(uint8_t out[32]) { uint8_t b[128];mbedtls_sha256_context sha;mbedtls_sha256_init(&sha);mbedtls_sha256_starts_ret(&sha,0);for(unsigned a=STORE_BASE;a<STORE_END;a+=128) { if(!flash_read_safe(a,b,128)) return 0;mbedtls_sha256_update_ret(&sha,b,128);platform_poll(); }mbedtls_sha256_finish_ret(&sha,out);mbedtls_sha256_free(&sha);wipe(b,128);return 1; }
#ifdef HOST_TEST
void maintenance_host_reset(void) { phase=hash_offset=position=progress=current=bound=0;wipe(&manifest,sizeof(manifest));wipe(sector,sizeof(sector));wipe(hashes,sizeof(hashes)); }
void update_host_reset(void) { maintenance_host_reset(); }
#endif
RAM unsigned update_request(const uint8_t *p,unsigned n,uint8_t *out) {
    out[0]=2;if(!n) return 1;
    if(n==1 && p[0]==0) { out[0]=0;out[1]=4;out[2]=phase;out[3]=progress;putle32(out+4,position);putle32(out+8,0x20000);return 12; }
    if(p[0]==7 && n>1) { FullManifest m;if(!full_manifest(p+1,n-1,&m) || (!bound && !launch_authority(&m)) || (bound && !full_equal(&m,&manifest))) { out[0]=0x27;return 1; }if(!bound && m.preserve && !store_hash(state_hash)) { out[0]=0x7f;return 1; }manifest=m;bound=1;phase=1;hash_offset=progress=position=0;out[0]=0;return 1; }
    if(p[0]==10 && phase==1 && n>5 && n<=261 && le32(p+1)==hash_offset && n-5<=1024-hash_offset) { memcpy(hashes+hash_offset,p+5,n-5);hash_offset+=n-5;if(hash_offset==1024) { uint8_t h[32];hash256(hashes,1024,h);if(!equal(h,manifest.sectors,32)) { phase=0;out[0]=0x27;return 1; }phase=2; }out[0]=0;return 1; }
    if(p[0]==11 && n==5 && phase==2 && progress<32 && le32(p+1)==scheduled(progress)) { current=le32(p+1);position=0;phase=3;out[0]=0;return 1; }
    if(p[0]==12 && phase==3 && n>5 && n<=261 && le32(p+1)==position && n-5<=4096-position) { memcpy(sector+position,p+5,n-5);position+=n-5;out[0]=0;return 1; }
    if(p[0]==13 && n==1 && phase==3 && position==4096) {
        uint8_t h[32],check[128];hash256(sector,4096,h);if(!equal(h,hashes+32*current,32)) { phase=2;out[0]=0x27;return 1; }
        if(manifest.preserve && current*4096>=STORE_BASE && current*4096<STORE_END) { for(unsigned i=0;i<4096;i++) if(sector[i]!=255) { phase=2;out[0]=0x27;return 1; }progress++;phase=2;position=0;out[0]=0;return 1; }
        if(current==1) { uint8_t invalid[4]={0};if(!flash_write_safe(8,invalid,4)) { phase=5;out[0]=0x7f;return 1; } }if(!flash_erase_safe(current*4096)) { phase=5;out[0]=0x7f;return 1; }unsigned first=current?0:32;if(!current) memcpy(header,sector,32);
        for(unsigned i=first;i<4096;i+=128) { unsigned z=4096-i;if(z>128) z=128;if(!flash_write_safe(current*4096+i,sector+i,z) || !flash_read_safe(current*4096+i,check,z) || !equal(check,sector+i,z)) { phase=5;out[0]=0x7f;return 1; }platform_poll(); }
        progress++;phase=2;position=0;out[0]=0;return 1;
    }
    if(p[0]==14 && n==1 && phase==2 && progress==32) { uint8_t h[32];if((manifest.preserve && (!store_hash(h) || !equal(h,state_hash,32))) || !image_hash(h,1) || !equal(h,manifest.image,32)) { phase=5;out[0]=0x27;return 1; }
        if(!flash_write_safe(0,header,32) || !image_hash(h,0) || !equal(h,manifest.image,32)) { phase=5;out[0]=0x7f;return 1; }phase=4;out[0]=0;memcpy(out+1,h,32);if(manifest.preserve) memcpy(out+33,state_hash,32);return manifest.preserve?65:33; }
    if(p[0]==4 && n==1 && phase==4) { out[0]=0;
#ifndef HOST_TEST
        analog_write(0x38,0);start_reboot();
#endif
        return 1; }return 1;
}
#ifndef HOST_TEST
static uint32_t previous_tick,milliseconds,fractional;
RAM uint32_t ticks(void) { uint32_t now=clock_time();fractional+=now-previous_tick;previous_tick=now;while(fractional>=16000) { fractional-=16000;milliseconds++; }return milliseconds; }
RAM void platform_poll(void) { usb_poll_key(); }
RAM void irq_handler(void) { reg_irq_src=reg_irq_src; }
int main(void) { irq_disable();wd_stop();reg_dma_chn_en=reg_irq_mask=reg_rf_irq_mask=0;write_reg8(0xf02,RF_TRX_OFF);reg_tmr_ctrl16&=~(FLD_TMR2_EN|FLD_TMR2_MODE);reg_tmr2_capt=0;wd_set_interval_ms(2000,24000);wd_start();previous_tick=clock_time();if(!hardware_secure_state()) { for(;;) {} }usb_init_key();for(;;) { ticks();usb_poll_key(); } }
#endif
