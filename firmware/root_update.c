/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "key.h"
#include "mbedtls/sha256.h"
static unsigned offset,active,complete,bootable,stay;
static uint8_t update_sector[4096];
RAM int root_stage_data(unsigned at,const uint8_t *p,unsigned n,unsigned total) {
    for(unsigned i=0;i<n;i++) { update_sector[at&4095]=p[i];at++;if(!(at&4095) || at==total) { unsigned z=at&4095;if(!z) z=4096;int ok=flash_write_safe(APP_BASE+at-z,update_sector,z);wipe(update_sector,sizeof(update_sector));if(!ok) return 0; } }return 1;
}
#ifdef HOST_TEST
static unsigned hardware_ok=1;
#else
static unsigned hardware_ok;
#endif
void root_set_hardware_ok(int ok) { hardware_ok=ok; }
int recovery_mode=1;
void session_reset(void) {}
void ctap_reset_session(void) {}
unsigned ctap_request(const uint8_t *p,unsigned n,uint8_t *o) { (void)p;(void)n;o[0]=1;return 1; }
unsigned u2f_request(const uint8_t *p,unsigned n,uint8_t *o) { (void)p;(void)n;o[0]=0x6d;o[1]=0;return 2; }
RAM void update_enter(void) { recovery_mode=1; }
void root_update_init(int valid) { bootable=valid;stay=full_pending();
#ifdef DIAGNOSTIC_ROOT
    stay=1;
#endif
}
int root_should_stay(void) { return stay || active || !bootable; }
#ifdef HOST_TEST
void update_host_reset(void) { extern void full_host_reset(void);full_host_reset();active=offset=complete=bootable=stay=0;wipe(update_sector,sizeof(update_sector)); }
#endif
RAM unsigned update_request(const uint8_t *in,unsigned n,uint8_t *out) {
    out[0]=2;if(!n) return 1;
#ifdef DIAGNOSTIC_ROOT
    extern unsigned diagnostic_root_data(void),diagnostic_erases,diagnostic_programs,diagnostic_data_crc,diagnostic_bss_nonzero;extern void trace_emit(unsigned);
    if(in[0]>=7 && in[0]<=14) { out[0]=0x27;return 1; }
    if(in[0]==0x30 && n==1) { out[0]=0;putle32(out+1,0x39544f52);putle32(out+5,diagnostic_root_data());putle32(out+9,diagnostic_erases);putle32(out+13,diagnostic_programs);putle32(out+17,read_reg16(0x63e));putle32(out+21,diagnostic_data_crc);putle32(out+25,diagnostic_bss_nonzero);return 29; }
    if(in[0]==0x34 && n==1) { extern unsigned diagnostic_clock_health(uint8_t *);out[0]=0;return 1+diagnostic_clock_health(out+1); }
    if(in[0]==0x33 && n==1) { extern void trace_usb_snapshot(void);trace_usb_snapshot();start_reboot(); }
    if(in[0]==0x32 && n==1) { if(!verified_boot()) { out[0]=0x27;return 1; }uint8_t header[16];flash_read_safe(APP_BASE,header,16);trace_emit(0xd2);boot_handoff(APP_BASE,(le32(header+12)&65535)*16); }
#endif
    if(in[0]>=7 && in[0]<=9) { if(!hardware_ok) { out[0]=0x27;return 1; }unsigned size=full_update_request(in,n,out);if(!out[0] || full_pending()) { stay=1;bootable=active=0; }return size; }
    if(full_pending() && in[0]>=1 && in[0]<=4) { out[0]=0x27;return 1; }
    if(n==1 && in[0]==0x10) { out[0]=0;return 1+hardware_health(out+1); }
    if(in[0]==0 && n==1) { out[0]=0;out[1]=2;out[2]=owner_key_enabled();out[3]=1;putle32(out+4,APP_BASE);putle32(out+8,APP_SIZE);putle32(out+12,active);putle32(out+16,offset);putle32(out+20,complete);putle32(out+24,bootable);return 28; }
    if(in[0]==6 && n==1) { stay=1;out[0]=0;return 1; }
    if(in[0]==1 && n>1) {
        if(!hardware_ok) { out[0]=0x27;return 1; }
        uint8_t digest[32],old[32];unsigned version,floor,address,generation;
        if(!signed_manifest(in+1,n-1,digest,&version) || !manifest_generation(in+1,n-1,&generation)) { out[0]=0x27;return 1; }
        if(root_manifest(&floor,old,&address) && (generation<root_generation(address) || version<floor || (version==floor && !equal(old,digest,32)))) { out[0]=0x27;return 1; }
        unsigned target=root_manifest(&floor,old,&address) && address==MANIFEST_A?MANIFEST_B:MANIFEST_A;uint8_t header[8];memcpy(header,"SIG2",4);putle32(header+4,n-1);
        stay=1;active=0;bootable=0;complete=0;offset=0;wipe(update_sector,sizeof(update_sector));
        if(!flash_erase_safe(target) || !flash_write_safe(target+8,in+1,n-1) || !flash_write_safe(target,header,8)) { out[0]=0x7f;return 1; }
        /* Highest signed version is persistent before image erasure starts. */
        for(unsigned a=APP_BASE;a<APP_BASE+APP_SIZE;a+=4096) { if(!flash_erase_safe(a)) { out[0]=0x7f;return 1; }platform_poll(); }
        active=1;out[0]=0;return 1;
    }
    if(in[0]==2 && n>5 && n<=261 && active && le32(in+1)==offset && n-5<=APP_SIZE-offset) {
        if(!root_stage_data(offset,in+5,n-5,APP_SIZE)) { active=0;out[0]=0x7f;return 1; }offset+=n-5;out[0]=0;return 1;
    }
    if(in[0]==3 && n==1 && active && offset==APP_SIZE) { complete=verified_boot();active=0;bootable=complete;out[0]=complete?0:0x3d;return 1; }
    if(in[0]==4 && n==1 && !active && bootable) { out[0]=0;
#ifndef HOST_TEST
        analog_write(0x38,0);start_reboot();
#endif
        return 1;
    }return 1;
}
