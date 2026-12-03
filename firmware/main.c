/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "key.h"
#include "shared_runtime.h"
#ifdef U2C_COMMON_APP
#include "common_runtime.h"
#endif
#include "calibration.h"
extern unsigned char user_calib_adc_vref(user_calib_from_e,unsigned int);
extern unsigned char user_calib_freq_offset(user_calib_from_e,unsigned int);
extern unsigned char user_calib_vdd_f(user_calib_from_e,unsigned int);
static uint32_t previous_tick, milliseconds, fractional;
#ifndef U2C_COMMON_APP
int application_ready;
unsigned boot_status;
#endif
#ifdef U2C_COMMON_APP
static uint32_t app_ticks(void) { uint32_t now=clock_time();fractional+=now-previous_tick;previous_tick=now;while(fractional>=16000) { fractional-=16000;milliseconds++; }return milliseconds; }
static const UsbCallbacks app_callbacks={app_ticks,session_reset,ctap_request,u2f_request,update_request,ctap_channel,storage_load,FIRMWARE_VERSION};
#else
RAM uint32_t ticks(void) { uint32_t now=clock_time(),delta=now-previous_tick;previous_tick=now;fractional+=delta;while(fractional>=16000) { fractional-=16000;milliseconds++; }return milliseconds; }
RAM void platform_poll(void) { usb_poll_key(); }
#endif
RAM void irq_handler(void) { reg_irq_src=reg_irq_src; }
static int selftest(void) {
    static const uint8_t expected[32]={0xba,0x78,0x16,0xbf,0x8f,1,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,0xb0,3,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0,0x15,0xad};
    static const uint8_t generator[64]={0x6b,0x17,0xd1,0xf2,0xe1,0x2c,0x42,0x47,0xf8,0xbc,0xe6,0xe5,0x63,0xa4,0x40,0xf2,0x77,3,0x7d,0x81,0x2d,0xeb,0x33,0xa0,0xf4,0xa1,0x39,0x45,0xd8,0x98,0xc2,0x96,0x4f,0xe3,0x42,0xe2,0xfe,0x1a,0x7f,0x9b,0x8e,0xe7,0xeb,0x4a,0x7c,0x0f,0x9e,0x16,0x2b,0xce,0x33,0x57,0x6b,0x31,0x5e,0xce,0xcb,0xb6,0x40,0x68,0x37,0xbf,0x51,0xf5};
    static const uint8_t cipher[16]={0x8e,0xa2,0xb7,0xca,0x51,0x67,0x45,0xbf,0xea,0xfc,0x49,0x90,0x4b,0x49,0x60,0x89};
    uint8_t h[32],d[32]={0},q[64],sig[64],key[32],plain[16],encrypted[16];hash256("abc",3,h);int ok=equal(h,expected,32);d[31]=1;ok=ok && p256_public(d,q) && equal(q,generator,64) && p256_sign(d,h,sig);
    for(unsigned i=0;i<32;i++) key[i]=i;for(unsigned i=0;i<16;i++) plain[i]=17*i;ok=ok && aes_cbc(1,key,plain,16,encrypted) && equal(encrypted,cipher,16);wipe(h,32);wipe(d,32);wipe(q,64);wipe(sig,64);wipe(key,32);wipe(plain,16);wipe(encrypted,16);return ok && ed_selftest();
}
int main(void) {
#ifdef U2C_COMMON_APP
    extern unsigned shared_stack_floor;extern unsigned char _end_bss_[];shared_stack_floor=(unsigned)_end_bss_;application_ready=boot_status=recovery_mode=0;usb_bind(&app_callbacks);
#else
    irq_disable();wd_stop();pm_tim_recover=pm_tim_recover_32k_rc;cpu_wakeup_init(LDO_MODE,INTERNAL_CAP_XTAL24M);
    user_calib_freq_offset(USER_CALIB_FROM_FLASH,FLASH_CAP_VALUE_ADDR_128K);user_calib_vdd_f(USER_CALIB_FROM_FLASH,FLASH_VDDF_CALIB_ADDR_128K);
    clock_init(SYS_CLK_24M_Crystal);clock_init_calib_24m_rc_cfg(0);reg_dma_chn_en=0;reg_irq_mask=0;reg_rf_irq_mask=0;write_reg8(0xf02,RF_TRX_OFF);
    /* RF TRX/DMA/IRQ stay off before the scoped clock/reset policy is applied. */
    reg_tmr_ctrl16&=~(FLD_TMR2_EN|FLD_TMR2_MODE);reg_tmr2_capt=0;reg_tmr_sta=FLD_TMR_STA_TMR2;reg_irq_src=FLD_IRQ_TMR2_EN;wd_set_interval_ms(2000,24000);wd_start();
#endif
    if(!hardware_secure_state()) crypto_fault=1;usb_init_key();previous_tick=clock_time();
    if(!shared_runtime_ready()) boot_status=7;else if(read_reg16(0x7e)!=0x5563) boot_status=1;else if(flash_read_mid()!=0x1160c8) boot_status=2;else if(crypto_fault || !crypto_init()) boot_status=4;else if(!selftest()) boot_status=5;else if(!storage_load()) boot_status=6;
    if(boot_status) update_enter();
    application_ready=1;for(;;) { ctap_poll(ticks());usb_poll_key();if(!recovery_mode) power_poll(); }
}
