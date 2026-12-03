/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "key.h"
#include "calibration.h"
#ifdef U2C_COMMON_ROOT
#include "common_runtime.h"
#define EARLY __attribute__((section(".root_ram"),noinline))
#else
#define EARLY RAM
#endif
extern unsigned char user_calib_freq_offset(user_calib_from_e,unsigned int);
extern unsigned char user_calib_vdd_f(user_calib_from_e,unsigned int);
void root_update_init(int valid);
int root_should_stay(void);
void root_set_hardware_ok(int ok);
static uint32_t previous_tick,milliseconds,fractional;
#ifdef DIAGNOSTIC_ROOT
void diagnostic_startup_capture(void);
void trace_emit(unsigned phase);void trace_usb_snapshot(void);
static volatile unsigned diagnostic_initialized=0x51ca7e29;
unsigned diagnostic_root_data(void) { return diagnostic_initialized; }
#endif
int application_ready;unsigned boot_status;
#include "flash/flash_mid1160c8.h"
#ifdef U2C_COMMON_ROOT
static uint32_t root_ticks(void) { uint32_t now=clock_time();fractional+=now-previous_tick;previous_tick=now;while(fractional>=16000) { fractional-=16000;milliseconds++; }return milliseconds; }
static void root_channel(unsigned cid) { (void)cid; }
static int root_reload(void) { return 1; }
static const UsbCallbacks root_callbacks={root_ticks,session_reset,ctap_request,u2f_request,update_request,root_channel,root_reload,FIRMWARE_VERSION};
#else
RAM uint32_t ticks(void) { uint32_t now=clock_time();fractional+=now-previous_tick;previous_tick=now;while(fractional>=16000) { fractional-=16000;milliseconds++; }return milliseconds; }
RAM void platform_poll(void) { if(application_ready) usb_poll_key();else wd_clear(); }
#endif
RAM void irq_handler(void) { reg_irq_src=reg_irq_src; }
EARLY int main(void) {
#ifdef DIAGNOSTIC_ROOT
    diagnostic_startup_capture();trace_emit(0xb5);
#endif
    irq_disable();
#ifndef DIAGNOSTIC_ROOT
    wd_stop();
#else
    wd_clear();
#endif
#ifdef DIAGNOSTIC_ROOT
    trace_emit(0xe4);
#endif
    unsigned force=analog_read(0x38)==0xa6;analog_write(0x38,0);pm_tim_recover=pm_tim_recover_32k_rc;
#ifdef DIAGNOSTIC_ROOT
    trace_emit(0xe5);
#endif
    cpu_wakeup_init(LDO_MODE,INTERNAL_CAP_XTAL24M);
#ifdef DIAGNOSTIC_ROOT
    trace_emit(0xe6);
#endif
    user_calib_freq_offset(USER_CALIB_FROM_FLASH,FLASH_CAP_VALUE_ADDR_128K);
#ifdef DIAGNOSTIC_ROOT
    trace_emit(0xe7);
#endif
    user_calib_vdd_f(USER_CALIB_FROM_FLASH,FLASH_VDDF_CALIB_ADDR_128K);
#ifdef DIAGNOSTIC_ROOT
    trace_emit(0xe8);
#endif
    clock_init(SYS_CLK_24M_Crystal);
#ifdef DIAGNOSTIC_ROOT
    trace_emit(0xe9);
#endif
    clock_init_calib_24m_rc_cfg(0);
    reg_dma_chn_en=reg_irq_mask=reg_rf_irq_mask=0;write_reg8(0xf02,RF_TRX_OFF);/* RF TRX/DMA/IRQ stay off before the scoped clock/reset policy is applied. */
    reg_tmr_ctrl16&=~(FLD_TMR2_EN|FLD_TMR2_MODE);reg_tmr2_capt=0;wd_set_interval_ms(2000,24000);wd_start();previous_tick=clock_time();
#ifdef DIAGNOSTIC_ROOT
    trace_emit(0xea);
#endif
    unsigned chip=read_reg16(0x7e);
#ifdef DIAGNOSTIC_ROOT
    extern void diagnostic_identity_snapshot(unsigned),diagnostic_mid_snapshot(unsigned);trace_emit(0xed);diagnostic_identity_snapshot(chip);trace_emit(0xee);
#endif
    unsigned mid=flash_read_mid();
#ifdef DIAGNOSTIC_ROOT
    diagnostic_mid_snapshot(mid);trace_emit(0xef);
#endif
#ifdef U2C_COMMON_ROOT
    usb_bind(&root_callbacks);
#endif
    int hardware=chip==0x5563 && mid==0x1160c8 && hardware_secure_state();root_set_hardware_ok(hardware);
#ifdef DIAGNOSTIC_ROOT
    trace_emit(0xeb);
#endif
#ifdef DIAGNOSTIC_ROOT
    trace_emit(0xc4);int locked=hardware && flash_lock_mid1160c8(FLASH_LOCK_LOW_96K_MID1160C8)==1;trace_emit(0xc5);int valid=locked && owner_key_enabled() && verified_boot();trace_emit(0xc6);
#else
    int valid=hardware && flash_lock_mid1160c8(FLASH_LOCK_LOW_96K_MID1160C8)==1 && owner_key_enabled() && verified_boot();
#endif
    root_update_init(valid);
#ifdef DIAGNOSTIC_ROOT
    trace_emit(0xec);trace_emit(valid?0xd1:0xe2);trace_emit(0xb7);
#endif
    usb_init_key();application_ready=1;uint32_t start=ticks();
#ifdef DIAGNOSTIC_ROOT
    trace_emit(0xb8);
#endif
    /* Always expose recovery before a signed but broken app can take control. */
    while(valid && !force && !root_should_stay() && (uint32_t)(ticks()-start)<3000) { ticks();usb_poll_key(); }
    if(valid && !force && !root_should_stay()) { uint8_t h[16];flash_read_safe(APP_BASE,h,16);boot_handoff(APP_BASE,(le32(h+12)&65535)*16); }
    for(;;) { ticks();usb_poll_key();power_poll();
#ifdef DIAGNOSTIC_ROOT
        if((uint32_t)(ticks()-start)>30000) { trace_usb_snapshot();start_reboot(); }
#endif
    }
}
