/* SPDX-License-Identifier: GPL-3.0-or-later. Temporary SRAM hardware diagnostic, never an authenticator/updater. */
#include "key.h"
#ifndef HOST_TEST
#include "calibration.h"
extern unsigned char user_calib_freq_offset(user_calib_from_e,unsigned int);
extern unsigned char user_calib_vdd_f(user_calib_from_e,unsigned int);
#endif
#include "monocypher-ed25519.h"
#include "monocypher.h"
#include "mbedtls/ccm.h"
void diagnostic_startup_capture(void);extern unsigned diagnostic_data_crc,diagnostic_bss_nonzero;
void trace_emit(unsigned phase);void trace_usb_snapshot(void);unsigned diagnostic_clock_health(uint8_t *);
extern uint8_t _rstored_,_retention_data_start_,_end_data_,_end_bss_;
static volatile unsigned initialized_marker=0x51ca7e29,zero_marker;
static unsigned data_before,bss_before,last_request,previous_tick,milliseconds,fractional;
static unsigned watermark_end,suspend_pending,suspend_state,suspend_arm_at,suspend_result[8];
#ifdef DIAG_FIXED_XIP
static const uint8_t xip_fixture[32]={0x41,0x7b,0xe2,0x39,0xa5,0x16,0x8c,0xdf,0x02,0xb7,0x64,0x99,0x1a,0x33,0xc5,0xf0,0x28,0x91,0x7d,0x0e,0x56,0xca,0x83,0x14,0xf9,0x62,0x3b,0xa0,0x47,0xd8,0x05,0xbc};
__attribute__((noinline)) static void xip_copy(uint8_t *p) { for(unsigned i=0;i<32;i++) p[i]=((const volatile uint8_t *)xip_fixture)[i]; }
#endif
int recovery_mode=1,application_ready=1;unsigned boot_status;
RAM uint32_t ticks(void) { unsigned now=clock_time();fractional+=now-previous_tick;previous_tick=now;while(fractional>=16000) { fractional-=16000;milliseconds++; }return milliseconds; }
RAM void platform_poll(void) { usb_poll_key(); }
RAM void irq_handler(void) { reg_irq_src=reg_irq_src; }
void session_reset(void) {}
void ctap_reset_session(void) {}
unsigned ctap_request(const uint8_t *p,unsigned n,uint8_t *out) { (void)p;(void)n;out[0]=1;return 1; }
unsigned u2f_request(const uint8_t *p,unsigned n,uint8_t *out) { (void)p;(void)n;out[0]=0x6d;out[1]=0;return 2; }
RAM void update_enter(void) {}
#ifdef DIAG_FIXED_XIP
/* No Flash fetch or timer-based delay while a trial clock mask is applied. */
static RAM unsigned clock_sample(void) { unsigned before=read_reg32(0x740);for(volatile unsigned i=0;i<8192;i++) {}return read_reg32(0x740)-before; }
static RAM void clock_trial(unsigned mask0,unsigned mask1,unsigned *v) {
    unsigned old0=read_reg8(0x63),old1=read_reg8(0x64),baseline=clock_sample();write_reg8(0x63,old0&~mask0);write_reg8(0x64,old1&~mask1);unsigned applied0=read_reg8(0x63),applied1=read_reg8(0x64),during=clock_sample();write_reg8(0x63,old0);write_reg8(0x64,old1);unsigned after=clock_sample();unsigned values[10]={mask0,mask1,old0,old1,applied0,applied1,baseline,during,after,read_reg8(0x63)==old0 && read_reg8(0x64)==old1};memcpy(v,values,sizeof(values));
}
#endif
static unsigned watermark(void) { volatile uint8_t *p=&_end_bss_;unsigned n=0;while((unsigned)p<watermark_end && *p++==0xa5) n++;return n; }
#if DIAG_MODE==3
static crypto_sha512_ctx sha512;static unsigned sha_position,sha_active;
#endif
static RAM unsigned diagnostic_dispatch(const uint8_t *p,unsigned n,uint8_t *out) {
    out[0]=2;if(!n) return 1;last_request=ticks();unsigned op=p[0];p++;n--;
    if(op==0 && !n) { trace_emit(0xbb);analog_write(0x38,0xbb);unsigned v[]={0x32445748,DIAG_MODE,data_before,bss_before,initialized_marker,read_reg16(0x63e),read_reg16(0x60c),read_reg8(0xb1),(unsigned)&_end_bss_,watermark(),boot_status,diagnostic_data_crc,diagnostic_bss_nonzero};out[0]=0;memcpy(out+1,v,sizeof(v));return sizeof(v)+1; }
    if(op==4 && !n) { trace_usb_snapshot();trace_emit(0xba);analog_write(0x38,0xba);start_reboot(); }
#ifdef DIAG_FIXED_XIP
    if(op==49 && !n) { out[0]=0;putle32(out+1,(unsigned)xip_copy);putle32(out+5,(unsigned)xip_fixture);xip_copy(out+9);return 41; }
    if(op==50 && !n) { extern void diagnostic_identity_snapshot(unsigned),diagnostic_mid_snapshot(unsigned);unsigned chip=read_reg16(0x7e);trace_emit(0xed);diagnostic_identity_snapshot(chip);trace_emit(0xee);unsigned mid=flash_read_mid();diagnostic_mid_snapshot(mid);trace_emit(0xef);out[0]=0;putle32(out+1,chip);putle32(out+5,mid);putle32(out+9,(unsigned)xip_copy);putle32(out+13,(unsigned)xip_fixture);xip_copy(out+17);return 49; }
    if(op==51 && n==2 && !(p[0]&~0x36) && !(p[1]&~1u)) { unsigned values[10];clock_trial(p[0],p[1],values);out[0]=0;memcpy(out+1,values,sizeof(values));return sizeof(values)+1; }
#endif
#include "crypto_commands.inc"
    if(op==54 && !n) { out[0]=0;return 1+diagnostic_clock_health(out+1); }
    if(op==48 && !n) { if(suspend_pending) { out[0]=0x7f;return 1; }suspend_state=1;suspend_pending=1;suspend_arm_at=clock_time();out[0]=0;out[1]=1;return 2; }
    if(op==53 && !n) { out[0]=0;suspend_result[0]=suspend_state;memcpy(out+1,suspend_result,sizeof(suspend_result));return sizeof(suspend_result)+1; }
    return 1;
}
RAM unsigned update_request(const uint8_t *p,unsigned n,uint8_t *out) { unsigned size=diagnostic_dispatch(p,n,out);last_request=ticks();return size; }
static RAM void timed_suspend_poll(void) {
    if(!suspend_pending || usb_is_executing() || !clock_time_exceed(suspend_arm_at,200000)) return;
    suspend_pending=0;suspend_state=2;trace_emit(0xd6);if(!hardware_secure_state()) { suspend_state=0x80;return; }
    unsigned before=read_reg8(0xb1);rc_24m_cal();unsigned start=clock_time();pm_set_suspend_power_cfg(PM_POWER_USB,1);reg_wakeup_en&=~FLD_WAKEUP_SRC_GPIO;
    int status=cpu_sleep_wakeup_32k_rc(SUSPEND_MODE,PM_WAKEUP_TIMER,start+80000);
    irq_disable();suspend_state=3;trace_emit(0xd7);unsigned elapsed=clock_time()-start;pm_set_suspend_power_cfg(PM_POWER_USB,0);wd_set_interval_ms(2000,24000);wd_start();int ok=hardware_secure_state();
    suspend_result[1]=status;suspend_result[2]=elapsed;suspend_result[3]=before;suspend_result[4]=read_reg8(0xb1);suspend_result[5]=read_reg8(0x60);suspend_result[6]=read_reg8(0x63);suspend_result[7]=ok;
    usb_init_key();previous_tick=clock_time();fractional=0;last_request=milliseconds;suspend_state=ok?5:0x81;trace_emit(0xd0);
}
RAM int main(void) {
    irq_disable();diagnostic_startup_capture();trace_emit(0xb5);analog_write(0x38,0xb5);unsigned old_data=initialized_marker,old_bss=zero_marker;
    /* Physical data LMA is supplied by the linker; record assembly startup without repairing it. */
    data_before=old_data;bss_before=old_bss;trace_emit(0xb6);analog_write(0x38,0xb6);
    unsigned sp;__asm__ volatile("tmov %0,r13":"=r"(sp));watermark_end=sp-512;for(volatile uint8_t *p=&_end_bss_;(unsigned)p<watermark_end;p++) *p=0xa5;
    pm_tim_recover=pm_tim_recover_32k_rc;
#ifndef DIAG_RESIDENT
    trace_emit(0xbc);cpu_wakeup_init(LDO_MODE,INTERNAL_CAP_XTAL24M);user_calib_freq_offset(USER_CALIB_FROM_FLASH,FLASH_CAP_VALUE_ADDR_128K);user_calib_vdd_f(USER_CALIB_FROM_FLASH,FLASH_VDDF_CALIB_ADDR_128K);clock_init(SYS_CLK_24M_Crystal);clock_init_calib_24m_rc_cfg(0);trace_emit(0xbd);
#endif
    reg_dma_chn_en=reg_irq_mask=reg_rf_irq_mask=0;write_reg8(0xf02,RF_TRX_OFF);reg_tmr_ctrl16&=~(FLD_TMR2_EN|FLD_TMR2_MODE);reg_tmr2_capt=0;wd_set_interval_ms(2000,24000);wd_start();previous_tick=clock_time();
    trace_emit(0xb7);analog_write(0x38,0xb7);usb_init_key();trace_emit(0xb8);analog_write(0x38,0xb8);
#if DIAG_MODE!=4
    boot_status=crypto_init()?0:4;
#endif
    trace_emit(0xb9);analog_write(0x38,0xb9);last_request=ticks();for(;;) { ticks();usb_poll_key();timed_suspend_poll();if((unsigned)(ticks()-last_request)>20000) { trace_usb_snapshot();trace_emit(0xba);analog_write(0x38,0xba);start_reboot(); } }
}
