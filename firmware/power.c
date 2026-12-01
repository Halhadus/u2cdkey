/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "key.h"
static unsigned suspended;
static uint32_t suspend_at;
void key_watchdog(unsigned ms) {
    wd_stop();reg_tmr_ctrl16&=~(FLD_TMR2_EN|FLD_TMR2_MODE);reg_tmr2_capt=0;reg_tmr_sta=FLD_TMR_STA_TMR2;reg_irq_src=FLD_IRQ_TMR2_EN;
    if(ms) { wd_set_interval_ms(ms,24000);wd_start(); }
}
void power_poll(void) {
    if(!usb_configured || usb_is_executing()) return;
    if(!(irq_get_src()&FLD_IRQ_USB_PWDN_EN)) { suspended=0;suspend_at=0;return; }
    if(!suspend_at) { suspend_at=ticks();return; }
    if((uint32_t)(ticks()-suspend_at)<6) return;
    if(!suspended) { usb_prepare_suspend();if(!hardware_crypto_clear()) { crypto_fault=1;return; }rc_24m_cal();suspended=1; }
    /* Keep the USB domain powered. A 5 ms timer wake is also a bounded fallback
     * if the USB core wake path is unavailable on this receiver revision. */
    key_watchdog(0);pm_set_suspend_power_cfg(PM_POWER_USB,1);reg_wakeup_en&=~FLD_WAKEUP_SRC_GPIO;
    cpu_sleep_wakeup_32k_rc(SUSPEND_MODE,PM_WAKEUP_CORE|PM_WAKEUP_TIMER,clock_time()+80000);
    irq_disable();if(!hardware_secure_state()) crypto_fault=1;pm_set_suspend_power_cfg(PM_POWER_USB,0);key_watchdog(2000);
}
