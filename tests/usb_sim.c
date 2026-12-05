/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "key.h"
#include "usb_sim.h"
#include <stdlib.h>
#ifdef U2C_COMMON_ROOT
#include "common_runtime.h"
#endif
uint8_t sim_ptr[8],sim_ctrl[8],sim_addr[8],sim_max;
static uint8_t fifo[8][64],tx[8][64],tx_size[8],pending[8],ctrl_fifo[8],ctrl_tx[8];
static unsigned cancel_countdown,reset_countdown;
static uint8_t scheduled_packet[64];
static unsigned irq_source,ctrl_irq,eps_irq,ctrl_pos,ctrl_len,ctrl_ack;
unsigned irq_get_src(void) { return irq_source; }
void irq_clr_sel_src(unsigned mask) { irq_source&=~mask; }
unsigned usbhw_get_ctrl_ep_irq(void) { return ctrl_irq; }
void usbhw_clr_ctrl_ep_irq(unsigned mask) { ctrl_irq&=~mask; }
void usbhw_reset_ctrl_ep_ptr(void) { ctrl_pos=ctrl_len=0; }
uint8_t usbhw_read_ctrl_ep_data(void) { if(ctrl_pos>=8) abort();return ctrl_fifo[ctrl_pos++]; }
void usbhw_write_ctrl_ep_data(uint8_t v) { if(ctrl_len>=8) abort();ctrl_tx[ctrl_len++]=v; }
void usbhw_write_ctrl_ep_ctrl(uint8_t v) { ctrl_ack=v; }
void usbhw_reset_ep_ptr(unsigned ep) { sim_ptr[ep&7]=0; }
unsigned usbhw_get_eps_irq(void) { return eps_irq; }
void usbhw_clr_eps_irq(unsigned mask) { eps_irq&=~mask; }
void usbhw_set_eps_en(unsigned mask) { (void)mask; }
void usbhw_data_ep_ack(unsigned ep) { ep&=7;sim_ctrl[ep]=1;if(ep==1 || ep==4) { if(pending[ep] || sim_ptr[ep]>64) abort();tx_size[ep]=sim_ptr[ep];memcpy(tx[ep],fifo[ep],tx_size[ep]);pending[ep]=1; } }
int usbhw_is_ep_busy(unsigned ep) { return sim_ctrl[ep&7]&1; }
void wd_clear(void) {}
uint8_t usb_sim_read(unsigned ep) { ep&=7;if(sim_ptr[ep]>=64) abort();return fifo[ep][sim_ptr[ep]++]; }
void usb_sim_write(unsigned ep,uint8_t v) { ep&=7;if(sim_ptr[ep]>=64) abort();fifo[ep][sim_ptr[ep]++]=v; }
void sim_init(void) { memset(sim_ptr,0,8);memset(sim_ctrl,0,8);memset(pending,0,8);cancel_countdown=reset_countdown=0;irq_source=ctrl_irq=eps_irq=0;
#ifdef U2C_COMMON_ROOT
    UsbCallbacks callbacks={ticks,session_reset,ctap_request,u2f_request,update_request,ctap_channel,storage_load,FIRMWARE_VERSION};usb_bind(&callbacks);
#endif
    usb_init_key(); }
unsigned sim_setup(const uint8_t *p,uint8_t *out) { memcpy(ctrl_fifo,p,8);ctrl_irq|=FLD_CTRL_EP_IRQ_SETUP;usb_poll_key();memcpy(out,ctrl_tx,ctrl_len);return ctrl_ack==FLD_EP_DAT_STALL?0x100:ctrl_len; }
unsigned sim_control_in(uint8_t *out) { ctrl_irq|=FLD_CTRL_EP_IRQ_DATA;usb_poll_key();memcpy(out,ctrl_tx,ctrl_len);return ctrl_ack==FLD_EP_DAT_STALL?0x100:ctrl_len; }
int sim_out(unsigned ep,const uint8_t *p,unsigned n) { if((ep!=5 && ep!=6) || n>64 || !(sim_ctrl[ep]&1) || (eps_irq&BIT(ep))) return 0;memcpy(fifo[ep],p,n);sim_ptr[ep]=n;sim_ctrl[ep]=0;eps_irq|=BIT(ep);usb_poll_key();return 1; }
unsigned sim_take(unsigned ep,uint8_t *p) { if(ep>=8 || !pending[ep]) return 0;unsigned n=tx_size[ep];memcpy(p,tx[ep],n);pending[ep]=0;sim_ctrl[ep]=0;eps_irq|=BIT(ep);return n+1; }
void sim_bus_reset(void) { irq_source|=FLD_IRQ_USB_RST_EN;memset(pending,0,8);usb_poll_key(); }

void sim_schedule_hid(const uint8_t *packet,unsigned polls) { memcpy(scheduled_packet,packet,64);cancel_countdown=polls; }
void sim_schedule_cancel(unsigned cid,unsigned polls) { memset(scheduled_packet,0,64);putbe32(scheduled_packet,cid);scheduled_packet[4]=0x91;cancel_countdown=polls; }
void sim_schedule_bus_reset(unsigned polls) { reset_countdown=polls; }
void usb_sim_poll_hook(void) { if(reset_countdown && usb_is_executing() && !--reset_countdown) { irq_source|=FLD_IRQ_USB_RST_EN;memset(pending,0,8); }if(!cancel_countdown || !usb_is_executing() || --cancel_countdown) return;memcpy(fifo[5],scheduled_packet,64);sim_ptr[5]=64;sim_ctrl[5]=0;eps_irq|=BIT(5); }
