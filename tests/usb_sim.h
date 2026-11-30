/* SPDX-License-Identifier: GPL-3.0-or-later. Test-only register/FIFO model. */
#pragma once
#include <stdint.h>
#define BIT(n) (1u<<(n))
#define FLD_IRQ_USB_RST_EN BIT(17)
#define FLD_CTRL_EP_IRQ_SETUP BIT(4)
#define FLD_CTRL_EP_IRQ_DATA BIT(5)
#define FLD_CTRL_EP_IRQ_STA BIT(6)
#define FLD_EP_DAT_ACK 1
#define FLD_EP_DAT_STALL 2
#define FLD_EP_STA_ACK 4
#define FLD_EP_STA_STALL 8
extern uint8_t sim_ptr[8],sim_ctrl[8],sim_addr[8],sim_max;
#define reg_usb_ep_ptr(ep) sim_ptr[(ep)&7]
#define reg_usb_ep_ctrl(ep) sim_ctrl[(ep)&7]
#define reg_usb_ep1_buf_addr sim_addr[1]
#define reg_usb_ep2_buf_addr sim_addr[2]
#define reg_usb_ep3_buf_addr sim_addr[3]
#define reg_usb_ep4_buf_addr sim_addr[4]
#define reg_usb_ep5_buf_addr sim_addr[5]
#define reg_usb_ep6_buf_addr sim_addr[6]
#define reg_usb_ep7_buf_addr sim_addr[7]
#define reg_usb_ep8_buf_addr sim_addr[0]
#define reg_usb_ep_max_size sim_max
unsigned irq_get_src(void);
void irq_clr_sel_src(unsigned mask);
unsigned usbhw_get_ctrl_ep_irq(void);
void usbhw_clr_ctrl_ep_irq(unsigned mask);
void usbhw_reset_ctrl_ep_ptr(void);
uint8_t usbhw_read_ctrl_ep_data(void);
void usbhw_write_ctrl_ep_data(uint8_t value);
void usbhw_write_ctrl_ep_ctrl(uint8_t value);
void usbhw_reset_ep_ptr(unsigned ep);
unsigned usbhw_get_eps_irq(void);
void usbhw_clr_eps_irq(unsigned mask);
void usbhw_set_eps_en(unsigned mask);
void usbhw_data_ep_ack(unsigned ep);
int usbhw_is_ep_busy(unsigned ep);
void wd_clear(void);
uint8_t usb_sim_read(unsigned ep);
void usb_sim_write(unsigned ep,uint8_t value);
