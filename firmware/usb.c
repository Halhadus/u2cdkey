/* SPDX-License-Identifier: GPL-3.0-or-later. Polled Telink USB backend. */
#include "key.h"
#ifdef HOST_USB_TEST
#include "usb_sim.h"
#endif
#if defined(U2C_COMMON_ROOT) && !defined(HOST_USB_TEST)
#define USB_XIP __attribute__((section(".usb_xip"),noinline))
#else
#define USB_XIP RAM
#endif
#if !defined(HOST_TEST) || defined(HOST_USB_TEST)
#ifdef U2C_COMMON_ROOT
#include "common_runtime.h"
static UsbCallbacks callbacks;
static unsigned usb_started;
#ifndef HOST_USB_TEST
RAM uint32_t ticks(void) { return callbacks.time?callbacks.time():0; }
RAM void platform_poll(void) { if(usb_started) usb_poll_key();else wd_clear(); }
#endif
#define ctap_request(...) callbacks.ctap(__VA_ARGS__)
#define u2f_request(...) callbacks.u2f(__VA_ARGS__)
#define update_request(...) callbacks.update(__VA_ARGS__)
#define session_reset() callbacks.reset()
#define USB_FIRMWARE_VERSION callbacks.firmware_version
#else
#define USB_FIRMWARE_VERSION FIRMWARE_VERSION
#endif
static USB_XIP uint8_t read_byte(unsigned ep) {
#ifdef HOST_USB_TEST
    return usb_sim_read(ep);
#else
    return reg_usb_ep_dat(ep);
#endif
}
static USB_XIP void write_byte(unsigned ep,uint8_t value) {
#ifdef HOST_USB_TEST
    usb_sim_write(ep,value);
#else
    reg_usb_ep_dat(ep)=value;
#endif
}
#if defined(U2C_COMMON_ROOT) && !defined(HOST_USB_TEST)
#define USB_FRAME __attribute__((section(".usb_frame"),noinline))
#else
#define USB_FRAME RAM
#endif
#ifdef DIAGNOSTIC_USB
unsigned usb_diag[4];
#define USB_DIAG(i) (usb_diag[i]++)
#else
#define USB_DIAG(i) ((void)0)
#endif
/* Writable descriptor storage is intentional: recovery never reads erased XIP. */
static uint8_t device_desc[]={18,1,0x10,1,0,0,0,8,0x8a,0x24,3,0x80,0,1,1,2,0,1};
static uint8_t report_desc[]={6,0xd0,0xf1,9,1,0xa1,1,9,0x20,0x15,0,0x26,0xff,0,0x75,8,0x95,64,0x81,2,9,0x21,0x95,64,0x91,2,0xc0};
static uint8_t config_desc[]={9,2,41,0,1,1,0,0x80,50,9,4,0,0,2,3,0,0,0,9,0x21,0x11,1,0,1,0x22,27,0,7,5,0x81,3,64,0,5,7,5,5,3,64,0,5};
static uint8_t language_desc[]={4,3,9,4};
static uint8_t vendor_desc[]={16,3,'U',0,'2',0,'C',0,'D',0,'K',0,'e',0,'y',0};
static uint8_t product_desc[]={16,3,'U',0,'2',0,'C',0,'D',0,'K',0,'e',0,'y',0};
static uint8_t setup[8],control_small[8],*control_source;
static unsigned control_left,control_valid,control_send_zlp;
static uint8_t rx[MAX_MSG+16],hid_tx[64];
static unsigned owner,rx_used,rx_total,rx_cmd,rx_seq,tx_used,tx_total,tx_kind,hid_send_seq;
static unsigned executing,cancelled,configured_epoch,deferred_reset,committed,resync,error_cid,error_code;
static uint8_t resync_nonce[8];
static uint32_t channel=0x1000000,first_channel=0x1000001,active_channel,rx_at,keepalive_at;
static USB_FRAME int channel_known(unsigned cid) { return cid>=first_channel && cid<=channel; }
uint8_t io[MAX_MSG+80];
int usb_configured;
static RAM void ctrl_send(void) {
    usbhw_reset_ctrl_ep_ptr();unsigned z=control_left;if(z>8) z=8;for(unsigned i=0;i<z;i++) usbhw_write_ctrl_ep_data(*control_source++);control_left-=z;
    usbhw_write_ctrl_ep_ctrl(FLD_EP_DAT_ACK);
}
static RAM void endpoints(void) {
    for(unsigned i=0;i<8;i++) reg_usb_ep_ctrl(i)=0;
    reg_usb_ep1_buf_addr=0;reg_usb_ep2_buf_addr=64;reg_usb_ep3_buf_addr=64;reg_usb_ep6_buf_addr=64;reg_usb_ep7_buf_addr=64;reg_usb_ep4_buf_addr=64;reg_usb_ep8_buf_addr=64;reg_usb_ep5_buf_addr=64;reg_usb_ep_max_size=8;
    usbhw_set_eps_en(BIT(1)|BIT(5));usbhw_data_ep_ack(5);
}
static RAM void reset_transport(void) {
    owner=rx_used=rx_total=tx_total=tx_used=cancelled=usb_configured=resync=error_code=0;control_left=control_valid=0;if(channel==0xfffffffeu) channel=0x1000000;first_channel=channel+1;configured_epoch++;active_channel=0;endpoints();
    if(executing) deferred_reset=1;else { if(!hardware_secure_state()) crypto_fault=1;if(!recovery_mode) session_reset(); }
}
static RAM void control_setup(void) {
    USB_DIAG(1);
    usbhw_reset_ctrl_ep_ptr();for(unsigned i=0;i<8;i++) setup[i]=usbhw_read_ctrl_ep_data();control_valid=1;control_left=0;control_source=control_small;
    unsigned type=setup[0],request=setup[1],value=setup[2]|((unsigned)setup[3]<<8),index=setup[4]|((unsigned)setup[5]<<8),length=setup[6]|((unsigned)setup[7]<<8);
    if((type==0x80 || type==0x81) && request==6) {
        unsigned descriptor=value>>8,which=value&255;
        if(descriptor==1 && type==0x80 && !which) { control_source=device_desc;control_left=sizeof(device_desc); }
        else if(descriptor==2 && type==0x80 && !which) { control_source=config_desc;control_left=sizeof(config_desc); }
        else if(descriptor==3 && type==0x80) { if(!which) { control_source=language_desc;control_left=sizeof(language_desc); }else if(which==1) { control_source=vendor_desc;control_left=sizeof(vendor_desc); }else if(which==2) { control_source=product_desc;control_left=sizeof(product_desc); }else control_valid=0; }
        else if(descriptor==0x22 && type==0x81 && !index) { control_source=report_desc;control_left=sizeof(report_desc); }
        else if(descriptor==0x21 && type==0x81 && !index) { control_source=config_desc+18;control_left=9; }else control_valid=0;
    } else if(type==0x80 && request==8 && !value && !index && length==1) { control_small[0]=usb_configured?1:0;control_left=1; }
    else if(type==0 && request==9 && value<=1 && !index && !length) { USB_DIAG(2);reset_transport();usb_configured=value;control_valid=1; }
    else if(type==0 && request==5 && value<128 && !index && !length) { /* Address handshake is handled by Telink hardware. */ }
    else if((type==0x80 || type==0x81 || type==0x82) && request==0 && !value && length==2) { control_small[0]=control_small[1]=0;control_left=2; }
    else if(type==2 && request==1 && !value && !length && (index==0x81 || index==5)) { reg_usb_ep_ctrl(index&7)=0;if(!(index&128)) usbhw_data_ep_ack(index&7); }
    else if(type==0x81 && request==10 && !value && index<1 && length==1) { control_small[0]=0;control_left=1; }
    else if(type==1 && request==11 && !value && index<1 && !length) { }
    else if(type==0xa1 && request==2 && index==0 && length==1) { control_small[0]=0;control_left=1; }
    else if(type==0x21 && request==10 && index==0 && !length) { }
    else control_valid=0;
    if(control_left>length) control_left=length;control_send_zlp=control_left<length && !(control_left&7);
    if(control_valid) ctrl_send();else { USB_DIAG(3);usbhw_write_ctrl_ep_ctrl(FLD_EP_DAT_STALL); }
}
static RAM void write_packet(unsigned ep,const uint8_t *p,unsigned n) { usbhw_reset_ep_ptr(ep);for(unsigned i=0;i<n;i++) write_byte(ep,p[i]);usbhw_data_ep_ack(ep); }
static USB_FRAME void hid_header(uint8_t packet[64],unsigned cid,unsigned command,unsigned n) { for(unsigned i=0;i<64;i++) packet[i]=0;putbe32(packet,cid);packet[4]=command;packet[5]=n>>8;packet[6]=n; }
static USB_FRAME void hid_error(unsigned cid,unsigned error) { if(usbhw_is_ep_busy(1)) { if(!error_code) { error_cid=cid;error_code=error; }return; }uint8_t packet[64];hid_header(packet,cid,0xbf,1);packet[7]=error;write_packet(1,packet,64); }
static USB_FRAME void finish_owner(void) { owner=rx_used=rx_total=tx_used=tx_total=tx_kind=0;unsigned pending=usbhw_get_eps_irq();if(!(pending&BIT(5))) usbhw_data_ep_ack(5);}
static RAM void send_pending(void) {
    if(!tx_kind || usbhw_is_ep_busy(1)) return;
    if(tx_kind==1 && tx_used==tx_total) { finish_owner();return; }
    unsigned head;if(!tx_used) { hid_header(hid_tx,active_channel,rx_cmd,tx_total);head=7; }else { hid_header(hid_tx,active_channel,hid_send_seq++,0);head=5; }
    unsigned z=tx_total-tx_used;if(z>64-head) z=64-head;for(unsigned i=0;i<z;i++) hid_tx[head+i]=io[tx_used++];write_packet(1,hid_tx,64);tx_kind=1;
}
static RAM void hid_execute(void) {
    unsigned cid=active_channel;
    if(rx_cmd==0x86) {
        if(rx_total!=8) { hid_error(cid,3);finish_owner();return; }for(unsigned i=0;i<8;i++) io[i]=rx[i];
        if(cid==0xffffffffu) { if(channel==0xfffffffeu) { hid_error(cid,6);finish_owner();return; }cid=++channel; }
        for(unsigned i=0;i<4;i++) io[8+i]=cid>>(24-8*i);io[12]=2;io[13]=(USB_FIRMWARE_VERSION>>16)&255;io[14]=(USB_FIRMWARE_VERSION>>8)&255;io[15]=USB_FIRMWARE_VERSION&255;io[16]=recovery_mode?(boot_status==6?12:8):4;tx_total=17;
        /* Reply channel remains broadcast; selected CID changes after framing. */
        tx_kind=2;tx_used=0;hid_send_seq=0;return;
    }
    if(rx_cmd==0x81) { for(unsigned i=0;i<rx_total;i++) io[i]=rx[i];tx_total=rx_total; }
    else if(rx_cmd==0xc0) { unsigned epoch=configured_epoch;executing=1;keepalive_at=ticks();tx_total=update_request(rx,rx_total,io);stack_clear_unused();executing=0;if(epoch!=configured_epoch) { finish_owner();return; } }
    else if((rx_cmd==0x90 || rx_cmd==0x83) && (!recovery_mode || (rx_cmd==0x90 && rx_total==1 && (rx[0]==4 || rx[0]==7) && boot_status==6))) { unsigned epoch=configured_epoch;committed=0;executing=1;keepalive_at=ticks();
#ifdef U2C_COMMON_ROOT
        callbacks.channel(cid);
#elif !defined(ROOT_FIRMWARE)
        ctap_channel(cid);
#endif
        tx_total=rx_cmd==0x90?ctap_request(rx,rx_total,io):u2f_request(rx,rx_total,io);if(cancelled && !committed && rx_cmd==0x90) { session_reset();
#ifdef U2C_COMMON_ROOT
        callbacks.reload();
#elif !defined(ROOT_FIRMWARE)
        storage_load();
#endif
        io[0]=0x2d;tx_total=1; }stack_clear_unused();executing=0;if(epoch!=configured_epoch) { finish_owner();return; } }
    else { hid_error(cid,1);finish_owner();return; }tx_kind=2;tx_used=0;hid_send_seq=0;
}
int operation_cancelled(void) { return executing && (cancelled || deferred_reset); }
int operation_commit(void) { if(!executing) return 1;platform_poll();if(operation_cancelled() && !committed) return 0;committed=1;return 1; }
static RAM void receive_hid(void) {
    unsigned count=reg_usb_ep_ptr(5);usbhw_reset_ep_ptr(5);uint8_t packet[64];for(unsigned i=0;i<count && i<64;i++) packet[i]=read_byte(5);usbhw_clr_eps_irq(BIT(5));
    if(count!=64) { usbhw_data_ep_ack(5);return; }unsigned cid=((unsigned)packet[0]<<24)|((unsigned)packet[1]<<16)|((unsigned)packet[2]<<8)|packet[3];
    if(packet[4]==0x91) { if(executing && rx_cmd==0x90 && cid==active_channel && !packet[5] && !packet[6]) cancelled=1;usbhw_data_ep_ack(5);return; }
    if(packet[4]==0x86 && !packet[5] && packet[6]==8 && channel_known(cid) && (!owner || cid==active_channel)) { memcpy(resync_nonce,packet+7,8);active_channel=cid;resync=1;if(executing) cancelled=1;usbhw_data_ep_ack(5);return; }
    if(executing || tx_kind) { if((packet[4]&128) && cid!=active_channel) hid_error(cid,channel_known(cid) || (cid==0xffffffffu && packet[4]==0x86)?6:0x0b);usbhw_data_ep_ack(5);return; }
    if(packet[4]&128) {
        if(!cid || (!channel_known(cid) && !(cid==0xffffffffu && packet[4]==0x86))) { hid_error(cid,0x0b);usbhw_data_ep_ack(5);return; }
        if(owner && cid!=active_channel) { hid_error(cid,6);usbhw_data_ep_ack(5);return; }
        rx_total=((unsigned)packet[5]<<8)|packet[6];if(rx_total>MAX_MSG) { hid_error(cid,3);finish_owner();return; }
        owner=1;active_channel=cid;rx_cmd=packet[4];rx_seq=0;rx_used=rx_total<57?rx_total:57;for(unsigned i=0;i<rx_used;i++) rx[i]=packet[7+i];rx_at=ticks();cancelled=0;
    }else { if(owner!=1 || cid!=active_channel) { usbhw_data_ep_ack(5);return; }if(packet[4]!=rx_seq++) { hid_error(cid,4);finish_owner();return; }unsigned z=rx_total-rx_used;if(z>59) z=59;for(unsigned i=0;i<z;i++) rx[rx_used++]=packet[5+i];rx_at=ticks(); }
    usbhw_data_ep_ack(5);if(rx_used==rx_total) hid_execute();
}
RAM void usb_poll_key(void) {
    wd_clear();if(irq_get_src()&FLD_IRQ_USB_RST_EN) { USB_DIAG(0);irq_clr_sel_src(FLD_IRQ_USB_RST_EN);reset_transport(); }
    unsigned irq=usbhw_get_ctrl_ep_irq();if(irq&FLD_CTRL_EP_IRQ_SETUP) { usbhw_clr_ctrl_ep_irq(FLD_CTRL_EP_IRQ_SETUP);control_setup(); }
    else if(irq&FLD_CTRL_EP_IRQ_DATA) { usbhw_clr_ctrl_ep_irq(FLD_CTRL_EP_IRQ_DATA);if(control_valid && (setup[0]&128)) ctrl_send();else usbhw_write_ctrl_ep_ctrl(FLD_EP_DAT_STALL); }
    if(irq&FLD_CTRL_EP_IRQ_STA) { usbhw_clr_ctrl_ep_irq(FLD_CTRL_EP_IRQ_STA);usbhw_write_ctrl_ep_ctrl(control_valid?FLD_EP_STA_ACK:FLD_EP_STA_STALL); }
    if(deferred_reset && !executing) { deferred_reset=0;if(!hardware_secure_state()) crypto_fault=1;if(!recovery_mode) session_reset(); }
    if(!usb_configured || !application_ready) return;
    unsigned eps=usbhw_get_eps_irq();if(eps&BIT(1)) usbhw_clr_eps_irq(BIT(1));if(tx_used==tx_total) send_pending();
    if(error_code && !usbhw_is_ep_busy(1)) { unsigned code=error_code;error_code=0;hid_error(error_cid,code); }
    if((eps&BIT(5)) && !error_code) receive_hid();
    if(resync && !executing) { resync=0;finish_owner();session_reset();owner=1;rx_cmd=0x86;rx_total=8;memcpy(rx,resync_nonce,8);hid_execute(); }
    if(executing && (uint32_t)(ticks()-keepalive_at)>100) {
        keepalive_at=ticks();if(owner==1 && !usbhw_is_ep_busy(1)) { uint8_t p[64];hid_header(p,active_channel,0xbb,1);p[7]=1;write_packet(1,p,64); }
        
    }
    if(!executing && !tx_kind && !error_code && owner && (uint32_t)(ticks()-rx_at)>750) { if(owner==1) hid_error(active_channel,5);finish_owner(); }
    if(!executing) send_pending();
}
void usb_prepare_suspend(void) { unsigned configured=usb_configured,first=first_channel;reset_transport();usb_configured=configured;first_channel=first; }
USB_XIP int usb_is_executing(void) { return executing; }
#ifdef U2C_COMMON_ROOT
void usb_bind(const UsbCallbacks *value) { callbacks=*value;usb_started=0;executing=deferred_reset=committed=tx_kind=0;channel=0x1000000;reset_transport();wipe(rx,sizeof(rx));wipe(io,sizeof(io)); }
#endif
RAM void usb_init_key(void) {
#ifdef U2C_COMMON_ROOT
    usb_started=1;
#endif
#ifdef HOST_USB_TEST
    reset_transport();
#else
    usb_dp_pullup_en(0);sleep_us(300000);reg_rst0|=FLD_RST0_USB;sleep_us(20);reg_rst0&=~FLD_RST0_USB;reg_clk_en0|=FLD_CLK0_USB_EN;reg_usb_iso_mode=0;
    usbhw_enable_manual_interrupt(FLD_CTRL_EP_AUTO_STD|FLD_CTRL_EP_AUTO_DESC|FLD_CTRL_EP_AUTO_CFG);
#ifdef U2C_TARGET_DRIVERS
    extern void target_usb_pins(void);target_usb_pins();
#else
    gpio_set_input_en(GPIO_PA5,1);gpio_set_input_en(GPIO_PA6,1);
#endif
    BM_CLR(reg_gpio_func(GPIO_PA5),BIT(5)|BIT(6));endpoints();usb_dp_pullup_en(1);dp_through_swire_en(0);if(!hardware_harden()) crypto_fault=1;
#endif
}
#endif
