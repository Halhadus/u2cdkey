/* SPDX-License-Identifier: GPL-3.0-or-later. B87/1160c8 production driver specialization. */
#include "key.h"
#include "flash/flash_mid1160c8.h"
void flash_mspi_read_ram(unsigned char,unsigned long,unsigned char,unsigned char,unsigned char *,unsigned long);
void flash_mspi_write_ram(unsigned char,unsigned long,unsigned char,unsigned char *,unsigned long);
void gpio_set_input_en(GPIO_PinTypeDef pin,unsigned value) { unsigned bit=pin&255;if((pin&0xf00)==GPIO_GROUPC) { unsigned v=analog_read(areg_gpio_pc_ie);analog_write(areg_gpio_pc_ie,value?v|bit:v&~bit); }else if(value) reg_gpio_ie(pin)|=bit;else reg_gpio_ie(pin)&=~bit; }
void target_usb_pins(void) { reg_gpio_ie(GPIO_PA5)|=BIT(5)|BIT(6); }
void wd_set_interval_ms(unsigned ms,unsigned long ticks_per_ms) { unsigned cap=ms==2000 && ticks_per_ms==24000?183:(ms*ticks_per_ms>>18);reg_tmr2_tick=0;reg_tmr_ctrl=((reg_tmr_ctrl&~FLD_TMR_WD_CAPT)|((cap<<9)&FLD_TMR_WD_CAPT))&0x00ffffff; }
flash_mid_e flash_read_mid(void) { unsigned mid=0;flash_mspi_read_ram(FLASH_GET_JEDEC_ID,0,0,0,(unsigned char *)&mid,3);return mid; }
unsigned int flash_get_vendor(unsigned int mid) { return mid==0x1160c8?FLASH_ETOX_GD:0; }
void flash_write_status(flash_status_typedef_e type,unsigned short data) { if(type!=FLASH_TYPE_8BIT_STATUS) return;uint8_t b=data;flash_mspi_write_ram(FLASH_WRITE_STATUS_CMD_LOWBYTE,0,0,&b,1); }
void flash_page_program(unsigned long address,unsigned long length,unsigned char *input) { uint8_t staging[256];while(length) { unsigned n=256-(address&255);if(n>length) n=length;uint8_t *source=input;if((unsigned)input<0x840000u) { memcpy(staging,input,n);source=staging; }flash_mspi_write_ram(FLASH_WRITE_CMD,address,1,source,n);input+=n;address+=n;length-=n; }wipe(staging,sizeof(staging)); }
