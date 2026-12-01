/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <stdint.h>
#define FLASH_WRITE_STATUS_BP_MID1160C8 28
unsigned flash_read_status_mid1160c8(void);
int flash_unlock_mid1160c8(void);
int flash_lock_mid1160c8(unsigned);
void flash_read_page(unsigned,unsigned,void *);
void flash_write_page(unsigned,unsigned,uint8_t *);
void flash_erase_sector(unsigned);
void wd_clear(void);
