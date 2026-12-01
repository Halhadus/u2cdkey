/* Test double for peripherals; entry() under test is the real Flash workspace module. */
#include <stdint.h>
#include <string.h>
#define LAB_LENGTH -3
#define LAB_STATE -7
#define LAB_VERIFY -5
#define LAB_RANGE -2
struct lab_call { void *api;uint32_t arg;uint8_t *data;uint32_t length,capacity; };
static int lab_ready(struct lab_call *c,unsigned n) { return c && c->capacity>=n; }
static unsigned lab_arg(struct lab_call *c,unsigned i,unsigned fallback) { unsigned x=fallback;if(c->length>=4*i+4) memcpy(&x,c->data+4*i,4);return x; }
static void lab_word(struct lab_call *c,unsigned i,unsigned v) { memcpy(c->data+4*i,&v,4); }
unsigned flash_read_mid(void);
unsigned efuse_get_adc_calib_value(void);
unsigned char flash_read_status_mid1160c8(void);
unsigned char flash_lock_mid1160c8(unsigned);
unsigned char flash_unlock_mid1160c8(void);
unsigned read_reg8(unsigned);
unsigned read_reg16(unsigned);
void flash_read_page(unsigned,unsigned,unsigned char *);
void flash_write_page(unsigned,unsigned,const unsigned char *);
void flash_erase_sector(unsigned);
