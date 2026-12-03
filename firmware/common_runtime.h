/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
typedef struct { uint32_t (*time)(void);void (*reset)(void);unsigned (*ctap)(const uint8_t *,unsigned,uint8_t *);unsigned (*u2f)(const uint8_t *,unsigned,uint8_t *);unsigned (*update)(const uint8_t *,unsigned,uint8_t *);void (*channel)(unsigned);int (*reload)(void);unsigned firmware_version; } UsbCallbacks;
void usb_bind(const UsbCallbacks *callbacks);
