/* SPDX-License-Identifier: GPL-3.0-or-later. Deliberate volatile watchdog reset; no Flash writes. */
#include "runtime.h"
uint32_t entry(struct lab_call *c) { if(!lab_ready(c,4) || c->length) return LAB_LENGTH;c->api->watchdog(250);for(;;) __asm__ volatile("tnop");return LAB_STATE; }
