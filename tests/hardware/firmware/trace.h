/* SPDX-License-Identifier: GPL-3.0-or-later. Diagnostic-only NOR trace; fixed workspace page, never an owner update path. */
#pragma once
#ifndef TRACE_FLASH_BASE
#define TRACE_FLASH_BASE 0x1d000u
#endif
#define TR8(a) (*(volatile unsigned char *)(0x800000u+(a)))
#define TR_SEND(v) do { TR8(0x0c)=(v);while(TR8(0x0d)&16) {} } while(0)
#define TRACE_FLASH(v) do { unsigned tr_phase=(v),tr_addr=TRACE_FLASH_BASE+4*(tr_phase&63);TR8(0x0d)=1;TR8(0x0d)=0;TR_SEND(6);TR8(0x0d)=1;TR8(0x0d)=0;TR_SEND(2);TR_SEND(tr_addr>>16);TR_SEND(tr_addr>>8);TR_SEND(tr_addr);TR_SEND(0x54);TR_SEND(tr_phase);TR_SEND(~tr_phase);TR_SEND(0xa5);TR8(0x0d)=1;TR8(0x0d)=0;TR_SEND(5);TR_SEND(0);TR8(0x0d)=0x0a;while(TR8(0x0d)&16) {}unsigned tr_busy;do { tr_busy=TR8(0x0c);while(TR8(0x0d)&16) {} }while(tr_busy&1);TR8(0x0d)=1; } while(0)
