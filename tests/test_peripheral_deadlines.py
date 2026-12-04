#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Production AES deadlines and diagnostic response boundaries with MMIO doubles."""
import ctypes,subprocess,tempfile,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
class PeripheralTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory();folder=Path(cls.tmp.name);source=(ROOT/'firmware/hardware.c').read_text();aes=source[source.index('int hardware_aes128('):source.index('#if defined(U2C_COMMON_ROOT) && !defined(HOST_TEST)')];aes=aes[aes.index('#else\n')+6:aes.rindex('#endif')];health=source[source.index('unsigned hardware_health('):].replace('#ifdef HOST_TEST','#if 0').replace('#ifndef HOST_TEST','#if 1').replace('#if defined(U2C_COMMON_APP) && !defined(HOST_TEST)','#if 1')
        prelude=r'''#define HOST_TEST
#include "key.h"
static unsigned rst,clk,tick,polls,mode,cleanups;static uint8_t ctrl,keybytes[16];static uint32_t data;
int crypto_fault,storage_ok=1;unsigned boot_status,ed_scalar_status;
#define FLD_AES_CTRL_CODEC_TRIG 2
#define FLD_AES_CTRL_DATA_FEED 1
#define FLD_AES_CTRL_CODEC_FINISHED 4
static uint8_t *control(void) { polls++;if(mode==1 && polls>12) ctrl|=4;return &ctrl; }
#define reg_aes_ctrl (*control())
#define reg_aes_key(i) keybytes[i]
#define reg_aes_data data
static unsigned read_reg8(unsigned a) { return a==0x61?rst:clk; }
static void write_reg8(unsigned a,unsigned v) { if(a==0x61) rst=v;else clk=v; }
static unsigned clock_time(void) { return tick; }
static int clock_time_exceed(unsigned start,unsigned us) { if(mode!=2) tick+=16;return tick-start>us*16; }
static unsigned analog_read(unsigned a) { return a==0x44?1:0; }
void wipe(void *p,unsigned n) { volatile unsigned char *v=p;while(n--) *v++=0; }
unsigned le32(const uint8_t *p) { return (unsigned)p[0]|(unsigned)p[1]<<8|(unsigned)p[2]<<16|(unsigned)p[3]<<24; }
void putle32(uint8_t *p,unsigned v) { for(unsigned i=0;i<4;i++) p[i]=v>>(8*i); }
int hardware_crypto_clear(void) { cleanups++;memset(keybytes,0,sizeof(keybytes));return mode!=3; }
void model_reset(unsigned value) { rst=0x94;clk=3;tick=polls=cleanups=0;mode=value;ctrl=1;crypto_fault=ed_scalar_status=0;memset(keybytes,0,sizeof(keybytes)); }
unsigned model_value(unsigned at) { unsigned values[]={polls,cleanups,rst,clk,tick};return values[at]; }
'''
        c=folder/'peripheral.c';c.write_text(prelude+'\nint model_aes(const uint8_t key[16],const uint8_t in[16],uint8_t out[16]) {\n'+aes+'\n}\n'+health);so=folder/'peripheral.so';subprocess.run(['cc','-std=c99','-O2','-shared','-fPIC','-fsanitize=undefined','-I'+str(ROOT/'firmware'),str(c),'-o',str(so)],check=True);cls.lib=ctypes.CDLL(str(so))
    @classmethod
    def tearDownClass(cls):cls.tmp.cleanup()
    def test_frozen_clock_and_never_finishing_aes_is_bounded(self):
        for mode in (0,2,3):
            self.lib.model_reset(mode);out=ctypes.create_string_buffer(b'\xa5'*16,16);self.assertEqual(self.lib.model_aes(bytes(16),bytes(range(16)),out),0);self.assertEqual(out.raw,bytes(16));self.assertLess(self.lib.model_value(0),21000);self.assertEqual(self.lib.model_value(1),1);self.assertEqual((self.lib.model_value(2),self.lib.model_value(3)),(0x94,3))
    def test_success_restores_controls_and_clears_keys(self):
        self.lib.model_reset(1);out=ctypes.create_string_buffer(16);self.assertEqual(self.lib.model_aes(bytes(16),bytes(range(16)),out),1);self.assertEqual(self.lib.model_value(1),1);self.assertEqual((self.lib.model_value(2),self.lib.model_value(3)),(0x94,3))
    def test_production_health_has_only_fixed_status_fields(self):
        self.lib.model_reset(1);out=ctypes.create_string_buffer(b'\xa5'*80,80);self.assertEqual(self.lib.hardware_health(out),60);before=out.raw[:60];self.assertEqual(out.raw[60:],b'\xa5'*20);work=ctypes.create_string_buffer(16);self.lib.model_aes(bytes(16),bytes(16),work);self.assertEqual(self.lib.hardware_health(out),60);self.assertEqual(out.raw[:60],before)
if __name__=='__main__':unittest.main(verbosity=2)
