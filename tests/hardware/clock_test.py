#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Actual RAM clock_trial C with modeled registers; no claim about silicon clock dependencies."""
import ctypes,subprocess,tempfile,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parent
from paths import TARGET,HW_BUILD,BUILD,WORKSPACE
class ClockTests(unittest.TestCase):
    def test_actual_trial_restores_domains_when_modeled_clock_stops(self):
        source=(ROOT/'firmware/diagnostic.c').read_text();start=source.index('static RAM unsigned clock_sample');stop=source.index('\n#endif',start)
        prelude='''#include <stdint.h>
#include <string.h>
#define RAM
static unsigned char regs[256];static unsigned tick;
static unsigned read_reg32(unsigned a) { (void)a;if(regs[0x64]&1) tick+=17;return tick; }
static unsigned read_reg8(unsigned a) { return regs[a]; }
static void write_reg8(unsigned a,unsigned v) { regs[a]=v; }
'''
        code=prelude+source[start:stop]+'''\nvoid trial(unsigned mask0,unsigned mask1,unsigned *out) { regs[0x63]=255;regs[0x64]=255;clock_trial(mask0,mask1,out); }\n'''
        with tempfile.TemporaryDirectory() as folder:
            c=Path(folder)/'clock.c';c.write_text(code);so=c.with_suffix('.so');subprocess.run(['cc','-shared','-fPIC','-std=c99','-O1','-fsanitize=undefined',str(c),'-o',str(so)],check=True);lib=ctypes.CDLL(str(so));out=(ctypes.c_uint*10)()
            for mask0,mask1 in ((2,0),(4,0),(16,0),(32,0),(0,1),(0x36,1)):
                lib.trial(mask0,mask1,out);v=list(out);self.assertEqual(v[:6],[mask0,mask1,255,255,255&~mask0,255&~mask1]);self.assertGreater(v[6],0);self.assertGreater(v[8],0);self.assertEqual(v[9],1);self.assertEqual(v[7]>0,not bool(mask1))
if __name__=='__main__':unittest.main(verbosity=2)
