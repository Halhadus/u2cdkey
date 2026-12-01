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
class ClockHealthTests(unittest.TestCase):
    def test_clock_health_interprets_running_stopped_and_wrapped_ticks(self):
        from runtime_checks import clock_health
        from baseline import u32
        class Hid:
            def __init__(self,v):self.v=v
            def update(self,p):return u32(*self.v)
        for v in ([100,200,100,0x94,0x0b,0],[0xfffffff0,16,32,0x94,0x0b,0]):self.assertTrue(clock_health(Hid(v))['passed'])
        for v in ([100,100,0,0x94,0x0b,0],[100,200,100,0x95,0x0a,0],[100,200,99,0x94,0x0b,0]):self.assertFalse(clock_health(Hid(v))['passed'])
    def test_actual_clock_health_preserves_registers_and_detects_stopped_timer(self):
        body=(ROOT/'firmware/trace.c').read_text().split('RAM unsigned diagnostic_clock_health',1)[1];code='#include <stdint.h>\n#include <string.h>\n#define RAM\nstatic unsigned tick,running;\nstatic unsigned clock_time(void) { unsigned t=tick;if(running) tick+=100;return t; }\nstatic unsigned read_reg8(unsigned a) { return a==0x61?0x94:a==0x64?0x0b:0x22; }\nRAM unsigned diagnostic_clock_health'+body+'\nunsigned sample(unsigned run,unsigned *out) { running=run;tick=0;return diagnostic_clock_health((uint8_t *)out); }\n'
        with tempfile.TemporaryDirectory() as folder:
            c=Path(folder)/'health.c';c.write_text(code);so=c.with_suffix('.so');subprocess.run(['cc','-shared','-fPIC','-std=c99','-fsanitize=undefined',str(c),'-o',str(so)],check=True);lib=ctypes.CDLL(str(so));out=(ctypes.c_uint*6)();self.assertEqual(lib.sample(1,out),24);self.assertEqual(list(out),[0,100,100,0x94,0x0b,0x22]);self.assertEqual(lib.sample(0,out),24);self.assertEqual(list(out),[0,0,0,0x94,0x0b,0x22])
class DiagnosticActivityTests(unittest.TestCase):
    def test_completed_long_request_refreshes_idle_deadline(self):
        source=(ROOT/'firmware/diagnostic.c').read_text();body=source[source.index('RAM unsigned update_request'):source.index('static RAM void timed_suspend_poll')];code='#include <stdint.h>\n#define RAM\nstatic unsigned now,last_request;\nstatic unsigned ticks(void) { return now; }\nstatic unsigned diagnostic_dispatch(const uint8_t *p,unsigned n,uint8_t *out) { (void)p;(void)n;now+=30001;out[0]=0x42;return 1; }\n'+body+'\nunsigned run(void) { uint8_t p=0,out;now=last_request=100;return update_request(&p,1,&out)==1 && out==0x42 && last_request==30101; }\n'
        with tempfile.TemporaryDirectory() as folder:
            c=Path(folder)/'activity.c';c.write_text(code);so=c.with_suffix('.so');subprocess.run(['cc','-shared','-fPIC','-std=c99','-fsanitize=undefined',str(c),'-o',str(so)],check=True);self.assertEqual(ctypes.CDLL(str(so)).run(),1)
if __name__=='__main__':unittest.main(verbosity=2)
