#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import ctypes,subprocess,tempfile,unittest
from pathlib import Path
from runtime_checks import timed_suspend
from baseline import u32
class SuspendTargetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory();p=Path(cls.tmp.name);s=(Path(__file__).parent/'firmware/diagnostic.c').read_text();poll=s[s.index('static RAM void timed_suspend_poll'):s.index('RAM int main(void)')];branch=s[s.index('    if(op==48'):s.index('\n    return 1;\n}',s.index('    if(op==48'))]
        prelude='''#include <stdint.h>
#include <string.h>
#define RAM
#define PM_POWER_USB 0
#define SUSPEND_MODE 0
#define PM_WAKEUP_TIMER 2
#define FLD_WAKEUP_SRC_GPIO 4
static unsigned suspend_pending,suspend_state,suspend_at,suspend_result[8],suspend_arm_at,previous_tick,fractional,last_request,milliseconds,reg_wakeup_en,executing,due,enters,restarts;static unsigned suspend_arm_unused;
static unsigned clock_time(void) { return 2000; }
static unsigned diagnostic_clock_health(uint8_t *out) { memset(out,0,24);return 24; }
static unsigned clock_time_exceed(unsigned a,unsigned b) { (void)a;(void)b;return due; }
static unsigned usb_is_executing(void) { return executing; }
static void trace_emit(unsigned v) { (void)v; }
static int hardware_secure_state(void) { return 1; }
static unsigned read_reg8(unsigned a) { return a==0x60?0xb7:0; }
static void rc_24m_cal(void) {}
static void pm_set_suspend_power_cfg(unsigned a,unsigned b) { (void)a;(void)b; }
static int cpu_sleep_wakeup_32k_rc(unsigned m,unsigned w,unsigned t) { (void)m;(void)w;(void)t;enters++;return 2; }
static void irq_disable(void) {}
static void wd_set_interval_ms(unsigned a,unsigned b) { (void)a;(void)b; }
static void wd_start(void) {}
static void usb_init_key(void) { restarts++; }
static void putle32(uint8_t *p,unsigned v) { memcpy(p,&v,4); }
'''
        # The target stores the schedule tick in suspend_at; no test-specific replacement of its condition.
        prelude=prelude.replace('suspend_arm_unused','unused');text=prelude+poll+'\nunsigned dispatch(unsigned op,unsigned n,uint8_t *out) { '+branch+'return 1; }\nvoid reset(void) { suspend_pending=suspend_state=enters=restarts=executing=due=0; }\nvoid step(unsigned e,unsigned d) { executing=e;due=d;timed_suspend_poll(); }\nunsigned value(unsigned i) { unsigned v[]={suspend_state,enters,restarts};return v[i]; }\n';c=p/'suspend.c';c.write_text(text);so=p/'suspend.so';subprocess.run(['cc','-shared','-fPIC','-std=c99','-O1','-fsanitize=undefined','-Werror=implicit-function-declaration',str(c),'-o',str(so)],check=True);cls.lib=ctypes.CDLL(str(so))
    @classmethod
    def tearDownClass(cls):cls.tmp.cleanup()
    def setUp(self):self.lib.reset()
    def test_response_precedes_sleep_and_active_request_blocks_sleep(self):
        out=ctypes.create_string_buffer(64);self.assertEqual(self.lib.dispatch(48,0,out),2);self.assertEqual(out.raw[:2],b'\0\1');self.assertEqual(self.lib.value(1),0);self.lib.step(1,1);self.assertEqual(self.lib.value(1),0);self.lib.step(0,0);self.assertEqual(self.lib.value(1),0)
    def test_wakeup_is_recorded_and_usb_reinitialized_once(self):
        out=ctypes.create_string_buffer(64);self.lib.dispatch(48,0,out);self.lib.step(0,1);self.assertEqual([self.lib.value(i) for i in range(3)],[5,1,1]);self.assertEqual(self.lib.dispatch(53,0,out),33);self.assertEqual(int.from_bytes(out.raw[1:5],'little'),5);self.lib.step(0,1);self.assertEqual(self.lib.value(1),1)
class Transport:
    def __init__(self,values=None):self.fd=10;self.cid=23;self.closed=False;self.values=values or [5,2,80000,0,0,0xb7,0,1]
    def update(self,p):return b'\1' if p==b'\x30' else u32(*self.values)
    def close(self):self.closed=True;self.fd=-1
    def call(self,*args):return b'after-suspend'
class SuspendTransportTests(unittest.TestCase):
    def test_reenumeration_transfers_handle_and_checks_saved_result(self):
        old=Transport();new=Transport();new.fd=11;r=timed_suspend(old,reconnect=lambda:new,pause=lambda t:None);self.assertTrue(r['passed']);self.assertTrue(old.closed);self.assertEqual(old.fd,11);self.assertEqual(new.fd,-1)
    def test_incomplete_resume_is_not_a_pass(self):
        h=Transport([2,0,1,0,0,0xb7,0,1]);r=timed_suspend(h,reconnect=Transport,pause=lambda t:None);self.assertFalse(r['passed']);self.assertEqual(r['state'],2)
if __name__=='__main__':unittest.main(verbosity=2)
