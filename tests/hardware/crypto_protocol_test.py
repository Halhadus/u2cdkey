#!/usr/bin/env python3
"""Compile the real diagnostic dispatcher on host; OpenSSL/software substitutes for silicon."""
import ctypes,subprocess,tempfile,unittest
from pathlib import Path
import runtime_checks
ROOT=Path(__file__).resolve().parent
from paths import TARGET,HW_BUILD,BUILD,WORKSPACE
MAIN=TARGET
PRELUDE='''#define HOST_TEST
#define FULL_FLASH_AGENT
#include "key.h"
#define update_request diagnostic_request
#define clock_time() 100u
#define clock_time_exceed(a,b) 0
#define usb_poll_key() ((void)0)
#define read_reg8(a) 0u
#define read_reg16(a) 0u
#define analog_write(a,b) ((void)0)
#define start_reboot() ((void)0)
#define rc_24m_cal() ((void)0)
#define wd_stop() ((void)0)
#define wd_set_interval_ms(a,b) ((void)0)
#define wd_start() ((void)0)
#define irq_disable() ((void)0)
#define pm_set_suspend_power_cfg(a,b) ((void)0)
#define cpu_sleep_wakeup_32k_rc(a,b,c) 2
#define PM_POWER_USB 1
#define FLD_WAKEUP_SRC_GPIO 1
#define SUSPEND_MODE 1
#define PM_WAKEUP_TIMER 1
unsigned diagnostic_data_crc,diagnostic_bss_nonzero;
unsigned reg_irq_src,reg_wakeup_en;unsigned char _end_bss_;
unsigned diagnostic_clock_health(uint8_t *out) { unsigned v[]={100,200,100,0x94,0x0b,0};memcpy(out,v,sizeof(v));return sizeof(v); }
void trace_emit(unsigned phase) { (void)phase; }
void trace_usb_snapshot(void) {}
'''
class Dispatcher:
    def __init__(self,lib,limit=1024):self.lib=lib;self.limit=limit
    def call(self,command,p):
        assert command==0x40 and len(p)<=self.limit
        out=ctypes.create_string_buffer(1104);n=self.lib.diagnostic_request(p,len(p),out);return out.raw[:n]
    def update(self,p):
        raw=self.call(0x40,p)
        if not raw or raw[0]:raise RuntimeError('Diagnostic dispatch error '+raw.hex())
        return raw[1:]
class CryptoProtocolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory();cls.work=Path(cls.tmp.name);cls.libs=[];cls.backend=ctypes.CDLL(str(BUILD/'host/libroot.so'),mode=ctypes.RTLD_GLOBAL)
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import serialization
        q=ec.derive_private_key(1,ec.SECP256R1()).public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)[1:];cls.backend.host_owner(q)
        source=(ROOT/'firmware/diagnostic.c').read_text().split('RAM int main(void)',1)[0]
        for mode in range(4):
            c=cls.work/(str(mode)+'.c');c.write_text(PRELUDE+source);out=c.with_suffix('.so');subprocess.run(['cc','-shared','-fPIC','-std=c99','-O1','-ffunction-sections','-fdata-sections','-Wno-pointer-to-int-cast','-Wl,--gc-sections','-Wl,-Bsymbolic','-DDIAG_MODE='+str(mode),'-I'+str(ROOT/'firmware'),'-I'+str(MAIN/'firmware'),'-I'+str(MAIN/'third_party/monocypher'),'-I'+str(MAIN/'third_party/mbedtls/include'),'-DMBEDTLS_CONFIG_FILE="mbed_config.h"',str(c),'-L'+str(BUILD/'host'),'-lroot','-Wl,-rpath,'+str(BUILD/'host'),'-o',str(out)],check=True);lib=ctypes.CDLL(str(out));lib.diagnostic_request.restype=ctypes.c_uint;cls.libs.append(lib)
    @classmethod
    def tearDownClass(cls):cls.tmp.cleanup()
    def test_real_dispatch_crypto_wire_formats(self):
        results={}
        for transport in ('hid','cdc'):
            for mode,lib in enumerate(self.libs):
                def check(name,fn):
                    if name.startswith(('hid_framing_','timed_suspend_resume_')):return
                    results[transport+'/'+name]=fn()
                runtime_checks.exercise(mode,Dispatcher(lib,244 if transport=='cdc' else 1024),check,transport=transport)
        self.assertEqual(len(results),20);self.assertTrue(all(v.get('passed',True) for v in results.values()))
if __name__=='__main__':unittest.main(verbosity=2)
