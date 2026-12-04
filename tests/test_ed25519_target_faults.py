#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""A failed scalar reduction must never invoke Edwards hardware with a failed result."""
import ctypes,subprocess,tempfile,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
class EdwardsFaultTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory();p=Path(cls.tmp.name);source=(ROOT/'firmware/ed25519.c').read_text();body=source[source.index('void crypto_eddsa_scalarbase'):source.index('\n#endif')];prefix=r'''#include <stdint.h>
#include <string.h>
int crypto_fault;static unsigned mode,calls,reductions,last_scalar;
typedef struct { unsigned bits;unsigned *p,*ph,*pn,*d,*x,*y,*n,*nh,*nn,*h; } edward_curve_t;
static unsigned words[8],ed_d[8],ed_x[8],ed_y[8];static struct { unsigned *p,*p_h,*p_n1,*n,*n_h,*n_n1,*h; } curve={words,words,words,words,words,words,words},*c25519=&curve;
static void wipe(void *p,unsigned n) { memset(p,0,n); }
static unsigned le32(const uint8_t *p) { unsigned v;memcpy(&v,p,4);return v; }
static void putle32(uint8_t *p,unsigned v) { memcpy(p,&v,4); }
static void crypto_eddsa_reduce(uint8_t *out,const uint8_t *in) { reductions++;memcpy(out,in,32);if(mode==2 || mode==3) { crypto_fault=mode==2;memset(out,0,32); } }
static unsigned read_reg8(unsigned a) { (void)a;return 0; }
static void write_reg8(unsigned a,unsigned v) { (void)a;(void)v; }
static int pke_ed25519_point_mul(edward_curve_t *c,unsigned *k,unsigned *x,unsigned *y,unsigned *qx,unsigned *qy) { (void)c;last_scalar=k[0];(void)x;(void)y;calls++;memset(qx,0,32);memset(qy,0,32);qy[0]=2;return 0; }
static int hardware_secure_state(void) { return 1; }
static void platform_poll(void) {}
void model_reset(unsigned m) { mode=m;calls=reductions=last_scalar=0;crypto_fault=m==1; }
unsigned model_calls(unsigned i) { return i==2?last_scalar:i?reductions:calls; }
''';c=p/'fault.c';c.write_text(prefix+body);so=p/'fault.so';subprocess.run(['cc','-std=c99','-O2','-shared','-fPIC','-fsanitize=undefined',str(c),'-o',str(so)],check=True);cls.lib=ctypes.CDLL(str(so))
    @classmethod
    def tearDownClass(cls):cls.tmp.cleanup()
    def test_initial_and_reduction_faults_stop_before_hardware(self):
        for mode in (1,2):
            self.lib.model_reset(mode);out=ctypes.create_string_buffer(b'\xa5'*32,32);self.lib.crypto_eddsa_scalarbase(out,b'\1'+bytes(31));self.assertEqual(out.raw,bytes(32));self.assertEqual(self.lib.model_calls(0),0);self.assertEqual(self.lib.model_calls(1),mode-1)
    def test_successful_reduction_reaches_hardware(self):
        self.lib.model_reset(0);out=ctypes.create_string_buffer(32);self.lib.crypto_eddsa_scalarbase(out,b'\1'+bytes(31));self.assertEqual(self.lib.model_calls(0),1);self.assertEqual(out.raw,b'\2'+bytes(31))
    def test_zero_scalar_uses_safe_hardware_input_and_returns_identity(self):
        self.lib.model_reset(3);out=ctypes.create_string_buffer(32);self.lib.crypto_eddsa_scalarbase(out,bytes(32));self.assertEqual(self.lib.model_calls(0),1);self.assertEqual(self.lib.model_calls(2),1);self.assertEqual(out.raw,b'\1'+bytes(31))
if __name__=='__main__':unittest.main(verbosity=2)
