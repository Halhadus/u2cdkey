#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the actual target PKE wrappers with strict domain/lifecycle driver doubles."""
import ctypes,subprocess,tempfile,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
class PkeLifecycleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory();p=Path(cls.tmp.name);source=(ROOT/'firmware/crypto.c').read_text();helpers=source[source.index('static int less32'):source.index('#ifndef HOST_TEST\nstatic int entropy')];body=source[source.index('static RAM void pke_enable'):source.index('\n#endif\nunsigned signature_der')]
        model=r'''#include <stdint.h>
#include <string.h>
#define RAM
static const uint8_t order[32]={255,255,255,255,0,0,0,0,255,255,255,255,255,255,255,255,188,230,250,173,167,23,158,132,243,185,202,194,252,99,37,81};
int crypto_fault;static unsigned calls,cleanups,polls,violations,mode;static uint8_t rst,clk;
typedef struct { unsigned *eccp_Gx,*eccp_Gy; } Curve;static unsigned g[8];static Curve curve={g,g};static Curve *secp256r1=&curve;
static unsigned read_reg8(unsigned a) { return a==0x61?rst:clk; }
static void write_reg8(unsigned a,unsigned v) { if(a==0x61) rst=v;else clk=v; }
static void wipe(void *p,unsigned n) { memset(p,0,n); }
static unsigned be32(const uint8_t *p) { return (unsigned)p[0]<<24|(unsigned)p[1]<<16|(unsigned)p[2]<<8|p[3]; }
static void putbe32(uint8_t *p,unsigned x) { for(unsigned i=0;i<4;i++) p[i]=x>>(24-8*i); }
static void stack_clear_unused(void) {}
static void platform_poll(void) { polls++; }
static int hardware_secure_state(void) { cleanups++;rst=(rst&~3)|0x94;clk=(clk|3)&~0x94;return mode!=3; }
static int random_bytes(void *p,unsigned n) { memset(p,0,n);((uint8_t *)p)[n-1]=2;return mode!=4; }
static int active(void) { calls++;if(rst&0x84 || (clk&0x84)!=0x84) { violations++;return 0; }return 1; }
static int pke_eccp_point_mul(Curve *c,unsigned *k,unsigned *px,unsigned *py,unsigned *x,unsigned *y) { (void)c;(void)k;(void)px;(void)py;if(!active()) return 1;memset(x,0,32);memset(y,0,32);x[0]=1;y[0]=2;return mode==1; }
static int ecdsa_sign(Curve *c,uint8_t *h,unsigned n,uint8_t *k,uint8_t *d,uint8_t *s) { (void)c;(void)h;(void)n;(void)k;(void)d;if(!active()) return 1;memset(s,0,64);s[31]=s[63]=1;return mode==1; }
static int ecdsa_verify(Curve *c,uint8_t *h,unsigned n,uint8_t *q,uint8_t *s) { (void)c;(void)h;(void)n;(void)q;(void)s;return !active() || mode==2; }
static int ecdh_compute_key(Curve *c,uint8_t *d,uint8_t *q,uint8_t *s,unsigned n,void *kdf) { (void)c;(void)d;(void)q;(void)kdf;if(!active()) return 1;memset(s,0,n);if(mode!=2) s[31]=1;return mode==1; }
int p256_verify(const uint8_t *,const uint8_t *,const uint8_t *);
void model_reset(unsigned m) { mode=m;calls=cleanups=polls=violations=0;rst=0x94;clk=3;crypto_fault=0; }
unsigned model_value(unsigned i) { unsigned v[]={calls,cleanups,polls,violations,rst,clk,crypto_fault};return v[i]; }
'''
        c=p/'pke.c';c.write_text(model+helpers+body);so=p/'pke.so';subprocess.run(['cc','-std=c99','-O1','-shared','-fPIC','-fsanitize=undefined',str(c),'-o',str(so)],check=True);cls.lib=ctypes.CDLL(str(so))
    @classmethod
    def tearDownClass(cls):cls.tmp.cleanup()
    def setUp(self):self.lib.model_reset(0);self.d=bytes(31)+b'\1';self.q=bytes(31)+b'\1'+bytes(31)+b'\2';self.sig=self.d*2
    def idle(self):self.assertEqual(self.lib.model_value(3),0);self.assertEqual(self.lib.model_value(4)&0x97,0x94);self.assertEqual(self.lib.model_value(5)&0x97,3)
    def test_sign_reenables_domain_after_public_generation_and_checks_output(self):
        out=ctypes.create_string_buffer(64);self.assertEqual(self.lib.p256_sign(self.d,bytes(32),out),1);self.assertEqual(self.lib.model_value(0),3);self.assertEqual(self.lib.model_value(1),3);self.assertEqual(out.raw,self.sig);self.idle()
    def test_invalid_inputs_never_reach_driver(self):
        out=ctypes.create_string_buffer(b'\xa5'*64,64);self.assertEqual(self.lib.p256_public(bytes(32),out),0);self.assertEqual(out.raw,bytes(64));self.assertEqual(self.lib.p256_verify(b'\xff'*64,bytes(32),self.sig),0);self.assertEqual(self.lib.p256_ecdh(self.d,bytes(64),out),0);self.assertEqual(self.lib.model_value(0),0);self.idle()
    def test_driver_cleanup_and_rng_failures_clear_signature(self):
        for mode in (1,2,3,4):
            self.lib.model_reset(mode);out=ctypes.create_string_buffer(b'\xa5'*64,64);self.assertEqual(self.lib.p256_sign(self.d,bytes(32),out),0);self.assertEqual(out.raw,bytes(64));self.idle()
    def test_ecdh_zero_rejection_and_normal_output_cleanup(self):
        out=ctypes.create_string_buffer(32);self.assertEqual(self.lib.p256_ecdh(self.d,self.q,out),1);self.assertEqual(out.raw,self.d);self.idle();self.lib.model_reset(2);self.assertEqual(self.lib.p256_ecdh(self.d,self.q,out),0);self.assertEqual(out.raw,bytes(32));self.idle()
if __name__=='__main__':unittest.main(verbosity=2)
