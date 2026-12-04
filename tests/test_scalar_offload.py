#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Production scalar composition with an independent modular-multiplier model."""
import ctypes,hashlib,random,subprocess,tempfile,unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519
ROOT=Path(__file__).resolve().parents[1]
L=2**252+27742317777372353535851937790883648493
class ScalarOffloadTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory();p=Path(cls.tmp.name);shim=p/'model.c';shim.write_text('''#include <stdint.h>
#include <string.h>
int crypto_fault;static int (*backend)(const unsigned *,const unsigned *,const unsigned *,const unsigned *,unsigned *);
void scalar_backend(int (*fn)(const unsigned *,const unsigned *,const unsigned *,const unsigned *,unsigned *)) { backend=fn; }
int scalar_model_mul_add(const unsigned *n,const unsigned *a,const unsigned *b,const unsigned *c,unsigned *r) { return backend(n,a,b,c,r); }
void wipe(void *p,unsigned n) { volatile unsigned char *v=p;while(n--) *v++=0; }
unsigned le32(const uint8_t *p) { return (unsigned)p[0]|(unsigned)p[1]<<8|(unsigned)p[2]<<16|(unsigned)p[3]<<24; }
void putle32(uint8_t *p,unsigned v) { for(unsigned i=0;i<4;i++) p[i]=v>>(8*i); }
''');flags=['cc','-std=c99','-O2','-fPIC','-fsanitize=undefined','-DHOST_TEST','-DED_SCALAR_MODEL','-I'+str(ROOT/'firmware')];objects=[]
        for src,extra in [(ROOT/'firmware/ed_scalar.c',[]),(ROOT/'third_party/monocypher/monocypher.c',['-Dcrypto_eddsa_reduce=reference_reduce','-Dcrypto_eddsa_mul_add=reference_mul_add']),(ROOT/'third_party/monocypher/monocypher-ed25519.c',[]),(shim,[])]:
            obj=p/(src.stem+'.o');subprocess.run([*flags,*extra,'-c',str(src),'-o',str(obj)],check=True);objects.append(str(obj))
        so=p/'scalar.so';subprocess.run(['cc','-shared','-fsanitize=undefined',*objects,'-o',str(so)],check=True);cls.lib=ctypes.CDLL(str(so));cls.fault=ctypes.c_int.in_dll(cls.lib,'crypto_fault');cls.calls=0;cls.fail=False
        def multiply(n,a,b,c,r):
            cls.calls+=1;mod=sum(n[i]<<(32*i) for i in range(8));x=sum(a[i]<<(32*i) for i in range(8));y=sum(b[i]<<(32*i) for i in range(8));z=sum(c[i]<<(32*i) for i in range(8));assert mod==L and x<L and y<L and z<L
            value=(x*y+z)%mod
            for i in range(8):r[i]=(value>>(32*i))&0xffffffff
            return not cls.fail
        callback=ctypes.CFUNCTYPE(ctypes.c_int,*([ctypes.POINTER(ctypes.c_uint)]*5));cls.callback=callback(multiply);cls.lib.scalar_backend(cls.callback)
    @classmethod
    def tearDownClass(cls):cls.tmp.cleanup()
    def setUp(self):type(self).calls=0;type(self).fail=False;self.fault.value=0
    def test_reduction_full_width_boundaries_random_and_alias(self):
        rng=random.Random(0x25519);values=[0,1,L-1,L,L+1,2**256-1,(2**256-1)<<256,2**512-1]+[k*L+d for k in (2,15,16,2**256) for d in (-1,0,1)]+[rng.getrandbits(512) for _ in range(2000)]
        for x in values:
            raw=x.to_bytes(64,'little');out=ctypes.create_string_buffer(32);reference=ctypes.create_string_buffer(32);self.lib.crypto_eddsa_reduce(out,raw);self.lib.reference_reduce(reference,raw);self.assertEqual(out.raw,(x%L).to_bytes(32,'little'));self.assertEqual(out.raw,reference.raw);alias=ctypes.create_string_buffer(raw,64);self.lib.crypto_eddsa_reduce(alias,alias);self.assertEqual(alias.raw[:32],out.raw)
        self.assertEqual(self.calls,len(values)*2)
    def test_multiply_add_full_width_and_alias(self):
        rng=random.Random(0xed25519);values=[(0,0,0),(L-1,L-1,L-1),(2**256-1,)*3]+[tuple(rng.getrandbits(256) for _ in range(3)) for _ in range(2000)]
        for a,b,c in values:
            raw=[v.to_bytes(32,'little') for v in (a,b,c)];out=ctypes.create_string_buffer(32);reference=ctypes.create_string_buffer(32);self.lib.crypto_eddsa_mul_add(out,*raw);self.lib.reference_mul_add(reference,*raw);self.assertEqual(out.raw,((a*b+c)%L).to_bytes(32,'little'));self.assertEqual(out.raw,reference.raw)
            for alias_at in range(3):
                args=[ctypes.create_string_buffer(x,32) for x in raw];self.lib.crypto_eddsa_mul_add(args[alias_at],*args);self.assertEqual(args[alias_at].raw,out.raw)
    def test_complete_signatures_use_offloaded_scalars(self):
        for i in range(64):
            seed=hashlib.sha256(b'scalar-offload'+i.to_bytes(2,'big')).digest();message=bytes(range(256))*(i%5);secret=ctypes.create_string_buffer(64);public=ctypes.create_string_buffer(32);copy=ctypes.create_string_buffer(seed,32);self.lib.crypto_ed25519_key_pair(secret,public,copy);sig=ctypes.create_string_buffer(64);before=self.calls;self.lib.crypto_ed25519_sign(sig,secret,message,len(message));self.assertGreater(self.calls,before);key=ed25519.Ed25519PrivateKey.from_private_bytes(seed);self.assertEqual(sig.raw,key.sign(message));key.public_key().verify(sig.raw,message)
    def test_faults_latch_and_erase_output(self):
        type(self).fail=True
        for name,args in [('crypto_eddsa_reduce',[b'\xff'*64]),('crypto_eddsa_mul_add',[b'\xff'*32]*3)]:
            self.fault.value=0;out=ctypes.create_string_buffer(b'\xa5'*32,32);getattr(self.lib,name)(out,*args);self.assertEqual(out.raw,bytes(32));self.assertEqual(self.fault.value,1)
class ScalarLifecycleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory();p=Path(cls.tmp.name);c=p/'lifecycle.c';prefix=r'''#define HOST_TEST
#include "key.h"
static unsigned regs[4096],tick,delay,mode,cleanups,calls,pending_at,pending_code,polls;static uint8_t rst,clk;
static int (*backend)(unsigned,unsigned *,const unsigned *,const unsigned *,const unsigned *,unsigned);
int crypto_fault;
void model_backend(int (*fn)(unsigned,unsigned *,const unsigned *,const unsigned *,const unsigned *,unsigned)) { backend=fn; }
static unsigned clock_time(void) { if(mode!=5) tick+=8;return tick; }
static unsigned read_reg8(unsigned a) { return a==0x61?rst:clk; }
static void write_reg8(unsigned a,unsigned v) { if(a==0x61) rst=v;else clk=v; }
static unsigned read_reg32(unsigned a) { polls++;if(a==0x2020 && pending_code && !((mode==3 && pending_code==0x18)||(mode==4 && pending_code==0x20)) && (unsigned)(tick-pending_at)>=delay) { regs[a/4]|=1;pending_code=0; }return regs[a/4]; }
static void write_reg32(unsigned a,unsigned v) { regs[a/4]=v;if(a==0x2000 && (v&1)) { calls++;unsigned code=regs[0x2010/4];int ok=backend(code,regs+0x2400/4,regs+0x3000/4,regs+0x306c/4,regs+0x246c/4,regs[0x3090/4]);regs[0x2024/4]=!ok || (mode==1 && code==0x18) || (mode==2 && code==0x20)?6:0;regs[a/4]&=~1u;pending_at=tick;pending_code=code; } }
void wipe(void *p,unsigned n) { memset(p,0,n); }
unsigned le32(const uint8_t *p) { return (unsigned)p[0]|(unsigned)p[1]<<8|(unsigned)p[2]<<16|(unsigned)p[3]<<24; }
void putle32(uint8_t *p,unsigned v) { for(unsigned i=0;i<4;i++) p[i]=v>>(8*i); }
int hardware_secure_state(void) { cleanups++;rst=(rst&~3)|0x94;clk=(clk|3)&~0x94;for(unsigned bank=0;bank<2;bank++) for(unsigned i=0;i<80;i++) regs[((bank?0x3000:0x2400)+36*(i/8)+4*(i%8))/4]=0;return mode!=6; }
void model_reset(unsigned start,unsigned duration,unsigned failure) { tick=start;delay=duration;mode=failure;crypto_fault=calls=cleanups=pending_code=polls=0;rst=0x94;clk=3;memset(regs,0,sizeof(regs)); }
unsigned model_value(unsigned i) { unsigned v[]={tick,calls,cleanups,crypto_fault,rst,clk,polls};return v[i]; }
''';c.write_text(prefix+'\n#include "'+str(ROOT/'firmware/ed_scalar.c')+'"\nint model_mul(unsigned out[8]) { unsigned a[8]={2},b[8]={3},c[8]={4};return multiply_add(out,a,b,c); }\n');so=p/'lifecycle.so';subprocess.run(['cc','-std=c99','-O2','-shared','-fPIC','-fsanitize=undefined','-I'+str(ROOT/'firmware'),str(c),'-o',str(so)],check=True);cls.lib=ctypes.CDLL(str(so));cls.lib.model_value.restype=ctypes.c_uint
        def backend(code,a,b,n,h,n1):
            value=lambda p:sum(p[i]<<(32*i) for i in range(8));mod=value(n)
            if mod!=L or value(h)!=pow(2,512,L) or n1!=(-pow(L,-1,2**32))%2**32:return 0
            result=(value(a)*value(b) if code==0x18 else value(a)+value(b))%mod
            for i in range(8):a[i]=(result>>(32*i))&0xffffffff
            return 1
        callback=ctypes.CFUNCTYPE(ctypes.c_int,ctypes.c_uint,*([ctypes.POINTER(ctypes.c_uint)]*4),ctypes.c_uint);cls.callback=callback(backend);cls.lib.model_backend(cls.callback)
    @classmethod
    def tearDownClass(cls):cls.tmp.cleanup()
    def test_fixed_slot_and_operand_cleanup_including_tick_wrap(self):
        for start in (0,0xfffff800):
            ends=[]
            for delay in (0,128,2048,3990):
                self.lib.model_reset(start,delay,0);out=ctypes.create_string_buffer(32);self.assertEqual(self.lib.model_mul(out),1);ends.append((self.lib.model_value(0)-start)&0xffffffff);self.assertEqual(out.raw,(10).to_bytes(32,'little'));self.assertEqual(self.lib.model_value(1),2);self.assertEqual(self.lib.model_value(2),1);self.assertEqual(self.lib.model_value(4)&0x97,0x94);self.assertEqual(self.lib.model_value(5)&0x97,3)
            self.assertLessEqual(max(ends)-min(ends),8);self.assertGreaterEqual(min(ends),8000)
    def test_never_completing_hardware_and_stalled_clock_are_bounded(self):
        for mode in (3,4,5):
            self.lib.model_reset(0,32,mode);out=ctypes.create_string_buffer(b'\xa5'*32,32);self.assertEqual(self.lib.model_mul(out),0);self.assertEqual(out.raw,bytes(32));self.assertEqual(self.lib.model_value(3),1);self.assertLess(self.lib.model_value(6),25000);self.assertNotEqual(ctypes.c_uint.in_dll(self.lib,'ed_scalar_status').value,0)
    def test_driver_deadline_and_cleanup_failures_wipe_outputs(self):
        for delay,mode in ((0,1),(0,2),(9000,0),(0,6)):
            self.lib.model_reset(0,delay,mode);out=ctypes.create_string_buffer(b'\xa5'*32,32);self.assertEqual(self.lib.model_mul(out),0);self.assertEqual(out.raw,bytes(32));self.assertEqual(self.lib.model_value(3),1);self.assertEqual(self.lib.model_value(2),1)
    def test_raw_register_backend_full_width_vectors(self):
        rng=random.Random(0x8278);out=ctypes.create_string_buffer(32)
        for i in range(200):
            self.lib.model_reset(0,128,0);value=(2**512-1) if not i else rng.getrandbits(512);self.lib.crypto_eddsa_reduce(out,value.to_bytes(64,'little'));self.assertEqual(out.raw,(value%L).to_bytes(32,'little'));self.assertEqual(self.lib.model_value(3),0)
            a,b,c=(rng.getrandbits(256) for _ in range(3));self.lib.model_reset(0,128,0);self.lib.crypto_eddsa_mul_add(out,*[v.to_bytes(32,'little') for v in (a,b,c)]);self.assertEqual(out.raw,((a*b+c)%L).to_bytes(32,'little'));self.assertEqual(self.lib.model_value(3),0)
if __name__=='__main__':unittest.main(verbosity=2)
