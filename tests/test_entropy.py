#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import ctypes,hashlib,random,subprocess,sys,tempfile,unittest
from pathlib import Path
from build_host import build,ROOT
from config import BUILD
class EntropyTests(unittest.TestCase):
    def test_target_collector_reseeds_and_failure_paths(self):
        backend=build();source=(ROOT/'firmware/crypto.c').read_text();body=source[source.index('static int entropy('):source.index('static RAM void pke_enable')]
        prelude='''#define HOST_TEST
#include "key.h"
#include "tinycrypt/hmac_prng.h"
static struct tc_hmac_prng_struct drbg;
int crypto_fault;
static uint32_t input[128],cursor,count,clock_value,frozen,polls;static unsigned char regs[0x66];
static unsigned read_reg8(unsigned a) { return regs[a]; }
static void write_reg8(unsigned a,unsigned v) { if(a<sizeof(regs)) regs[a]=v; }
static void write_reg32(unsigned a,unsigned v) { (void)a;(void)v; }
static unsigned read_reg32(unsigned a) { polls++;return a==0x4408?cursor<count:a==0x440c?input[cursor++]:0; }
static unsigned clock_time(void) { return clock_value; }
static int clock_time_exceed(unsigned start,unsigned us) { if(frozen) return 0;clock_value+=10000;return clock_value-start>us; }
static void wd_clear(void) {}
'''
        helpers='''
void model_input(const void *p,unsigned n) { memcpy(input,p,n*4);count=n;cursor=clock_value=frozen=polls=0;regs[0x62]=0xa5;regs[0x65]=0x5a; }
void model_freeze(void) { frozen=1; }
unsigned model_polls(void) { return polls; }
int model_entropy(void *p) { return entropy(p); }
int model_fault(void) { return crypto_fault; }
int model_restored(void) { return regs[0x62]==0xa5 && regs[0x65]==0x5a; }
int model_drbg_zero(void) { unsigned n=0;for(unsigned i=0;i<sizeof(drbg);i++) n|=((unsigned char *)&drbg)[i];return !n; }
'''
        with tempfile.TemporaryDirectory() as folder:
            c=Path(folder)/'entropy.c';so=c.with_suffix('.so');c.write_text(prelude+body+helpers);subprocess.run(['cc','-std=c99','-O1','-shared','-fPIC','-fsanitize=undefined','-Wl,-Bsymbolic','-I'+str(ROOT/'firmware'),'-I'+str(ROOT/'third_party/tinycrypt/include'),'-I'+str(ROOT/'third_party/mbedtls/include'),'-DMBEDTLS_CONFIG_FILE="mbed_config.h"',str(c),str(backend),'-Wl,-rpath,'+str(backend.parent),'-o',str(so)],check=True);lib=ctypes.CDLL(str(so));rng=random.Random(903)
            def feed(words):lib.model_input(b''.join(x.to_bytes(4,'little') for x in words),len(words))
            words=[rng.getrandbits(32) for _ in range(48)];feed(words);out=ctypes.create_string_buffer(48);self.assertEqual(lib.model_entropy(out),1);raw=b''.join(x.to_bytes(4,'little') for x in words);self.assertEqual(out.raw,hashlib.sha256(raw[:128]).digest()+hashlib.sha256(raw[128:]).digest()[:16]);self.assertEqual(lib.model_restored(),1)
            feed([]);lib.model_freeze();self.assertEqual(lib.model_entropy(out),0);self.assertLessEqual(lib.model_polls(),1000000);self.assertEqual(lib.model_restored(),1)
            feed([words[-1]]+[rng.getrandbits(32) for _ in range(47)]);self.assertEqual(lib.model_entropy(out),0);self.assertEqual(lib.model_restored(),1)
            feed([rng.getrandbits(32) for _ in range(96)]);self.assertEqual(lib.crypto_init(),1);random_out=ctypes.create_string_buffer(32);self.assertEqual(lib.random_bytes(random_out,32),1);self.assertNotEqual(random_out.raw,bytes(32))
            feed([]);self.assertEqual(lib.crypto_init(),0);self.assertEqual(lib.model_fault(),1);self.assertEqual(lib.model_restored(),1);self.assertEqual(lib.model_drbg_zero(),1);random_out.raw=b'x'*32;self.assertEqual(lib.random_bytes(random_out,32),0);self.assertEqual(random_out.raw,bytes(32))
if __name__=='__main__':unittest.main(verbosity=2)
