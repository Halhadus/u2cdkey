#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Compile the shared-driver diagnostic entry with deterministic ABI/peripheral doubles."""
import ctypes,subprocess,tempfile,unittest
from pathlib import Path
from paths import ROOT,TARGET
PRELUDE=r'''
#include <stdint.h>
#include <string.h>
#include "tinycrypt/hmac.h"
#include "shared_runtime.h"
struct api { unsigned (*tick)(void);void (*watchdog)(unsigned); };
struct lab_call { struct api *api;unsigned arg;uint8_t *data;unsigned length,capacity; };
#define LAB_STATE 7
static unsigned witness,failure,watchdog,last_op,ticks;static uint8_t scratch[12],regs[256];
#define SHARED_WITNESS (&witness)
#define memset(p,v,n) memset((p)==(void *)0x846ff0?(void *)scratch:(void *)(p),v,n)
static int lab_ready(struct lab_call *c,unsigned n) { return c && c->api && c->capacity>=n; }
static void lab_word(struct lab_call *c,unsigned i,unsigned v) { memcpy(c->data+4*i,&v,4); }
static unsigned read_reg8(unsigned a) { return regs[a]; }
static void write_reg8(unsigned a,unsigned v) { regs[a]=v; }
static void write_reg32(unsigned a,unsigned v) { (void)a;(void)v; }
static unsigned tick(void) { return ++ticks; }
static void wd(unsigned n) { watchdog=n; }
struct curve { unsigned *eccp_Gx,*eccp_Gy; };static unsigned g[8];static struct curve curve={g,g};
#define secp256r1 (&curve)
static unsigned char start(unsigned op) { last_op=op;return !(watchdog==3000 && witness==(0x53520000u|op) && (regs[0x64]&0x84)==0x84 && !(regs[0x61]&0x84)) || failure==op; }
static unsigned char point(void *c,unsigned *k,unsigned *gx,unsigned *gy,unsigned *x,unsigned *y) { unsigned s=start(1);for(unsigned i=0;i<8;i++) { x[i]=k[i];y[i]=k[i]; }return s; }
static unsigned char sign_(void *c,unsigned char *h,unsigned n,unsigned char *k,unsigned char *d,unsigned char *out) { unsigned s=start(2);if(n!=32 || k[31]!=2) return 9;memcpy(out,d,32);memcpy(out+32,h,32);return s; }
static unsigned char verify_(void *c,unsigned char *h,unsigned n,unsigned char *q,unsigned char *sig) { return start(3) || n!=32; }
static unsigned char agree_(void *c,unsigned char *d,unsigned char *q,unsigned char *out,unsigned n,void *kdf) { unsigned s=start(4);memcpy(out,d,32);return s || n!=32 || kdf!=0; }
static int hash_(const unsigned char *p,size_t n,unsigned char *out,int is224) { unsigned s=start(5);memcpy(out,p,32);return s || n!=64 || is224; }
static int hkey(void *c,const uint8_t *k,unsigned n) { return !start(6) && n==32; }
static int hinit(void *c) { return 1; }
static int hupdate(void *c,const void *p,unsigned n) { return n==32; }
static int hfinal(uint8_t *p,unsigned n,void *c) { memset(p,0x6a,32);return n==32; }
static SharedRuntime table={.magic=SHARED_API_MAGIC,.version=SHARED_API_VERSION,.size=sizeof(SharedRuntime),.point_mul=point,.ecdsa_sign=sign_,.ecdsa_verify=verify_,.ecdh=agree_,.sha_hash=hash_,.hmac_key=hkey,.hmac_init=hinit,.hmac_update=hupdate,.hmac_final=hfinal};
#undef shared_api
#define shared_api (&table)
'''
POSTLUDE=r'''
unsigned model(unsigned op,unsigned n,unsigned capacity,unsigned fail,uint8_t *data,unsigned *length) { struct api a={tick,wd};struct lab_call c={&a,op,data,n,capacity};failure=fail;witness=last_op=0;watchdog=2000;regs[0x61]=0x95;regs[0x64]=0x6a;unsigned s=entry(&c);*length=c.length;return s; }
unsigned state(unsigned which) { return which==0?witness:which==1?watchdog:which==2?regs[0x61]:which==3?regs[0x64]:last_op; }
'''
class SharedProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory();folder=Path(cls.temp.name);s=(ROOT/'plugins/shared_probe.c').read_text();body=s[s.index('uint32_t entry'):];src=folder/'probe.c';src.write_text(PRELUDE+body+POSTLUDE);out=folder/'probe.so';subprocess.run(['cc','-shared','-fPIC','-std=c99','-fsanitize=undefined','-DMBEDTLS_CONFIG_FILE="mbed_config.h"','-I'+str(TARGET/'firmware'),'-I'+str(TARGET/'third_party/tinycrypt/include'),'-I'+str(TARGET/'third_party/mbedtls/include'),str(src),'-o',str(out)],check=True);cls.lib=ctypes.CDLL(str(out))
    @classmethod
    def tearDownClass(cls):cls.temp.cleanup()
    def call(self,op,n=None,capacity=244,fail=0):
        data=(ctypes.c_uint8*244)(*range(244));length=ctypes.c_uint();s=self.lib.model(op,n if n is not None else {3:160,4:96}.get(op,64),capacity,fail,data,ctypes.byref(length));return s,bytes(data[:length.value])
    def test_each_operation_is_bounded_and_restores_watchdog_and_domains(self):
        import struct
        for op in range(1,7):
            status,data=self.call(op);self.assertEqual(status,0);self.assertEqual(struct.unpack('<4I',data[:16]),(0x53525043,op,0,1));self.assertEqual(len(data),16+{1:64,2:64,3:0}.get(op,32));self.assertEqual(self.lib.state(0),0x53520100|op);self.assertEqual(self.lib.state(1),2000);self.assertEqual(self.lib.state(2),0x95);self.assertEqual(self.lib.state(3),0x6a);self.assertEqual(self.lib.state(4),op)
    def test_driver_failure_is_returned_with_stage_and_cleanup(self):
        import struct
        for op in range(1,7):
            status,data=self.call(op,fail=op);self.assertEqual(status,0);self.assertNotEqual(struct.unpack('<4I',data[:16])[2],0);self.assertEqual(self.lib.state(1),2000);self.assertEqual(self.lib.state(2),0x95)
    def test_invalid_requests_do_not_enter_driver(self):
        for op,n,capacity in ((0,64,244),(7,64,244),(1,63,244),(3,159,244),(4,95,244),(6,64,79),(3,160,80)):
            self.assertEqual(self.call(op,n,capacity)[0],7);self.assertEqual(self.lib.state(4),0);self.assertEqual(self.lib.state(0),0)
    def test_public_key_endian_conversion_and_signature_inputs(self):
        self.assertEqual(self.call(1)[1][16:48],bytes(range(32)));self.assertEqual(self.call(2)[1][16:],bytes(range(64)))
if __name__=='__main__':unittest.main(verbosity=2)
