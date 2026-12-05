#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import ctypes,hashlib,subprocess,tempfile,unittest
from pathlib import Path
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec,utils
from build_host import ROOT
from config import BUILD
class SoftwareP256Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        out=BUILD/'sw-p256';out.mkdir(parents=True,exist_ok=True);stub=out/'wipe.c';stub.write_text('void wipe(void *p,unsigned n) { volatile unsigned char *v=p;while(n--) *v++=0; }\n');third=ROOT/'third_party/bearssl';sources=[ROOT/'firmware/sw_p256.c',stub]+sorted(third.glob('i15_*.c'))+[third/x for x in ('ec_prime_i15.c','ec_secp256r1.c','ec_secp384r1.c','ec_secp521r1.c','ecdsa_i15_sign_raw.c','ecdsa_i15_vrfy_raw.c','ecdsa_i15_bits.c','sha2small.c','hmac.c','hmac_ct.c','hmac_drbg.c','dec32be.c','enc32be.c','ccopy.c')];target=out/'p256.so';subprocess.run(['cc','-std=c99','-O1','-shared','-fPIC','-fsanitize=undefined','-DHOST_TEST','-DBR_LE_UNALIGNED=0','-DBR_BE_UNALIGNED=0','-I'+str(ROOT/'firmware'),'-I'+str(third),'-I'+str(third/'inc'),*map(str,sources),'-o',str(target)],check=True);cls.lib=ctypes.CDLL(str(target));cls.CALLBACK=ctypes.CFUNCTYPE(None)
    def setUp(self):self.polls=0;self.callback=self.CALLBACK(lambda:setattr(self,'polls',self.polls+1))
    def public(self,d):
        out=ctypes.create_string_buffer(64);self.assertEqual(self.lib.sw_p256_public(d,out,self.callback),1);return out.raw
    def test_public_ecdh_signatures_and_fixed_poll_schedule(self):
        counts=[]
        for i in range(40):
            d=hashlib.sha256(str(i).encode()).digest();private=ec.derive_private_key(int.from_bytes(d,'big'),ec.SECP256R1());start=self.polls;q=self.public(d);counts.append(self.polls-start);expected=private.public_key().public_numbers();self.assertEqual(q,expected.x.to_bytes(32,'big')+expected.y.to_bytes(32,'big'));h=hashlib.sha256(d).digest();sig=ctypes.create_string_buffer(64);self.assertEqual(self.lib.sw_p256_sign(d,h,sig,self.callback),1);self.assertEqual(self.lib.sw_p256_verify(q,h,sig,self.callback),1);r,s=int.from_bytes(sig.raw[:32],'big'),int.from_bytes(sig.raw[32:],'big');private.public_key().verify(utils.encode_dss_signature(r,s),h,ec.ECDSA(utils.Prehashed(hashes.SHA256())));secret=ctypes.create_string_buffer(32);self.assertEqual(self.lib.sw_p256_ecdh(d,q,secret,self.callback),1);self.assertEqual(secret.raw,private.exchange(ec.ECDH(),private.public_key()));bad=bytearray(sig.raw);bad[0]^=1;self.assertEqual(self.lib.sw_p256_verify(q,h,bytes(bad),self.callback),0)
        self.assertEqual(set(counts),{32})
    def test_rfc6979_sha256_sample(self):
        d=bytes.fromhex('c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721');h=hashlib.sha256(b'sample').digest();sig=ctypes.create_string_buffer(64);self.assertEqual(self.lib.sw_p256_sign(d,h,sig,self.callback),1);self.assertEqual(sig.raw.hex(),'efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8')
    def test_zero_hash_representatives_and_invalid_scalars(self):
        order=0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551;private=ec.derive_private_key(7,ec.SECP256R1());q=self.public((7).to_bytes(32,'big'))
        for value in (0,order,1,order-1,order+1):
            digest=value.to_bytes(32,'big');der=private.sign(digest,ec.ECDSA(utils.Prehashed(hashes.SHA256())));r,s=utils.decode_dss_signature(der);signature=r.to_bytes(32,'big')+s.to_bytes(32,'big');self.assertEqual(self.lib.sw_p256_verify(q,digest,signature,self.callback),1)
            for a,b in ((0,s),(r,0),(order,s),(r,order)):
                self.assertEqual(self.lib.sw_p256_verify(q,digest,a.to_bytes(32,'big')+b.to_bytes(32,'big'),self.callback),0)
            invalid=bytearray(signature);invalid[0]^=1;self.assertEqual(self.lib.sw_p256_verify(q,digest,bytes(invalid),self.callback),0)
if __name__=='__main__':unittest.main(verbosity=2)
