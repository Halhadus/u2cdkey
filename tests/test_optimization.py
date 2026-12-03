#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import ctypes,hashlib,hmac,random,unittest
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from build_host import build
class OptimizationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lib=ctypes.CDLL(str(build()));cls.lib.credential_ccm.argtypes=[ctypes.c_int,*([ctypes.c_void_p]*6)];cls.lib.hkdf256.argtypes=[ctypes.c_void_p,ctypes.c_char_p,ctypes.c_void_p,ctypes.c_uint,ctypes.c_void_p]
    def test_ccm_differential_and_authentication(self):
        rng=random.Random(0x3610)
        for i in range(128):
            key=rng.randbytes(32);rp=rng.randbytes(32);ident=b'U\x03'+bytes([i&31,1+i%3])+rng.randbytes(60);plain=rng.randbytes(32);out=ctypes.create_string_buffer(32);tag=ctypes.create_string_buffer(16);reference=AESCCM(key,tag_length=16).encrypt(ident[4:16],plain,ident[:4]+rp)
            self.assertEqual(self.lib.credential_ccm(1,key,rp,ident,plain,out,tag),1);self.assertEqual(out.raw+tag.raw,reference);decoded=ctypes.create_string_buffer(32);self.assertEqual(self.lib.credential_ccm(0,key,rp,ident,out,decoded,tag),1);self.assertEqual(decoded.raw,plain)
            for at in (0,15):
                damaged=bytearray(tag.raw);damaged[at]^=1;decoded.raw=b'\xa5'*32;self.assertEqual(self.lib.credential_ccm(0,key,rp,ident,out,decoded,bytes(damaged)),0);self.assertEqual(decoded.raw,bytes(32))
    def test_hkdf_single_block(self):
        for n in (0,1,32,64,100):
            key=hashlib.sha256(bytes([n])).digest();label=b'U2C-check';context=bytes(range(n));out=ctypes.create_string_buffer(32);self.lib.hkdf256(key,label,context,n,out);prk=hmac.digest(bytes(32),key,'sha256');self.assertEqual(out.raw,hmac.digest(prk,label+context+b'\1','sha256'))
    def test_hkdf_bound_and_wipe(self):
        fault=ctypes.c_int.in_dll(self.lib,'crypto_fault')
        for n in (128,0xffffffff):
            fault.value=0;out=ctypes.create_string_buffer(b'\xa5'*32,32);self.lib.hkdf256(bytes(32),b'bound',b'',n,out);self.assertEqual(out.raw,bytes(32));self.assertEqual(fault.value,1)
        fault.value=0
if __name__=='__main__':unittest.main()
