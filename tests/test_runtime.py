#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import ctypes,hashlib,random,subprocess,unittest
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from config import BUILD
from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes
from build_host import ROOT,build
class RuntimeTests(unittest.TestCase):
    def test_compiler_64_bit_helpers_edges_randomized_and_shifts(self):
        path=BUILD/'host/libruntime.so';path.parent.mkdir(parents=True,exist_ok=True);subprocess.run(['cc','-std=c99','-O2','-shared','-fPIC','-DHOST_TEST','-DCOMPILER_RUNTIME_TEST','-I'+str(ROOT/'firmware'),str(ROOT/'firmware/compiler_runtime.c'),'-o',str(path)],check=True);lib=ctypes.CDLL(str(path));mul=getattr(lib,'__muldi3');mul.argtypes=[ctypes.c_uint64]*2;mul.restype=ctypes.c_uint64;rng=random.Random(900);mask=(1<<64)-1;edges=(0,1,65535,65536,0xffffffff,1<<32,1<<63,mask)
        for a,b in [(a,b) for a in edges for b in edges]+[(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(100000)]:self.assertEqual(mul(a,b),(a*b)&mask)
        for name,kind in (('__ashldi3','left'),('__lshrdi3','right'),('__ashrdi3','signed')):
            fn=getattr(lib,name);fn.argtypes=[ctypes.c_uint64,ctypes.c_int];fn.restype=ctypes.c_uint64
            for value in (*edges,*[rng.getrandbits(64) for _ in range(128)]):
                for bits in range(64):
                    expected=(value<<bits if kind=='left' else (value-(1<<64) if value>>63 else value)>>bits if kind=='signed' else value>>bits)&mask;self.assertEqual(fn(value,bits),expected,(name,value,bits))
    def test_sha512_streaming_against_hashlib(self):
        lib=ctypes.CDLL(str(build()));lib.crypto_sha512_update.argtypes=[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_size_t];rng=random.Random(902)
        for size in (*range(260),511,512,513,1025,4097,65537):
            data=rng.randbytes(size)
            for stride in (1,127,128,173,4096):
                ctx=ctypes.create_string_buffer(256);out=ctypes.create_string_buffer(64);lib.crypto_sha512_init(ctx)
                for at in range(0,size,stride):chunk=data[at:at+stride];lib.crypto_sha512_update(ctx,chunk,len(chunk))
                lib.crypto_sha512_final(ctx,out);self.assertEqual(out.raw,hashlib.sha512(data).digest())
    def test_constant_time_aes_backend_against_openssl(self):
        lib=ctypes.CDLL(str(build()));rng=random.Random(901);ctx=ctypes.create_string_buffer(1024);lib.mbedtls_aes_crypt_cbc.argtypes=[ctypes.c_void_p,ctypes.c_int,ctypes.c_size_t,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p]
        for bits in (128,192,256):
            for size in (0,16,32,48,128,512):
                key=rng.randbytes(bits//8);iv=rng.randbytes(16);plain=rng.randbytes(size);e=Cipher(algorithms.AES(key),modes.CBC(iv)).encryptor();encrypted=e.update(plain)+e.finalize()
                for mode,data,expected in ((1,plain,encrypted),(0,encrypted,plain)):
                    lib.mbedtls_aes_init(ctx);self.assertEqual(getattr(lib,'mbedtls_aes_setkey_enc' if mode else 'mbedtls_aes_setkey_dec')(ctx,key,bits),0)
                    for inplace in (False,True):
                        src=ctypes.create_string_buffer(data or b'\0');out=src if inplace else ctypes.create_string_buffer(max(1,size));v=ctypes.create_string_buffer(iv,16);self.assertEqual(lib.mbedtls_aes_crypt_cbc(ctx,mode,size,v,src,out),0);self.assertEqual(out.raw[:size],expected);self.assertEqual(v.raw,(encrypted[-16:] if size else iv))
                    lib.mbedtls_aes_free(ctx);self.assertEqual(ctx.raw[:256],bytes(256))
if __name__=='__main__':unittest.main(verbosity=2)
