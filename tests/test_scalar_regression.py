#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import ctypes,hashlib,json,unittest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization
from build_host import build
from pathlib import Path
class ScalarRegressionTests(unittest.TestCase):
    def test_incomplete_reduction_model_reproduces_public_regression_vectors(self):
        vectors=json.loads((Path(__file__).resolve().parent/'fixtures/ed25519-public-vectors.json').read_text())['vectors'];L=(1<<252)+27742317777372353535851937790883648493;mask=(1<<256)-1;seeds=(bytes.fromhex('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60'),hashlib.sha256(b'U2C public test seed').digest())
        for vector,(seed,message) in zip(vectors,((seeds[0],b''),(seeds[1],b'abc'),(seeds[1],bytes(range(200))))):
            expanded=hashlib.sha512(seed).digest();nonce=hashlib.sha512(expanded[32:]+message).digest();r=int.from_bytes(nonce[:32],'little');r-=L if r>=L else 0;s=(r-(L if r>=L else 0))&mask;actual=bytes.fromhex(vector['actual_public_and_signature']);self.assertEqual(s.to_bytes(32,'little'),actual[64:96]);self.assertGreaterEqual(s,L)
        self.assertEqual(len(vectors),3)
    def test_deterministic_signing_and_fault_rejection(self):
        lib=ctypes.CDLL(str(build()));lib.host_init();seed=hashlib.sha256(b'fault test').digest();message=b'message';q=ctypes.create_string_buffer(32);sig=ctypes.create_string_buffer(64);key=ed25519.Ed25519PrivateKey.from_private_bytes(seed);public=key.public_key()
        self.assertTrue(lib.ed_public(seed,q));self.assertEqual(q.raw,public.public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw));lib.host_ed_sign_fault(0);self.assertTrue(lib.ed_sign(seed,message,len(message),sig));self.assertEqual(lib.host_ed_sign_calls(),2);self.assertEqual(sig.raw,key.sign(message));public.verify(sig.raw,message)
        bad=bytearray(sig.raw);bad[0]^=1
        with self.assertRaises(InvalidSignature):public.verify(bytes(bad),message)
        with self.assertRaises(InvalidSignature):public.verify(sig.raw[:32]+b'\xff'*32,message)
        for pass_number in (1,2):
            lib.host_ed_sign_fault(pass_number);self.assertFalse(lib.ed_sign(seed,message,len(message),sig));self.assertEqual(lib.host_ed_sign_calls(),2);self.assertEqual(sig.raw,bytes(64))
        lib.host_ed_sign_fault(0);fault=ctypes.c_int.in_dll(lib,'crypto_fault');fault.value=1
        try:self.assertFalse(lib.ed_sign(seed,message,len(message),sig));self.assertEqual(sig.raw,bytes(64))
        finally:fault.value=0
        self.assertTrue(lib.ed_selftest())
if __name__=='__main__':unittest.main(verbosity=2)
