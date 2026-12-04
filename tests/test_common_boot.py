#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import ctypes,hashlib,os,unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization
from build_host import build
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from sign import cose_sign
class CommonBootTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        flags=patch.dict(os.environ,{'U2C_HOST_FLAGS':'["-DU2C_COMMON_ROOT"]'});flags.start();cls.addClassCleanup(flags.stop);cls.lib=ctypes.CDLL(str(build(root=True)));cls.key=ec.derive_private_key(1,ec.SECP256R1());cls.lib.host_owner(cls.key.public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)[1:]);cls.lib.signed_manifest.argtypes=[ctypes.c_void_p,ctypes.c_uint,ctypes.c_void_p,ctypes.c_void_p]
    def payload(self):return {1:1,2:1,3:0x9000,4:0xd000,5:hashlib.sha256(bytes(0xd000)).digest(),7:1,8:512,9:b'\x42'+bytes(31)}
    def accepted(self,payload):
        data=cose_sign(self.key,payload);out=ctypes.create_string_buffer(32);version=ctypes.c_uint();return self.lib.signed_manifest(data,len(data),out,ctypes.byref(version))
    def test_matching_shared_build_accepted(self):self.assertEqual(self.accepted(self.payload()),1)
    def test_wrong_owner_with_valid_binding_rejected(self):
        wrong=ec.derive_private_key(2,ec.SECP256R1());data=cose_sign(wrong,self.payload());out=ctypes.create_string_buffer(32);version=ctypes.c_uint();self.assertEqual(self.lib.signed_manifest(data,len(data),out,ctypes.byref(version)),0)
    def test_wrong_partition_size_rejected(self):
        p=self.payload();p[4]=0xa000;self.assertEqual(self.accepted(p),0)
    def test_valid_owner_signature_with_wrong_address_is_rejected(self):
        p=self.payload();p[3]=0;self.assertEqual(self.accepted(p),0)
    def test_delegation_binds_application_partition(self):
        leaf=ec.derive_private_key(3,ec.SECP256R1());public=leaf.public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)[1:]
        for scope,expected in ((0xd000,1),(0xa000,0)):
            cert=cose_sign(self.key,{1:1,2:1,3:public,4:0x9000,5:scope});p=self.payload();p[6]=cert;data=cose_sign(leaf,p);out=ctypes.create_string_buffer(32);version=ctypes.c_uint();self.assertEqual(self.lib.signed_manifest(data,len(data),out,ctypes.byref(version)),expected)
    def test_missing_binding_rejected(self):
        p=self.payload();del p[9];self.assertEqual(self.accepted(p),0)
    def test_wrong_shared_build_rejected(self):
        p=self.payload();p[9]=bytes(32);self.assertEqual(self.accepted(p),0)
    def test_wrong_vector_copy_rejected(self):
        p=self.payload();p[8]=768;self.assertEqual(self.accepted(p),0)
    def test_wrong_abi_rejected(self):
        p=self.payload();p[7]=2;self.assertEqual(self.accepted(p),0)
    def test_image_header_copy_matches_the_signed_vector_prefix(self):
        import struct
        from native_fixtures import image
        for copied in (256,512,768,1024,0x2800):
            raw=bytearray(image(0xd000));struct.pack_into('<I',raw,12,0x880000+copied//16);raw=bytes(raw);p=self.payload();p[5]=hashlib.sha256(raw).digest();signature=cose_sign(self.key,p);record=b'SIG1'+struct.pack('<I',len(signature))+signature;self.lib.host_load(0x7000,record,len(record));self.lib.host_load(0x9000,raw,len(raw));self.assertEqual(self.lib.verified_boot(),int(copied==512),copied)
if __name__=='__main__':unittest.main()
