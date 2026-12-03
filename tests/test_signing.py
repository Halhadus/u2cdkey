#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host authorization checks match the shared-root application contract."""
import hashlib,json,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import sign
class SigningTests(unittest.TestCase):
    def setUp(self):
        self.key=ec.derive_private_key(1,ec.SECP256R1());image=bytearray(0xd000);image[12:14]=b'\x20\0';self.image=bytes(image);self.identity=b'\x42'+bytes(31);self.payload={1:1,2:1,3:0x9000,4:len(image),5:hashlib.sha256(image).digest(),7:3,8:512,9:self.identity}
    def verify(self,payload,expected=None,image=None):return sign.verify(sign.cose_sign(self.key,payload),image or self.image,self.key.public_key(),expected)
    def test_matching_shared_identity_and_vector_prefix(self):self.assertEqual(self.verify(self.payload,self.identity),1)
    def test_missing_malformed_or_foreign_identity_rejected(self):
        for identity in (None,bytes(31),bytes(33),'42',bytes(32)):
            with self.subTest(identity=identity):
                payload=dict(self.payload)
                if identity is None:del payload[9]
                else:payload[9]=identity
                with self.assertRaisesRegex(ValueError,'identity'):self.verify(payload,self.identity)
    def test_only_the_shared_vector_prefix_is_accepted(self):
        image=bytearray(self.image);image[12:14]=b'\x10\0';payload={**self.payload,5:hashlib.sha256(image).digest(),8:256}
        with self.assertRaisesRegex(ValueError,'prefix'):self.verify(payload,image=bytes(image))
    def test_delegated_signer_still_requires_matching_shared_identity(self):
        leaf=ec.derive_private_key(2,ec.SECP256R1());public=leaf.public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)[1:];cert=sign.cose_sign(self.key,{1:1,2:1,3:public,4:0x9000,5:0xd000});payload={**self.payload,6:cert};signature=sign.cose_sign(leaf,payload)
        self.assertEqual(sign.verify(signature,self.image,self.key.public_key(),self.identity),1)
        with self.assertRaisesRegex(ValueError,'identity'):sign.verify(signature,self.image,self.key.public_key(),bytes(32))
    def test_full_image_composition_rejects_a_signature_for_other_root_services(self):
        import full_flash
        with tempfile.TemporaryDirectory() as name:
            folder=Path(name);(folder/'root').mkdir();(folder/'root/image.bin').write_bytes(b'root');(folder/'bundle.bin').write_bytes(self.image);(folder/'application.cose').write_bytes(sign.cose_sign(self.key,self.payload));(folder/'public.pem').write_bytes(self.key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo));(folder/'backup.bin').write_bytes(b'\xff'*0x20000);public=self.key.public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)[1:]
            meta={'shared_build_id':bytes(32).hex(),'owner_public_key':public.hex(),'images':{'root':{'sha256':hashlib.sha256(b'root').hexdigest()}}};(folder/'manifest.json').write_text(json.dumps(meta));args=['full_flash.py','compose','--base-dump',str(folder/'backup.bin'),'--build',str(folder),'--signature',str(folder/'application.cose'),'--public',str(folder/'public.pem'),'--output',str(folder/'flash.bin')]
            with patch.object(sys,'argv',args):
                with self.assertRaisesRegex(ValueError,'identity'):full_flash.main()
                self.assertFalse((folder/'flash.bin').exists());meta['shared_build_id']=self.identity.hex();(folder/'manifest.json').write_text(json.dumps(meta))
                with patch('builtins.print'):full_flash.main()
            self.assertEqual(len((folder/'flash.bin').read_bytes()),0x20000);self.assertEqual((folder/'flash.bin').read_bytes()[0x16000:0x1e000],b'\xff'*0x8000)
    def cli(self,folder):
        args=['sign.py','sign','--key',str(folder/'private.pem'),'--image',str(folder/'bundle.bin'),'--version','1','--output',str(folder/'application.cose')]
        with patch.object(sys,'argv',args),patch('builtins.print'):sign.main()
    def test_cli_checks_build_metadata_before_requesting_a_private_key(self):
        with tempfile.TemporaryDirectory() as name:
            folder=Path(name);(folder/'bundle.bin').write_bytes(self.image)
            with patch.object(sign.getpass,'getpass') as prompt:
                with self.assertRaises(FileNotFoundError):self.cli(folder)
                for meta in ({'common_runtime':True,'shared_build_id':self.identity.hex(),'bundle_sha256':'wrong'},{'common_runtime':False,'shared_build_id':self.identity.hex(),'bundle_sha256':hashlib.sha256(self.image).hexdigest()}):
                    (folder/'manifest.json').write_text(json.dumps(meta))
                    with self.assertRaisesRegex(ValueError,'manifest'):self.cli(folder)
                prompt.assert_not_called();self.assertFalse((folder/'application.cose').exists())
    def test_cli_signs_the_matching_build_identity(self):
        with tempfile.TemporaryDirectory() as name:
            folder=Path(name);(folder/'bundle.bin').write_bytes(self.image);(folder/'manifest.json').write_text(json.dumps({'common_runtime':True,'shared_build_id':self.identity.hex(),'bundle_sha256':hashlib.sha256(self.image).hexdigest()}));(folder/'private.pem').write_bytes(self.key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.BestAvailableEncryption(b'test-passphrase')))
            with patch.object(sign.getpass,'getpass',return_value='test-passphrase'):self.cli(folder)
            self.assertEqual(sign.verify((folder/'application.cose').read_bytes(),self.image,self.key.public_key(),self.identity),1)
if __name__=='__main__':unittest.main(verbosity=2)
