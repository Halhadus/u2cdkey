#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import hashlib,importlib.util,json,os,subprocess,sys,tempfile,unittest
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from config import BUILD
from unittest.mock import patch
from cryptography.hazmat.primitives import serialization
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
import sign,full_flash
from analyze_dump import analyze
from verify_build import verify
class ToolTests(unittest.TestCase):
    def test_local_key_signed_build_and_installer_plan(self):
        with tempfile.TemporaryDirectory(prefix='u2c-tool-test-') as tmp:
            folder=Path(tmp);private=folder/'private.pem';public=folder/'public.pem';password='test-local-signing-passphrase'
            with patch.object(sys,'argv',['sign.py','keygen','--private',str(private),'--public',str(public)]),patch('getpass.getpass',side_effect=[password,password]):sign.main()
            self.assertEqual(private.stat().st_mode&0o777,0o600);key=serialization.load_pem_private_key(private.read_bytes(),password.encode());owner=serialization.load_pem_public_key(public.read_bytes());self.assertEqual(key.public_key().public_numbers(),owner.public_numbers())
            out=folder/'build';subprocess.run([sys.executable,str(ROOT/'tools/build.py'),'--owner-public-key',str(public),'--output',str(out)],check=True);verify(out);image=(out/'bundle.bin').read_bytes();signature=folder/'image.cose'
            with patch.object(sys,'argv',['sign.py','sign','--key',str(private),'--image',str(out/'bundle.bin'),'--version','9','--output',str(signature)]),patch('getpass.getpass',return_value=password):sign.main()
            self.assertEqual(sign.verify(signature.read_bytes(),image,owner),9);bad=bytearray(image);bad[-1]^=1
            with self.assertRaises(ValueError):sign.verify(signature.read_bytes(),bad,owner)
            backup=folder/'original.bin';backup.write_bytes(b'\xff'*0x20000);Path(str(backup)+'.json').write_text(json.dumps({'target':'dongle','size':0x20000,'sha256':hashlib.sha256(backup.read_bytes()).hexdigest()}))
            subprocess.run([sys.executable,str(ROOT/'tools/install_lab.py'),'--lab-root',str(folder/'no-device-needed'),'--backup',str(backup),'--application',str(out/'bundle.bin'),'--signature',str(signature),'--public',str(public)],check=True)
            raw=owner.public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)[1:];self.assertIn(raw,(out/'root/image.bin').read_bytes())
            target=folder/'full.bin';packet=folder/'full-update.zip'
            with patch.object(sys,'argv',['full_flash.py','compose','--base-dump',str(backup),'--build',str(out),'--signature',str(signature),'--public',str(public),'--output',str(target)]):full_flash.main()
            self.assertEqual(target.read_bytes()[0x1e000:],backup.read_bytes()[0x1e000:]);self.assertEqual(target.read_bytes()[0x17000:0x1e000],b'\xff'*0x7000);self.assertEqual(len(target.read_bytes()),0x20000)
            with patch.object(sys,'argv',['full_flash.py','pack','--replace-all','--image',str(target),'--agent',str(out/'maintenance/image.bin'),'--key',str(private),'--version','9','--output',str(packet)]),patch('getpass.getpass',return_value=password):full_flash.main()
            manifest,agent,full,table,payload=full_flash.load_package(packet,owner);self.assertEqual(full,target.read_bytes());self.assertEqual(payload[2],9);self.assertTrue(full_flash.valid_agent(agent));self.assertEqual(len(table),1024);self.assertEqual(packet.stat().st_mode&0o777,0o600)
            with patch.object(sys,'argv',['full_flash.py','write','--package',str(packet),'--public',str(public)]),patch.object(full_flash,'Hid',side_effect=AssertionError('Plan must not access USB')):full_flash.main()
            preserve_packet=folder/'preserve-update.zip'
            with patch.object(sys,'argv',['full_flash.py','pack','--image',str(target),'--agent',str(out/'maintenance/image.bin'),'--key',str(private),'--version','10','--output',str(preserve_packet),'--preserve-state']),patch('getpass.getpass',return_value=password):full_flash.main()
            preserved=full_flash.load_package(preserve_packet,owner)[4];self.assertEqual((preserved[1],preserved[9],preserved[10],preserved[11]),(3,0x17000,0x7000,6))

    def test_delegated_signing_cli(self):
        from cryptography.hazmat.primitives.asymmetric import ec
        with tempfile.TemporaryDirectory(prefix='u2c-delegation-') as tmp:
            folder=Path(tmp);password='local-test-owner-passphrase'
            for name in ('root','update'):
                key=ec.generate_private_key(ec.SECP256R1());(folder/(name+'.pem')).write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.BestAvailableEncryption(password.encode())));(folder/(name+'-public.pem')).write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo))
            cert=folder/'certificate.cose';image=BUILD/'bundle.bin';packet=folder/'update.cose'
            for args in (['delegate','--key',str(folder/'root.pem'),'--public',str(folder/'update-public.pem'),'--generation','1','--output',str(cert)],['sign','--key',str(folder/'update.pem'),'--root-public',str(folder/'root-public.pem'),'--certificate',str(cert),'--image',str(image),'--version','1','--output',str(packet)]):
                with patch.object(sys,'argv',['sign.py',*args]),patch('getpass.getpass',return_value=password):sign.main()
            root=serialization.load_pem_public_key((folder/'root-public.pem').read_bytes());self.assertEqual(sign.verify(packet.read_bytes(),image.read_bytes(),root),1);self.assertLessEqual(len(packet.read_bytes()),512)
    def test_dump_metadata_validation(self):
        data=bytearray(b'\xff'*0x20000);data[8:12]=data[0x6008:0x600c]=b'KNLT';data[0x6002]=100;m={'target':'dongle','sha256':hashlib.sha256(data).hexdigest()};self.assertEqual(analyze(data,m)['application_version_byte'],100)
        m['sha256']='invalid'
        with self.assertRaises(ValueError):analyze(data,m)
if __name__=='__main__':unittest.main(verbosity=2)
