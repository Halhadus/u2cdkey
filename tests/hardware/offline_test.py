#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host workflow model, not a silicon test. Exercise the real Lab Program framing."""
import hashlib,json,os,struct,tempfile,unittest,zlib
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec,ed25519
from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes
import baseline as runner
ROOT=Path(__file__).resolve().parent
from paths import TARGET,HW_BUILD,BUILD,WORKSPACE
FIXTURES=json.loads((ROOT/'sha512-mock-fixtures.json').read_text())
class Model:
    mismatch=False;bad_chip=False;last=None
    def __init__(self,port,timeout=4):
        type(self).last=self;self.abi=7;self.ops=[];self.image=b'';self.counter=0;self.bank=bytes((i*7+i//4096)%256 for i in range(0xa000));self.flash=bytearray(bytes(range(256))*512);self.flash[0x6000:0x10000]=self.bank
        if self.mismatch:self.flash[0x6000+300]^=1
        self.modules={hashlib.sha256((p/'plugin.bin').read_bytes()).digest():p.name for p in (HW_BUILD).iterdir() if p.is_dir() and (p/'plugin.bin').exists()};self.ed={};L=2**252+27742317777372353535851937790883648493
        for seed,message in ((bytes.fromhex('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60'),b''),(hashlib.sha256(b'U2C public test seed').digest(),b'abc')):
            h=bytearray(hashlib.sha512(seed).digest());h[0]&=248;h[31]=(h[31]&63)|64;k=ed25519.Ed25519PrivateKey.from_private_bytes(seed);self.ed[int.from_bytes(h[:32],'little')%L]=k.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw);self.ed[int.from_bytes(hashlib.sha512(h[32:]+message).digest(),'little')%L]=k.sign(message)[:32]
    def info(self):return {'abi':7,'chip':0 if self.bad_chip else 0x5563fa00,'jedec':0x1160c8,'ram_size':32768}
    def close(self):pass
    def wait_ready(self,*args,**kwargs):return self.info()
    def read_flash(self,address,size):return bytes(self.flash[address:address+size])
    def read_memory(self,address,size):
        if (address,size)==(0x80060c,2):return b'\x70\x71'
        if (address,size)!=(0x80063e,2):raise AssertionError('Unexpected memory access')
        return bytes(2)
    def request(self,op,data=b''):
        self.ops.append(op)
        if op=='ping':return data
        if op in ('aes','aes_dma'):
            direction=int.from_bytes(data[:4],'little');cipher=Cipher(algorithms.AES(data[4:20]),modes.ECB());ctx=cipher.decryptor() if direction else cipher.encryptor();return ctx.update(data[20:])+ctx.finalize()
        if op=='native_load':
            offset=int.from_bytes(data[:4],'little');self.image=(self.image[:offset] if offset else b'')+data[4:];return struct.pack('<I',len(self.image))
        if op=='native_call':
            size,crc,arg=struct.unpack_from('<3I',data);assert size==len(self.image) and crc==zlib.crc32(self.image);name=self.modules[hashlib.sha256(self.image).digest()];data=data[12:]
            if name=='mapping':answer=struct.pack('<4I',0,0x7170,0x847000,0)+b''.join(struct.pack('<I',b>>8)+bytes(self.flash[b+0x7100:b+0x7110]) for mode in range(2) for b in (0,0x8000,0x9000))
            elif name=='trng':
                self.counter+=1;raw=b''.join(hashlib.sha256(bytes([self.counter,i])).digest() for i in range(6));answer=struct.pack('<4I',192,sum(x.bit_count() for x in raw),1,0x4400)+raw
            elif name=='p256':answer=bytes(4)+ec.derive_private_key(int.from_bytes(data,'big'),ec.SECP256R1()).public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)[1:]
            elif name=='modular':
                p,a,b=(int.from_bytes(data[i:i+32],'little') for i in (0,32,64));answer=bytes(4)+(a*b%p).to_bytes(32,'little')+pow(a,-1,p).to_bytes(32,'little')
            elif name=='edwards':answer=bytes(4)+self.ed[int.from_bytes(data,'little')]+bytes(32)
            elif name=='sha512':answer=bytes.fromhex(FIXTURES[hashlib.sha256(data).hexdigest()])
            else:raise AssertionError(name)
            return bytes(4)+struct.pack('<I',100)+answer
        if op=='reboot':self.image=b'';return b''
        raise AssertionError('Unexpected/possibly destructive operation '+op)
class WorkflowTests(unittest.TestCase):
    def test_complete_read_only_flow(self):
        with tempfile.TemporaryDirectory() as folder,patch.object(runner,'Client',Model):
            output=Path(folder)/'report.json';self.assertEqual(runner.run(None,output),0);report=json.loads(output.read_text());self.assertTrue(report['all_checks_passed']);self.assertTrue(report['mapping_units_256_bytes_confirmed']);self.assertFalse(report['hardware_boot_verified']);backup=Path(report['backup']['path']);self.assertEqual(backup.stat().st_mode&0o777,0o600);self.assertEqual(len(backup.read_bytes()),131072);self.assertTrue(report['checks']['lab_return']['result']['lab_restored']);self.assertEqual(Model.last.image,b'')
    def test_different_resident_build_needs_no_absolute_imports(self):
        class Different(Model):mismatch=True
        with tempfile.TemporaryDirectory() as folder,patch.object(runner,'Client',Different):
            output=Path(folder)/'report.json';self.assertEqual(runner.run(None,output),0);report=json.loads(output.read_text());self.assertFalse(report['resident_imports']['required']);self.assertIn('native_load',Different.last.ops);self.assertTrue(report['flash_unchanged']);self.assertTrue(report['checks']['lab_return']['passed'])
    def test_wrong_chip_stops_before_backup_and_upload(self):
        class Different(Model):bad_chip=True
        with tempfile.TemporaryDirectory() as folder,patch.object(runner,'Client',Different):
            output=Path(folder)/'report.json';self.assertEqual(runner.run(None,output),1);report=json.loads(output.read_text());self.assertIn('fatal',report);self.assertNotIn('backup',report);self.assertEqual(Different.last.ops,[])
class MappingEvidenceTests(unittest.TestCase):
    def sample(self):
        device=Model(None);expected=[bytes(device.flash[b+0x7100:b+0x7110]) for b in (0,0x8000,0x9000)];reply=struct.pack('<4I',0,0x7170,0x847000,0)+b''.join(struct.pack('<I',b>>8)+expected[k] for mode in range(2) for k,b in enumerate((0,0x8000,0x9000)));return device,reply
    def test_stale_cached_values_do_not_hide_invalidated_observations(self):
        device,reply=self.sample();reply=bytearray(reply);reply[20:36]=bytes(16);r=runner.decode_mapping(bytes(reply),device.flash,bytes(2),bytes(2));self.assertTrue(r['passed']);self.assertTrue(r['possible_stale_cache']);self.assertFalse(r['passes']['cached']['matched']);self.assertTrue(r['passes']['invalidated']['matched'])
    def test_failed_mapping_keeps_raw_evidence_in_final_report(self):
        with tempfile.TemporaryDirectory() as folder,patch.object(runner,'Client',Model),patch.object(runner,'decode_mapping',return_value={'passed':False,'distinguishable':True,'passes':{'invalidated':{'observed':'00','expected':'ff'}}}):
            output=Path(folder)/'report.json';self.assertEqual(runner.run(None,output),1);r=json.loads(output.read_text());self.assertEqual(r['checks']['ic_data_mapping']['result']['passes']['invalidated']['observed'],'00');self.assertFalse(r['mapping_units_256_bytes_confirmed']);self.assertTrue(r['checks']['lab_return']['passed'])
if __name__=='__main__':unittest.main(verbosity=2)
