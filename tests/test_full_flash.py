#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import ctypes,hashlib,json,struct,sys,tempfile,unittest,zipfile
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from config import BUILD
from unittest.mock import patch
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from build_host import build,ROOT
import support as t
import test_protocols as v
import test_extensions as modern
sys.path.insert(0,str(ROOT/'tools'))
import sign,full_flash
APP=BOOT=AGENT=None

def sh(data):return hashlib.sha256(data).digest()
def fixture(key,image=None,agent=None,version=10):
    image=image or bytes((i*13+i//4096)%256 for i in range(0x20000));agent=agent or (BUILD/'maintenance/image.bin').read_bytes();table=full_flash.sector_hashes(image);manifest=sign.cose_sign(key,{1:2,2:version,3:0,4:len(image),5:sh(image),6:sh(agent),7:len(agent),8:sh(table)});return manifest,agent,image,table

def authority(lib,key):v.init(lib);lib.host_owner(key.public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)[1:])
def launch(lib,manifest,agent):
    packet=b'FUL5'+struct.pack('<I',len(manifest))+manifest;lib.host_load(0x7000,packet,len(packet));lib.host_load(0x9000,agent,len(agent))
def table_start(manifest,table):
    if t.update(b'\7'+manifest)!=b'\0':raise AssertionError('Authorization rejected')
    for off in range(0,1024,256):
        if t.update(b'\x0a'+struct.pack('<I',off)+table[off:off+256])!=b'\0':raise AssertionError('Hash table rejected')
def block(index,image,commit=True):
    if t.update(b'\x0b'+struct.pack('<I',index))!=b'\0':raise AssertionError('Sector order rejected')
    data=image[index*4096:(index+1)*4096]
    for off in range(0,4096,256):
        if t.update(b'\x0c'+struct.pack('<I',off)+data[off:off+256])!=b'\0':raise AssertionError('Sector upload rejected')
    return t.update(b'\x0d') if commit else None

class TransactionTests(unittest.TestCase):
    def setUp(self):v.init(APP)
    def test_invalid_formats_do_not_replace_existing_or_allocate(self):
        cid,_,_,request=modern.register(algorithm=-7);request[11]=['packed',123];self.assertEqual(t.ctap(1,request),b'\x11');t.decoded(v.assertion(cid)[0]);request[3]['id']=b'other';self.assertEqual(t.ctap(1,request),b'\x11');self.assertEqual(t.decoded(v.assertion()[0]).get(5,1),1)
    def test_signing_failure_preserves_resident_credential(self):
        cid,_,_,request=modern.register(algorithm=-7);APP.host_sign_fault(1);self.assertNotEqual(t.ctap(1,request)[0],0);APP.host_sign_fault(0);APP.host_reboot();t.decoded(v.assertion(cid)[0]);self.assertEqual(t.decoded(v.assertion()[0]).get(5,1),1)

class FullRootTests(unittest.TestCase):
    def setUp(self):self.key=ec.generate_private_key(ec.SECP256R1());authority(BOOT,self.key);self.m,self.agent,self.image,self.table=fixture(self.key)
    def stage(self,m=None,agent=None):
        agent=agent or self.agent;self.assertEqual(t.update(b'\7'+(m or self.m)),b'\0')
        for off in range(0,len(agent),256):self.assertEqual(t.update(b'\10'+struct.pack('<I',off)+agent[off:off+256]),b'\0')
    def test_maintenance_upload_flushes_partial_final_sector(self):
        self.assertEqual(t.update(b'\7'+self.m),b'\0');before=BOOT.host_program_count();offset=0
        while offset<len(self.agent):
            size=min(253,len(self.agent)-offset);self.assertEqual(t.update(b'\10'+struct.pack('<I',offset)+self.agent[offset:offset+size]),b'\0');offset+=size
        self.assertEqual(BOOT.host_program_count()-before,(len(self.agent)+4095)//4096);self.assertEqual(v.flash(BOOT,0x9000,len(self.agent)),self.agent);self.assertEqual(t.update(b'\11'),b'\0')
    def test_wrong_owner_and_unsigned_never_erase(self):
        before=v.flash(BOOT,0,0x20000);self.assertEqual(t.update(b'\7bad'),b'\x27');self.assertEqual(t.update(b'\7'+fixture(ec.generate_private_key(ec.SECP256R1()))[0]),b'\x27');self.assertEqual(v.flash(BOOT,0,0x20000),before)
    def test_pending_reboot_blocks_normal_update_and_stays_recovery(self):
        self.assertEqual(t.update(b'\7'+self.m),b'\0');BOOT.host_reboot();BOOT.root_update_init(0);self.assertEqual(BOOT.root_should_stay(),1);self.assertEqual(t.update(b'\1'+t.signed_manifest(self.key,(BUILD/'bundle.bin').read_bytes(),11)),b'\x27');self.stage();self.assertEqual(t.update(b'\11'),b'\0')
    def test_corrupt_or_bad_header_agent_cannot_execute(self):
        bad=bytearray(self.agent);bad[-1]^=1;self.stage(agent=bytes(bad));self.assertEqual(t.update(b'\11'),b'\x27');bad=bytearray(self.agent);bad[12:16]=bytes(4);m=fixture(self.key,agent=bytes(bad),version=11)[0];self.stage(m,bytes(bad));self.assertEqual(t.update(b'\11'),b'\x27')
    def test_full_scope_owner_can_cross_delegation_floor_but_not_image_version(self):
        bundle=(BUILD/'bundle.bin').read_bytes();leaf=ec.generate_private_key(ec.SECP256R1());cert=sign.cose_sign(self.key,{1:1,2:7,3:leaf.public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)[1:],4:0x9000,5:0xe000});normal=sign.cose_sign(leaf,{1:1,2:20,3:0x9000,4:0xe000,5:sh(bundle),6:cert,7:2,8:(int.from_bytes(bundle[12:14],"little")*16)});self.assertEqual(t.update(b'\1'+normal),b'\0');self.assertEqual(t.update(b'\7'+self.m),b'\x27');self.assertEqual(t.update(b'\7'+fixture(self.key,version=20)[0]),b'\0')

class FullAgentTests(unittest.TestCase):
    def setUp(self):self.key=ec.generate_private_key(ec.SECP256R1());authority(AGENT,self.key);self.m,self.agent,self.image,self.table=fixture(self.key);launch(AGENT,self.m,self.agent)
    def test_staged_agent_and_pending_manifest_bind_authority(self):
        erases=sum(AGENT.host_erase_count(i) for i in range(32));other=bytearray(self.image);other[-1]^=1;self.assertEqual(t.update(b'\7'+fixture(self.key,image=bytes(other))[0]),b'\x27');AGENT.host_load(0x9000,b'\0',1);self.assertEqual(t.update(b'\7'+self.m),b'\x27');self.assertEqual(sum(AGENT.host_erase_count(i) for i in range(32)),erases)
    def test_unsigned_wrong_table_and_early_root_never_erase(self):
        before=v.flash(AGENT,0,0x20000);self.assertEqual(t.update(b'\7bad'),b'\x27');self.assertEqual(t.update(b'\7'+self.m),b'\0');bad=bytearray(self.table);bad[-1]^=1
        for off in range(0,1024,256):result=t.update(b'\x0a'+struct.pack('<I',off)+bytes(bad[off:off+256]))
        self.assertEqual(result,b'\x27');table_start(self.m,self.table);self.assertNotEqual(t.update(b'\x0b'+struct.pack('<I',0)),b'\0');self.assertEqual(v.flash(AGENT,0,0x20000),before)
    def test_bad_sector_hash_checked_before_erase(self):
        table_start(self.m,self.table);before=v.flash(AGENT,0,0x20000);bad=bytearray(self.image);bad[8*4096]^=1;self.assertEqual(block(8,bytes(bad)),b'\x27');self.assertEqual(v.flash(AGENT,0,0x20000),before);self.assertEqual(block(8,self.image),b'\0')
    def test_every_flash_byte_root_calibration_and_header_last(self):
        table_start(self.m,self.table);AGENT.host_load(8,b'KNLT',4)
        for index in (*range(8,32),*range(1,8),0):
            self.assertEqual(block(index,self.image),b'\0')
            if index>=8:self.assertEqual(v.flash(AGENT,8,4),b'KNLT')
            elif index:self.assertEqual(v.flash(AGENT,8,4),bytes(4))
        self.assertEqual(v.flash(AGENT,0,32),b'\xff'*32);self.assertEqual(v.flash(AGENT,32,0x20000-32),self.image[32:]);self.assertEqual(t.update(b'\x0e'),b'\0'+sh(self.image));self.assertEqual(v.flash(AGENT,0,0x20000),self.image);self.assertEqual(t.update(b'\4'),b'\0')
    def test_failed_write_retries_same_package_only_while_powered(self):
        table_start(self.m,self.table);block(8,self.image,False);AGENT.host_budget(ctypes.c_long(4200));self.assertEqual(t.update(b'\x0d'),b'\x7f');AGENT.host_budget(ctypes.c_long(-1));other=bytearray(self.image);other[-1]^=1;self.assertEqual(t.update(b'\7'+fixture(self.key,image=bytes(other),version=11)[0]),b'\x27');table_start(self.m,self.table);self.assertEqual(block(8,self.image),b'\0')
    def test_full_digest_mismatch_never_commits_boot_header(self):
        changed=sign.cose_verify(self.m,self.key.public_key());changed[5]=bytes(32);packet=sign.cose_sign(self.key,changed);launch(AGENT,packet,self.agent);table_start(packet,self.table)
        for index in (*range(8,32),*range(1,8),0):self.assertEqual(block(index,self.image),b'\0')
        self.assertEqual(t.update(b'\x0e'),b'\x27');self.assertEqual(v.flash(AGENT,0,32),b'\xff'*32)

class FullHostTests(unittest.TestCase):
    def test_attach_distinguishes_app_root_and_agent(self):
        class Device:
            def __init__(self,path):self.closed=False
            def update(self,p):return b'\x02'+bytes(10)
            def close(self):self.closed=True
        with patch.object(full_flash,'Hid',Device):
            with self.assertRaises(RuntimeError):full_flash.attach(None,2,0)
        class Root(Device):
            def update(self,p):return b'\x02\x01'+bytes(25)
        with patch.object(full_flash,'Hid',Root):self.assertFalse(full_flash.attach(None,2,0).closed)
        class Agent(Device):
            def update(self,p):return b'\x04'+bytes(10)
        with patch.object(full_flash,'Hid',Agent):self.assertFalse(full_flash.attach(None,4,0).closed)

    def test_archive_and_transfer_independent_device_model(self):
        key=ec.generate_private_key(ec.SECP256R1());m,a,image,table=fixture(key)
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'full.zip'
            with zipfile.ZipFile(path,'w') as z:
                for name,data in (('manifest.cose',m),('agent.bin',a),('flash.bin',image),('sectors.sha256',table)):z.writestr(name,data)
            self.assertEqual(full_flash.load_package(path,key.public_key())[:4],(m,a,image,table))
            with self.assertRaises(Exception):full_flash.load_package(path,ec.generate_private_key(ec.SECP256R1()).public_key())
        authority(AGENT,key);launch(AGENT,m,a)
        class Device:
            def update(self,data):
                r=t.update(data)
                if r[0]:raise RuntimeError(r.hex())
                return r[1:]
        full_flash.transfer(Device(),m,image,table);self.assertEqual(v.flash(AGENT,0,0x20000),image)

if __name__=='__main__':
    APP=ctypes.CDLL(str(build()));BOOT=ctypes.CDLL(str(build(root=True)));AGENT=ctypes.CDLL(str(build(maintenance=True)));unittest.main(verbosity=2)
