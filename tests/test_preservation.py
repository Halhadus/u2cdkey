#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from config import BUILD
import ctypes,hashlib,struct,sys,unittest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from build_host import ROOT,build
import support as t
import test_protocols as v
import test_extensions as modern
import test_full_flash as full
sys.path.insert(0,str(ROOT/'tools'))
import sign,full_flash
APP=BOOT=AGENT=None
ORDER=(*range(8,32),*range(1,8),0)
def packet(key,image,agent,version=10,preserve=False):
    table=full_flash.sector_hashes(image);m={1:3 if preserve else 2,2:version,3:0,4:0x20000,5:full.sh(image),6:full.sh(agent),7:len(agent),8:full.sh(table)}
    if preserve:m.update({9:0x16000,10:0x8000,11:1})
    return sign.cose_sign(key,m),table
class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.key=ec.generate_private_key(ec.SECP256R1());self.m,self.a,self.image,self.table=full.fixture(self.key);full.authority(BOOT,self.key)
    def test_repeated_staging_keeps_highest_authority_under_write_cuts(self):
        self.assertEqual(t.update(b'\7'+self.m),b'\0');saved=v.flash(BOOT,0,0x20000)
        for budget in (0,1,4095,4096,4100,4200,5000,8192,20000):
            BOOT.host_load(0,saved,len(saved));BOOT.host_reboot();BOOT.host_budget(ctypes.c_long(budget));t.update(b'\7'+self.m);BOOT.host_reboot();self.assertEqual(BOOT.full_pending(),1);self.assertEqual(t.update(b'\7'+full.fixture(self.key,version=9)[0]),b'\x27');self.assertEqual(t.update(b'\7'+self.m),b'\0')
    def test_nonroot_prefixes_keep_pending_floor_before_irreversible_root_phase(self):
        full.authority(AGENT,self.key);full.launch(AGENT,self.m,self.a);full.table_start(self.m,self.table)
        for index in range(8,32):
            t.LIB=AGENT;self.assertEqual(full.block(index,self.image),b'\0');snapshot=v.flash(AGENT,0,0x20000);full.authority(BOOT,self.key);BOOT.host_load(0,snapshot,len(snapshot));BOOT.host_reboot();BOOT.root_update_init(0);self.assertEqual(BOOT.root_should_stay(),1);self.assertEqual(BOOT.full_pending(),1);self.assertEqual(t.update(b'\7'+full.fixture(self.key,version=9)[0]),b'\x27')
    def test_old_pending_manifest_cannot_bind_new_agent_session(self):
        full.authority(AGENT,self.key);full.launch(AGENT,self.m,self.a);new_m=full.fixture(self.key,version=11)[0];record=b'FUL1'+struct.pack('<I',len(new_m))+new_m;AGENT.host_load(0x7000,record,len(record));self.assertEqual(t.update(b'\7'+self.m),b'\x27');self.assertEqual(t.update(b'\7'+new_m),b'\0')
class PreservationTests(unittest.TestCase):
    def setUp(self):
        self.key=ec.generate_private_key(ec.SECP256R1());self.a=(BUILD/'maintenance/image.bin').read_bytes();image=bytearray(full.fixture(self.key)[2]);image[0x16000:0x1e000]=b'\xff'*0x8000;self.image=bytes(image);self.m,self.table=packet(self.key,self.image,self.a,preserve=True)
    def prepared(self):full.authority(AGENT,self.key);full.launch(AGENT,self.m,self.a)
    def test_preserve_all_state_credentials_pin_pcmr_and_counter_in_place(self):
        v.init(APP);ids=[modern.register(uid=str(i).encode(),algorithm=-8 if i%2 else -7,extensions={'hmac-secret':True,'largeBlobKey':True,'credBlob':bytes(range(32))})[0] for i in range(5)];v.setpin();read_token=v.token(permissions=64,rp=None);state=v.flash(APP,0x16000,0x8000);counter=APP.host_counter();self.prepared();AGENT.host_load(0x16000,state,len(state));full.table_start(self.m,self.table)
        for i in ORDER:self.assertEqual(full.block(i,self.image),b'\0')
        self.assertEqual(v.flash(AGENT,0x16000,0x8000),state);self.assertEqual(t.update(b'\x0e'),b'\0'+full.sh(self.image)+full.sh(state));after=v.flash(AGENT,0x16000,0x8000);APP.host_load(0x16000,after,len(after));APP.host_reboot();t.LIB=APP;self.assertEqual(t.decoded(v.management(read_token,1))[1],5);self.assertTrue(APP.host_pin_set());self.assertGreaterEqual(APP.host_counter(),counter)
        for cid in ids:t.decoded(v.assertion(cid,tok=v.token())[0])
    def test_state_tamper_prevents_boot_header_commit(self):
        self.prepared();full.table_start(self.m,self.table)
        for i in ORDER:self.assertEqual(full.block(i,self.image),b'\0')
        AGENT.host_load(0x16000,b'changed',7);self.assertEqual(t.update(b'\x0e'),b'\x27');self.assertEqual(v.flash(AGENT,0,32),b'\xff'*32)
    def test_preserve_scope_is_signed_and_wrong_scope_rejected_before_erase(self):
        self.prepared();p=sign.cose_verify(self.m,self.key.public_key());p[9]=0x18000;bad=sign.cose_sign(self.key,p);before=v.flash(AGENT,0,0x20000);self.assertEqual(t.update(b'\7'+bad),b'\x27');self.assertEqual(v.flash(AGENT,0,0x20000),before)
    def test_preserve_retry_keeps_original_state_hash(self):
        self.prepared();state=v.flash(AGENT,0x16000,0x8000);full.table_start(self.m,self.table);full.block(8,self.image,False);AGENT.host_budget(ctypes.c_long(4200));self.assertEqual(t.update(b'\x0d'),b'\x7f');AGENT.host_budget(ctypes.c_long(-1));full.table_start(self.m,self.table)
        for i in ORDER:self.assertEqual(full.block(i,self.image),b'\0')
        self.assertEqual(t.update(b'\x0e'),b'\0'+full.sh(self.image)+full.sh(state))
class ConformanceTests(unittest.TestCase):
    def setUp(self):v.init(APP)
    def test_remaining_is_maximum_estimate_instead_of_worst_case_guarantee(self):
        self.assertEqual(APP.credential_remaining(),64);self.assertGreaterEqual(t.decoded(t.ctap(4))[20],22)
        for i in range(5):modern.register(uid=str(i).encode())
        self.assertEqual(APP.credential_remaining(),59);v.setpin();self.assertEqual(t.decoded(v.management(v.token(permissions=4,rp=None),1))[2],59);self.assertLess(t.decoded(t.ctap(4))[20],59)
    def test_undefined_permission_bits_are_ignored_without_granting_other_permissions(self):
        cid=modern.register(algorithm=-7,resident=False)[0];v.setpin()
        for permissions in (0x81,0x101,0x80000001,8):
            q,k=v.agree(2);request={1:2,2:9,3:q,6:v.encrypt(2,k,hashlib.sha256(b'123456').digest()[:16]),9:permissions,10:'example.com'};answer=t.ctap(6,request)
            if permissions==8:self.assertEqual(answer,b'\x40');continue
            token=v.decrypt(2,k,t.decoded(answer)[2]);self.assertEqual(v.assertion(cid,tok=token)[0][0],0x33);modern.register(uid=str(permissions).encode(),algorithm=-7,resident=False,token=token)
    def test_ga_rk_and_builtin_uv_options_and_always_uv_preflight(self):
        cid=modern.register(algorithm=-7)[0];request={1:'example.com',2:bytes(32),3:[{'type':'public-key','id':cid}],5:{'rk':False}};self.assertEqual(t.ctap(2,request),b'\x2b');request[5]={'uv':True};self.assertEqual(t.ctap(2,request),b'\x2c');v.setpin();t.decoded(v.config(v.token(permissions=32,rp=None),2));request[5]={'up':False};reply=t.decoded(t.ctap(2,request));self.assertEqual(reply[2][32]&5,0)
    def test_blob_size_errors_use_large_blob_storage_full(self):
        self.assertEqual(t.ctap(12,{2:b'',3:0,4:4097}),b'\x18');self.assertEqual(t.ctap(12,{2:b'',3:0,4:16}),b'\x02')
class CleanReinstallTests(unittest.TestCase):
    def test_owner_authorized_reinstall_clears_store_and_restarts_application_floor(self):
        key=ec.generate_private_key(ec.SECP256R1());bundle=(BUILD/'bundle.bin').read_bytes();agent=(BUILD/'maintenance/image.bin').read_bytes();raw=key.public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)[1:]
        v.init(APP);resident=modern.register()[0];nonresident=modern.register(uid=b'nr',resident=False)[0];v.setpin();old_master=ctypes.create_string_buffer(32);APP.host_master_key(old_master);state=v.flash(APP,0x16000,0x8000)
        full.authority(BOOT,key);self.assertEqual(t.update(b'\1'+t.signed_manifest(key,bundle,20)),b'\0');self.assertEqual(t.update(b'\1'+t.signed_manifest(key,bundle,1)),b'\x27')
        app_sig=t.signed_manifest(key,bundle,1);image=bytearray(b'\xff'*0x20000);image[0x7000:0x7008]=b'SIG1'+struct.pack('<I',len(app_sig));image[0x7008:0x7008+len(app_sig)]=app_sig;image[0x9000:0x9000+len(bundle)]=bundle;image[0x1e000:]=bytes(range(256))*32;image=bytes(image);manifest,_,_,table=full.fixture(key,image=image,agent=agent,version=21)
        self.assertEqual(t.update(b'\7'+manifest),b'\0');full.authority(AGENT,key);AGENT.host_load(0x16000,state,len(state));full.launch(AGENT,manifest,agent);full.table_start(manifest,table)
        for index in ORDER:self.assertEqual(full.block(index,image),b'\0')
        self.assertEqual(t.update(b'\x0e'),b'\0'+full.sh(image));written=v.flash(AGENT,0,0x20000);self.assertEqual(written,image);self.assertEqual(written[0x16000:0x1e000],b'\xff'*0x8000)
        BOOT.host_load(0,written,len(written));BOOT.host_reboot();BOOT.host_owner(raw);t.LIB=BOOT;self.assertTrue(BOOT.verified_boot());version=ctypes.c_uint();digest=ctypes.create_string_buffer(32);address=ctypes.c_uint();self.assertTrue(BOOT.root_manifest(ctypes.byref(version),digest,ctypes.byref(address)));self.assertEqual(version.value,1);self.assertEqual(t.update(b'\1bad'),b'\x27');self.assertEqual(t.update(b'\1'+t.signed_manifest(key,bundle,2)),b'\0')
        APP.host_load(0,written,len(written));APP.host_reboot();t.LIB=APP;self.assertFalse(APP.host_pin_set());self.assertEqual(APP.credential_count(),0);new_master=ctypes.create_string_buffer(32);APP.host_master_key(new_master);self.assertNotEqual(old_master.raw,new_master.raw)
        for cid in (resident,nonresident):self.assertEqual(v.assertion(cid)[0],b'\x2e')
if __name__=='__main__':
    APP=ctypes.CDLL(str(build()));BOOT=ctypes.CDLL(str(build(root=True)));AGENT=ctypes.CDLL(str(build(maintenance=True)));unittest.main(verbosity=2)
