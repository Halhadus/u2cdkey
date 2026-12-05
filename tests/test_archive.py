#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import ctypes,hashlib,json,os,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec,ed25519
from fido2.ctap import CtapError
from fido2.ctap2 import Ctap2,ClientPin,Config,CredentialManagement
from build_host import build,ROOT
sys.path.insert(0,str(ROOT/'tools'))
import archive,support
from test_client import Device
class ArchiveTests(unittest.TestCase):
    def test_deleted_slot_import_abort_preserves_store_state(self):
        import test_protocols as v
        self.lib.host_init();a,_,_=v.registration(uid=b'a',rk=True);b,_,_=v.registration(uid=b'b',rk=True);v.setpin();tok=v.token(permissions=4,rp=None);support.decoded(v.management(tok,7,{2:{'type':'public-key','id':a},3:{'id':b'a','name':'updated'}}))
        def state():
            out=ctypes.create_string_buffer(16);self.assertEqual(self.lib.storage_credential_state(out),1);return out.raw
        before=state();support.decoded(v.management(tok,6,{2:{'type':'public-key','id':b}}));deleted=state();self.assertNotEqual(before,deleted);snapshot=v.flash(self.lib,0x16000,0x8000)
        for reboot in (False,True):
            row,_=self.record();h,key,records=self.package([row]);client=self.client();client.begin(h,key,1);client.request(4,records[0][2]);self.assertEqual(state(),deleted)
            if reboot:self.lib.host_reboot()
            else:client.close(False)
            self.assertEqual(state(),deleted);self.assertEqual(self.lib.credential_count(),1);self.lib.host_reboot();self.assertEqual(state(),deleted)
        for budget in (0,1,4,12,16,19,20,32,64,128,512,4096):
            self.lib.host_budget(ctypes.c_long(-1));self.lib.host_load(0x16000,snapshot,len(snapshot));self.lib.host_reboot();self.lib.host_budget(ctypes.c_long(budget));self.lib.storage_import_begin();self.lib.host_budget(ctypes.c_long(-1));self.lib.host_reboot();self.assertTrue(self.lib.host_storage_ok());self.assertEqual(state(),deleted)
    @classmethod
    def setUpClass(cls):cls.lib=ctypes.CDLL(str(build()));support.LIB=cls.lib
    def setUp(self):
        self.lib.host_init();self.ctap=Ctap2(Device());ClientPin(self.ctap).set_pin('123456')
    def client(self):return archive.ArchiveClient(Device(),'123456')
    def record(self,length=16,algorithm=-7):
        key=ec.generate_private_key(ec.SECP256R1()) if algorithm==-7 else ed25519.Ed25519PrivateKey.generate();item={'type':'passkey','credential_id':archive.b64(os.urandom(length)),'rp_id':'archive.invalid','user_handle':archive.b64(os.urandom(16)),'user_name':'user','display_name':'User','rp_name':'Archive','key':archive.b64(key.private_bytes(serialization.Encoding.DER,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())),'hmac_credentials':archive.b64(os.urandom(64)),'large_blob_key':archive.b64(os.urandom(32)),'cred_blob':archive.b64(bytes(range(64))),'backup_eligible':True,'counter':0};return archive.from_json(item),key
    def package(self,rows):
        h=archive.header(len(rows));key=os.urandom(32);return h,key,[archive.seal(h,key,i,archive.encode(row)) for i,row in enumerate(rows)]
    def import_rows(self,rows):
        h,key,records=self.package(rows);client=self.client();client.begin(h,key,1)
        for row in records:client.request(4,row[2])
        client.close(True)
    def test_empty_user_handle_round_trip_and_reboot(self):
        row,_=self.record(16,-8);row[3]=b'';self.import_rows([row]);self.lib.host_reboot();result,_=self.assertion(row);self.assertEqual(result.user['id'],b'');self.assertEqual(archive.from_json(archive.to_json(row)),row)
    def test_same_external_id_across_rps_uses_authorized_scope(self):
        import test_protocols as v
        for protocol in (1,2):
            with self.subTest(protocol=protocol):
                self.setUp();first,_=self.record();first[2]='first.invalid';second={**first,2:'second.invalid',3:b'second'};self.import_rows([first,second]);descriptor={'type':'public-key','id':first[1]};params={2:descriptor,3:{'id':second[3],'name':'updated'}}
                token=v.token(p=protocol,permissions=4,rp=None);self.assertEqual(v.management(token,6,{2:descriptor},protocol),b'\2');self.assertEqual(v.management(token,7,params,protocol),b'\2');self.assertEqual(self.lib.credential_count(),2)
                token=v.token(p=protocol,permissions=4,rp='second.invalid');support.decoded(v.management(token,7,params,protocol));rows=support.decoded(v.management(token,4,{1:hashlib.sha256(b'second.invalid').digest()},protocol));self.assertEqual(rows[6]['name'],'updated');support.decoded(v.management(token,6,{2:descriptor},protocol));self.assertEqual(self.lib.credential_count(),1)
                token=v.token(p=protocol,permissions=4,rp='second.invalid');self.assertEqual(v.management(token,6,{2:descriptor},protocol),b'\x33');self.lib.host_reboot();self.assertTrue(self.lib.host_storage_ok());result,_=self.assertion(first);self.assertEqual(result.credential['id'],first[1])
    def assertion(self,record):
        pin=ClientPin(self.ctap);token=pin.get_pin_token('123456',ClientPin.PERMISSION.GET_ASSERTION,record[2]);h=hashlib.sha256(os.urandom(16)).digest();result=self.ctap.get_assertion(record[2],h,[{'type':'public-key','id':record[1]}],pin_uv_param=pin.protocol.authenticate(token,h),pin_uv_protocol=2);return result,h
    def test_imported_identifiers_algorithms_and_signature_binding(self):
        for length,algorithm in ((16,-7),(64,-8),(256,-7),(1023,-8)):
            record,key=self.record(length,algorithm);self.import_rows([record]);result,h=self.assertion(record);self.assertEqual(result.credential['id'],record[1]);self.assertEqual(result.auth_data.counter,0);self.assertEqual(result.auth_data[32]&24,24)
            if algorithm==-7:
                from cryptography.hazmat.primitives import hashes
                key.public_key().verify(result.signature,result.auth_data+h,ec.ECDSA(hashes.SHA256()))
            else:key.public_key().verify(result.signature,result.auth_data+h)
        self.lib.host_reboot();self.assertEqual(self.lib.credential_count(),4)
    def test_native_export_import_preserves_keys_ids_and_extension_secrets(self):
        client=self.client();client.request(1,b'\1');pin=ClientPin(self.ctap);token=pin.get_pin_token('123456',ClientPin.PERMISSION.MAKE_CREDENTIAL,'archive.invalid');h=bytes(32);created=self.ctap.make_credential(h,{'id':'archive.invalid'},{'id':b'user'},[{'alg':-7,'type':'public-key'}],extensions={'hmac-secret':True,'largeBlobKey':True},options={'rk':True},pin_uv_param=pin.protocol.authenticate(token,h),pin_uv_protocol=2);cid=created.auth_data.credential_data.credential_id
        client=self.client();header=archive.header(1);key=os.urandom(32);client.begin(header,key,0);cipher=client.request(3)[1];client.close(True);value={1:archive.encode(header),2:[[archive.PROTECTED,{5:header[4]+bytes(4)},cipher]]};record=archive.decrypt(value,header,key)[0];self.assertEqual(record[1],cid);self.assertEqual(record[9],created.large_blob_key);self.assertEqual(len(record[8]),64)
        self.lib.host_init();ClientPin(self.ctap).set_pin('123456');self.import_rows([record]);result,h=self.assertion(record);created.auth_data.credential_data.public_key.verify(result.auth_data+h,result.signature)
    def test_tampered_or_reordered_record_aborts_the_whole_import(self):
        rows=[self.record()[0],self.record()[0]];header,key,encrypted=self.package(rows);client=self.client();client.begin(header,key,1);client.request(4,encrypted[0][2]);self.assertEqual(self.lib.credential_count(),0)
        with self.assertRaises(CtapError):client.request(4,encrypted[0][2])
        self.assertEqual(self.lib.credential_count(),0);self.lib.host_reboot();self.assertEqual(self.lib.credential_count(),0)
    def test_truncated_import_cannot_commit_and_abort_is_recoverable(self):
        rows=[self.record()[0],self.record()[0]];header,key,encrypted=self.package(rows);client=self.client();client.begin(header,key,1);client.request(4,encrypted[0][2])
        with self.assertRaises(CtapError):client.close(True)
        client.close(False);self.assertEqual(self.lib.credential_count(),0);self.import_rows(rows);self.assertEqual(self.lib.credential_count(),2)
    def test_duplicate_import_preserves_existing_credentials(self):
        record,_=self.record();self.import_rows([record]);header,key,rows=self.package([record]);client=self.client();client.begin(header,key,1)
        with self.assertRaises(CtapError):client.request(4,rows[0][2])
        self.assertEqual(self.lib.credential_count(),1);self.assertion(record)
    def test_timeout_and_reboot_discard_uncommitted_keys(self):
        record,_=self.record();header,key,rows=self.package([record]);client=self.client();client.begin(header,key,1);client.request(4,rows[0][2]);self.lib.host_advance(30001)
        with self.assertRaises(CtapError):client.close(True)
        self.assertEqual(self.lib.credential_count(),0);self.lib.host_reboot();self.assertEqual(self.lib.credential_count(),0)
    def test_permission_mac_and_header_binding(self):
        client=self.client()
        with self.assertRaises(CtapError):self.ctap.send_cbor(0x50,{1:1,2:b'\1',3:2,4:bytes(32)})
        self.assertFalse(client.request(0)[1]);record,_=self.record();header,key,rows=self.package([record]);client.begin(header,key,1);bad=bytearray(rows[0][2]);bad[-1]^=1
        with self.assertRaises(CtapError):client.request(4,bytes(bad))
        self.assertEqual(self.lib.credential_count(),0)
    def test_vendor_discovery_and_authenticated_policy(self):
        info=self.ctap.get_info();self.assertIn(archive.VENDOR,info.vendor_prototype_config_commands);self.assertEqual(info.max_msg_size,2048);self.assertEqual(info.max_cred_id_length,1023);self.assertEqual(info.max_cred_blob_length,64)
        pin=ClientPin(self.ctap);token=pin.get_pin_token('123456',ClientPin.PERMISSION.AUTHENTICATOR_CFG);params={1:archive.VENDOR,2:True};message=b'\xff'*32+b'\x0d\xff'+archive.encode(params);self.ctap.send_cbor(13,{1:255,2:params,3:2,4:pin.protocol.authenticate(token,message)});self.assertTrue(self.client().request(0)[1])
    def test_large_blob_and_credentials_share_the_final_commit(self):
        record,_=self.record();content=archive.encode([{'test':bytes(range(256))*8}]);blob=content+hashlib.sha256(content).digest()[:16];rows=[record]+[{0:1,1:i,2:len(blob),3:blob[i:i+512]} for i in range(0,len(blob),512)];header,key,encrypted=self.package(rows);client=self.client();client.begin(header,key,1)
        for row in encrypted:client.request(4,row[2])
        self.assertEqual(self.lib.credential_count(),0);self.assertEqual(client.request(0)[7],17);client.close(True);self.assertEqual(self.lib.credential_count(),1);self.assertEqual(self.client().request(0)[7],len(blob));self.lib.host_reboot();self.assertEqual(self.lib.credential_count(),1);self.assertEqual(self.client().request(0)[7],len(blob))
    def test_blob_and_pending_credentials_disappear_after_interrupted_import(self):
        record,_=self.record();content=archive.encode([{'test':b'blob'}]);blob=content+hashlib.sha256(content).digest()[:16];header,key,encrypted=self.package([record,{0:1,1:0,2:len(blob),3:blob}]);client=self.client();client.begin(header,key,1)
        for row in encrypted:client.request(4,row[2])
        self.lib.host_reboot();self.assertEqual(self.lib.credential_count(),0);self.assertEqual(self.client().request(0)[7],17)
    def test_commit_read_failure_blocks_storage_until_validated_reboot(self):
        record,_=self.record();content=archive.encode([{'test':b'blob'}]);blob=content+hashlib.sha256(content).digest()[:16];h,key,encrypted=self.package([record,{0:1,1:0,2:len(blob),3:blob}]);client=self.client();client.begin(h,key,1)
        for row in encrypted:client.request(4,row[2])
        self.lib.host_read_fault(0x1c000,0x2000)
        try:
            with self.assertRaises(CtapError) as error:client.close(True)
            self.assertEqual(int(error.exception.code),0x7f);self.assertFalse(self.lib.host_storage_ok())
            with self.assertRaises(CtapError):self.assertion(record)
        finally:self.lib.host_read_fault(0,0)
        self.lib.host_reboot();self.assertTrue(self.lib.host_storage_ok());self.assertEqual(self.lib.credential_count(),1);self.assertEqual(self.client().request(0)[7],len(blob));self.assertion(record)
    def test_management_updates_keep_external_id_and_secrets(self):
        record,_=self.record(1023);self.import_rows([record]);pin=ClientPin(self.ctap);token=pin.get_pin_token('123456',ClientPin.PERMISSION.CREDENTIAL_MGMT);manager=CredentialManagement(self.ctap,pin.protocol,token);manager.update_user_info({'id':record[1],'type':'public-key'},{'id':record[3],'name':'updated'});result,h=self.assertion(record);self.assertEqual(result.credential['id'],record[1]);self.lib.host_reboot();self.assertion(record)
    def test_device_bound_counter_remains_persistent(self):
        import test_protocols as v
        token=v.token(permissions=1,rp='example.com');cid,_,_=v.registration(rk=True,tok=token);token=v.token(permissions=2,rp='example.com');first=v.dec(v.assertion(cid,tok=token)[0])[2];self.assertEqual(first[32]&24,0);self.assertGreater(int.from_bytes(first[33:37],'big'),0)
    def test_portable_es256_uses_zero_counter_through_ctap1(self):
        from fido2.ctap1 import Ctap1
        from fido2.hid import CAPABILITY,CTAPHID
        record,key=self.record(64);record[11]=1;self.import_rows([record])
        class Legacy(Device):
            @property
            def capabilities(self):return CAPABILITY.CBOR
            def call(self,cmd,data=b'',event=None,on_keepalive=None):return support.raw_call('u2f_request',data) if cmd==CTAPHID.MSG else super().call(cmd,data,event,on_keepalive)
        challenge=hashlib.sha256(b'portable u2f').digest();rp=hashlib.sha256(record[2].encode()).digest();answer=Ctap1(Legacy()).authenticate(challenge,rp,record[1]);public=key.public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint);answer.verify(rp,challenge,public);self.assertEqual(answer.counter,0)
        from fido2.ctap1 import ApduError
        for length in (1,16,128,255):
            record,key=self.record(length);record[11]=1;self.import_rows([record]);answer=Ctap1(Legacy()).authenticate(challenge,rp,record[1]);public=key.public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint);answer.verify(rp,challenge,public);self.assertEqual(answer.counter,0)
            with self.assertRaises(ApduError) as error:Ctap1(Legacy()).authenticate(challenge,rp,record[1],check_only=True)
            self.assertEqual(error.exception.code,0x6985)
    def test_installed_archive_workflow_uses_the_same_native_handlers(self):
        from archive_test import run
        from test_interop import InteropDevice
        def reset(device):self.lib.host_init();return InteropDevice()
        with tempfile.TemporaryDirectory() as name:
            report={'checks':{}};run(InteropDevice(),reset,report,Path(name),continuation=lambda device:(self.lib.host_reboot(),InteropDevice())[1]);self.assertTrue(all(row['passed'] for row in report['checks'].values()));self.assertEqual(self.lib.credential_count(),0)
    def test_import_rejects_unknown_fields_and_mismatched_public_key(self):
        record,_=self.record()
        for changed in ({**record,17:b'unknown'},{**record,16:bytes(len(record[16]))},{**record,15:1},{**record,13:False}):
            with self.assertRaises(CtapError):self.import_rows([changed])
            self.assertEqual(self.lib.credential_count(),0)
    def test_atomic_commit_power_cuts_publish_all_or_none(self):
        import test_protocols as v
        records=[self.record()[0],self.record()[0]];snapshot=v.flash(self.lib,0x16000,0x8000)
        for budget in (0,1,4,8,16,32,63,64,80,96,128,512,4096):
            self.lib.host_load(0x16000,snapshot,len(snapshot));self.lib.host_reboot();client=self.client();h,key,rows=self.package(records);client.begin(h,key,1)
            for row in rows:client.request(4,row[2])
            self.lib.host_budget(ctypes.c_long(budget))
            try:client.close(True)
            except CtapError:pass
            self.lib.host_reboot();self.assertTrue(self.lib.host_storage_ok(),budget);self.assertIn(self.lib.credential_count(),(0,2),budget)
    def test_imported_long_id_survives_gc_and_reexport(self):
        record,_=self.record(1023);self.import_rows([record])
        for i in range(180):self.lib.host_set_counter(i*64);self.assertEqual(self.lib.storage_commit(),1)
        self.lib.host_reboot();self.assertion(record);client=self.client();h=archive.header(1);key=os.urandom(32);client.begin(h,key,0);cipher=client.request(3)[1];client.close(True);value={1:archive.encode(h),2:[[archive.PROTECTED,{5:h[4]+bytes(4)},cipher]]};self.assertEqual(archive.decrypt(value,h,key)[0],record)
    def test_later_credential_only_import_keeps_restored_large_blob(self):
        record,_=self.record();content=archive.encode([{'test':b'blob'}]);blob=content+hashlib.sha256(content).digest()[:16];self.import_rows([record,{0:1,1:0,2:len(blob),3:blob}]);other,_=self.record(128);self.import_rows([other]);self.assertEqual(self.client().request(0)[7],len(blob));self.lib.host_reboot();self.assertEqual(self.client().request(0)[7],len(blob));self.assertion(record);self.assertion(other)
    def test_import_retains_distinct_rp_names_and_maximum_metadata(self):
        one,_=self.record(1023);one.update({2:'x'*253,3:bytes(64),4:'a'*64,5:'b'*64,14:'c'*64});two,_=self.record();two.update({2:one[2],14:'other RP name'});self.import_rows([one,two]);self.lib.host_reboot();client=self.client();h=archive.header(2);key=os.urandom(32);client.begin(h,key,0);encrypted=[[archive.PROTECTED,{5:h[4]+i.to_bytes(4,'big')},client.request(3)[1]] for i in range(2)];client.close(True);actual=archive.decrypt({1:archive.encode(h),2:encrypted},h,key);self.assertEqual({row[1]:row for row in actual},{row[1]:row for row in (one,two)})
    def test_challenge_response_is_stable_and_separate_from_passkey_prf(self):
        first=self.client().request(6,b'challenge')[1];self.assertEqual(len(first),32);self.assertNotEqual(first,self.client().request(6,b'other')[1]);self.lib.host_reboot();self.assertEqual(first,self.client().request(6,b'challenge')[1]);self.lib.host_init();ClientPin(self.ctap).set_pin('123456');self.assertNotEqual(first,self.client().request(6,b'challenge')[1])
    def test_password_envelope_wrong_password_and_json_roundtrip(self):
        record,_=self.record();self.assertEqual(archive.from_json(archive.to_json(record)),record);header=archive.header(1);key=archive.key_for(header,'archive-passphrase');value={1:archive.encode(header),2:[archive.seal(header,key,0,archive.encode(record))]};self.assertEqual(archive.decrypt(value,header,key),[record])
        with self.assertRaises(Exception):archive.decrypt(value,header,archive.key_for(header,'wrong-passphrase'))
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'backup.u2ca';archive.save(path,archive.encode(value));self.assertEqual(path.stat().st_mode&0o777,0o600);self.assertEqual(archive.validate(path)[1],header)
if __name__=='__main__':unittest.main(verbosity=2)
