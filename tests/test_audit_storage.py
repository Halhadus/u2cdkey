#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import contextlib,ctypes,hashlib,io,sys,tempfile,unittest
from pathlib import Path
from build_host import build,ROOT
sys.path.insert(0,str(ROOT/'tools'))
import archive,support,test_archive,test_protocols as v
from test_functional_tools import Device
from functional_test import FunctionalTest
from fido2.ctap2 import ClientPin,CredentialManagement
class AuditStorageTests(unittest.TestCase):
    setUpClass=classmethod(test_archive.ArchiveTests.setUpClass.__func__)
    setUp=test_archive.ArchiveTests.setUp
    client=test_archive.ArchiveTests.client
    record=test_archive.ArchiveTests.record
    package=test_archive.ArchiveTests.package
    import_rows=test_archive.ArchiveTests.import_rows
    assertion=test_archive.ArchiveTests.assertion
    def store_state(self):
        out=ctypes.create_string_buffer(16);self.assertEqual(self.lib.storage_credential_state(out),1);return out.raw
    def test_empty_abort_does_not_rewrite_prior_import(self):
        rows=[self.record(128)[0] for _ in range(8)];self.import_rows(rows);before=self.store_state();programs=self.lib.host_program_count();self.assertEqual(self.lib.storage_import_begin(),1);self.lib.storage_import_abort();self.assertLessEqual(self.lib.host_program_count()-programs,3);self.assertEqual(self.store_state(),before);self.assertEqual(self.lib.credential_count(),8);self.lib.host_reboot();self.assertEqual(self.store_state(),before)
        for row in rows:self.assertion(row)
    def test_following_import_commit_power_cuts_keep_original_credentials(self):
        rows=[self.record(128)[0] for _ in range(2)];new=self.record(255)[0];body=archive.encode([{'test':b'previous import'}]);blob=body+hashlib.sha256(body).digest()[:16];self.import_rows(rows+[{0:1,1:0,2:len(blob),3:blob}])
        for i in range(70):self.lib.host_set_counter(i*64);self.assertEqual(self.lib.storage_commit(),1)
        snapshot=v.flash(self.lib,0x16000,0x8000)
        for budget in (*range(0,1100,16),4095,4096,5000,8000,12000):
            self.lib.host_budget(ctypes.c_long(-1));self.lib.host_load(0x16000,snapshot,len(snapshot));self.lib.host_reboot();before=self.store_state();h,key,encrypted=self.package([new]);client=self.client();client.begin(h,key,1);client.request(4,encrypted[0][2]);self.lib.host_budget(ctypes.c_long(budget));self.lib.storage_import_finish();self.lib.host_reboot();self.assertTrue(self.lib.host_storage_ok(),budget);self.assertIn(self.lib.credential_count(),(2,3),budget)
            if self.lib.credential_count()==2:self.assertEqual(self.store_state(),before,budget)
            else:self.assertNotEqual(self.store_state(),before,budget)
            self.assertEqual(self.ctap.send_cbor(12,{1:1984,3:0})[1],blob)
            for row in rows:self.assertion(row)
            if self.lib.credential_count()==3:self.assertion(new)
    def test_normalized_maximum_record_survives_reboot_gc_update_and_reexport(self):
        row,_=self.record(1023);row.update({2:'r'*253,3:bytes(64),4:'n'*64,5:'d'*64,8:bytes(64),14:'s'*64});self.import_rows([row]);before=self.store_state();other,_=self.record(128);self.import_rows([other]);self.assertNotEqual(self.store_state(),before)
        for i in range(100):self.lib.host_set_counter(i*64);self.assertEqual(self.lib.storage_commit(),1)
        self.lib.host_reboot();self.assertion(row);self.assertion(other);before=self.store_state();pin=ClientPin(self.ctap);token=pin.get_pin_token('123456',ClientPin.PERMISSION.CREDENTIAL_MGMT);CredentialManagement(self.ctap,pin.protocol,token).update_user_info({'type':'public-key','id':row[1]},{'id':row[3],'name':'u'*64,'displayName':row[5]});row[4]='u'*64;self.assertNotEqual(self.store_state(),before);self.lib.host_reboot();client=self.client();h=archive.header(2);key=bytes(32);client.begin(h,key,0);encrypted=[[archive.PROTECTED,{5:h[4]+i.to_bytes(4,'big')},client.request(3)[1]] for i in range(2)];client.close(True);actual=archive.decrypt({1:archive.encode(h),2:encrypted},h,key);self.assertEqual({x[1]:x for x in actual},{x[1]:x for x in (row,other)})
    def test_capacity_uses_actual_profile_with_long_existing_ids(self):
        rows=[self.record(1023)[0] for _ in range(12)];self.import_rows(rows)
        def reboot(device):self.lib.host_reboot();return Device()
        with tempfile.TemporaryDirectory() as name:
            suite=FunctionalTest(Device(),'123456',Path(name)/'journal.json',{'checks':{}},capacity=64,pause=lambda n:self.lib.host_advance(int(n*1000)),restart=reboot);suite.prepare()
            with contextlib.redirect_stdout(io.StringIO()):report=suite.capacity_test()
            self.assertTrue(report['profile_store_full']);self.assertGreater(report['created_and_independently_verified'],0);self.assertLess(report['created_and_independently_verified'],report['maximum_remaining_estimate']);suite.cleanup()
        self.assertEqual(self.lib.credential_count(),12)
        for row in rows:self.assertion(row)
if __name__=='__main__':unittest.main(verbosity=2)
