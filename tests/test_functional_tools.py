#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""The installed-device workflow through python-fido2 and real native CTAP/U2F handlers."""
import ctypes,json,tempfile,unittest
from pathlib import Path
from unittest.mock import Mock,patch
from fido2.hid import CTAPHID
from fido2.ctap2 import ClientPin
from build_host import build
import support
from test_device_tools import NativeDevice
from functional_test import FunctionalTest,restart_application
from fido2.ctap2.blob import LargeBlobs

class Device(NativeDevice):
    def call(self,cmd,data=b'',event=None,on_keepalive=None):
        if cmd==CTAPHID.MSG:return support.raw_call('u2f_request',data)
        return super().call(cmd,data,event,on_keepalive)
    def close(self):pass

class FunctionalToolsTests(unittest.TestCase):
    def test_portable_workflow_accepts_zero_counters_and_cleans_up(self):
        from archive import ArchiveClient
        ArchiveClient(Device(),'123456').request(1,b'\1');runner=self.runner(4);runner.run();self.assertEqual(support.LIB.credential_count(),0);self.assertFalse(self.journal.exists());self.assertTrue(all(row['passed'] for row in self.report['checks'].values()))
    def test_portable_zero_counter_does_not_mask_nonportable_rollback(self):
        from archive import ArchiveClient
        runner=self.runner();runner.prepare();ordinary=runner.create('counter.invalid',b'a');runner.assertion(ordinary);ArchiveClient(Device(),'123456').request(1,b'\1');portable=runner.create('counter.invalid',b'b');runner.assertion(portable);runner.assertion(portable)
        digest=bytes(32);result=runner.ctap.get_assertion(ordinary['rp']['id'],digest,[{'type':'public-key','id':ordinary['cid']}],**runner.args(digest,ClientPin.PERMISSION.GET_ASSERTION,ordinary['rp']['id']))
        runner.counter=result.auth_data.counter
        with self.assertRaisesRegex(AssertionError,'counter did not increase'):runner.verify(ordinary,result,digest)
        runner.cleanup()
    def setUp(self):
        support.LIB.host_init();support.set_pin();self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.journal=Path(self.temp.name)/'journal.json';self.report={'checks':{}}
    def runner(self,capacity=64):
        def reboot(device):support.LIB.host_reboot();return Device()
        return FunctionalTest(Device(),'123456',self.journal,self.report,capacity=capacity,pause=lambda seconds:support.LIB.host_advance(int(seconds*1000)),restart=reboot)
    def test_complete_workflow_real_handlers_64_slots_and_cleanup(self):
        runner=self.runner();runner.run();self.assertEqual(support.LIB.credential_count(),0);self.assertFalse(self.journal.exists());self.assertEqual(self.report['checks']['resident_capacity']['result']['created_and_independently_verified'],64);self.assertTrue(all(row['passed'] for row in self.report['checks'].values()));json.dumps(self.report)
    def test_existing_user_credential_is_preserved(self):
        cid,public,_,_=support.mc(rp='user-real.invalid',uid=b'real-user',resident=True,token=support.pin_token());runner=self.runner(4);runner.run();self.assertEqual(support.LIB.credential_count(),1);support.ga(cid,rp='user-real.invalid',token=support.pin_token());self.assertFalse(self.journal.exists())
    def test_lost_makecredential_response_is_cleaned_by_planned_user_and_rp(self):
        runner=self.runner();runner.prepare();create=runner.ctap.make_credential
        def lost(*args,**kwargs):create(*args,**kwargs);raise ConnectionError('Simulated lost response after commit')
        with patch.object(runner.ctap,'make_credential',side_effect=lost):
            with self.assertRaises(ConnectionError):runner.create('interrupted.test',b'test-user')
        self.assertEqual(support.LIB.credential_count(),1);self.assertTrue(self.journal.exists());resumed=self.runner();resumed.run(cleanup_only=True);self.assertEqual(support.LIB.credential_count(),0);self.assertFalse(self.journal.exists())
    def test_existing_journal_is_not_overwritten(self):
        self.journal.write_text('{"schema":1,"marker":"keep"}')
        with self.assertRaisesRegex(AssertionError,'unfinished'):self.runner().run()
        self.assertEqual(json.loads(self.journal.read_text())['marker'],'keep')
    def test_bad_pin_does_not_retry_or_modify_store(self):
        runner=self.runner();runner.pin='incorrect';before=runner.ctap.client_pin(2,1)[3]
        with self.assertRaises(Exception):runner.run()
        self.assertEqual(runner.ctap.client_pin(2,1)[3],before-1);self.assertFalse(self.journal.exists());self.assertEqual(support.LIB.credential_count(),0)
    def test_failure_after_temporary_always_uv_restores_original_policy(self):
        runner=self.runner();runner.prepare();runner.state['restore_always_uv']=True;runner.save();runner.config().toggle_always_uv();self.assertTrue(runner.ctap.get_info().options['alwaysUv']);self.runner().run(cleanup_only=True);self.assertFalse(runner.ctap.get_info().options['alwaysUv']);self.assertFalse(self.journal.exists())
    def test_existing_always_uv_is_never_lowered(self):
        runner=self.runner(4);runner.config().toggle_always_uv();runner.run();self.assertTrue(runner.ctap.get_info().options['alwaysUv']);self.assertEqual(support.LIB.credential_count(),0)
    def test_existing_blob_is_preserved_and_only_test_blob_removed(self):
        runner=self.runner(4);key=bytes(range(32));runner.blobs().put_blob(key,b'preexisting user data');runner.run();self.assertEqual(LargeBlobs(runner.ctap).get_blob(key),b'preexisting user data');self.assertEqual(len(LargeBlobs(runner.ctap).read_blob_array()),1)
    def test_journal_resumes_blob_cleanup_without_deleting_existing_blob(self):
        runner=self.runner();key=bytes(range(32));runner.blobs().put_blob(key,b'keep');runner.prepare();runner.rich_credentials();runner.large_blobs();self.assertEqual(len(LargeBlobs(runner.ctap).read_blob_array()),2);self.runner().run(cleanup_only=True);self.assertEqual(LargeBlobs(runner.ctap).get_blob(key),b'keep');self.assertEqual(len(LargeBlobs(runner.ctap).read_blob_array()),1);self.assertEqual(support.LIB.credential_count(),0)
    def test_reboot_helper_uses_only_reboot_commands_and_waits_for_application(self):
        old=Mock();root=Mock();app=Mock();bootable=b'\2'+bytes(22)+b'\1'+bytes(3);app.hid.update.return_value=b'\2'+bytes(10)
        with patch('update.wait_root',return_value=(root,bootable)),patch('functional_test.connect',return_value=app),patch('functional_test.Ctap2'):
            self.assertIs(restart_application(old),app)
        old.hid.update.assert_called_once_with(b'\6',timeout=2);root.update.assert_called_once_with(b'\4',timeout=2);old.close.assert_called_once();root.close.assert_called_once()
    def test_reboot_helper_closes_stale_descriptor_before_reconnecting(self):
        old=Mock();root=Mock();stale=Mock();app=Mock();bootable=b'\2'+bytes(22)+b'\1'+bytes(3);stale.hid.update.side_effect=OSError('stale');app.hid.update.return_value=b'\2'+bytes(10)
        with patch('update.wait_root',return_value=(root,bootable)),patch('functional_test.connect',side_effect=[stale,app]),patch('functional_test.Ctap2'),patch('functional_test.time.sleep'):
            self.assertIs(restart_application(old),app)
        stale.close.assert_called_once()
    def test_reboot_helper_never_reboots_unbootable_root(self):
        old=Mock();root=Mock()
        with patch('update.wait_root',return_value=(root,b'\2'+bytes(26))):
            with self.assertRaisesRegex(AssertionError,'bootable'):restart_application(old)
        root.update.assert_not_called();root.close.assert_called_once()
    def test_reboot_helper_closes_new_transport_when_getinfo_fails(self):
        old=Mock();root=Mock();app=Mock();app.hid.update.return_value=b'\2'+bytes(10)
        with patch('update.wait_root',return_value=(root,b'\2'+bytes(22)+b'\1'+bytes(3))),patch('functional_test.connect',return_value=app),patch('functional_test.Ctap2',side_effect=ValueError('malformed GetInfo')):
            with self.assertRaisesRegex(ValueError,'malformed'):restart_application(old)
        app.close.assert_called_once()
    def test_cleanup_failure_does_not_replace_primary_error(self):
        runner=self.runner()
        with patch.object(runner,'rich_credentials',side_effect=OSError(5,'primary capacity failure')),patch.object(runner,'cleanup',side_effect=OSError(19,'cleanup disconnected')):
            with self.assertRaises(OSError) as caught:runner.run()
        self.assertEqual(caught.exception.errno,5);self.assertEqual(self.report['checks']['rich_resident_credentials']['errno'],5);self.assertEqual(self.report['checks']['cleanup']['errno'],19);self.assertEqual(self.report['cleanup_error']['type'],'OSError');self.assertTrue(self.journal.exists())
    def test_transport_failure_reconnects_for_cleanup_without_retrying_mutation(self):
        runner=self.runner();runner.reconnect=Mock(return_value=Device());create=runner.ctap.make_credential;attempts=[]
        def lost(*args,**kwargs):attempts.append(1);create(*args,**kwargs);raise OSError(5,'committed then disconnected')
        with patch.object(runner.ctap,'make_credential',side_effect=lost):
            with self.assertRaises(OSError):runner.run()
        self.assertEqual(len(attempts),1);runner.reconnect.assert_called_once();self.assertEqual(support.LIB.credential_count(),0);self.assertFalse(self.journal.exists());self.assertTrue(self.report['checks']['cleanup']['passed']);self.assertFalse(self.report['checks']['rich_resident_credentials']['passed'])
if __name__=='__main__':support.LIB=ctypes.CDLL(str(build()));unittest.main(verbosity=2)
