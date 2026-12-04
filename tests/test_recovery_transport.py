#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Re-enumeration/udev gaps, stale descriptors and app/root discrimination; no hardware writes."""
import contextlib,io,json,struct,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import update,root_device_test
ROOT_INFO=bytes([2,1,1])+struct.pack('<6I',0x9000,0xd000,0,0,0,1)
APP_INFO=bytes([2,1,1])+struct.pack('<2I',0x9000,0xd000)
class Clock:
    def __init__(self):self.now=0
    def monotonic(self):return self.now
    def sleep(self,n):self.now+=n
class Device:
    def __init__(self,info=ROOT_INFO,path='/dev/hidraw-new',probe_error=None,latch_error=None):self.info=info;self.path=path;self.probe_error=probe_error;self.latch_error=latch_error;self.closed=0;self.requests=[]
    def update(self,payload,timeout=30):
        self.requests.append((payload,timeout))
        if payload==b'\0':
            if self.probe_error:raise self.probe_error
            return self.info
        if payload==b'\x06':
            if self.latch_error:raise self.latch_error
            return b''
        raise AssertionError('Unexpected mutating command '+payload.hex())
    def call(self,command,data,**kwargs):
        if command!=0x40 or data[:1] not in (b'\1',b'\7'):raise AssertionError('Unexpected root test operation')
        return b'\x27'
    def close(self):self.closed+=1
class RecoveryTransportTests(unittest.TestCase):
    def setUp(self):
        self.clock=Clock();self.patches=[patch.object(update.time,'monotonic',self.clock.monotonic),patch.object(update.time,'sleep',self.clock.sleep)]
        for p in self.patches:p.start()
        self.addCleanup(lambda:[p.stop() for p in reversed(self.patches)])
    def test_zero_nodes_permission_app_and_disconnected_fd_retry_to_new_root(self):
        missing=RuntimeError('Expected one U2C Key hidraw interface, found 0');missing.stage='hidraw_discovery';missing.matches=0;app=Device(APP_INFO,'/dev/hidraw-old');gone=Device(probe_error=OSError('disconnected'));root=Device();events=[]
        with patch.object(update,'Hid',side_effect=[missing,PermissionError('udev pending'),app,gone,root]):dev,info=update.wait_root(timeout=2,observe=events.append)
        self.assertIs(dev,root);self.assertEqual(info,ROOT_INFO);self.assertEqual((app.closed,gone.closed,root.closed),(1,1,0));self.assertEqual([p for p,_ in root.requests],[b'\0',b'\x06']);self.assertEqual(events[-1]['stage'],'root_ready');dev.close()
    def test_permanent_app_is_not_reported_as_recovery_and_all_fds_close(self):
        devices=[]
        def connect(*args,**kwargs):d=Device(APP_INFO);devices.append(d);return d
        with patch.object(update,'Hid',side_effect=connect):
            with self.assertRaises(TimeoutError) as caught:update.wait_root(timeout=0.3)
        self.assertIsInstance(caught.exception.__cause__,RuntimeError);self.assertEqual(caught.exception.stage,'wait_root');self.assertTrue(devices);self.assertTrue(all(d.closed==1 for d in devices));self.assertTrue(all([p for p,_ in d.requests]==[b'\0'] for d in devices));self.assertLessEqual(self.clock.now,0.31)
    def test_root_stay_latch_failure_closes_fd_before_retry(self):
        broken=Device(latch_error=OSError('root reset during latch'));root=Device()
        with patch.object(update,'Hid',side_effect=[broken,root]):d,_=update.wait_root(timeout=1)
        self.assertEqual(broken.closed,1);self.assertEqual(root.closed,0);d.close()
    def test_multiple_devices_fail_without_selecting_an_arbitrary_key(self):
        error=RuntimeError('found 2');error.matches=2;error.stage='hidraw_discovery'
        with patch.object(update,'Hid',side_effect=error) as connect:
            with self.assertRaises(RuntimeError) as caught:update.wait_root()
        self.assertIs(caught.exception,error);self.assertEqual(connect.call_count,1)
    def test_explicit_device_path_is_preserved_across_reconnect_attempts(self):
        root=Device(path='/dev/selected-key')
        with patch.object(update,'Hid',side_effect=[FileNotFoundError('not ready'),root]) as connect:d,_=update.wait_root('/dev/selected-key',timeout=1)
        self.assertTrue(all(c.args==('/dev/selected-key',) for c in connect.call_args_list));d.close()
    def test_invalid_deadlines_do_not_open_devices(self):
        with patch.object(update,'Hid',side_effect=AssertionError('must not open')):
            for value in (0,-1,float('nan'),float('inf')):
                with self.assertRaises(ValueError):update.wait_root(timeout=value)
    def test_enter_recovery_waits_for_verified_root_after_reboot_disconnect(self):
        app=Device(APP_INFO,latch_error=OSError('reboot'));root=Device()
        with patch.object(sys,'argv',['update.py','--enter-recovery','--write']),patch.object(update,'Hid',side_effect=[app,root]):update.main()
        self.assertEqual(app.closed,1);self.assertEqual(root.closed,1);self.assertEqual([x[0] for x in root.requests],[b'\0',b'\x06'])
    def test_enter_recovery_cannot_claim_success_when_root_never_appears(self):
        app=Device(APP_INFO)
        with patch.object(sys,'argv',['update.py','--enter-recovery','--write']),patch.object(update,'Hid',return_value=app),patch.object(update,'wait_root',side_effect=TimeoutError('root unavailable')):
            with self.assertRaises(TimeoutError):update.main()
        self.assertEqual(app.closed,1)
    def root_test(self,folder,device):
        key=root_device_test.ec.generate_private_key(root_device_test.ec.SECP256R1());public=Path(folder)/'public.pem';out=Path(folder)/'root.json';public.write_bytes(key.public_key().public_bytes(root_device_test.serialization.Encoding.PEM,root_device_test.serialization.PublicFormat.SubjectPublicKeyInfo))
        build=Path(folder)/'build';build.mkdir();image=bytearray(0xd000);image[12:14]=b'\x20\0';(build/'bundle.bin').write_bytes(image);(build/'manifest.json').write_text(json.dumps({'shared_build_id':bytes(32).hex()}))
        payload={1:1,2:4,3:0x9000,4:0xd000,5:root_device_test.hashlib.sha256(image).digest(),7:1,8:512,9:bytes(32)};scope=Path(folder)/'scope.cose';recovery=Path(folder)/'recovery.cose';scope.write_bytes(root_device_test.cose_sign(key,{**payload,2:3,3:0}));recovery.write_bytes(root_device_test.cose_sign(key,payload))
        with patch.object(root_device_test,'BUILD',build),patch.object(sys,'argv',['root_device_test.py','--public',str(public),'--output',str(out),'--scope-signature',str(scope),'--recovery-signature',str(recovery)]),patch.object(update,'Hid',side_effect=[FileNotFoundError('udev gap'),device]):status=root_device_test.main()
        return status,json.loads(out.read_text())
    def test_root_report_records_reconnect_trace_and_completes_negative_checks(self):
        d=Device()
        with tempfile.TemporaryDirectory() as folder:status,report=self.root_test(folder,d)
        self.assertEqual(status,0);self.assertTrue(report['all_passed']);self.assertEqual(len(report['checks']),5);self.assertEqual(report['connection_attempts'],2);self.assertEqual(report['connection_trace'][-1]['stage'],'root_ready');self.assertEqual(d.closed,1)
    def test_unbootable_root_is_reported_as_real_failure_with_raw_status(self):
        d=Device(ROOT_INFO[:-4]+bytes(4))
        with tempfile.TemporaryDirectory() as folder:status,report=self.root_test(folder,d)
        self.assertEqual(status,1);self.assertEqual(report['fatal']['type'],'AssertionError');self.assertEqual(report['root_info_before'],d.info.hex());self.assertFalse(report['all_passed']);self.assertEqual(d.closed,1)
    def test_interrupted_wait_records_failure_without_masking_keyboard_interrupt(self):
        with tempfile.TemporaryDirectory() as folder:
            key=root_device_test.ec.generate_private_key(root_device_test.ec.SECP256R1());public=Path(folder)/'public.pem';out=Path(folder)/'root.json';public.write_bytes(key.public_key().public_bytes(root_device_test.serialization.Encoding.PEM,root_device_test.serialization.PublicFormat.SubjectPublicKeyInfo))
            with patch.object(sys,'argv',['root_device_test.py','--public',str(public),'--output',str(out)]),patch.object(root_device_test,'wait_root',side_effect=KeyboardInterrupt):status=root_device_test.main()
            report=json.loads(out.read_text());self.assertEqual(status,130);self.assertFalse(report['all_passed']);self.assertFalse(report['complete']);self.assertEqual(report['fatal']['type'],'KeyboardInterrupt')
if __name__=='__main__':unittest.main(verbosity=2)
