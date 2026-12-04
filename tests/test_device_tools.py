#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Installed-device test workflow against real native CTAP handlers; HID is modeled separately."""
import ctypes,json,sys,unittest
from pathlib import Path
from unittest.mock import patch,Mock
from fido2.ctap import CtapDevice
from fido2.hid import CAPABILITY,CTAPHID
from build_host import build
import support
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from device_test import exercise
class NativeDevice(CtapDevice):
    def __init__(self):self.hid=self
    @property
    def capabilities(self):return CAPABILITY.CBOR
    def call(self,cmd,data=b'',event=None,on_keepalive=None):
        if cmd==CTAPHID.PING:return data
        return support.raw_call('ctap_request' if cmd==CTAPHID.CBOR else 'update_request',data)
    def update(self,data):
        r=self.call(0x40,data)
        if not r or r[0]:raise RuntimeError('Rejected update')
        return r[1:]
    @classmethod
    def list_devices(cls):return iter(())
class DeviceToolsTests(unittest.TestCase):
    def setUp(self):support.LIB.host_init()
    def test_real_test_workflow_without_pin_preserves_resident_storage(self):
        report={'checks':{}};exercise(NativeDevice(),report,True);json.dumps(report);self.assertEqual(len(report['checks']),6);self.assertEqual(support.LIB.credential_count(),0);self.assertTrue(report['checks']['make_assert_Ed25519']['result']['independent_signature_verified'])
    def test_real_test_workflow_obeys_existing_pin_and_uv(self):
        support.set_pin();report={'checks':{}}
        with patch('getpass.getpass',return_value='123456'):exercise(NativeDevice(),report,True)
        self.assertTrue(report['checks']['make_assert_ES256']['result']['standard_pin_used']);self.assertEqual(support.LIB.credential_count(),0)
    def target_health(self,**changes):
        result={'native_model':False,'boot_status':0,'crypto_fault':0,'storage_ok':1,'reset0':0xb7,'clock0':0x48,'reset1':0x94,'clock1':0x0b,'reset2':15,'clock2':0,'usb_swire':0};result.update(changes);return result
    def test_physical_health_policy_accepts_running_timer_domains(self):
        report={'checks':{}}
        with patch('device_test.health',return_value=self.target_health()):exercise(NativeDevice(),report,False)
        self.assertTrue(report['checks']['read_only_health']['passed']);self.assertEqual(support.LIB.credential_count(),0)
    def test_physical_health_rejects_stopped_timer_and_active_idle_domains(self):
        for changes in ({'reset1':0x95,'clock1':0x0a},{'reset1':0x95},{'clock1':0x0a},{'reset1':0x96},{'clock1':0x1b}):
            report={'checks':{}}
            with patch('device_test.health',return_value=self.target_health(**changes)),self.assertRaisesRegex(AssertionError,'peripheral gates'):exercise(NativeDevice(),report,False)
            self.assertFalse(report['checks']['read_only_health']['passed']);self.assertEqual(support.LIB.credential_count(),0)
    def test_extended_scalar_health_keeps_root_and_application_responses(self):
        import struct
        from device_test import health
        device=Mock();base=struct.pack('<14I',0x48443255,1,0,0,0,1,0xb7,0x48,0x94,3,15,0,0,0);device.hid.update.return_value=base;self.assertNotIn('scalar_status',health(device))
        for extra in (struct.pack('<I',0x1806),struct.pack('<2I',0x1806,700)):
            device.hid.update.return_value=base+extra;result=health(device);self.assertEqual(result['scalar_status'],0x1806);self.assertNotIn('scalar_ticks',result)
if __name__=='__main__':support.LIB=ctypes.CDLL(str(build()));unittest.main(verbosity=2)
