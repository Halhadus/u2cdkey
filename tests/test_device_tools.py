#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Installed-device test workflow against real native CTAP handlers; HID is modeled separately."""
import ctypes,json,sys,unittest
from pathlib import Path
from unittest.mock import patch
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
        report={'checks':{}};exercise(NativeDevice(),report,True);json.dumps(report);self.assertEqual(len(report['checks']),5);self.assertEqual(support.LIB.credential_count(),0);self.assertTrue(report['checks']['make_assert_Ed25519']['result']['independent_signature_verified'])
    def test_real_test_workflow_obeys_existing_pin_and_uv(self):
        support.set_pin();report={'checks':{}}
        with patch('getpass.getpass',return_value='123456'):exercise(NativeDevice(),report,True)
        self.assertTrue(report['checks']['make_assert_ES256']['result']['standard_pin_used']);self.assertEqual(support.LIB.credential_count(),0)
if __name__=='__main__':support.LIB=ctypes.CDLL(str(build()));unittest.main(verbosity=2)
