#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import ctypes,sys,unittest
from build_host import build,ROOT
sys.path.insert(0,str(ROOT/'tools'))
import support
from test_client import Device
from fido2.ctap2 import Ctap2,ClientPin
from fido2.hid import CTAPHID
from interop_test import exercise
class InteropDevice(Device):
    def call(self,cmd,data=b'',event=None,on_keepalive=None):
        if cmd==CTAPHID.MSG:return support.raw_call('u2f_request',data)
        return super().call(cmd,data,event,on_keepalive)
class InteropTests(unittest.TestCase):
    def test_webauthn_prf_client_registration_assertion_and_selection(self):
        support.LIB=ctypes.CDLL(str(build()));support.LIB.host_init();ClientPin(Ctap2(InteropDevice())).set_pin('123456');rows=exercise(InteropDevice(),'123456');self.assertEqual(len(rows),5);self.assertTrue(all(row['signature_verified'] for row in rows));self.assertEqual(support.LIB.credential_count(),0)
if __name__=='__main__':unittest.main(verbosity=2)
