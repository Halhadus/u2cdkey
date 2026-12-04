#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import ctypes,sys,unittest
from build_host import build,ROOT
sys.path.insert(0,str(ROOT/'tools'))
import support
from test_interop import InteropDevice as Device
from fido2.ctap2 import Ctap2,ClientPin
from authorization_test import exercise
class AuthorizationTests(unittest.TestCase):
    def test_installed_workflow_uses_real_handlers(self):
        support.LIB=ctypes.CDLL(str(build()));support.LIB.host_init();ClientPin(Ctap2(Device())).set_pin('123456');checks=exercise(Device(),'123456');self.assertEqual(len(checks),4);self.assertTrue(checks[-1]['signature_verified'])
if __name__=='__main__':unittest.main(verbosity=2)
