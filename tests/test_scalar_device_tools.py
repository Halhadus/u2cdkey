#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import ctypes,sys,unittest
from build_host import build,ROOT
sys.path.insert(0,str(ROOT/'tools'))
import support
from test_client import Device
from scalar_device_test import exercise
class ScalarDeviceTests(unittest.TestCase):
    def test_full_installed_vector_workflow_and_cleanup(self):
        support.LIB=ctypes.CDLL(str(build()));support.LIB.host_init()
        def reset(device):support.LIB.host_init();return Device()
        _,result=exercise(Device(),reset,samples=96);self.assertEqual(result['signatures'],96);self.assertTrue(result['all_independently_verified']);self.assertEqual(support.LIB.credential_count(),0)
if __name__=='__main__':unittest.main(verbosity=2)
