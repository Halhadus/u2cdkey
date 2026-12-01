#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import ctypes,unittest
from build_host import build
import support
from test_functional_tools import Device
from policy_test import exercise
class PolicyWorkflowTests(unittest.TestCase):
    def test_reset_policy_and_identifier_rotation_through_real_handlers(self):
        support.LIB.host_init();report={'checks':{}}
        def restart(device):support.LIB.host_reboot();return Device()
        exercise(Device(),restart,report);self.assertTrue(report['complete']);self.assertTrue(all(v['passed'] for v in report['checks'].values()));self.assertEqual(support.LIB.credential_count(),0)
        from fido2.ctap2 import Ctap2
        info=Ctap2(Device()).get_info();self.assertFalse(info.options['clientPin']);self.assertFalse(info.pin_complexity_policy);self.assertEqual(info.min_pin_length,4)
if __name__=='__main__':support.LIB=ctypes.CDLL(str(build()));unittest.main(verbosity=2)
