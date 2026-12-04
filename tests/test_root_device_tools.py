#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import hashlib,sys,unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ec
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from sign import cose_sign
from root_device_test import check_scope
from native_fixtures import image
class RootDeviceToolsTests(unittest.TestCase):
    def setUp(self):
        self.key=ec.generate_private_key(ec.SECP256R1());self.image=image(0xd000);self.shared=bytes(32);self.before=b'root-status';self.payload={1:1,2:3,3:0,4:len(self.image),5:hashlib.sha256(self.image).digest(),7:1,8:512,9:self.shared};self.bad=cose_sign(self.key,self.payload);self.recovery=cose_sign(self.key,{**self.payload,2:4,3:0x9000})
    def run_check(self,device,bad=None,recovery=None):return check_scope(device,self.before,bad or self.bad,recovery or self.recovery,self.image,self.key.public_key(),self.shared)
    def test_correct_rejection_never_programs_flash(self):
        from unittest.mock import Mock
        device=Mock();device.call.return_value=b'\x27';device.update.return_value=self.before;self.assertTrue(self.run_check(device)['passed']);device.update.assert_called_once_with(b'\0')
    def test_unexpected_acceptance_restores_image_before_failing(self):
        from unittest.mock import Mock
        device=Mock();device.call.return_value=b'\0'
        with self.assertRaisesRegex(AssertionError,'restored'):self.run_check(device)
        args=[call.args[0] for call in device.update.call_args_list];self.assertEqual(args[0],b'\1'+self.recovery);self.assertEqual(b''.join(p[5:] for p in args[1:-1]),self.image);self.assertEqual(args[-1],b'\3')
    def test_wrong_owner_and_unbounded_counter_fixtures_fail_before_io(self):
        from unittest.mock import Mock
        device=Mock()
        for bad in (cose_sign(ec.generate_private_key(ec.SECP256R1()),self.payload),cose_sign(self.key,{**self.payload,2:0xfffffffe})):
            with self.assertRaises(Exception):self.run_check(device,bad)
            device.call.assert_not_called();device.update.assert_not_called()
if __name__=='__main__':unittest.main(verbosity=2)
