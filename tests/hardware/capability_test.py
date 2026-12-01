#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import unittest
from baseline import u32
from capability_checks import fuse_summary,flash_summary
class CapabilityTests(unittest.TestCase):
    def test_factory_zero_is_not_claimed_as_programmable_or_blank_fuses(self):
        r=fuse_summary(u32(0,0,0,0));self.assertTrue(r['info0_zero']);self.assertEqual(r['customer_fuse_programming'],'unqualified')
    def test_calibration_mismatch_and_selector_leak_rejected(self):
        for data in (u32(0,1,0,0),u32(0,1,0x418,1),bytes(12)):
            with self.assertRaises(AssertionError):fuse_summary(data)
        self.assertEqual(fuse_summary(u32(0,1,0x418,0))['calibration_mv'],0x418)
    def test_zero_security_reads_do_not_prove_otp_support(self):
        r=flash_summary(u32(0x1160c8,0x84,0x1160c8,0x84)+bytes(96));self.assertFalse(r['sfdp_header_present']);self.assertTrue(all(x['all_zero'] for x in r['security_register_candidates']));self.assertNotIn('otp_supported',r);self.assertNotIn('uid',r)
    def test_wrong_read_controls_and_wip_wel_rejected(self):
        for control in (u32(0,0,0,0),u32(0x1160c8,0,0x1160c8,4),u32(0x1160c8,2,0x1160c8,2)):
            with self.assertRaises(AssertionError):flash_summary(control+bytes(96))
    def test_public_sfdp_marker_and_uid_hash_are_preserved(self):
        r=flash_summary(u32(0x1160c8,0x80,0x1160c8,0x80)+bytes(range(16))+b'SFDP'+bytes(76));self.assertTrue(r['uid_nonuniform']);self.assertTrue(r['sfdp_header_present']);self.assertEqual(len(r['uid_sha256']),64)
if __name__=='__main__':unittest.main(verbosity=2)
