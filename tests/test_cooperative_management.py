#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Dense-store management must avoid quadratic RP hashing and service the platform."""
import ctypes,hashlib,json,unittest
from build_host import build
import support
from test_functional_tools import Device
from fido2.ctap2 import Ctap2,ClientPin,CredentialManagement
REPORT={}
class CooperativeManagementTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        support.LIB.host_init()
        for i in range(64):support.mc(rp='service-%03d.example'%i,uid=str(i).encode(),resident=True,extension=True)
        support.set_pin();cls.ctap=Ctap2(Device());cls.pin=ClientPin(cls.ctap);cls.token=cls.pin.get_pin_token('123456',ClientPin.PERMISSION.CREDENTIAL_MGMT);cls.manager=CredentialManagement(cls.ctap,cls.pin.protocol,cls.token)
    def test_dense_rp_enumeration_has_bounded_hash_work_and_polls(self):
        support.LIB.host_profile_reset();rps=self.manager.enumerate_rps();hashes=support.LIB.host_profile_hashes();gap=support.LIB.host_profile_max();polls=support.LIB.host_profile_polls();self.assertEqual(len(rps),64);REPORT['rp_enumeration']={'rps':64,'direct_sha256_calls':hashes,'maximum_direct_hashes_between_polls':gap,'platform_polls':polls};self.assertLessEqual(hashes,128);self.assertLessEqual(gap,2);self.assertGreaterEqual(polls,64)
    def test_targeted_user_update_does_not_decrypt_all_other_credentials(self):
        rows=self.manager.enumerate_creds(hashlib.sha256(b'service-063.example').digest());support.LIB.host_profile_reset();self.manager.update_user_info(rows[0][7],{'id':b'63','name':'updated-last'});gap=support.LIB.host_profile_max();REPORT['last_slot_update']={'maximum_direct_hashes_between_polls':gap,'platform_polls':support.LIB.host_profile_polls()};self.assertLessEqual(gap,2);self.assertGreater(support.LIB.host_profile_polls(),0);self.assertEqual(self.manager.enumerate_creds(hashlib.sha256(b'service-063.example').digest())[0][6]['name'],'updated-last')
if __name__=='__main__':
    support.LIB=ctypes.CDLL(str(build()));program=unittest.main(verbosity=2,exit=False);print(json.dumps(REPORT,indent=2));raise SystemExit(0 if program.result.wasSuccessful() else 1)
