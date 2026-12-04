#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import ctypes,sys,unittest
from build_host import build,ROOT
sys.path.insert(0,str(ROOT/'tools'))
import support
from test_interop import InteropDevice
from fido2.ctap2 import Ctap2,ClientPin
from conformance_test import exercise
class ConformanceTests(unittest.TestCase):
    def test_installed_boundary_workflow_uses_real_handlers(self):
        support.LIB=ctypes.CDLL(str(build()));support.LIB.host_init();device=InteropDevice();ClientPin(Ctap2(device)).set_pin('123456');checks=exercise(device,'123456');self.assertGreaterEqual(len(checks),30);self.assertEqual(support.LIB.credential_count(),0);self.assertFalse(Ctap2(device).get_info().force_pin_change);ClientPin(Ctap2(device)).get_pin_token('123456',ClientPin.PERMISSION.CREDENTIAL_MGMT)
    def test_installed_hid_boundary_workflow_uses_register_model(self):
        import collections
        from unittest.mock import patch
        import test_usb as usb
        from update import Hid
        from conformance_test import exercise_hid
        lib=ctypes.CDLL(str(build(usb=True)));usb.LIB=lib;support.LIB=lib;lib.host_init();lib.sim_init();usb.setup(bytes.fromhex('0009010000000000'));queue=collections.deque();hid=Hid.__new__(Hid);hid.fd=303;hid.path='/dev/native-register-model';hid.cid=0xffffffff
        def write(fd,data):
            self.assertEqual((fd,len(data),data[0]),(303,65,0));self.assertEqual(lib.sim_out(5,data[1:],64),1);return 65
        def select_ready(read,write,error,timeout):
            if read and not queue:
                lib.usb_poll_key();packet=usb.take(1)
                if packet is not None:queue.append(packet)
            return (read if queue else [],write,[])
        with patch('os.write',side_effect=write),patch('os.read',side_effect=lambda fd,n:queue.popleft()),patch('select.select',side_effect=select_ready):
            reply=hid.call(6,b'initial1');hid.cid=int.from_bytes(reply[8:12],'big');self.assertEqual(len(exercise_hid(hid)),3)
if __name__=='__main__':unittest.main(verbosity=2)
