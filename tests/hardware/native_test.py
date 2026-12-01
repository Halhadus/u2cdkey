#!/usr/bin/env python3
import ctypes,subprocess,tempfile,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parent
from paths import TARGET,HW_BUILD,BUILD,WORKSPACE
class Call(ctypes.Structure):_fields_=[('api',ctypes.c_void_p),('arg',ctypes.c_uint32),('data',ctypes.POINTER(ctypes.c_ubyte)),('length',ctypes.c_uint32),('capacity',ctypes.c_uint32)]
class NativeWorkspaceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory();out=Path(cls.temp.name)/'flash.so';subprocess.run(['cc','-shared','-fPIC','-std=c99','-fsanitize=undefined','-I'+str(ROOT/'tests/native'),str(ROOT/'plugins/flashio.c'),str(ROOT/'tests/native/flash_model.c'),'-o',str(out)],check=True);cls.lib=ctypes.CDLL(str(out));cls.lib.entry.restype=ctypes.c_int32
    @classmethod
    def tearDownClass(cls):cls.temp.cleanup()
    def setUp(self):self.lib.model_reset()
    def call(self,op,data=b''):
        buf=(ctypes.c_ubyte*244)();buf[:len(data)]=data;c=Call(None,op,buf,len(data),244);status=self.lib.entry(ctypes.byref(c));return status,bytes(buf[:c.length])
    def test_real_module_rejects_all_non_workspace_addresses(self):
        for a in (0,0x6000,0xf000,0xffff,0x10000,0x12000,0x13fff,0x1e000,0x1ffff,0xffffffff):
            self.assertEqual(self.call(1,a.to_bytes(4,'little'))[0],-2);self.assertEqual(self.call(2,a.to_bytes(4,'little')+b'\0')[0],-2)
        self.assertEqual(self.lib.model_writes(),0);self.assertEqual(self.lib.model_violations(),0)
    def test_cross_page_and_unaligned_erase_rejected(self):
        self.assertEqual(self.call(2,(0x140ff).to_bytes(4,'little')+bytes(2))[0],-2);self.assertEqual(self.call(1,(0x14001).to_bytes(4,'little'))[0],-2);self.assertEqual(self.lib.model_writes(),0)
    def test_status_only_bp_mask_changes(self):
        for bits in (0,4,8,12,16,28):self.assertEqual(self.call(4,bits.to_bytes(4,'little'))[0],0);self.assertEqual(self.lib.model_status(),0x80|bits)
        for bits in (1,2,3,128,255):self.assertEqual(self.call(4,bits.to_bytes(4,'little'))[0],-2)
    def test_protected_write_rejected_and_status_restored(self):
        result,data=self.call(3);self.assertEqual(result,0);self.assertEqual(int.from_bytes(data[8:12],'little'),1);self.assertEqual(self.lib.model_status(),0x80);self.assertEqual(self.lib.model_violations(),0)
    def test_real_module_writes_both_workspace_endpoints(self):
        for a in (0x14000,0x1d000):self.assertEqual(self.call(1,a.to_bytes(4,'little'))[0],0)
        for a in (0x14000,0x1dfff):self.assertEqual(self.call(2,a.to_bytes(4,'little')+b'\0')[0],0)
        self.assertEqual(self.lib.model_writes(),4);self.assertEqual(self.lib.model_violations(),0);self.assertEqual(self.lib.model_status(),0x80)
class NativeLabRestoreTests(NativeWorkspaceTests):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory();out=Path(cls.temp.name)/'restore.so';subprocess.run(['cc','-shared','-fPIC','-std=c99','-fsanitize=undefined','-DMODEL_START=0x10000','-I'+str(ROOT/'tests/native'),str(ROOT/'plugins/lab_restore.c'),str(ROOT/'tests/native/flash_model.c'),'-o',str(out)],check=True);cls.lib=ctypes.CDLL(str(out));cls.lib.entry.restype=ctypes.c_int32
    def test_real_module_rejects_all_non_workspace_addresses(self):
        for a in (0,0x6000,0xf000,0xffff,0x1e000,0x1ffff,0xffffffff):
            self.assertEqual(self.call(1,a.to_bytes(4,'little'))[0],-2);self.assertEqual(self.call(2,a.to_bytes(4,'little')+b'\0')[0],-2)
        self.assertEqual(self.call(2,(0x1dfff).to_bytes(4,'little')+bytes(2))[0],-2);self.assertEqual(self.lib.model_writes(),0);self.assertEqual(self.lib.model_violations(),0)
    def test_real_module_writes_both_workspace_endpoints(self):
        for a in (0x10000,0x13000,0x1d000):self.assertEqual(self.call(1,a.to_bytes(4,'little'))[0],0)
        for a in (0x10000,0x1dfff):self.assertEqual(self.call(2,a.to_bytes(4,'little')+b'\0')[0],0)
        self.assertEqual(self.lib.model_writes(),5);self.assertEqual(self.lib.model_violations(),0);self.assertEqual(self.lib.model_status(),0x80)
class NativeCapabilityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory();out=Path(cls.temp.name)/'capability.so';subprocess.run(['cc','-shared','-fPIC','-std=c99','-fsanitize=undefined','-I'+str(ROOT/'tests/native'),str(ROOT/'plugins/capabilities.c'),str(ROOT/'tests/native/capability_model.c'),'-o',str(out)],check=True);cls.lib=ctypes.CDLL(str(out));cls.lib.entry.restype=ctypes.c_int32
    @classmethod
    def tearDownClass(cls):cls.temp.cleanup()
    def setUp(self):self.lib.model_reset()
    call=NativeWorkspaceTests.call
    def test_read_only_command_whitelist_and_fixed_lengths(self):
        code,data=self.call(1);self.assertEqual(code,0);self.assertEqual(len(data),112);self.assertEqual(self.lib.model_calls(),8);self.assertEqual(self.lib.model_invalid(),0)
    def test_read_controls_detect_wip_wel_and_status_changes(self):
        for mode in (1,3,4):
            self.lib.model_reset();self.lib.model_mode(mode);self.assertNotEqual(self.call(1)[0],0);self.assertEqual(self.lib.model_invalid(),0)
    def test_factory_selector_and_arguments_are_fail_closed(self):
        self.assertEqual(self.call(0)[0],0);self.lib.model_mode(2);self.assertNotEqual(self.call(0)[0],0);self.assertNotEqual(self.call(2)[0],0);self.assertNotEqual(self.call(1,b'bad')[0],0);self.assertEqual(self.lib.model_calls(),0)
if __name__=='__main__':unittest.main(verbosity=2)
