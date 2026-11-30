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
if __name__=='__main__':unittest.main(verbosity=2)
