#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import ctypes,subprocess,sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from config import ROOT,BUILD
class FlashGuards(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        out=BUILD/'host';out.mkdir(parents=True,exist_ok=True);library=out/'libflashguards.so';subprocess.run(['cc','-std=c99','-O1','-shared','-fPIC','-fsanitize=undefined','-DHOST_TEST','-DFLASH_MODEL','-include',str(ROOT/'tests/flash_model.h'),'-I'+str(ROOT/'firmware'),str(ROOT/'firmware/flash_io.c'),str(ROOT/'tests/flash_model.c'),'-o',str(library)],check=True);cls.lib=ctypes.CDLL(str(library))
    def test_all_supported_bp_ranges_restore_non_bp_bits(self):
        for bp,limit in ((0,0),(4,0x1e000),(8,0x1c000),(12,0x18000),(16,0x10000),(28,0x20000)):
            for a in (0x8000,0x17000,0x19000,0x1d000):
                l=self.lib;l.model_reset(128|bp);self.assertEqual(l.flash_erase_safe(a),1);self.assertEqual(l.model_status(),128|bp);self.assertEqual(l.model_unlocks(),int(a<limit));self.assertEqual(l.flash_write_safe(a+249,b'x'*32,32),1);self.assertEqual(l.model_status(),128|bp);self.assertEqual(l.model_unlocks(),2*int(a<limit));self.assertEqual(l.model_bad(),0)
    def test_physical_alias_and_write_bounds_rejected_without_spi(self):
        l=self.lib;l.model_reset(140);out=ctypes.create_string_buffer(32)
        for a,n in ((0x20000,1),(0x1ffff,2),(0xfffffff0,32),(0xffffffff,2)):self.assertEqual(l.flash_read_safe(a,out,n),0)
        for a in (0x5000,0x6001,0x1e000,0xfffff000):self.assertEqual(l.flash_erase_safe(a),0)
        self.assertEqual(l.flash_write_safe(0x1dff0,b'x'*32,32),0);self.assertEqual(l.model_unlocks(),0);self.assertEqual(l.model_bad(),0)
    def test_failures_relock_and_return_failure(self):
        l=self.lib
        for operation in ('flash_erase_safe','flash_write_safe'):
            l.model_reset(140);l.model_corrupt(1);self.assertEqual(getattr(l,operation)(0x8000,*((b'x'*32,32) if operation=='flash_write_safe' else ())),0);self.assertEqual(l.model_status(),140);self.assertEqual(l.model_locks(),1)
    def test_busy_and_reserved_bp_fail_closed(self):
        l=self.lib
        for sr in (129,130,148,152):l.model_reset(sr);self.assertEqual(l.flash_erase_safe(0x8000),0);self.assertEqual(l.model_unlocks(),0);self.assertEqual(l.model_status(),sr)
if __name__=='__main__':unittest.main(verbosity=2)
