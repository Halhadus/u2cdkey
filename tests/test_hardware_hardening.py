#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import ctypes,subprocess,sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from config import ROOT,BUILD
class HardwareTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        out=BUILD/'host';out.mkdir(parents=True,exist_ok=True);library=out/'libhardware.so';subprocess.run(['cc','-std=c99','-O1','-shared','-fPIC','-fsanitize=undefined','-DHOST_TEST','-DHARDWARE_MODEL','-I'+str(ROOT/'firmware'),str(ROOT/'firmware/hardware.c'),str(ROOT/'tests/hardware_model.c'),'-o',str(library)],check=True);cls.lib=ctypes.CDLL(str(library))
    def setUp(self):self.lib.model_reset()
    def read(self,a,n=1):return self.lib.model_read(a,n)&((1<<(8*n))-1)
    def test_gates_preserve_usb_mspi_and_unrelated_bits(self):
        before={a:self.read(a) for a in (0x60,0x63,0xb1,0x64,0x61,0x62,0x65)};self.assertEqual(self.lib.hardware_harden(),1);self.assertEqual(self.read(0x60),before[0x60]|0xb7);self.assertEqual(self.read(0x63),before[0x63]&~0xb7);self.assertEqual(self.read(0xb1),before[0xb1]&~0x80)
        self.assertEqual(self.read(0x64),(before[0x64]|3)&~0x94);self.assertEqual(self.read(0x61),(before[0x61]&~3)|0x94);self.assertEqual(self.read(0x62),before[0x62]|15);self.assertEqual(self.read(0x65),before[0x65]&~15);self.assertEqual(self.read(0x65)&8,0)
        self.assertEqual(self.lib.hardware_harden(),1);self.assertEqual(self.lib.model_unexpected(),0)
    def test_timer_domains_are_released_even_if_inherited_stopped(self):
        self.lib.model_write(0x61,255,1);self.lib.model_write(0x64,0,1);self.assertEqual(self.lib.hardware_secure_state(),1);self.assertEqual(self.read(0x61)&3,0);self.assertEqual(self.read(0x64)&3,3);self.assertEqual(self.read(0x61)&0x94,0x94);self.assertEqual(self.read(0x64)&0x94,0)
    def test_failed_timer_domain_write_is_detected(self):
        for a in (0x61,0x64):
            self.lib.model_reset();self.lib.model_write(0x61,255,1);self.lib.model_write(0x64,0,1);self.lib.model_fail(a);self.assertEqual(self.lib.hardware_harden(),0)
    def test_secure_state_still_scrubs_operands_if_interface_readback_fails(self):
        self.lib.model_fail(0x63);self.assertEqual(self.lib.hardware_secure_state(),0);self.assertEqual(self.read(0x2400,4),0);self.assertEqual(self.read(0x550),0)
    def test_failed_gate_write_is_detected(self):
        self.lib.model_fail(0x63);self.assertEqual(self.lib.hardware_harden(),0)
    def test_crypto_clear_scrubs_only_documented_words_and_restores_controls(self):
        before={a:self.read(a) for a in (0x61,0x64)};self.assertEqual(self.lib.hardware_crypto_clear(),1)
        for i in range(16):self.assertEqual(self.read(0x550+i),0)
        for bank in range(2):
            for row in range(10):
                a=0x2000+(0x1000 if bank else 0x400)+36*row
                for word in range(8):self.assertEqual(self.read(a+4*word,4),0)
                self.assertEqual(self.read(a+32,4),0xa5a5a5a5)
        for a in before:self.assertEqual(self.read(a),before[a])
        self.assertEqual(self.read(0x540),0xa5);self.assertEqual(self.lib.model_unexpected(),0)
    def test_cleanup_failure_restores_controls_and_scrubs_other_operands(self):
        before={a:self.read(a) for a in (0x61,0x64)};self.lib.model_fail(0x2400);self.assertEqual(self.lib.hardware_crypto_clear(),0);self.assertEqual(self.read(0x2404,4),0)
        for a in before:self.assertEqual(self.read(a),before[a])
    def test_get_info_constants_are_current(self):subprocess.run([sys.executable,str(ROOT/'tools/gen_info.py'),'--check'],check=True)
if __name__=='__main__':unittest.main(verbosity=2)
