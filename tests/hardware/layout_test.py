#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Regression for report5: check executable startup literals against ELF load segments."""
import json,struct,unittest
from pathlib import Path
from verify import startup_layout
ROOT=Path(__file__).resolve().parent
from paths import TARGET,HW_BUILD,BUILD,WORKSPACE
PROFILES=('minimal-runtime','fixed-xip-runtime','p256-runtime','ed25519-runtime','symmetric-runtime','sha-runtime','root-probe','probe-app')
def artifact(name):
    folder=HW_BUILD/name;raw=(folder/'firmware.elf').read_bytes();e=struct.unpack_from('<16sHHIIIIIHHHHHH',raw);sections=[struct.unpack_from('<10I',raw,e[6]+i*e[11]) for i in range(e[12])];programs=[struct.unpack_from('<8I',raw,e[5]+i*e[9]) for i in range(e[10])];symbols={}
    for sec in sections:
        if sec[1]!=2:continue
        names=sections[sec[6]];names=raw[names[4]:names[4]+names[5]]
        for off in range(sec[4],sec[4]+sec[5],sec[9]):
            sym,address,size,info,other,index=struct.unpack_from('<IIIBBH',raw,off);symbols[names[sym:].split(b'\0',1)[0].decode()]=address
    return (folder/'image.bin').read_bytes(),symbols,sections,programs,json.loads((folder/'manifest.json').read_text())
class LayoutTests(unittest.TestCase):
    def test_ed25519_uses_standalone_stack_instead_of_lab_rpc(self):
        profiles=json.loads((HW_BUILD/'runtimes.json').read_text());self.assertNotIn('ed25519-rpc',profiles);ed=profiles['ed25519-runtime'];self.assertFalse(ed['fixed_address_rpc']);self.assertGreaterEqual(ed['stack_budget'],8192)

    def test_all_startup_images_use_actual_physical_initialized_data(self):
        import zlib
        for label in PROFILES:
            blob,symbols,sections,programs,meta=artifact(label);data=startup_layout(blob,symbols,sections,programs,meta['image_base']);self.assertEqual(zlib.crc32(data),meta['initialized_data_crc32'],label);self.assertEqual(len(data),meta['initialized_data_bytes'])
    def test_previous_double_base_regression_rejected_for_every_profile(self):
        for label in PROFILES:
            blob,symbols,sections,programs,meta=artifact(label);bad=bytearray(blob);offset=symbols['DATA_I']
            for i in (0,12):struct.pack_into('<I',bad,offset+i,struct.unpack_from('<I',bad,offset+i)[0]+meta['image_base'])
            with self.assertRaises(ValueError,msg=label):startup_layout(bad,symbols,sections,programs,meta['image_base'])
    def test_root_early_entry_resides_in_copied_sram(self):
        blob,symbols,sections,programs,meta=artifact('root-probe');self.assertLess(symbols['main']&~1,meta['prefix']);self.assertGreaterEqual(meta['stack_budget'],4096);self.assertTrue(meta['workspace_root_policy'])
if __name__=='__main__':unittest.main(verbosity=2)
