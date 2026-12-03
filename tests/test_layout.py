#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import ctypes,hashlib,json,re,struct,sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from config import ROOT,BUILD
from build_host import build
from verify_build import verify
class LayoutTests(unittest.TestCase):
    def test_contiguous_sector_layout_and_image_bounds(self):
        meta=json.loads((BUILD/'manifest.json').read_text());self.assertEqual(meta['layout_version'],8);parts=meta['partitions'];self.assertEqual(parts,{'root':[0,0x7000],'manifests':[0x7000,0x9000],'application':[0x9000,0x16000],'store':[0x16000,0x1e000],'unit':[0x1e000,0x20000]})
        previous=0
        for start,end in parts.values():self.assertEqual(start,previous);self.assertEqual(start%4096,0);self.assertEqual(end%4096,0);previous=end
        self.assertEqual(previous,0x20000);self.assertTrue(0<meta['images']['application']['size']<=0xd000)
        key=(ROOT/'firmware/key.h').read_text();self.assertIn('#define STORE_SECTORS 6u',key);self.assertIn('#define FIDO_SLOTS 64',key);self.assertIn('#define BLOB_BASE 0x1c000u',key)
    def test_shared_helper_padding_and_copy_limits(self):
        report=verify(BUILD);root=report['root'];sections={s['section']:s for s in root['sections']};self.assertEqual(root['startup_copy_bytes'],0x2700)
        self.assertLessEqual(int(sections['.ram_code']['vma'],16)+sections['.ram_code']['bytes'],0x2400);self.assertLessEqual(int(sections['.shared_id']['vma'],16)+32,0x2c00)
        imports=dict(re.findall(r'(?m)^(\w+) = (0x[0-9a-f]+);$',(BUILD/'application/imports.ld').read_text()))
        for name in ('wipe','equal','le32','be32','putle32','p256_valid'):self.assertTrue(0x200<=int(imports[name],16)<0x2400,name)
        self.assertTrue(0x2700<=int(imports['p256_point_canonical'],16)<0x2c00)
        for name in ('cb_head','cbor_skip','_set'):self.assertTrue(0x2c00<=int(imports[name],16)<0x7000,name)
    def test_reset_erases_exact_store_and_preserves_adjacent_sectors(self):
        lib=ctypes.CDLL(str(build()));lib.host_init();before=ctypes.create_string_buffer(4096);after=ctypes.create_string_buffer(4096)
        for address in (0x15000,0x1e000):lib.host_load(address,b'\x69'*4096,4096)
        lib.host_erase_count.restype=ctypes.c_uint;counts=[lib.host_erase_count(i) for i in range(32)];self.assertEqual(lib.storage_reset(),1)
        for i in range(32):
            delta=lib.host_erase_count(i)-counts[i]
            if 0x16<=i<0x1e:self.assertGreaterEqual(delta,1)
            else:self.assertEqual(delta,0,i)
        for address in (0x15000,0x1e000):self.assertEqual(lib.flash_read_safe(address,after,4096),1);self.assertEqual(after.raw,b'\x69'*4096)
if __name__=='__main__':unittest.main(verbosity=2)
