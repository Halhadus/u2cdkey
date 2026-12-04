#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import os,stat,sys,tempfile,unittest,zipfile
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import code_budget,full_flash
class AuditToolTests(unittest.TestCase):
    def test_private_package_creation_and_interruption_ignore_public_umask(self):
        with tempfile.TemporaryDirectory() as name:
            path=Path(name)/'private.zip';previous=os.umask(0o022)
            try:
                with self.assertRaises(OSError):
                    with full_flash.private_output(path) as f,zipfile.ZipFile(f,'w') as z:
                        self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o600);z.writestr('flash.bin',b'private fixture');raise OSError('interrupted')
                self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o600)
                with zipfile.ZipFile(path) as z:self.assertEqual(z.read('flash.bin'),b'private fixture')
                with self.assertRaises(FileExistsError):full_flash.private_output(path)
                self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o600)
            finally:os.umask(previous)
    def test_usb_budget_includes_section_annotations_and_compiler_clones(self):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name);(root/'firmware').mkdir();(root/'firmware/usb.c').write_text('static USB_FRAME int channel_known(unsigned cid) { return cid; }\nstatic USB_XIP void read_byte(void) {}\nstatic RAM void write_packet(void) {}\n');symbols={'channel_known':32,'read_byte.clone.1':10,'write_packet.clone.0':40,'usb_poll_key':100,'other':999}
            with patch.object(code_budget,'ROOT',root),patch.object(code_budget,'BUILD',root),patch.object(code_budget,'functions',return_value=symbols):report=code_budget.measure()
            for row in report['images'].values():self.assertEqual(row['usb'],182)
if __name__=='__main__':unittest.main(verbosity=2)
