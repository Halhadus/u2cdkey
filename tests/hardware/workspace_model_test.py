#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline models: these do not mark hardware measurements passed."""
from paths import TARGET,HW_BUILD,BUILD,WORKSPACE
import hashlib,json,struct,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import workspace
from baseline import u32
class Fake:
    def __init__(self,data):self.flash=bytearray(data);self.status=0x84;self.erase=[];self.fail_read=False
    def read_flash(self,a,n):return bytes(self.flash[a:a+n])
class Plugin:
    def __init__(self,c,folder):self.c=c
    def load(self):return self
    def call(self,arg=0,data=b''):
        c=self.c
        if arg==0:r=u32(c.status,0,0,0)
        elif arg==4:old=c.status;c.status=(old&~28)|int.from_bytes(data,'little');r=u32(old,c.status)
        elif arg==1:a=int.from_bytes(data,'little');c.erase.append(a);c.flash[a:a+4096]=b'\xff'*4096;r=b''
        elif arg==2:a=int.from_bytes(data[:4],'little');c.flash[a:a+len(data)-4]=data[4:];r=b''
        else:raise AssertionError(arg)
        return {'return':0,'data':r}
class WorkspaceTests(unittest.TestCase):
    def setUp(self):
        self.before=bytes((i*13+i//4096)&255 for i in range(0x20000));self.c=Fake(self.before);self.patches=[patch.object(workspace,'BANK_SHA',hashlib.sha256(self.before[0x6000:0x10000]).hexdigest()),patch.object(workspace,'Program',Plugin)]
        for p in self.patches:p.start()
        self.addCleanup(lambda:[p.stop() for p in reversed(self.patches)]);self.w=workspace.Workspace(self.c,self.before,self.c.status)
    def test_reject_root_lab_and_calibration_writes(self):
        for a in (0,0x6000,0xf000,0xffff,0x10000,0x12000,0x13fff,0x1e000,0x20000):
            with self.assertRaises(AssertionError):self.w.sector(a,bytes(4096))
        self.assertEqual(self.c.erase,[])
    def test_erase_program_readback_then_full_restore(self):
        self.w.sector(0x14000,bytes(4096));self.w.sector(0x1d000,b'\xff'*4096);self.w.protect(28);r=self.w.restore();self.assertEqual(self.c.flash,self.before);self.assertEqual(self.c.status,0x84);self.assertTrue(r['all_131072_bytes_restored']);self.assertFalse(self.w.dirty)
    def test_non_bp_bits_preserved(self):
        for bp in (0,4,8,12,16,28):self.w.protect(bp);self.assertEqual(self.c.status&~28,0x80)
    def test_bad_bank_is_fail_closed(self):
        with patch.object(workspace,'BANK_SHA','0'*64),self.assertRaises(AssertionError):workspace.Workspace(self.c,self.before,0)
    def test_interrupted_program_stays_dirty_and_recovers(self):
        original=self.w.program
        class Broken(Plugin):
            def call(self,arg=0,data=b''):
                if arg==2:raise OSError('unplug')
                return super().call(arg,data)
        with patch.object(workspace,'Program',Broken),self.assertRaises(OSError):self.w.sector(0x15000,bytes(4096))
        self.assertTrue(self.w.dirty);self.w.restore();self.assertEqual(self.c.flash,self.before)
    def test_recovery_rejects_modified_root_before_write(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'backup.bin';p.write_bytes(self.before);workspace.backup_metadata(p,self.before,0x84);self.c.flash[0]^=1
            with self.assertRaises(AssertionError):workspace.load_restore(self.c,p,lambda **x:None)
            self.assertEqual(self.c.erase,[])
    def test_recovery_restores_workspace_only(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'backup.bin';p.write_bytes(self.before);workspace.backup_metadata(p,self.before,0x84);self.c.flash[0x18000:0x19000]=bytes(4096);w=workspace.load_restore(self.c,p,lambda **x:None);w.restore();self.assertEqual(self.c.erase,[0x18000]);self.assertEqual(self.c.flash,self.before)
    def test_backup_metadata_hash_guard(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'backup.bin';p.write_bytes(self.before);workspace.backup_metadata(p,self.before,0x84);p.write_bytes(bytes(0x20000))
            with self.assertRaises(AssertionError):workspace.load_restore(self.c,p,lambda **x:None)
if __name__=='__main__':unittest.main(verbosity=2)
