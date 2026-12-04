#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import hashlib,json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from paths import WORKSPACE
import receiver_image as images,lab_restore as repair,workspace
from workspace_model_test import Fake,Plugin
class Receiver(Fake):
    current=None
    def __init__(self,*args,**kwargs):pass
    def info(self):return {'abi':7,'chip':0x5563fa00,'jedec':0x1160c8,'ram_size':32768}
    def __enter__(self):return self.current
    def __exit__(self,*args):pass
class LabRestoreTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.folder=Path(self.temp.name);self.bank=(WORKSPACE/'build/lab/standalone/application.bin').read_bytes();self.oem=b'\x77'*0x6000+b'\x33'*0xa000+bytes((i*13)&255 for i in range(0x10000));self.target=self.oem[:0x6000]+self.bank+self.oem[0x10000:];self.backup=self.folder/'original.bin';self.backup.write_bytes(self.oem);self.report=self.folder/'reports/repair.json';self.device=Fake(self.target);self.device.info=lambda:{'abi':7,'chip':0x5563fa00,'jedec':0x1160c8,'ram_size':32768};Receiver.current=self.device
        self.patches=[patch.object(images,'OEM_ROOTS',{images.sha(self.oem[:0x6000])}),patch.object(images,'OEM_BANKS',{images.sha(self.oem[0x6000:0x10000]):'fixture'}),patch.object(repair,'Client',Receiver),patch.object(workspace,'Program',Plugin)]
        for p in self.patches:p.start()
        self.addCleanup(lambda:[p.stop() for p in reversed(self.patches)])
    def run_repair(self,write=False):return repair.run(self.backup,self.report,write=write,backup_dir=self.folder/'backups')
    def test_reconstructs_only_lab_bank_and_preserves_original_data(self):
        self.assertEqual(images.reference_lab(self.backup,self.bank),self.target);self.assertEqual(self.target[:0x6000],self.oem[:0x6000]);self.assertEqual(self.target[0x10000:],self.oem[0x10000:]);self.assertEqual(images.canonical_lab(self.target,self.bank),self.target)
    def test_bad_reference_sidecar_stops_before_device_access(self):
        Path(str(self.backup)+'.json').write_text(json.dumps({'sha256':'0'*64,'size':len(self.oem)}))
        with patch.object(repair,'Client') as connect,self.assertRaises(ValueError):self.run_repair(True)
        connect.assert_not_called();self.assertFalse(json.loads(self.report.read_text())['all_passed'])
    def test_unknown_reference_root_stops_before_device_access(self):
        self.backup.write_bytes(b'\x12'+self.oem[1:])
        with patch.object(repair,'Client') as connect,self.assertRaises(ValueError):self.run_repair(True)
        connect.assert_not_called()
    def test_invalid_reference_size_and_bank_rejected(self):
        for data in (self.oem[:20],self.oem[:0x6000]+b'\x44'*0xa000+self.oem[0x10000:]):
            with self.assertRaises(ValueError):images.canonical_lab(data,self.bank)
        with self.assertRaises(ValueError):images.canonical_lab(self.oem,b'\0'*0xa000)
    def test_plan_reads_without_plugin_or_status_writes(self):
        self.device.flash[0x10000]^=1
        with patch.object(workspace,'Program') as program:r=self.run_repair()
        program.assert_not_called();self.assertEqual(r['changed_sectors'],[16]);self.assertTrue(r['plan_only']);self.assertEqual(self.device.erase,[])
    def test_matching_image_is_idempotent_and_status_preserved(self):
        r=self.run_repair(True);self.assertTrue(r['restore']['already_matched']);self.assertEqual(self.device.erase,[]);self.assertEqual(self.device.status,0x84);self.assertEqual(self.report.stat().st_mode&0o777,0o600)
    def test_repair_covers_lower_and_upper_post_lab_sectors(self):
        for a in (0x10000,0x13000,0x1dfff):self.device.flash[a]^=1
        r=self.run_repair(True);self.assertEqual(self.device.flash,self.target);self.assertEqual(self.device.erase,[0x10000,0x13000,0x1d000]);self.assertEqual(self.device.status,0x84);self.assertTrue(r['all_passed']);self.assertFalse((self.folder/'backups/u2c-workspace-pending.json').exists());self.assertTrue(Path(r['before_backup']).exists())
    def test_protected_root_lab_and_calibration_mismatch_refused(self):
        for a in (0,0x6000,0x1e000):
            self.device.flash=bytearray(self.target);self.device.flash[a]^=1
            with patch.object(workspace,'Program') as program,self.assertRaises((ValueError,AssertionError)):self.run_repair(True)
            program.assert_not_called();self.assertEqual(self.device.erase,[])
    def test_interrupted_repair_keeps_journal_and_resumes(self):
        self.device.flash[0x10000]^=1
        class Broken(Plugin):
            def call(self,arg=0,data=b''):
                if arg==2:raise OSError('disconnect')
                return super().call(arg,data)
        with patch.object(workspace,'Program',Broken),self.assertRaises(OSError):self.run_repair(True)
        journal=self.folder/'backups/u2c-workspace-pending.json';self.assertTrue(journal.exists());entry=json.loads(journal.read_text());self.assertEqual(Path(entry['backup_path']).read_bytes(),self.target);r=self.run_repair(True);self.assertTrue(r['all_passed']);self.assertFalse(journal.exists());self.assertEqual(self.device.flash,self.target)
    def test_restore_metadata_cannot_expand_into_protected_ranges(self):
        p=self.folder/'restore.bin';p.write_bytes(self.target);workspace.backup_metadata(p,self.target,0x84,0x10000);m=Path(str(p)+'.json');meta=json.loads(m.read_text());meta['workspace_start']=0x6000;m.write_text(json.dumps(meta))
        with self.assertRaises(AssertionError):workspace.load_restore(self.device,p,lambda **x:None)
        self.assertEqual(self.device.erase,[])
if __name__=='__main__':unittest.main(verbosity=2)
