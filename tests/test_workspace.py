#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import importlib,json,os,stat,subprocess,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
class WorkspaceTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(dir=ROOT.parent);self.addCleanup(self.tmp.cleanup);self.base=Path(self.tmp.name);self.ws=self.base/'workspace with spaces';self.env=patch.dict(os.environ,{'U2C_WORKSPACE':str(self.ws)});self.env.start();self.addCleanup(self.env.stop)
        import config,workspace
        importlib.reload(config);self.w=importlib.reload(workspace)
    def test_fresh_setup_does_not_place_private_material_in_repo(self):
        old=os.umask(0o022)
        try:
            self.w.initialize();self.assertTrue((self.ws/'keys/owner').is_dir());self.assertEqual(stat.S_IMODE((self.ws/'state/config.json').stat().st_mode),0o600)
            with self.assertRaises(ValueError):self.w.private_path(ROOT/'keys/private.pem')
            alias=self.base/'alias';alias.symlink_to(ROOT,target_is_directory=True)
            with self.assertRaises(ValueError):self.w.private_path(alias/'private.pem')
        finally:os.umask(old)
    def test_absolute_and_relative_paths_keep_backups_out_of_source(self):
        old=os.umask(0o022)
        try:
            self.w.initialize();self.assertEqual(self.w.configured('owner_private'),self.ws/'keys/owner/owner-private.pem');self.assertEqual(self.w.configured('owner_private',self.base/'manual.pem'),self.base/'manual.pem');self.assertEqual(self.w.configured('owner_private','manual.pem'),Path('manual.pem').resolve())
            data=bytearray(b'\xff'*0x20000);data[8:12]=b'KNLT';source=self.base/'original.bin';source.write_bytes(data);result=self.w.import_backup(source);saved=Path(result['path']);self.assertEqual(saved.read_bytes(),data);self.assertEqual(json.loads(Path(str(saved)+'.json').read_text())['target'],'dongle');self.w.import_backup(source)
            source.write_bytes(b'bad')
            with self.assertRaises(ValueError):self.w.import_backup(source)
            self.assertEqual(saved.read_bytes(),data)
        finally:os.umask(old)
    def test_cli_plan_rejects_missing_signature_without_accessing_device(self):
        result=subprocess.run([sys.executable,str(ROOT/'tools/cli.py'),'--workspace',str(self.ws),'install'],capture_output=True,text=True);self.assertNotEqual(result.returncode,0);self.assertIn('--signature',result.stderr)
    def test_default_workspace_is_local_to_checkout(self):
        env=dict(os.environ)
        for name in ('U2C_WORKSPACE','U2C_BUILD','U2C_HARDWARE_BUILD','U2C_SDK','U2C_TC'):env.pop(name,None)
        code='import sys;sys.path.insert(0,"tools");import config;print(config.WORKSPACE)';result=subprocess.check_output([sys.executable,'-c',code],cwd=ROOT,env=env,text=True).strip();self.assertEqual(Path(result),ROOT/'workspace')
    def test_local_workspace_accepts_private_files_but_not_source_paths(self):
        checkout=self.base/'checkout';local=checkout/'workspace'
        with patch.object(self.w,'ROOT',checkout),patch.object(self.w,'WORKSPACE',local):
            self.w.initialize();self.assertEqual(self.w.private_path(local/'keys/owner/test.pem'),local/'keys/owner/test.pem')
            for target in (checkout,checkout/'firmware/private.pem',checkout/'outside.pem'):
                with self.assertRaises(ValueError):self.w.private_path(target)
            alias=local/'alias';alias.symlink_to(checkout/'firmware',target_is_directory=True)
            with self.assertRaises(ValueError):self.w.private_path(alias/'private.pem')
    def test_workspace_cannot_overlap_source_directories(self):
        checkout=self.base/'checkout'
        for target in (checkout,checkout/'firmware',checkout/'.git'):
            with patch.object(self.w,'ROOT',checkout),patch.object(self.w,'WORKSPACE',target):
                with self.assertRaises(ValueError):self.w.initialize()
    def test_udev_rules_cover_reenumeration_without_world_write_permissions(self):
        out=self.base/'rules';subprocess.run([sys.executable,str(ROOT/'tools/cli.py'),'--workspace',str(self.ws),'rules','--user','testuser','--output',str(out)],check=True);rules=out.read_text();self.assertIn('2dc8',rules);self.assertIn('301c',rules);self.assertIn('3208',rules);self.assertIn('8002',rules);self.assertIn('8003',rules);self.assertIn('OWNER="testuser"',rules);self.assertNotIn('0666',rules)
if __name__=='__main__':unittest.main(verbosity=2)
