#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import subprocess,sys,tempfile,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from build import release_version,ctap_firmware_version
class ReleaseTests(unittest.TestCase):
    def header(self,version='1.0.0',numeric='010000'):return '/* SPDX-License-Identifier: GPL-3.0-or-later */\n#pragma once\n#define VERSION "'+version+'"\n#define FIRMWARE_VERSION 0x'+numeric+'\n'
    def test_only_validated_literal_release_metadata_can_be_excluded_from_code_digest(self):
        self.assertEqual(release_version(self.header()),'1.0.0');self.assertEqual(release_version(self.header('1.0.0','010000')),'1.0.0')
        for value in (self.header()+'#define FIDO_SLOTS 1\n',self.header('1.0.0','000901'),self.header('256.0.0','000000'),self.header().replace('0x010000','(1+1)')):
            with self.assertRaises(ValueError):release_version(value)
    def test_ctap_build_version_is_separate_and_strictly_validated(self):
        self.assertGreater(ctap_firmware_version(),0x010000);self.assertEqual(release_version(self.header()+'#define CTAP_FIRMWARE_VERSION 0x00010001u\n'),'1.0.0')
        for line in ('#define CTAP_FIRMWARE_VERSION 0x00000000u\n','#define CTAP_FIRMWARE_VERSION (1+1)\n','#define SECRET_MODE 1\n'):
            with self.assertRaises(ValueError):release_version(self.header()+line)
    def test_compiler_profile_changes_require_a_new_ctap_build_version(self):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name);(root/'tools').mkdir();(root/'firmware').mkdir();(root/'tools/config.py').write_text('from pathlib import Path\nROOT=Path(__file__).resolve().parents[1]\n');(root/'tools/check_version.py').write_text((Path(__file__).resolve().parents[1]/'tools/check_version.py').read_text());header=root/'firmware/release.h';header.write_text(self.header()+'#define CTAP_FIRMWARE_VERSION 0x00010203u\n');profile=root/'tools/optimization.py';profile.write_text('FLAGS=[]\n')
            def git(*args):return subprocess.run(['git','-C',str(root),*args],check=True,stdout=subprocess.PIPE,text=True).stdout.strip()
            git('init','-q');git('add','.');git('-c','user.name=Release test','-c','user.email=test@example.invalid','commit','-qm','Initial');base=git('rev-parse','HEAD');profile.write_text('FLAGS=["-Os"]\n');git('add','.');git('-c','user.name=Release test','-c','user.email=test@example.invalid','commit','-qm','Compiler profile')
            command=[sys.executable,str(root/'tools/check_version.py'),'--base',base];self.assertEqual(subprocess.run(command,cwd=root).returncode,1)
            header.write_text(self.header()+'#define CTAP_FIRMWARE_VERSION 0x00010204u\n');git('add','.');git('-c','user.name=Release test','-c','user.email=test@example.invalid','commit','-qm','Build version');self.assertEqual(subprocess.run(command,cwd=root).returncode,0)
if __name__=='__main__':unittest.main(verbosity=2)
