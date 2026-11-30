#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import sys,unittest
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
if __name__=='__main__':unittest.main(verbosity=2)
