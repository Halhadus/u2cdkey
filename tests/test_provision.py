#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Provisioning refuses unknown firmware and dispatches signed updates without root replacement."""
import json,struct,sys,tempfile,unittest,zlib
from pathlib import Path
from unittest.mock import Mock,patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import provision as p
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

class ProvisionTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(dir=p.WORKSPACE);self.addCleanup(self.temp.cleanup);self.folder=Path(self.temp.name);self.data=bytes(0x6000)+b'\x55'*0xa000+bytes(0x10000);self.bank=self.data[0x6000:0x10000]
        self.addCleanup(patch.stopall);patch.dict(p.OEM_BANKS,{p.sha(self.bank):'test'}).start();patch.object(p,'OEM_ROOTS',{p.sha(self.data[:0x6000])}).start();self.public=self.folder/'public.pem';self.public.write_bytes(ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo));(self.folder/'bundle.bin').write_bytes(bytes(0xf000));self.signature=self.folder/'image.cose';self.signature.write_bytes(b'fixture');patch.object(p,'BUILD',self.folder).start()
    def install(self,mode,write=False):
        with patch('sign.verify',return_value=1),patch.object(p,'inspect_device',return_value={'mode':mode}),patch.object(p.w,'run') as run,patch.object(p,'verified_lab') as lab,patch.object(p,'read_oem',return_value=self.data):
            p.install(self.signature,self.public,backup=self.folder/'backup.bin',write=write);return run,lab
    def test_known_oem_requires_both_root_and_bank_fingerprints(self):
        self.assertEqual(p.classify_flash(self.data),'oem');changed=bytearray(self.data);changed[0]^=1;self.assertEqual(p.classify_flash(changed),'unknown');changed=bytearray(self.data);changed[0x6010]^=1;self.assertEqual(p.classify_flash(changed),'unknown')
    def test_short_flash_is_not_a_valid_identity(self):
        with self.assertRaises(ValueError):p.classify_flash(self.data[:-1])
    def test_lab_wrapper_changes_only_documented_marker_and_crc(self):
        bank=bytearray(b'\x33'*0xa000);data=self.data[:0x6000]+bank+self.data[0x10000:];self.assertEqual(p.classify_flash(data,bank),'lab');bank[0x9f00:0x9f08]=b'U2CKEY1\0';struct.pack_into('<I',bank,0x9f40,(~zlib.crc32(bank[:0x9f40]))&0xffffffff);wrapped=self.data[:0x6000]+bank+self.data[0x10000:];self.assertEqual(p.classify_flash(wrapped,b'\x33'*0xa000),'lab');bank[100]^=1;self.assertEqual(p.classify_flash(self.data[:0x6000]+bank+self.data[0x10000:],b'\x33'*0xa000),'unknown')
    def test_lab_identity_checks_all_required_hardware_fields(self):
        good={'abi':7,'chip':0x5563fa00,'jedec':0x1160c8,'ram_size':32768};self.assertTrue(p.validate_lab_info(good))
        for field in good:self.assertFalse(p.validate_lab_info({**good,field:0}))
    def test_installed_application_uses_signed_update_and_no_lab_writer(self):
        run,lab=self.install('key-app',True);self.assertEqual(run.call_count,2);self.assertIn('--enter-recovery',run.call_args_list[0].args);self.assertIn('--wait-recovery',run.call_args.args);self.assertIn('--write',run.call_args.args);lab.assert_not_called()
    def test_installed_root_uses_update_without_requesting_another_reboot(self):
        run,lab=self.install('key-root',True);self.assertEqual(run.call_count,1);self.assertIn('--wait-recovery',run.call_args.args);lab.assert_not_called()
    def test_installed_key_plan_cannot_write_or_enter_recovery(self):
        run,lab=self.install('key-app');self.assertEqual(run.call_count,1);self.assertNotIn('--write',run.call_args.args);self.assertNotIn('--enter-recovery',run.call_args.args)
    def test_oem_install_requires_prepare_and_hardware_checks(self):
        with self.assertRaisesRegex(RuntimeError,'prepare'):self.install('oem-candidate',True)
    def test_unknown_install_never_dispatches_a_writer(self):
        with self.assertRaisesRegex(RuntimeError,'Unknown'):self.install('foreign',True)
    def test_bad_signature_is_rejected_before_device_probe(self):
        with patch('sign.verify',side_effect=ValueError('invalid signature')),patch.object(p,'inspect_device') as detect:
            with self.assertRaises(ValueError):p.install(self.signature,self.public,write=True)
        detect.assert_not_called()
    def test_prepare_own_key_is_a_noop_even_with_write(self):
        with patch.object(p,'inspect_device',return_value={'mode':'key-app'}),patch.object(p.w,'lab_assets') as build:p.prepare(True)
        build.assert_not_called()
    def test_hid_layout_mismatch_is_not_an_owned_root(self):
        p.ensure_imports();hid=Mock();hid.update.return_value=b'\2\1\1'+struct.pack('<6I',0x9000,61440,0,0,0,1)
        with patch('update.Hid',return_value=hid),patch('client.ports',return_value=[]),patch('u2c_customfw.ops.devices.find',return_value=[]):
            with self.assertRaisesRegex(RuntimeError,'Unknown HID'):p.inspect_device()
        hid.close.assert_called_once()
    def test_hid_application_rejects_a_foreign_aaguid(self):
        p.ensure_imports();hid=Mock();hid.update.return_value=b'\2'+bytes(10);info=Mock(aaguid=bytes(16),versions=['FIDO_2_1'])
        with patch('update.Hid',return_value=hid),patch('client.ports',return_value=[]),patch('u2c_customfw.ops.devices.find',return_value=[]),patch('fido2.ctap2.Ctap2') as ctap:
            ctap.return_value.get_info.return_value=info
            with self.assertRaisesRegex(RuntimeError,'Unknown HID'):p.inspect_device()
        hid.close.assert_called_once()
    def test_hid_application_accepts_the_project_aaguid_and_mode(self):
        p.ensure_imports();hid=Mock();hid.update.return_value=b'\2'+bytes(10);info=Mock(aaguid=p.AAGUID,versions=['FIDO_2_1'],firmware_version=65537,options={'clientPin':True})
        with patch('update.Hid',return_value=hid),patch('client.ports',return_value=[]),patch('u2c_customfw.ops.devices.find',return_value=[]),patch('fido2.ctap2.Ctap2') as ctap:
            ctap.return_value.get_info.return_value=info;self.assertEqual(p.inspect_device()['mode'],'key-app')
        hid.close.assert_called_once()
    def test_backup_keeps_private_mode_and_refuses_overwrite(self):
        path=self.folder/'saved.bin'
        with patch.object(p.w,'load_config',return_value={'original_backup':'retained'}):self.assertEqual(p.save_backup(self.data,'capture',path),path)
        self.assertEqual(path.stat().st_mode&0o777,0o600);self.assertEqual(json.loads(Path(str(path)+'.json').read_text())['sha256'],p.sha(self.data))
        with self.assertRaises(FileExistsError):p.save_backup(self.data,'capture',path)
if __name__=='__main__':unittest.main(verbosity=2)
