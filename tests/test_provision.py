#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Provisioning refuses unknown firmware and dispatches signed updates without root replacement."""
import copy,importlib.util,json,struct,sys,tempfile,unittest,zlib
from pathlib import Path
from unittest.mock import Mock,patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import provision as p
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

class ProvisionTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(dir=p.WORKSPACE);self.addCleanup(self.temp.cleanup);self.folder=Path(self.temp.name);self.data=bytes(0x6000)+b'\x55'*0xa000+bytes(0x10000);self.bank=self.data[0x6000:0x10000]
        self.addCleanup(patch.stopall);patch.dict(p.OEM_BANKS,{p.sha(self.bank):'test'}).start();patch.object(p,'OEM_ROOTS',{p.sha(self.data[:0x6000])}).start();self.public=self.folder/'public.pem';self.public.write_bytes(ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo));(self.folder/'bundle.bin').write_bytes(bytes(0xd000));self.signature=self.folder/'image.cose';self.signature.write_bytes(b'fixture');patch.object(p,'BUILD',self.folder).start()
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
        p.ensure_imports();hid=Mock();hid.update.return_value=b'\2\1\1'+struct.pack('<6I',0x8000,57344,0,0,0,1)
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
class LabInstallerGateTests(unittest.TestCase):
    def setUp(self):
        import install_lab,preinstall_gate,sign
        self.installer=install_lab;self.gate=preinstall_gate;self.temp=tempfile.TemporaryDirectory(dir=p.WORKSPACE);self.addCleanup(self.temp.cleanup);self.folder=Path(self.temp.name);root=self.folder/'root';root.mkdir();image=bytearray(0xd000);image[12:14]=b'\x20\0';image=bytes(image);key=ec.generate_private_key(ec.SECP256R1());public=key.public_key();root_image=b'root-fixture';(root/'image.bin').write_bytes(root_image);(self.folder/'bundle.bin').write_bytes(image);(self.folder/'owner.pem').write_bytes(public.public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo));(self.folder/'application.cose').write_bytes(sign.cose_sign(key,{1:1,2:1,3:0x9000,4:len(image),5:bytes.fromhex(p.sha(image)),7:3,8:512,9:b"\x42"+bytes(31)}))
        (self.folder/'manifest.json').write_text(json.dumps({'owner_public_key':public.public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)[1:].hex(),'shared_build_id':('42'+'00'*31),'bundle_sha256':p.sha(image),'source_tree_sha256':'source','code_tree_sha256':'code','images':{'root':{'sha256':p.sha(root_image)}}}));backup=self.folder/'backup.bin';backup.write_bytes(b'\xff'*0x20000);Path(str(backup)+'.json').write_text(json.dumps({'target':'dongle','sha256':p.sha(backup.read_bytes())}))
        self.report={'version':'1.2.0-preinstall','test_generation':14,'hid_enabled':True,'source_tree_sha256':'source','code_tree_sha256':'code','candidate_source_bytes_verified':True,'complete':True,'baseline':{'all_checks_passed':True},'backup':{'sha256':'image','status':16},'checks':{**{name:{'passed':True,'status':'passed'} for name in self.gate.REQUIRED},'full_flash_restore':{'passed':True,'status':'passed','result':{'all_131072_bytes_restored':True,'sha256':'image','status':16}},'lab_return':{'passed':True,'status':'passed','result':{'abi':7}}}}
    def install(self,report,consent=True):
        path=self.folder/'report.json';path.write_text(json.dumps(report));args=['install_lab.py','--lab-root',str(self.folder/'no-lab-access'),'--backup',str(self.folder/'backup.bin'),'--application',str(self.folder/'bundle.bin'),'--signature',str(self.folder/'application.cose'),'--public',str(self.folder/'owner.pem'),'--hardware-report',str(path),'--write']
        if consent:args.append('--accept-first-install-risk')
        client=Mock()
        try:
            with patch.dict(sys.modules,{'client':client,'runtime':Mock()}),patch.object(sys,'argv',args),patch('builtins.print'):self.installer.main()
        finally:client.Client.assert_not_called()
    def test_shared_root_identity_mismatch_is_rejected_before_lab_access(self):
        path=self.folder/'manifest.json';meta=json.loads(path.read_text());meta['shared_build_id']=bytes(32).hex();path.write_text(json.dumps(meta))
        with self.assertRaisesRegex(ValueError,'identity'):self.install(self.report)
    def test_installer_accepts_current_report_before_explicit_write_consent(self):
        with self.assertRaisesRegex(ValueError,'First installation requires --accept-first-install-risk'):self.install(self.report,consent=False)
    def test_accepted_report_reaches_bootstrap_only_after_the_gate(self):
        lab=self.folder/'no-lab-access/standalone';lab.mkdir(parents=True);(lab/'build.py').write_text("def build(*args,**kwargs):raise RuntimeError('bootstrap build boundary reached')\n")
        with self.assertRaisesRegex(RuntimeError,'bootstrap build boundary reached'):self.install(self.report)
    def test_tool_and_runner_use_the_same_gate_even_with_a_cached_name(self):
        path=p.ROOT/'tests/hardware/preinstall_gate.py';spec=importlib.util.spec_from_file_location('runner_gate_reference',path);runner=importlib.util.module_from_spec(spec);spec.loader.exec_module(runner)
        spec=importlib.util.spec_from_file_location('tool_gate_reference',p.ROOT/'tools/preinstall_gate.py');tool=importlib.util.module_from_spec(spec)
        with patch.dict(sys.modules,{'_u2cdkey_hardware_gate':Mock(evaluate=Mock(return_value={'passed':True}))}):spec.loader.exec_module(tool)
        self.assertEqual(Path(tool.evaluate.__code__.co_filename),path);self.assertEqual(tool.REQUIRED,runner.REQUIRED);self.assertEqual(tool.evaluate(self.report,'source','code'),runner.evaluate(self.report,'source','code'))
    def test_previous_report_generations_cannot_authorize_install(self):
        for version,generation in (('1.0.0-preinstall',14),('1.2.0-preinstall',13)):
            with self.subTest(version=version,generation=generation):
                report=copy.deepcopy(self.report);report.update(version=version,test_generation=generation)
                with self.assertRaisesRegex(ValueError,'Pre-install hardware gate failed'):self.install(report)
    def test_each_required_proof_is_enforced_by_the_installer(self):
        for name in self.gate.REQUIRED:
            for missing in (True,False):
                with self.subTest(name=name,missing=missing):
                    report=copy.deepcopy(self.report)
                    if missing:del report['checks'][name]
                    else:report['checks'][name].update(passed=False,status='failed')
                    with self.assertRaisesRegex(ValueError,'Pre-install hardware gate failed'):self.install(report)
    def test_failed_restore_or_incomplete_run_cannot_reach_lab(self):
        for field,value in (('complete',False),('hid_enabled',False),('candidate_source_bytes_verified',False),('fatal',{'error':'interrupted'}),('trace_restore_error','restore failed'),('interrupted',True)):
            with self.subTest(field=field):
                report=copy.deepcopy(self.report);report[field]=value
                with self.assertRaisesRegex(ValueError,'Pre-install hardware gate failed'):self.install(report)
        report=copy.deepcopy(self.report);report['checks']['full_flash_restore']['result']['status']=0
        with self.assertRaisesRegex(ValueError,'Pre-install hardware gate failed'):self.install(report)
    def test_mismatched_candidate_is_rejected_before_lab_access(self):
        report=copy.deepcopy(self.report);report.update(source_tree_sha256='other',code_tree_sha256='other')
        with self.assertRaisesRegex(ValueError,'Pre-install hardware gate failed'):self.install(report)
if __name__=='__main__':unittest.main(verbosity=2)
