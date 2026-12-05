#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Regression checks for UTF-8, packaging retries, bootstrap paths and suite accounting."""
import ctypes,importlib.util,json,os,subprocess,sys,tempfile,types,unittest
from pathlib import Path
from unittest.mock import Mock,patch
from build_host import ROOT,build
sys.path.insert(0,str(ROOT/'tools'))
import cli,workspace,build_bootstrap,support
import test_protocols as protocol

class Utf8Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.lib=ctypes.CDLL(str(build()));support.LIB=cls.lib
    def setUp(self):support.LIB=self.lib;self.lib.host_init()
    def test_invalid_leading_bytes_cannot_consume_nine_continuations(self):
        for lead in (*range(0x80,0xc2),*range(0xf5,0x100)):
            data=bytes([lead])+b'\x80'*9;out=ctypes.create_string_buffer(32);self.assertEqual(self.lib.utf8_copy(out,32,data,len(data)),255);raw=bytes([0x60+len(data)])+data;self.assertEqual(self.lib.cbor_validate(raw,len(raw)),0)
        for text in ('abcd','é€😀','a\U0010ffffz'):
            data=text.encode();out=ctypes.create_string_buffer(32);self.assertEqual(self.lib.utf8_copy(out,32,data,len(data)),len(data));self.assertEqual(out.raw[:len(data)],data)
    def test_pin_protocols_reject_invalid_utf8_without_setting_pin(self):
        import hmac
        for version in (1,2):
            for lead in (0x80,0xbf,0xc0,0xc1,0xf5,0xff):
                peer,key=protocol.agree(version);plain=(b'abcd'+bytes([lead])+b'\x80'*9).ljust(64,b'\0');encrypted=protocol.encrypt(version,key,plain);response=protocol.cp({1:version,2:3,3:peer,4:hmac.digest(key[:32],encrypted,'sha256')[:16 if version==1 else 32],5:encrypted});self.assertEqual(response,b'\x37');self.assertFalse(support.decoded(support.ctap(4))[4]['clientPin'])
        protocol.setpin(2,'Aé😀ß');self.assertEqual(len(protocol.token(pin='Aé😀ß')),32)

class HostToolTests(unittest.TestCase):
    def test_failed_signing_and_cancellation_leave_retryable_private_composition(self):
        import full_flash
        for error in (subprocess.CalledProcessError(1,['sign']),KeyboardInterrupt()):
            with self.subTest(error=type(error).__name__),tempfile.TemporaryDirectory() as name,patch.dict(os.environ),patch.object(workspace,'initialize'),patch.object(workspace,'configured',return_value=Path(name)/'fixture'):
                out=Path(name)/'full.zip';templates=[];fail=[True]
                def run(script,command,*args):
                    arguments=list(map(str,args));target=Path(arguments[arguments.index('--output')+1])
                    if command=='compose':
                        with full_flash.private_output(target) as stream:stream.write(b'private fixture')
                        self.assertEqual(target.stat().st_mode&0o777,0o600);templates.append(target)
                    elif fail[0]:raise error
                    else:
                        with full_flash.private_output(target) as stream:stream.write(b'signed fixture')
                args=['--workspace',name,'package-full','--signature',str(Path(name)/'app.cose'),'--version','2','--output',str(out)]
                with patch.object(workspace,'run',side_effect=run):
                    with self.assertRaises(type(error)):cli.main(args)
                    self.assertFalse(out.exists());self.assertFalse(templates[-1].exists());fail[0]=False;cli.main(args);self.assertEqual(out.read_bytes(),b'signed fixture');self.assertFalse(templates[-1].exists())
                    with self.assertRaises(FileExistsError):cli.main(args)
                    self.assertEqual(out.read_bytes(),b'signed fixture');self.assertFalse(templates[-1].exists())
    def test_bootstrap_forwards_defaults_and_preserves_explicit_paths(self):
        with tempfile.TemporaryDirectory() as name,patch.dict(os.environ),patch.object(build_bootstrap,'BUILD',Path(name)):
            def compile_plugin(out,*args,**kwargs):
                out.mkdir();(out/'manifest.json').write_text(json.dumps({'size':16}));(out/'plugin.bin').write_bytes(bytes(16))
            lab=types.SimpleNamespace(build=compile_plugin,elf_image=lambda *a:(bytes(16),[]));spec=types.SimpleNamespace(loader=Mock())
            for key in ('U2C_SDK','U2C_TC','U2C_LAB_BUILD'):os.environ.pop(key,None)
            with patch.object(build_bootstrap.importlib.util,'spec_from_file_location',return_value=spec),patch.object(build_bootstrap.importlib.util,'module_from_spec',return_value=lab):build_bootstrap.main()
            self.assertEqual(os.environ.get('U2C_SDK'),str(workspace.SDK));self.assertEqual(os.environ.get('U2C_TC'),str(workspace.TC))
            os.environ['U2C_SDK']='/explicit/sdk';os.environ['U2C_TC']='/explicit/tc';lab.build=Mock()
            with patch.object(build_bootstrap.importlib.util,'spec_from_file_location',return_value=spec),patch.object(build_bootstrap.importlib.util,'module_from_spec',return_value=lab):build_bootstrap.main()
            self.assertEqual(os.environ['U2C_SDK'],'/explicit/sdk');self.assertEqual(os.environ['U2C_TC'],'/explicit/tc')

class AccountingTests(unittest.TestCase):
    def test_runner_records_dynamic_skipped_and_failfast_counts(self):
        source='import unittest\nclass Cases(unittest.TestCase):\n def test_first(self):self.fail("expected fixture failure")\n @unittest.skip("fixture skip")\n def test_skipped(self):pass\nif __name__=="__main__":unittest.main(failfast=True)\n'
        with tempfile.TemporaryDirectory() as name:
            script=Path(name)/'cases.py';script.write_text(source);out=Path(name)/'counts.json';result=subprocess.run([sys.executable,str(ROOT/'tests/run_case.py'),str(out),str(script)]);self.assertEqual(result.returncode,1);self.assertEqual(json.loads(out.read_text())['runs'],[{'tests_run':1,'skipped':0,'failures':1,'errors':0}])
            script.write_text(source.replace('self.fail("expected fixture failure")','pass'));result=subprocess.run([sys.executable,str(ROOT/'tests/run_case.py'),str(out),str(script)]);self.assertEqual(result.returncode,0);row=json.loads(out.read_text())['runs'][0];self.assertEqual((row['tests_run'],row['skipped']),(2,1))
    def test_early_suite_failure_cannot_claim_unstarted_fuzz_or_planned_cases(self):
        spec=importlib.util.spec_from_file_location('suite_accounting',ROOT/'tests/run.py');suite=importlib.util.module_from_spec(spec);spec.loader.exec_module(suite)
        with tempfile.TemporaryDirectory() as name,patch.object(suite,'BUILD',Path(name)),patch.object(sys,'argv',['run.py','--host-only']):
            def fail(cmd,**kwargs):
                if Path(cmd[1]).name=='run_case.py':Path(cmd[2]).write_text(json.dumps({'runs':[{'tests_run':3,'skipped':1,'failures':1,'errors':0}]}))
                return types.SimpleNamespace(returncode=1)
            with patch.object(suite.subprocess,'run',side_effect=fail):self.assertEqual(suite.main(),1)
            report=json.loads((Path(name)/'host-validation.json').read_text());self.assertEqual(len(report['checks']),1);self.assertEqual(report['test_cases'],2);self.assertEqual(report['skipped_tests'],1);self.assertGreater(report['planned_test_definitions'],3);self.assertEqual(report['fuzz_inputs'],0);self.assertEqual(report['sanitized_storage_replacement_cycles'],0);self.assertFalse(report['all_passed'])
if __name__=='__main__':unittest.main(verbosity=2)
