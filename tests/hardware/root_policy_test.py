#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import ctypes,hashlib,json,sys,unittest
from pathlib import Path
from paths import TARGET,HW_BUILD,BUILD,WORKSPACE
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
import root_checks as r
from preinstall_gate import evaluate,REQUIRED
MAIN=TARGET;sys.path.insert(0,str(MAIN/'tests'))
from build_host import build
import support
class Native:
    def __init__(self,lib):self.lib=lib
    def call(self,command,data,**kwargs):
        assert command==0x40
        if data==b'\x30':return b'\0'+r.u32(0x39544f52,0x51ca7e29,sum(self.lib.host_erase_count(i) for i in range(32)),self.lib.host_program_count(),0,json.loads((HW_BUILD/'root-probe/manifest.json').read_text())['initialized_data_crc32'],0)
        if data==b'\x34':return b'\0'+r.u32(1000,2000,1000,0x94,0x0b,0)
        support.LIB=self.lib;return support.update(data)
    def update(self,p):
        v=self.call(0x40,p)
        if not v or v[0]:raise RuntimeError(v.hex())
        return v[1:]
class RootPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.lib=ctypes.CDLL(str(build(root=True,workspace_root=True)));cls.image=(HW_BUILD/'probe-app/image.bin').read_bytes().ljust(4096,b'\xff')
    def setUp(self):self.lib.host_init();self.lib.host_owner(r.OWNER.public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)[1:]);self.h=Native(self.lib)
    def stage(self,image,authorization):
        record=b'SIG2'+r.u32(len(authorization))+authorization if authorization else b'';self.lib.host_load(0x1b000,record.ljust(8192,b'\xff'),8192);self.lib.host_load(0x1d000,image,4096);self.lib.root_update_init(self.lib.verified_boot())
    def test_actual_c_root_signed_update_rotation_and_persisted_floor(self):
        self.stage(self.image,r.manifest(self.image));self.assertEqual(r.root_info(self.h)['bootable'],1)
        wrong=ec.derive_private_key(4,ec.SECP256R1())
        for a in (bytes(100),r.manifest(self.image,2,wrong),r.manifest(self.image,2,base=0)):self.assertTrue(r.reject(self.h,b'\1'+a)['no_erase_or_program'])
        r.upload(self.h,self.image,r.manifest(self.image,2));r.reject(self.h,b'\1'+r.manifest(self.image,1));r.reject(self.h,b'\1'+r.manifest(self.image[:-1]+b'\xfe',2))
        a=ec.derive_private_key(2,ec.SECP256R1());b=ec.derive_private_key(3,ec.SECP256R1());ca=r.certificate(a,1);cb=r.certificate(b,2);r.upload(self.h,self.image,r.manifest(self.image,3,a,ca));r.upload(self.h,self.image,r.manifest(self.image,4,b,cb));r.reject(self.h,b'\1'+r.manifest(self.image,5,a,ca));self.lib.host_reboot();self.lib.root_update_init(self.lib.verified_boot());self.assertEqual(r.root_info(self.h)['bootable'],1);r.reject(self.h,b'\1'+r.manifest(self.image,5,a,ca))
    def test_actual_c_root_negative_boot_decisions(self):
        bad=bytearray(self.image);bad[8]^=1;wrong=ec.derive_private_key(4,ec.SECP256R1())
        for image,authorization in ((self.image,r.manifest(self.image,key=wrong)),(self.image[:-1]+b'\xfe',r.manifest(self.image)),(bytes(bad),r.manifest(bytes(bad))),(self.image,b'')):
            self.stage(image,authorization);self.assertEqual(r.root_info(self.h)['bootable'],0)
class GateTests(unittest.TestCase):
    def report(self):return {'version':'1.2.0-preinstall','test_generation':14,'hid_enabled':True,'source_tree_sha256':'source','candidate_source_bytes_verified':True,'complete':True,'baseline':{'all_checks_passed':True},'backup':{'sha256':'image','status':16},'checks':{**{name:{'passed':True,'status':'passed'} for name in REQUIRED},'full_flash_restore':{'passed':True,'status':'passed','result':{'all_131072_bytes_restored':True,'sha256':'image','status':16}},'lab_return':{'passed':True,'status':'passed','result':{'abi':7}}}}
    def test_preinstall_proof_does_not_claim_complete_production_boot(self):
        gate=evaluate(self.report(),'source');self.assertTrue(gate['passed']);self.assertFalse(gate['production_boot_proven']);report=self.report();report['code_tree_sha256']='code';self.assertTrue(evaluate(report,'promoted-source','code')['passed']);self.assertFalse(evaluate(report,'promoted-source','different-code')['passed'])
    def test_previous_generation_does_not_satisfy_expanded_gate(self):
        report=self.report();report['test_generation']=13;self.assertFalse(evaluate(report,'source')['passed'])
    def test_each_required_missing_or_failed_proof_blocks_gate(self):
        for name in REQUIRED:
            report=self.report();del report['checks'][name];self.assertFalse(evaluate(report,'source')['passed'],name)
        self.assertFalse(evaluate(self.report(),'different')['passed'])
    def test_partial_restore_or_interrupted_work_cannot_authorize_install(self):
        for field in ('complete','hid_enabled','candidate_source_bytes_verified'):
            report=self.report();report[field]=False;self.assertFalse(evaluate(report,'source')['passed'])
        for field in ('trace_restore_error','fatal','interrupted'):
            report=self.report();report[field]=True;self.assertFalse(evaluate(report,'source')['passed'])
        report=self.report();report['checks']['full_flash_restore']['result']['sha256']='different';self.assertFalse(evaluate(report,'source')['passed'])

class SuiteWorkflowTests(RootPolicyTests):
    def test_entire_workspace_suite_uses_actual_c_signature_policy(self):
        from unittest.mock import patch
        lib=self.lib;image=self.image;outer=self
        class Client:
            def read_flash(self,a,n):
                out=ctypes.create_string_buffer(n);lib.flash_read_safe(a,out,n);return out.raw
            def wait_ready(self,*args):return {'abi':7}
        client=Client()
        class Program:
            def call(self,*args,**kwargs):lib.host_reboot();lib.root_update_init(lib.verified_boot());raise OSError('modeled transport detach; no TC32 machine execution')
        class Workspace:
            def image(self,data):lib.host_load(0x14000,data,len(data))
            def sector(self,address,data):lib.host_load(address,data,len(data))
            def protect(self,bp):pass
            def program(self,name):outer.assertEqual(name,'root_loader');return Program()
        class Wire(Native):
            def call(self,command,data,**kwargs):
                if data==b'\x33':return b'\0'
                if data==b'\x32':
                    if not lib.verified_boot():return b'\x27'
                    for phase in (0xd2,0xd3):
                        a=0x1af00+4*(phase&63);v=bytes([0x54,phase,phase^255,0xa5]);lib.host_load(a,v,4)
                    raise OSError('modeled signed handoff; no CPU execution')
                return super().call(command,data,**kwargs)
            def close(self):pass
        records={};report={'profiles':{}}
        def check(name,fn):
            try:result=fn();record={'passed':True,'result':result}
            except Exception as error:record={'passed':False,'error':str(error)}
            records[name]=record;return record
        with patch.object(r,'connect_hid',side_effect=lambda **kw:Wire(lib)),patch.object(r,'usb_snapshot',return_value={'model_only':True}):self.assertTrue(r.Suite(client,Workspace(),check,report,lambda:None).run())
        self.assertTrue(all(v['passed'] for v in records.values()),records);self.assertGreaterEqual(len(records),20)

if __name__=='__main__':unittest.main(verbosity=2)
