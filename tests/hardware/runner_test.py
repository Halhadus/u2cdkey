#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
from paths import TARGET,HW_BUILD,BUILD,WORKSPACE
import json,tempfile,unittest,zlib
from pathlib import Path
from unittest.mock import patch
import baseline,run,workspace
from baseline import ROOT,u32
class Device:
    last=None;fail_label=None
    def __init__(self,port=None,timeout=4):
        Device.last=self;self.abi=7;self.status=0x80;self.flash=bytearray(b'\xff'*0x20000);self.flash[0x6000:0x10000]=(WORKSPACE/'build/lab/standalone/application.bin').read_bytes();self.original=bytes(self.flash);self.mode=None;self.label=None;self.erases=[];self.trace=7;self.ram=bytearray((i*17+3)&255 for i in range(32768))
    def info(self):return {'abi':7,'chip':0x5563fa00,'jedec':0x1160c8,'ram_size':32768}
    def wait_ready(self,*args,**kwargs):return self.info()
    def read_flash(self,a,n):return bytes(self.flash[a:a+n])
    def read_memory(self,a,n):
        if a==0x80063e:return bytes(n)
        assert 0x840000<=a<=a+n<=0x848000;return bytes(self.ram[a-0x840000:a-0x840000+n])
    def request(self,op,data=b''):
        if op=='adc':return u32(3300,1175)
        if op=='analog_read':assert data==u32(0x38,1);return bytes([self.trace])
        if op=='analog_write':assert len(data)==5 and data[:4]==u32(0x38);self.trace=data[4];return b''
        assert op=='reboot';return b''
    def close(self):pass
    def __enter__(self):return self
    def __exit__(self,*args):self.close()
    def identify(self):
        for label in (*run.RPC_LABELS,*(x[1] for x in run.SRAM_PROFILES)):
            folder=HW_BUILD/label;blob=(folder/'image.bin').read_bytes();meta=json.loads((folder/'manifest.json').read_text())
            if self.flash[0x14000:0x14000+len(blob)]==blob:self.mode=meta['mode'];self.label=label;return
        raise AssertionError('unrecognized staged image')
class Program:
    def __init__(self,c,folder):self.c=c;self.name=Path(folder).name
    def load(self):return self
    def call(self,arg=0,data=b''):
        c=self.c;name=self.name
        if name=='flashio':
            if arg==0:answer=u32(c.status,0,0,0)
            elif arg==4:old=c.status;c.status=(old&~28)|int.from_bytes(data,'little');answer=u32(old,c.status)
            elif arg==3:answer=u32(c.status,(c.status&~28)|28,1,c.status,1)
            elif arg==1:a=int.from_bytes(data,'little');c.flash[a:a+4096]=b'\xff'*4096;c.erases.append(a);answer=b''
            elif arg==2:a=int.from_bytes(data[:4],'little');c.flash[a:a+len(data)-4]=data[4:];answer=b''
            else:raise AssertionError(arg)
        elif name=='security':answer=u32(0,0x5563,128) if arg==1 else u32(128,0,128,0,0,0)
        elif name=='stages':
            if arg==0:answer=u32(0x7170,90,0x7170)
            else:a,n=(int.from_bytes(data[i:i+4],'little') for i in (0,4));answer=bytes(c.flash[a:a+n])*2
        elif name=='trace_probe':
            phase=0xef if arg else 0xee;address=0x1d000+4*(phase&63);c.flash[address:address+4]=bytes([0x54,phase,phase^255,0xa5]);answer=u32(0xa511ee54,c.trace,0,0x7170)
            if arg:c.trace=0;c.ram[0x7900:0x7908]=bytes.fromhex('4d545239c35e71a6');raise OSError('modeled watchdog reset')
        elif name=='entry_probe':answer=u32(0x39585045,arg,0x51ca7e29 if arg==0 else 90 if arg==1 else int.from_bytes(data[8:12],'little'),0x7170,0x847e00)
        elif name=='rpc_bridge':c.identify();c.trace=0xb9;raise OSError('modeled USB takeover')
        elif name=='loader':
            c.identify();a,n,crc=(int.from_bytes(data[i:i+4],'little') for i in (0,4,8));assert a==0x14000 and crc==zlib.crc32(c.flash[a:a+n]);c.trace=0xb3;raise OSError('modeled CDC disconnect')
        else:raise AssertionError(name)
        return {'return':0,'data':answer}
class Rpc:
    def __init__(self,w):
        Device.last.identify()
        if Device.last.label==Device.fail_label:raise OSError('modeled failed RPC startup')
        self.init_info=[0x38504352,Device.last.mode,0x846500,2048]
    def info(self):return {'untouched_stack_bytes':2048,'crypto_fault':0}
class Hid:
    def update(self,p):
        if p[:1]==b'\x33':return u32(p[1],p[2],255,255,255&~p[1],255&~p[2],100,100,100,1)
        if p==b'\x32':return u32(0x5563,0x1160c8,0x17001,0x17080)+bytes.fromhex('417be239a5168cdf02b764991a33c5f028917d0e56ca8314f9623ba047d805bc')
        assert p==b'\x31';return u32(0x17001,0x17080)+bytes.fromhex('417be239a5168cdf02b764991a33c5f028917d0e56ca8314f9623ba047d805bc')
    def call(self,*args,**kwargs):Device.last.trace=0xba;return b''
    def close(self):pass
def connect(path,observe):
    observe({'model':True})
    if Device.last.label==Device.fail_label:raise TimeoutError('modeled failed SRAM startup')
    return Hid()
def info(h):Device.last.trace=0xbb;return {'magic':0x32445748,'mode':Device.last.mode,'startup_data_before_repair':0x51ca7e29,'startup_bss_before_repair':0,'data_after_repair':0x51ca7e29,'swire':0,'untouched_stack_bytes':4096,'crypto_boot_status':0,'startup_data_crc32':json.loads((HW_BUILD/Device.last.label/'manifest.json').read_text())['initialized_data_crc32'],'startup_bss_nonzero':0}
def exercise(mode,h,check,transport='hid'):
    for name in run.FEATURES[mode]:check(name,lambda:{'model_only':True,'transport':transport})
def old_baseline(port,path,include_mapping=True):assert not include_mapping;path.write_text(json.dumps({'checks':{},'all_checks_passed':True}));return 0
class ModelRootSuite:
    def __init__(self,*args,**kwargs):pass
    def run(self):return True
class ModelEvents:
    def begin(self):pass
    def close(self):pass
    def snapshot(self):return {'model_only':True}
class RunnerTests(unittest.TestCase):
    def setUp(self):
        Device.fail_label=None;self.patches=[patch.object(run,'RootSuite',ModelRootSuite),patch.object(run,'Events',ModelEvents),patch.object(run,'Client',Device),patch.object(baseline,'Program',Program),patch.object(workspace,'Program',Program),patch.object(baseline,'run',old_baseline),patch.object(run,'connect_hid',connect),patch.object(run,'info',info),patch.object(run,'exercise',exercise),patch.object(run,'CdcRpc',Rpc),patch.object(run,'usb_snapshot',lambda:{'model':True})]
        for p in self.patches:p.start()
        self.addCleanup(lambda:[p.stop() for p in reversed(self.patches)])
    def test_entire_orchestration_restores_flash_status_and_trace(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'report.json';self.assertEqual(run.run(None,None,p,include_hid=True),0);r=json.loads(p.read_text());self.assertTrue(r['checks']['full_flash_restore']['passed']);self.assertEqual(Device.last.flash,Device.last.original);self.assertEqual(Device.last.status,0x80);self.assertEqual(Device.last.trace,7);self.assertTrue(all(0x14000<=a<0x1e000 for a in Device.last.erases));self.assertFalse(r['hardware_boot_verified']);self.assertTrue(r['all_stage3_checks_passed'])
    def test_failed_sram_preserves_cdc_results_and_continues(self):
        Device.fail_label='ed25519-runtime'
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'report.json';self.assertEqual(run.run(None,None,p,include_hid=True),1);r=json.loads(p.read_text());self.assertTrue(r['checks']['ed25519-rpc/complete_ed25519_sign']['passed']);self.assertEqual(r['checks']['ed25519-runtime/complete_ed25519_sign']['status'],'not_tested');self.assertTrue(r['checks']['sha-runtime/start']['passed']);self.assertEqual(r['profiles']['ed25519-runtime']['last_boot_marker']['value'],0xb3);self.assertEqual(Device.last.flash,Device.last.original)
    def test_failed_cdc_marks_dependent_crypto_not_tested(self):
        Device.fail_label='p256-rpc'
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'report.json';self.assertEqual(run.run(None,None,p,include_hid=True),1);r=json.loads(p.read_text());self.assertEqual(r['checks']['p256-rpc/complete_p256_ecdh']['status'],'not_tested');self.assertTrue(r['checks']['p256-runtime/start']['passed']);self.assertEqual(Device.last.flash,Device.last.original);self.assertTrue(r['checks']['lab_return']['passed'])
    def test_explicit_cdc_only_restores(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'report.json';self.assertEqual(run.run(None,None,p,include_hid=False),0);r=json.loads(p.read_text());self.assertEqual(set(r['profiles']),set(run.RPC_LABELS));self.assertIn('hid_profiles_deferred',r);self.assertFalse((Path(d)/'u2c-workspace-pending.json').exists());self.assertEqual(Device.last.flash,Device.last.original)
    def test_wrong_whole_data_crc_and_nonzero_bss_fail_but_still_restore(self):
        original=info
        def corrupt(h):
            v=original(h)
            if Device.last.label=='fixed-xip-runtime':v['startup_data_crc32']^=1;v['startup_bss_nonzero']=1
            return v
        with tempfile.TemporaryDirectory() as folder,patch.object(run,'info',corrupt):
            path=Path(folder)/'report.json';self.assertEqual(run.run(None,None,path,include_hid=True),1);report=json.loads(path.read_text());self.assertFalse(report['checks']['fixed-xip-runtime/startup_data']['passed']);self.assertTrue(report['checks']['full_flash_restore']['passed']);self.assertEqual(Device.last.flash,Device.last.original);self.assertFalse(report['preinstall_gate_passed'])
    def test_pending_recovery_stops_before_baseline(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'report.json';(Path(d)/'u2c-workspace-pending.json').write_text('{"backup_path":"original.bin"}')
            with patch.object(baseline,'run') as called:self.assertEqual(run.run(None,None,p),1);called.assert_not_called()
            self.assertTrue((Path(d)/'u2c-workspace-pending.json').exists());self.assertIn('fatal',json.loads(p.read_text()))
if __name__=='__main__':unittest.main(verbosity=2)
