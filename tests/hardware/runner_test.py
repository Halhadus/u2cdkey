#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
from paths import TARGET,HW_BUILD,BUILD,WORKSPACE
import json,tempfile,unittest,zlib
from pathlib import Path
from unittest.mock import patch
import baseline,run,workspace,receiver_image,hashlib
from baseline import ROOT,u32
class Device:
    last=None;fail_label=None
    def __init__(self,port=None,timeout=4):
        Device.last=self;self.timeout=timeout;self.sleep_retention=False;self.trace3a=0;self.abi=7;self.status=0x80;self.flash=bytearray(b'\xff'*0x20000);self.flash[0x6000:0x10000]=(WORKSPACE/'build/lab/standalone/application.bin').read_bytes();self.original=bytes(self.flash);self.mode=None;self.label=None;self.erases=[];self.trace=7;self.ram=bytearray((i*17+3)&255 for i in range(32768))
    def info(self):return {'abi':7,'chip':0x5563fa00,'jedec':0x1160c8,'ram_size':32768}
    def wait_ready(self,*args,**kwargs):return self.info()
    def read_flash(self,a,n):return bytes(self.flash[a:a+n])
    def read_memory(self,a,n):
        if a==0x80063e:return bytes(n)
        assert 0x840000<=a<=a+n<=0x848000;return bytes(self.ram[a-0x840000:a-0x840000+n])
    def request(self,op,data=b''):
        if op=='adc':return u32(31 if data==u32(1) else 3300,1175)
        if op=='ping':return data
        if op=='analog_read':return bytes([self.trace3a if data==u32(0x3a,1) else self.trace])
        if op=='analog_write':
            if data[:4]==u32(0x3a):self.trace3a=data[4]
            else:self.trace=data[4]
            return b''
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
        if name in ('flashio','lab_restore'):
            if arg==0:answer=u32(c.status,0,0,0)
            elif arg==4:old=c.status;c.status=(old&~28)|int.from_bytes(data,'little');answer=u32(old,c.status)
            elif arg==3:answer=u32(c.status,(c.status&~28)|28,1,c.status,1)
            elif arg==1:a=int.from_bytes(data,'little');c.flash[a:a+4096]=b'\xff'*4096;c.erases.append(a);answer=b''
            elif arg==2:a=int.from_bytes(data[:4],'little');c.flash[a:a+len(data)-4]=data[4:];answer=b''
            else:raise AssertionError(arg)
        elif name=='hardening':
            if arg==2:answer=u32(1)
            elif arg==3:answer=u32(1,1,1,1,16,160,100,0x45,0)
            elif arg: c.flash[0x17000:0x18000]=b'\xff'*4096;c.flash[0x19000:0x1a000]=b'\xff'*4096;answer=u32(1,12,1,1)
            else:answer=u32(1,1,1,1,16,160)
        elif name=='stack_probe':answer=u32(0x847a00,128)
        elif name=='flash_status':answer=u32(c.status,0,0)
        elif name=='power_reset':
            c.trace=0xa5;c.sleep_retention=arg==21
            if c.sleep_retention:c.ram[0x77c0:0x77e0]=u32(0x31525055,1,1,2,2,0,2,0)
            raise OSError('modeled sleep reset')
        elif name=='power_status':answer=u32(2,int(c.sleep_retention),0,2)
        elif name=='shared_probe':
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import ec,utils
            import hashlib,hmac
            if arg in (1,2,4):private=ec.derive_private_key(int.from_bytes(data[:32],'big'),ec.SECP256R1())
            if arg==1:q=private.public_key().public_numbers();value=q.x.to_bytes(32,'big')+q.y.to_bytes(32,'big')
            elif arg==2:r,s=utils.decode_dss_signature(private.sign(data[32:],ec.ECDSA(utils.Prehashed(hashes.SHA256()))));value=r.to_bytes(32,'big')+s.to_bytes(32,'big')
            elif arg==3:ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(),b'\x04'+data[:64]).verify(utils.encode_dss_signature(int.from_bytes(data[96:128],'big'),int.from_bytes(data[128:],'big')),data[64:96],ec.ECDSA(utils.Prehashed(hashes.SHA256())));value=b''
            elif arg==4:value=private.exchange(ec.ECDH(),ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(),b'\x04'+data[32:]))
            elif arg==5:value=hashlib.sha256(data).digest()
            else:value=hmac.digest(data[:32],data[32:],'sha256')
            answer=u32(0x53525043,arg,0,1000)+value
        elif name=='capabilities':
            if arg==0:answer=u32(0,0,0,0)
            else:answer=u32(0x1160c8,c.status,0x1160c8,c.status)+bytes(range(16))+b'SFDP'+bytes(12)+bytes(64)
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
        if p==b'\x36':return u32(1000,2000,1000,0x94,0x0b,0)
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
        Device.fail_label=None;self.patches=[patch.object(receiver_image,'OEM_ROOTS',{hashlib.sha256(b'\xff'*0x6000).hexdigest()}),patch.object(run,'RootSuite',ModelRootSuite),patch.object(run,'Events',ModelEvents),patch.object(run,'Client',Device),patch.object(baseline,'Program',Program),patch.object(workspace,'Program',Program),patch.object(baseline,'run',old_baseline),patch.object(run,'connect_hid',connect),patch.object(run,'info',info),patch.object(run,'exercise',exercise),patch.object(run,'CdcRpc',Rpc),patch.object(run,'usb_snapshot',lambda:{'model':True})]
        for p in self.patches:p.start()
        self.addCleanup(lambda:[p.stop() for p in reversed(self.patches)])
    def test_entire_orchestration_restores_flash_status_and_trace(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'report.json';self.assertEqual(run.run(None,None,p,include_hid=True),0);r=json.loads(p.read_text());self.assertTrue(r['checks']['full_flash_restore']['passed']);self.assertEqual(Device.last.flash,Device.last.original);self.assertEqual(Device.last.status,0x80);self.assertEqual(Device.last.trace,7);self.assertTrue(all(0x14000<=a<0x1e000 for a in Device.last.erases));self.assertFalse(r['hardware_boot_verified']);self.assertTrue(r['all_stage3_checks_passed'])
    def test_failed_sram_preserves_cdc_results_and_continues(self):
        Device.fail_label='ed25519-runtime'
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'report.json';self.assertEqual(run.run(None,None,p,include_hid=True),1);r=json.loads(p.read_text());self.assertTrue(r['checks']['p256-rpc/complete_p256_sign_verify']['passed']);self.assertEqual(r['checks']['ed25519-runtime/complete_ed25519_sign']['status'],'not_tested');self.assertTrue(r['checks']['sha-runtime/start']['passed']);self.assertEqual(r['profiles']['ed25519-runtime']['last_boot_marker']['value'],0xb3);self.assertEqual(Device.last.flash,Device.last.original)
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
    def test_failed_clock_trial_keeps_raw_words_and_restores_flash(self):
        original=Hid.update
        def stopped(h,p):
            if p[:1]==b'\x33':return u32(p[1],p[2],255,255,255&~p[1],255&~p[2],0,0,0,1)
            return original(h,p)
        with tempfile.TemporaryDirectory() as d,patch.object(Hid,'update',stopped):
            p=Path(d)/'report.json';self.assertEqual(run.run(None,None,p,include_hid=True),1);r=json.loads(p.read_text());v=r['checks']['fixed-xip-runtime/clock_domain_characterization'];self.assertFalse(v['passed']);self.assertEqual(len(v['result']['trials'][0]['words']),10);self.assertTrue(r['checks']['full_flash_restore']['passed']);self.assertEqual(Device.last.flash,Device.last.original)
    def test_root_checks_precede_suspend_profile(self):
        order=[]
        class OrderedRoot(ModelRootSuite):
            def run(self):order.append('root');return True
        def observed(mode,h,check,transport='hid'):
            if mode==3 and transport=='hid':order.append('suspend-profile')
            exercise(mode,h,check,transport)
        with tempfile.TemporaryDirectory() as d,patch.object(run,'RootSuite',OrderedRoot),patch.object(run,'exercise',observed):
            p=Path(d)/'report.json';self.assertEqual(run.run(None,None,p),0);self.assertLess(order.index('root'),order.index('suspend-profile'))
    def test_explicit_manual_reconnection_is_recorded_and_restore_completes(self):
        original=Device.wait_ready;lost=[False]
        def once(c,*args,**kwargs):
            if c.label=='sha-runtime' and not lost[0]:lost[0]=True;raise TimeoutError('modeled missing Lab')
            return original(c,*args,**kwargs)
        with tempfile.TemporaryDirectory() as d,patch.object(Device,'wait_ready',once),patch('run.sys.stdin.isatty',return_value=True),patch('builtins.input',return_value='') as prompt:
            p=Path(d)/'report.json';self.assertEqual(run.run(None,None,p,allow_power_cycle=True),0);r=json.loads(p.read_text());self.assertEqual(prompt.call_count,1);self.assertEqual(len(r['manual_reconnections']),1);self.assertTrue(r['checks']['full_flash_restore']['passed']);self.assertEqual(Device.last.flash,Device.last.original)
    def test_shared_disconnect_reconnects_before_independent_tests(self):
        original=Program.call;state={'failed':False,'connected':True,'reconnects':0};wait=Device.wait_ready
        def call(program,arg=0,data=b''):
            if program.name=='shared_probe' and arg==2 and not state['failed']:
                state.update(failed=True,connected=False);raise RuntimeError('CDC device disconnected')
            if not state['connected']:raise OSError(5,'stale CDC descriptor used')
            return original(program,arg,data)
        def reconnect(c,*args,**kwargs):state['connected']=True;state['reconnects']+=1;return wait(c,*args,**kwargs)
        with tempfile.TemporaryDirectory() as d,patch.object(Program,'call',call),patch.object(Device,'wait_ready',reconnect):
            p=Path(d)/'report.json';self.assertEqual(run.run(None,None,p),1);r=json.loads(p.read_text());self.assertFalse(r['checks']['shared_xip_runtime']['passed']);self.assertTrue(r['checks']['supply_temperature_observations']['passed']);self.assertTrue(r['checks']['p256-runtime/start']['passed']);self.assertTrue(r['checks']['full_flash_restore']['passed']);self.assertNotIn('fatal',r);self.assertEqual(r['connection_recoveries'][0]['before_check'],'shared_xip_runtime/verify');self.assertEqual(Device.last.flash,Device.last.original);self.assertEqual(r['checks']['shared_xip_runtime/sign']['exception_chain'][0]['stage'],'shared_sign');self.assertEqual(len(r['checks']['shared_xip_runtime/sign']['exception_chain'][0]['details']['completed_vectors']),0)
    def test_last_shared_operation_disconnect_is_recovered_before_sensors(self):
        original=Program.call;state={'connected':True};wait=Device.wait_ready
        def call(program,arg=0,data=b''):
            if program.name=='shared_probe' and arg==6:state['connected']=False;raise OSError(5,'modeled HMAC disconnect')
            if not state['connected']:raise OSError(5,'stale CDC descriptor used')
            return original(program,arg,data)
        def reconnect(c,*args,**kwargs):state['connected']=True;return wait(c,*args,**kwargs)
        with tempfile.TemporaryDirectory() as d,patch.object(Program,'call',call),patch.object(Device,'wait_ready',reconnect):
            p=Path(d)/'report.json';self.assertEqual(run.run(None,None,p),1);r=json.loads(p.read_text());self.assertFalse(r['checks']['shared_xip_runtime/hmac']['passed']);self.assertTrue(r['checks']['supply_temperature_observations']['passed']);self.assertEqual(r['connection_recoveries'][0]['before_check'],'supply_temperature_observations');self.assertTrue(r['checks']['full_flash_restore']['passed']);self.assertNotIn('fatal',r)
    def test_shared_operation_mismatch_retains_progress(self):
        original=Program.call
        def call(program,arg=0,data=b''):
            v=original(program,arg,data)
            if program.name=='shared_probe' and arg==6:v['data']=v['data'][:-1]+bytes([v['data'][-1]^1])
            return v
        with tempfile.TemporaryDirectory() as d,patch.object(Program,'call',call):
            p=Path(d)/'report.json';self.assertEqual(run.run(None,None,p),1);r=json.loads(p.read_text());v=r['checks']['shared_xip_runtime/hmac'];self.assertEqual(v['exception_chain'][0]['stage'],'shared_hmac');self.assertEqual(len(v['exception_chain'][0]['details']['completed_vectors']),0);self.assertTrue(r['checks']['full_flash_restore']['passed']);self.assertNotIn('connection_recoveries',r)
    def test_pending_recovery_stops_before_baseline(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'report.json';(Path(d)/'u2c-workspace-pending.json').write_text('{"backup_path":"original.bin"}')
            with patch.object(baseline,'run') as called:self.assertEqual(run.run(None,None,p),1);called.assert_not_called()
            self.assertTrue((Path(d)/'u2c-workspace-pending.json').exists());self.assertIn('fatal',json.loads(p.read_text()))
if __name__=='__main__':unittest.main(verbosity=2)
