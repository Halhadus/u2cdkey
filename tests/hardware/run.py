#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Stage-3: mapping-free CDC crypto and traced SRAM/HID startup, bounded workspace with full restore."""
from paths import TARGET,HW_BUILD,BUILD,WORKSPACE
import argparse,datetime,json,os,sys,time,traceback,zlib
from pathlib import Path
import baseline
from baseline import Client,checked,private_write,sha,u32,words,ROOT
from client import DeviceError
from workspace import Workspace,BANK_SHA,backup_metadata,load_restore
from runtime_checks import connect_hid,info,exercise,usb_snapshot,clock_health
from cdc_rpc import CdcRpc
import preflight
from root_checks import Suite as RootSuite
from usb_events import Events
from preinstall_gate import evaluate
from errors import exception_record,DiagnosticError
from recovery_guard import original_guard,cleanup_guard,journal_progress
RPC_LABELS=('p256-rpc','symmetric-rpc','sha-rpc')
SRAM_PROFILES=((4,'resident-hid'),(4,'minimal-runtime'),(4,'fixed-xip-runtime'),(0,'p256-runtime'),(1,'ed25519-runtime'),(2,'symmetric-runtime'),(3,'sha-runtime'))
PHASES={0xc4:'root before Flash protection',0xc5:'root Flash protection returned',0xc6:'root signature/image verification returned',0xd6:'timed suspend entered after HID acknowledgement',0xd7:'SDK suspend returned',0xd0:'USB reinitialized after timed suspend',0xe4:'root IRQ/watchdog init passed',0xe5:'root force/analog/PM pointer set',0xe6:'root cpu wakeup returned',0xe7:'root frequency calibration returned',0xe8:'root VDD calibration returned',0xe9:'root clock init returned',0xea:'root clock/power/watchdog ready',0xeb:'root chip and Flash MID observed',0xec:'root signed boot decision complete',0xed:'chip identity read',0xee:'before SDK Flash MID',0xef:'SDK Flash MID returned and audit committed',0xb1:'loader entered',0xb2:'SRAM island entered',0xb3:'SPI code copy CRC matched',0xb4:'assembly reset entry',0xc1:'BSS zeroed',0xc2:'RAM/cache boundary configured',0xc3:'physical-LMA data copied',0xb5:'C main entered',0xb6:'initialized data observed without repair',0xbc:'before production wakeup/calibration/clock init',0xbd:'production wakeup/calibration/clock init returned',0xd1:'root valid signed boot decision',0xe2:'root rejected boot',0xd2:'verified root handoff',0xd3:'signed fixture startup/data passed',0xe3:'signed fixture startup/data failed',0xd5:'handoff island prepared',0xb7:'before USB init',0xb8:'USB init returned',0xb9:'crypto init returned / polling',0xbb:'HID INFO reached',0xba:'deliberate diagnostic reboot',0xe1:'SPI code copy CRC mismatch'}
PREFLIGHT_CDC={'production_timer_domains','shared_xip_runtime','production_interface_and_crypto_cleanup','production_flash_guards','factory_info_shadow_readback','flash_capability_readback','production_unused_stack_cleanup','production_hardware_aes128','read_only_security_configuration','supply_temperature_observations','deep_sleep_timer_wake','retention32k_timer_wake','volatile_swire_disable','documented_security_capabilities','adc_supply_snapshot','minimal_sram_call_return'}
FEATURES={0:('complete_p256_sign_verify','complete_p256_ecdh','p256_canonical_point_rejection','target_cose_signature'),1:('complete_ed25519_sign','compiler_abi_and_ed25519_scalars'),2:('production_aes256_cbc','generic_aes256_ccm','fixed_credential_aes256_ccm'),3:('complete_tc32_sha512','production_sha256_hmac_drbg'),4:()}
def run(port,device,output,restore=None,include_hid=True,reference=None,allow_power_cycle=False):
    report={'version':'1.2.0-preinstall','test_generation':14,'hid_enabled':include_hid,'timestamp_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'checks':{},'profiles':{},'hardware_boot_verified':False,'production_startup_and_xip_verified':False,'flash_write_allowlist':[0x14000,0x1e000],'ic_remap_required':False,'external_measurements':['reset-time SWS access requires an external debug fixture','USB current/electrical and brownout/glitch measurements require external instruments','power-cut recovery during root replacement requires a recovery fixture'],'unqualified_programming':['customer OTP/eFuse security controller and authenticated debug unlock: no validated B87 programming interface','Flash SRP/WP# lock: pin state and reversible unlock path not established'],'excluded':['immutable ROM trust anchor'],'production_tests':['FIDO application behavior and owner-signed application/full-image updates run after installation']};output.parent.mkdir(parents=True,exist_ok=True);events=Events();events.begin();c=None;w=None;original_trace=None;pending=Path(os.environ.get('U2C_BACKUP_DIR',output.parent))/'u2c-workspace-pending.json'
    def save():
        report['kernel_usb_events']=events.snapshot();tmp=output.with_suffix(output.suffix+'.tmp');tmp.write_text(json.dumps(report,indent=2)+'\n');os.chmod(tmp,0o600);os.replace(tmp,output)
    def progress(**data):
        journal_progress(pending,report,data);report.setdefault('workspace',{}).update(data);save()
    cdc_recovery_needed=False
    def check(name,fn):
        nonlocal cdc_recovery_needed
        print(name,flush=True)
        if cdc_recovery_needed:
            reconnect(15);cdc_recovery_needed=False
            try:witness=words(c.read_memory(0x846ffc,4))[0]
            except (OSError,RuntimeError,TimeoutError):witness=None
            report.setdefault('connection_recoveries',[]).append({'before_check':name,'shared_witness':witness,'shared_operation':witness&255 if witness is not None and witness>>16==0x5352 else None,'shared_returned':bool(witness&256) if witness is not None and witness>>16==0x5352 else None});save()
        try:
            result=fn();passed=result.get('passed',True) if isinstance(result,dict) else True;record={'status':'passed' if passed else 'failed','passed':passed,'result':result}
        except Exception as error:record={'status':'failed','passed':False,**exception_record(error)};traceback.print_exc()
        if not record['passed'] and (name in PREFLIGHT_CDC or name.startswith('shared_xip_runtime/')):
            errors=record.get('exception_chain',[]);cdc_recovery_needed=cdc_recovery_needed or any(e['type'] in ('OSError','TimeoutError') or e['type']=='RuntimeError' and ('CDC' in e.get('message','') or 'Lab port' in e.get('message','')) for e in errors)
        report['checks'][name]=record;save();return record
    def skipped(name,reason):report['checks'][name]={'status':'not_tested','passed':None,'reason':reason};save()
    def reconnect(timeout=12):
        try:return c.wait_ready(timeout)
        except (OSError,RuntimeError,TimeoutError):
            if not allow_power_cycle or not sys.stdin.isatty():raise
            report.setdefault('manual_reconnections',[]).append({'reason':'Lab did not return automatically','timestamp_utc':datetime.datetime.now(datetime.timezone.utc).isoformat()});save();input('Unplug ONLY the receiver, reconnect it, then press Enter to resume restoration: ');return c.wait_ready(30)
    def marker():
        raw=c.request('analog_read',u32(0x38,1));checked(len(raw)==1,'Bad analog marker response');value=raw[0];return {'value':value,'phase':PHASES.get(value,'unknown / pre-existing'),'register':0x38,'reset_cause_latch':False}
    def image(label):
        folder=HW_BUILD/label;blob=(folder/'image.bin').read_bytes();meta=json.loads((folder/'manifest.json').read_text());checked(sha(blob)==meta['sha256'] and len(blob)==meta['size'],'Runtime hash/size mismatch');w.image(blob);
        if not meta.get('fixed_address_rpc') or label=='resident-hid':w.sector(0x1d000,b'\xff'*4096)
        w.protect(16 if not meta.get('fixed_address_rpc') or label=='resident-hid' else 28);return blob,meta
    def raw_copy_check(blob,meta):
        offsets=sorted(set((0,min(128,len(blob)-1),max(0,len(blob)-96),max(0,meta.get('prefix',0)-96))))
        for offset in offsets:
            count=min(96,len(blob)-offset);raw=w.call('stages',1,u32(0x14000+offset,count));checked(raw[:count]==blob[offset:offset+count] and raw[count:]==raw[:count],'Custom SPI read sequence differs from verified staged image')
        return {'sample_offsets':offsets,'raw_spi_and_lab_spi_matched':True}
    def namespace(prefix):return lambda name,fn:check(prefix+'/'+name,fn)
    save()
    try:
        candidate=json.loads((HW_BUILD/'candidate-manifest.json').read_text());source_files=json.loads((HW_BUILD/'candidate-sources.json').read_text());target=(TARGET).resolve()
        for name,digest in source_files.items():
            path=(target/name).resolve();checked(path.is_relative_to(target) and path.is_file() and sha(path.read_bytes())==digest,'Candidate source binding failed: '+name)
        report.update(code_tree_sha256=candidate.get('code_tree_sha256'),source_tree_sha256=candidate['source_tree_sha256'],candidate_source_bytes_verified=True,candidate_manifest=candidate);save()
        if not restore:
            checked(not pending.exists(),'Pending workspace recovery exists; run --restore-workspace with the backup recorded in '+str(pending))
            with Client(port,timeout=4) as probe:
                probe.info();observed=probe.read_flash(0,0x20000);checked(observed==probe.read_flash(0,0x20000),'Two initial Flash reads differ');expected=None
                if reference:
                    from receiver_image import reference_lab
                    expected=reference_lab(reference,(WORKSPACE/'build/lab/standalone/application.bin').read_bytes())
                report['lab_baseline']=original_guard(observed,expected);save()
            bp=output.with_name(output.stem+'-baseline.json');baseline.run(port,bp,include_mapping=False);report['baseline']=json.loads(bp.read_text());save();checked('fatal' not in report['baseline'],'Baseline identity/backup failed')
        c=Client(port,timeout=4);identity=c.info();report['identity']=identity;save();checked(identity['abi']==7 and identity['chip']==0x5563fa00 and identity['jedec']==0x1160c8 and identity['ram_size']==32768,'Unsupported device/Lab ABI')
        if restore:
            original_guard(restore.read_bytes());w=load_restore(c,restore,progress);report['backup_path']=str(restore)
        else:
            before=c.read_flash(0,0x20000);checked(before==c.read_flash(0,0x20000),'Two backup reads differ');original_guard(before,expected);checked(sha(before[0x6000:0x10000])==BANK_SHA,'Exact canonical Lab bank required');checked(c.read_memory(0x80063e,2)==bytes(2),'Fixed-address tests require original IC offset 0; no guessed offset is applied')
            result=baseline.Program(c,HW_BUILD/'flashio').load().call();checked(result['return']==0,'Status read failed');status=words(result['data'])[0];backup=Path(os.environ.get('U2C_BACKUP_DIR',output.parent))/('u2c-stage2-backup-'+sha(before)[:16]+'.bin')
            if backup.exists():checked(backup.read_bytes()==before,'Backup filename conflict')
            else:private_write(backup,before)
            report['flash_sha256']=sha(before);report['backup']=backup_metadata(backup,before,status);report['backup_path']=str(backup);w=Workspace(c,before,status,progress);original_trace=c.request('analog_read',u32(0x38,1))[0];save()
            check('volatile_swire_disable',lambda:{'words':words(w.call('security')),'runtime_only':True,'permanent_lock_proven':False})
            def security_capabilities():
                v=words(w.call('security',1));checked(len(v)==3 and v[1]==0x5563,'Security identity/readback mismatch');return {'efuse_adc_reference':v[0],'chip':v[1],'swire':v[2],'persistent_writes':False,'efuse_security_lock':'unqualified customer programming interface; read-only shadow probe is a separate check','flash_otp':'read-only candidate commands are tested separately; MID alone does not establish OTP support','signed_boot':'software root, separately exercised by workspace_root tests'}
            check('documented_security_capabilities',security_capabilities)
            check('adc_supply_snapshot',lambda:{'words':words(c.request('adc',u32(0))),'brownout_qualified':False})
            try:
                w.protect(28);check('minimal_sram_call_return',lambda:{'words':words(w.call('stages')),'expected_return':90})
            finally:reconnect();w.protect(status&28)
            preflight.run(c,w,check)
            for label in RPC_LABELS:
                mode=0 if label=='p256-hardware-rpc' else ('p256-rpc','ed25519-rpc','symmetric-rpc','sha-rpc').index(label)
                profile=report['profiles'].setdefault(label,{});rpc=None
                def start_rpc():
                    nonlocal rpc
                    blob,meta=image(label);profile.update({'manifest':meta,'transport':'canonical Lab CDC','flash_vma':0x14000,'private_stack_top':0x847000});save();raw_copy_check(blob,meta);rpc=CdcRpc(w);rpc.hardware_public=label=='p256-hardware-rpc';checked(rpc.init_info[0]==0x38504352 and rpc.init_info[1]==mode,'CDC profile magic/mode mismatch');return {'init_words':rpc.init_info,'remap_register_written':False}
                started=check(label+'/start',start_rpc)['passed']
                try:
                    if started:
                        alive=True
                        def rpc_check(name,fn):
                            nonlocal alive
                            if not alive:skipped(label+'/'+name,'CDC profile lost; dependent operation was not executed');return
                            record=check(label+'/'+name,fn)
                            if not record['passed'] and (record.get('type') in ('OSError','TimeoutError','DeviceError') or record.get('type')=='RuntimeError' and 'CDC' in record.get('error','')):alive=False
                        exercise(mode,rpc,rpc_check,transport='cdc')
                        if alive:
                            def stack():
                                v=rpc.info();checked(v['untouched_stack_bytes']>=384 and v['crypto_fault']==0,'CDC profile stack reserve/crypto fault');return v
                            check(label+'/stack',stack)
                    else:
                        for name in (*FEATURES[mode],'stack'):skipped(label+'/'+name,'CDC profile initialization failed; dependent operation not executed')
                finally:reconnect();w.protect(status&28)
            if include_hid:report['workspace_root_suite_started']=RootSuite(c,w,check,report,save,device=device).run()
            for mode,label in (SRAM_PROFILES if include_hid else ()):
                h=None;profile=report['profiles'].setdefault(label,{})
                def start_sram():
                    nonlocal h
                    blob,meta=image(label);profile.update({'manifest':meta,'before_usb':usb_snapshot()});save();raw_copy_check(blob,meta);c.request('analog_write',u32(0x38)+b'\0');profile['launch_started']=True;save()
                    try:
                        returned=w.program('rpc_bridge').call() if label=='resident-hid' else w.program('loader').call(data=u32(0x14000,meta['prefix'],zlib.crc32(blob[:meta['prefix']])));profile['loader_return']=returned;save();raise DiagnosticError('native_loader_return','SRAM loader unexpectedly returned',returned)
                    except DeviceError:raise
                    except (OSError,TimeoutError) as error:profile['cdc_disconnect']=exception_record(error);save()
                    except RuntimeError as error:
                        if str(error)!='CDC device disconnected':raise
                        profile['cdc_disconnect']=exception_record(error);save()
                    def observe(snapshot):
                        if profile.get('last_usb_snapshot')!=snapshot:profile['last_usb_snapshot']=snapshot;save()
                    h=connect_hid(device,observe=observe);v=info(h);checked(v['mode']==mode and v['data_after_repair']==0x51ca7e29,'SRAM mode/data mismatch');return v
                started=check(label+'/start',start_sram)['passed']
                try:
                    if started:
                        def startup():
                            v=info(h);return {'passed':v['startup_data_before_repair']==0x51ca7e29 and v['startup_bss_before_repair']==0 and v['startup_data_crc32']==profile['manifest']['initialized_data_crc32'] and v['startup_bss_nonzero']==0,'initialized_data_crc32':v['startup_data_crc32'],'expected_initialized_data_crc32':profile['manifest']['initialized_data_crc32'],'full_bss_nonzero_or':v['startup_bss_nonzero'],'data_before_direct_reload':v['startup_data_before_repair'],'bss_before_direct_reload':v['startup_bss_before_repair'],'data_lma_is_physical':label!='resident-hid','assembly_startup_tested':label!='resident-hid','remap_required':False}
                        check(label+('/api_data_init' if label=='resident-hid' else '/startup_data'),startup);check(label+'/timer_progress',lambda:clock_health(h));exercise(mode,h,namespace(label))
                        if label=='fixed-xip-runtime':
                            def xip():
                                raw=h.update(b'\x31');func,constant=words(raw[:8]);checked(len(raw)==40 and 0x14000<=func<0x1e000 and 0x14000<=constant<0x1e000 and raw[8:]==bytes.fromhex('417be239a5168cdf02b764991a33c5f028917d0e56ca8314f9623ba047d805bc'),'Physical Flash XIP/constant mismatch');return {'function_address':func,'constant_address':constant,'startup_data_without_repair':info(h)['startup_data_before_repair'],'production_linker':True,'full_authenticator_boot_verified':False}
                            check(label+'/physical_xip_and_constants',xip)
                            def clock_domains():
                                trials=[]
                                for mask0,mask1 in ((2,0),(4,0),(16,0),(32,0),(0,1),(0x36,1)):
                                    v=words(h.update(bytes([51,mask0,mask1])));valid=len(v)==10 and v[:2]==[mask0,mask1] and v[4]==v[2]&~mask0 and v[5]==v[3]&~mask1 and v[6]>0 and v[8]>0 and v[9]==1;trials.append({'mask0':mask0,'mask1':mask1,'words':v,'passed':valid,'timer_progressed_while_masked':len(v)==10 and v[7]>0})
                                    if not valid:return {'passed':False,'trials':trials,'reason':'Clock readback/restoration or baseline timer check failed'}
                                return {'trials':trials,'candidate_applies_these_masks':False,'scope':'bounded RAM-only timer characterization; no current/power claim'}
                            check(label+'/clock_domain_characterization',clock_domains)
                            def identity_xip():
                                raw=h.update(b'\x32');v=words(raw[:16]);checked(len(raw)==48 and v[:2]==[0x5563,0x1160c8] and 0x14000<=v[2]<0x1e000 and 0x14000<=v[3]<0x1e000 and raw[16:]==bytes.fromhex('417be239a5168cdf02b764991a33c5f028917d0e56ca8314f9623ba047d805bc'),'SDK MID or post-SPI Flash XIP mismatch');return {'chip':v[0],'mid':v[1],'post_mid_xip_code_and_constants':True}
                            check(label+'/flash_mid_then_xip',identity_xip)
                        def stack():
                            v=info(h);checked(v['untouched_stack_bytes']>=(256 if label=='resident-hid' else 512) and v['swire']&128==0 and v['crypto_boot_status']==0,'SRAM profile stack/SWS/crypto fault');return v
                        check(label+'/stack',stack)
                    else:
                        skipped(label+('/api_data_init' if label=='resident-hid' else '/startup_data'),'HID unavailable; pre-reload data marker not obtained')
                        for name in (*FEATURES[mode],'hid_framing_'+str(mode),'stack'):skipped(label+'/'+name,'HID profile unavailable; dependent operation not executed by this transport')
                        if mode==3:skipped(label+'/timed_suspend_resume_3','HID profile unavailable; suspend test not executed')
                finally:
                    if h is not None:
                        try:h.call(0x40,b'\x04',timeout=1)
                        except (OSError,RuntimeError,TimeoutError) as error:profile['reboot_disconnect']=exception_record(error)
                        finally:h.close()
                    reconnect(30);profile['last_boot_marker']=marker();profile['durable_trace']=preflight.trace(c);save();w.protect(status&28)
            if not include_hid:report['hid_profiles_deferred']='Skipped explicitly by --cdc-only'
            check('analog_trace_restore',lambda: {'restored_value':original_trace} if not c.request('analog_write',u32(0x38)+bytes([original_trace])) else (_ for _ in ()).throw(AssertionError('Unexpected analog-write response')))
        with cleanup_guard(report):check('full_flash_restore',w.restore)
        def reboot():c.request('reboot');v=c.wait_ready(10,require_empty=True);checked(v['abi']==7,'Lab return failed');return {'lab_restored':True,'abi':7}
        check('lab_return',reboot)
    except KeyboardInterrupt:report['interrupted']=True;save()
    except Exception as error:report['fatal']=exception_record(error);traceback.print_exc()
    finally:
        if w is not None and (w.dirty or 'full_flash_restore' not in report['checks']):
            def emergency():reconnect(30);return w.restore()
            print('Restoring the original workspace; waiting up to 30 seconds for the Lab bridge.',flush=True)
            with cleanup_guard(report):check('emergency_flash_restore',emergency)
        if c is not None and original_trace is not None:
            try:c.request('analog_write',u32(0x38)+bytes([original_trace]))
            except Exception as error:report['trace_restore_error']=exception_record(error)
        if c is not None:c.close()
        report['complete']=not report.get('interrupted',False);report['all_stage3_checks_passed']='fatal' not in report and 'trace_restore_error' not in report and not report.get('interrupted') and report.get('baseline',{}).get('all_checks_passed',True) and bool(report['checks']) and all(x['status']=='passed' for x in report['checks'].values());report['preinstall_gate']=evaluate(report,report.get('source_tree_sha256'),report.get('code_tree_sha256'));report['preinstall_gate_passed']=report['preinstall_gate']['passed'];events.close();save();print('Hardware report:',output,flush=True)
        if w is not None and w.dirty:print('Workspace restore incomplete; reconnect USB and follow the recovery instructions.',flush=True)
    return 0 if report['all_stage3_checks_passed'] else 1
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--port');p.add_argument('--device');p.add_argument('--output',type=Path,default=Path.home()/'Downloads/u2c-hardware-preinstall-report.json');p.add_argument('--restore-workspace',type=Path);p.add_argument('--reference-backup',type=Path);p.add_argument('--allow-power-cycle',action='store_true');p.add_argument('--include-hid',action='store_true',help=argparse.SUPPRESS);p.add_argument('--cdc-only',action='store_true',help='Skip temporary HID profiles');a=p.parse_args();raise SystemExit(run(a.port,a.device,a.output.expanduser().resolve(),a.restore_workspace.expanduser().resolve() if a.restore_workspace else None,not a.cdc_only,a.reference_backup.expanduser().resolve() if a.reference_backup else None,a.allow_power_cycle))
