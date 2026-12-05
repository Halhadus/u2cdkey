#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Build, sign, install and manage U2CDKey firmware."""
import argparse,json,os,subprocess,sys,tempfile
from pathlib import Path

def parser():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--workspace',type=Path,default=Path(os.environ.get('U2C_WORKSPACE',Path(__file__).resolve().parents[1]/'workspace')));s=p.add_subparsers(dest='cmd',required=True)
    q=s.add_parser('setup');q.add_argument('--skip-deps',action='store_true')
    q=s.add_parser('paths')
    q=s.add_parser('keys');q.add_argument('action',choices=['create']);q.add_argument('--private',type=Path);q.add_argument('--public',type=Path)
    q=s.add_parser('backup');q.add_argument('action',choices=['import','capture']);q.add_argument('--file',type=Path);q.add_argument('--port')
    q=s.add_parser('build');q.add_argument('--owner-public',type=Path)
    q=s.add_parser('prepare');q.add_argument('--port');q.add_argument('--device');q.add_argument('--write',action='store_true')
    q=s.add_parser('lab');q.add_argument('action',choices=['restore']);q.add_argument('--backup',type=Path);q.add_argument('--port');q.add_argument('--write',action='store_true');q.add_argument('--output',type=Path)
    q=s.add_parser('test');q.add_argument('action',choices=['offline','preinstall','device','root','functional','policy']);q.add_argument('--rebuild',action='store_true');q.add_argument('--output',type=Path);q.add_argument('--port');q.add_argument('--device');q.add_argument('--restore-workspace',type=Path);q.add_argument('--allow-power-cycle',action='store_true');q.add_argument('--exercise',action='store_true');q.add_argument('--owner-public',type=Path);q.add_argument('--capacity',type=int,choices=range(2,65),default=64);q.add_argument('--cleanup',action='store_true');q.add_argument('--allow-reset',action='store_true');q.add_argument('--scope-signature',type=Path);q.add_argument('--recovery-signature',type=Path)
    q=s.add_parser('device');q.add_argument('action',choices=['info','health']);q.add_argument('--port');q.add_argument('--device')
    q=s.add_parser('pin');q.add_argument('action',choices=['set','change','retries','policy']);q.add_argument('--device');q.add_argument('--min-length',type=int,choices=range(4,64));q.add_argument('--rp-id',action='append');q.add_argument('--complexity',action='store_true');q.add_argument('--force-change',action='store_true');q.add_argument('--write',action='store_true')
    q=s.add_parser('sign');q.add_argument('--owner-private',type=Path);q.add_argument('--image',type=Path);q.add_argument('--version',type=lambda x:int(x,0),required=True);q.add_argument('--output',type=Path)
    q=s.add_parser('install');q.add_argument('--backup',type=Path);q.add_argument('--signature',type=Path,required=True);q.add_argument('--owner-public',type=Path);q.add_argument('--hardware-report',type=Path);q.add_argument('--port');q.add_argument('--device');q.add_argument('--write',action='store_true');q.add_argument('--accept-first-install-risk',action='store_true')
    q=s.add_parser('update');q.add_argument('action',choices=['info','recovery','app','full']);q.add_argument('--signature',type=Path);q.add_argument('--image',type=Path);q.add_argument('--package',type=Path);q.add_argument('--owner-public',type=Path);q.add_argument('--device');q.add_argument('--wait-recovery',action='store_true');q.add_argument('--write',action='store_true');q.add_argument('--accept-root-rewrite-power-loss-risk',action='store_true');q.add_argument('--agent-already-running',action='store_true')
    q=s.add_parser('package-full');q.add_argument('--agent',type=Path);q.add_argument('--backup',type=Path);q.add_argument('--signature',type=Path,required=True);q.add_argument('--owner-private',type=Path);q.add_argument('--owner-public',type=Path);q.add_argument('--version',type=lambda x:int(x,0),required=True);q.add_argument('--output',type=Path);q.add_argument('--replace-all',action='store_true')
    q=s.add_parser('archive');q.add_argument('action',choices=('info','policy','export','import','create','inspect','challenge'));q.add_argument('--input',type=Path);q.add_argument('--output',type=Path);q.add_argument('--device');q.add_argument('--exportable',choices=('on','off'));q.add_argument('--challenge')
    q=s.add_parser('rules');q.add_argument('--user');q.add_argument('--output',type=Path)
    return p

def main(argv=None):
    p=parser();a=p.parse_args(argv);os.environ['U2C_WORKSPACE']=str(a.workspace.expanduser().resolve())
    from config import ROOT,WORKSPACE,BUILD,HW_BUILD,SDK,TC
    import workspace as w
    w.initialize()
    def explicit(value):return str(w.path(value))
    def owner_public():return w.configured('owner_public',a.owner_public)
    def report_path(default):return w.path(a.output) if a.output else WORKSPACE/'reports'/default
    def flags(*names):return ['--'+name.replace('_','-') for name in names if getattr(a,name,False)]
    def transport():return (['--device',a.device] if getattr(a,'device',None) else [])
    if a.cmd=='archive':
        from archive import main as archive_main
        args=[a.action]
        for name in ('input','output','device','exportable','challenge'):
            value=getattr(a,name,None)
            if value is not None:args+=['--'+name,str(value)]
        return archive_main(args)
    if a.cmd=='setup':
        result={'workspace':str(WORKSPACE),'dependencies':'skipped'}
        if not a.skip_deps:result['dependencies']=w.dependencies()
        print(json.dumps(result,indent=2));return
    if a.cmd=='paths':
        print(json.dumps({'workspace':str(WORKSPACE),'source':str(ROOT),'build':str(BUILD),'hardware_build':str(HW_BUILD),'sdk':str(SDK),'toolchain':str(TC),'configuration':w.load_config()},indent=2));return
    if a.cmd=='keys':
        private=w.private_path(w.configured('owner_private',a.private));public=w.configured('owner_public',a.public);public.parent.mkdir(parents=True,exist_ok=True)
        if private==public:raise ValueError('Private and public key paths must differ')
        w.run(ROOT/'tools/sign.py','keygen','--private',private,'--public',public);cfg=w.load_config();cfg.update(owner_private=str(private),owner_public=str(public));w.write_json(WORKSPACE/'state/config.json',cfg);return
    if a.cmd=='backup':
        if a.action=='import':
            if not a.file:p.error('backup import requires --file')
            print(json.dumps(w.import_backup(a.file),indent=2));return
        from provision import inspect_device,read_oem,save_backup,verified_lab
        mode=inspect_device(a.port)['mode']
        if mode=='oem-candidate':
            saved=save_backup(read_oem(),'oem-capture',a.file)
            print(saved);return
        if mode!='lab-candidate':raise RuntimeError('Flash readback is not exposed by the signed key; retain the original private backup')
        verified_lab(a.port)
        sys.path.insert(0,str(ROOT/'tests/hardware'));from baseline import Client,private_write,sha
        import time
        with Client(a.port) as dev:
            info=dev.info()
            if info.get('abi')!=7 or info.get('chip')!=0x5563fa00:raise ValueError('Lab ABI7 B87 receiver required')
            data=dev.read_flash(0,0x20000)
            if data!=dev.read_flash(0,0x20000):raise ValueError('Complete Flash reads disagree')
        dest=w.private_path(a.file or WORKSPACE/'backups/device'/('before-install-'+str(time.time_ns())+'.bin'));private_write(dest,data);w.write_json(Path(str(dest)+'.json'),{'target':'dongle','size':len(data),'sha256':sha(data),'identity':info});print(dest);return
    if a.cmd=='build':
        w.run(ROOT/'tools/build.py','--owner-public-key',owner_public());w.run(ROOT/'tools/verify_build.py');w.run(ROOT/'tools/code_budget.py');return
    if a.cmd=='lab':
        from provision import inspect_device
        if inspect_device(a.port)['mode']!='lab-candidate':raise RuntimeError('Lab restore requires the verified Lab interface; installed/foreign firmware is not writable through this command')
        reference=w.configured('original_backup',a.backup);w.hardware_assets(False);w.run(ROOT/'tests/hardware/lab_restore.py','--reference',reference,'--output',report_path('lab-restore.json'),'--backup-dir',WORKSPACE/'backups/device',*(['--port',a.port] if a.port else []),*flags('write'));return
    if a.cmd=='prepare':
        from provision import prepare
        prepare(a.write,a.port,a.device);return
    if a.cmd=='test':
        if a.action=='offline':
            out=report_path('offline.json');w.write_json(out,{'complete':False,'all_passed':False})
            w.run(ROOT/'tests/run.py');w.hardware_assets(a.rebuild);w.run(ROOT/'tests/hardware/validate.py');main=json.loads((BUILD/'validation.json').read_text());hardware=json.loads((HW_BUILD/'validation.json').read_text());w.write_json(out,{'complete':True,'all_passed':main['all_passed'] and hardware['host_workflow_model_passed'],'source_tree_sha256':main['source_tree_sha256'],'main':main,'hardware_models':hardware});print(out);return
        if a.action=='root':
            if bool(a.scope_signature)!=bool(a.recovery_signature):p.error('Supply both --scope-signature and --recovery-signature')
            w.run(ROOT/'tools/root_device_test.py','--public',owner_public(),'--output',report_path('root-security.json'),*transport(),*([arg for name in ('scope_signature','recovery_signature') for arg in ('--'+name.replace('_','-'),explicit(getattr(a,name)))] if a.scope_signature else []));return
        if a.action=='device':w.run(ROOT/'tools/device_test.py','--output',report_path('device.json'),*transport(),*flags('exercise'));return
        if a.action=='policy':w.run(ROOT/'tools/policy_test.py','--output',report_path('policy.json'),*transport(),*flags('allow_reset'));return
        if a.action=='functional':w.run(ROOT/'tools/functional_test.py','--output',report_path('functional.json'),'--capacity',a.capacity,*transport(),*flags('cleanup'));return
        from provision import inspect_device,verified_lab
        if inspect_device(a.port,a.device)['mode']!='lab-candidate':raise RuntimeError('Preinstall tests require a verified Lab bridge; run device info and prepare first')
        verified_lab(a.port);w.hardware_assets(a.rebuild);os.environ['U2C_BACKUP_DIR']=str(WORKSPACE/'backups/device');args=['--output',report_path('preinstall.json'),'--reference-backup',w.configured('original_backup')]
        if a.port:args+=['--port',a.port]
        if a.device:args+=['--device',a.device]
        if a.restore_workspace:args+=['--restore-workspace',w.path(a.restore_workspace)]
        if a.allow_power_cycle:args+=['--allow-power-cycle']
        w.run(ROOT/'tests/hardware/run.py',*args);return
    if a.cmd=='device':
        from provision import inspect_device,read_oem
        result=inspect_device(a.port,a.device)
        if a.action=='health':
            if result['mode'] not in ('key-root','key-app'):raise RuntimeError('Health is available on installed U2CDKey; use test preinstall for Lab diagnostics')
            from device_test import connect,health
            d=connect(a.device)
            try:result=health(d)
            finally:d.close()
        elif result['mode']=='oem-candidate':read_oem();result['mode']='oem'
        print(json.dumps(result,indent=2));return
    if a.cmd=='pin':
        import getpass
        from device_test import connect
        from fido2.ctap2 import Ctap2,ClientPin
        d=connect(a.device)
        try:
            pin=ClientPin(Ctap2(d))
            if a.action=='retries':print(pin.get_pin_retries());return
            if a.action=='policy':
                from fido2.ctap2 import Config,PinProtocolV2
                info=pin.ctap.get_info();result={'minimum_pin_length':info.min_pin_length,'force_pin_change':info.force_pin_change,'complexity_enabled':info.pin_complexity_policy,'policy_url':info.pin_complexity_policy_url.decode() if info.pin_complexity_policy_url else None};print(json.dumps(result,indent=2))
                if a.min_length is None and a.rp_id is None and not a.complexity and not a.force_change:return
                if not a.write:print('PLAN ONLY; add --write to apply the standard CTAP PIN policy');return
                protocol=PinProtocolV2();token=ClientPin(pin.ctap,protocol).get_pin_token(getpass.getpass('Current CTAP PIN: '),ClientPin.PERMISSION.AUTHENTICATOR_CFG) if info.options.get('clientPin') else None;Config(pin.ctap,protocol if token else None,token).set_min_pin_length(a.min_length,a.rp_id,a.force_change,a.complexity);print('CTAP PIN policy updated');return
            old=getpass.getpass('Current CTAP PIN: ') if a.action=='change' else None;new=getpass.getpass('New CTAP PIN: ')
            if new!=getpass.getpass('Repeat CTAP PIN: '):raise ValueError('PIN entries differ')
            if old is None:pin.set_pin(new)
            else:pin.change_pin(old,new)
        finally:d.close()
        return
    if a.cmd=='sign':
        private=w.configured('owner_private',a.owner_private);out=w.path(a.output or WORKSPACE/'packages'/('application-v'+str(a.version)+'.cose'));out.parent.mkdir(parents=True,exist_ok=True)
        w.run(ROOT/'tools/sign.py','sign','--key',private,'--image',w.path(a.image) if a.image else BUILD/'bundle.bin','--version',a.version,'--output',out);return
    if a.cmd=='install':
        from provision import install
        install(w.path(a.signature),owner_public(),w.configured('hardware_report',a.hardware_report),a.backup,a.port,a.device,a.write,a.accept_first_install_risk);return
    if a.cmd=='update':
        args=transport()+flags('write')
        if a.action=='full':
            if not a.package:p.error('update full requires --package')
            w.run(ROOT/'tools/full_flash.py','write','--package',w.path(a.package),'--public',owner_public(),*args,*flags('accept_root_rewrite_power_loss_risk','agent_already_running'));return
        if a.action=='recovery':args+=['--enter-recovery']
        elif a.action=='app':
            if not a.signature:p.error('update app requires --signature')
            args+=['--image',w.path(a.image) if a.image else BUILD/'bundle.bin','--signature',w.path(a.signature),'--public',owner_public()]
        args+=flags('wait_recovery');w.run(ROOT/'tools/update.py',*args);return
    if a.cmd=='package-full':
        out=w.path(a.output or WORKSPACE/'packages'/('full-v'+str(a.version)+'.zip'));out.parent.mkdir(parents=True,exist_ok=True)
        with tempfile.TemporaryDirectory(prefix='.package-full-',dir=out.parent) as temporary:
            template=Path(temporary)/'flash.bin'
            w.run(ROOT/'tools/full_flash.py','compose','--base-dump',w.configured('original_backup',a.backup),'--build',BUILD,'--signature',w.path(a.signature),'--public',owner_public(),'--output',template)
            w.run(ROOT/'tools/full_flash.py','pack','--image',template,'--agent',w.path(a.agent) if a.agent else BUILD/'maintenance/image.bin','--key',w.configured('owner_private',a.owner_private),'--version',a.version,'--output',out,'--replace-all' if a.replace_all else '--preserve-state')
        return
    if a.cmd=='rules':
        import pwd,re
        user=a.user or pwd.getpwuid(os.getuid()).pw_name
        if not re.fullmatch('[a-zA-Z_][a-zA-Z0-9_.-]*[$]?',user):raise ValueError('Invalid local username')
        dest=w.path(a.output or WORKSPACE/'state/70-u2cdkey.rules');dest.parent.mkdir(parents=True,exist_ok=True);dest.write_text('\n'.join('SUBSYSTEM=="'+sub+'", '+attrs+'{idVendor}=="'+vid+'", '+attrs+'{idProduct}=="'+pid+'", OWNER="'+user+'", MODE="0600"' for vid,pid in [('248a','8001'),('248a','8002'),('248a','8003'),('2dc8','301c'),('2dc8','3208')] for sub,attrs in ([('usb','ATTR'),('hidraw','ATTRS'),('tty','ATTRS')] if (vid,pid)==('248a','8002') else [('usb','ATTR'),('hidraw','ATTRS')]))+'\n');print(dest);return

if __name__=='__main__':
    try:main()
    except KeyboardInterrupt:raise SystemExit(130)
    except subprocess.CalledProcessError as error:raise SystemExit(error.returncode)
