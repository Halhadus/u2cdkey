#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Reconstruct a Lab image from a same-unit backup and repair only the area after Lab."""
import argparse,datetime,json,os,time,traceback
from pathlib import Path
from paths import WORKSPACE
from baseline import Client,checked,private_write,sha,words
from receiver_image import reference_lab,lab_identity
from workspace import Workspace,backup_metadata,load_restore
from recovery_guard import cleanup_guard,journal_progress
from errors import exception_record

def run(reference,output,port=None,write=False,backup_dir=None):
    os.umask(0o077);output=Path(output);output.parent.mkdir(parents=True,exist_ok=True);backup_dir=Path(backup_dir or WORKSPACE/'backups/device');backup_dir.mkdir(parents=True,exist_ok=True,mode=0o700);pending=backup_dir/'u2c-workspace-pending.json'
    report={'version':'1.2.0','suite_revision':2,'timestamp_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'reference_backup':str(Path(reference).resolve()),'write_requested':write,'write_allowlist':[0x10000,0x1e000],'root_and_lab_replacement':False,'complete':False};output=Path(output);output.parent.mkdir(parents=True,exist_ok=True)
    def save():
        temporary=output.with_suffix(output.suffix+'.tmp');temporary.write_text(json.dumps(report,indent=2)+'\n');os.chmod(temporary,0o600);os.replace(temporary,output)
    def progress(**data):journal_progress(pending,report,data);report['progress']=data;save()
    save()
    try:
        target=reference_lab(reference,(WORKSPACE/'build/lab/standalone/application.bin').read_bytes());report['target_sha256']=sha(target);save()
        with Client(port,timeout=4) as c:
            identity=c.info();checked(all(identity.get(k)==v for k,v in {'abi':7,'chip':0x5563fa00,'jedec':0x1160c8,'ram_size':32768}.items()),'Verified Lab ABI7 B87 receiver required');before=c.read_flash(0,0x20000);checked(before==c.read_flash(0,0x20000),'Full Flash reads disagree');report['observed']=lab_identity(before)
            for a,b,label in ((0,0x10000,'OEM root/Lab application'),(0x1e000,0x20000,'unit/calibration')):checked(before[a:b]==target[a:b],label+' differs from the reference; repair refused')
            report['changed_sectors']=[i for i in range(16,30) if before[4096*i:4096*(i+1)]!=target[4096*i:4096*(i+1)]];report['pending_restore']=str(pending) if pending.exists() else None;save()
            print('Observed Lab SHA256 '+sha(before)+'\nReference Lab SHA256 '+sha(target),flush=True)
            if not write:report['plan_only']=True;report['complete']=True;save();print('PLAN ONLY; add --write to repair changed post-Lab sectors.');return report
            w=Workspace(c,before,0);status=w.status_now();stamp=str(time.time_ns());saved=backup_dir/('before-lab-repair-'+stamp+'.bin');private_write(saved,before);backup_metadata(saved,before,status,0x10000);report['before_backup']=str(saved);save()
            if pending.exists():
                entry=json.loads(pending.read_text());checked(entry.get('format')=='u2c-pending-workspace-v1','Unknown pending restore journal');restore=Path(entry['backup_path']);report['backup_path']=str(restore);w=load_restore(c,restore,progress)
                with cleanup_guard(report):report['prior_restore']=w.restore()
                before=c.read_flash(0,0x20000);lab_identity(before);checked(before[:0x10000]==target[:0x10000] and before[0x1e000:]==target[0x1e000:],'Protected ranges changed during prior restore');status=w.status_now()
            if before!=target:
                desired=backup_dir/('lab-reference-'+sha(target)[:16]+'-'+stamp+'.bin');private_write(desired,target);backup_metadata(desired,target,status,0x10000);report['backup_path']=str(desired);w=Workspace(c,target,status,progress,0x10000)
                with cleanup_guard(report):report['restore']=w.restore()
            else:report['restore']={'all_131072_bytes_restored':True,'sha256':sha(before),'status':status,'already_matched':True}
            checked(c.read_flash(0,0x20000)==target,'Final reconstructed Lab image mismatch');report['all_passed']=True;report['complete']=True;save();print('Lab image verified; OEM root, Lab application and calibration preserved.');return report
    except BaseException as error:report['fatal']=exception_record(error);report['all_passed']=False;report['complete']=True;save();raise
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--reference',type=Path,required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--backup-dir',type=Path);p.add_argument('--port');p.add_argument('--write',action='store_true');a=p.parse_args();run(a.reference,a.output,a.port,a.write,a.backup_dir)
if __name__=='__main__':main()
