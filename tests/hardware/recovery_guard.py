# SPDX-License-Identifier: GPL-3.0-or-later
from paths import TARGET,HW_BUILD,BUILD,WORKSPACE
import contextlib,json,os,signal
from pathlib import Path
from baseline import checked,private_write,sha
ORIGINALS={'f4b0ac66a06891bc75acbee361a0875decbef47133344c65d43fdb8303083654':'3fd36c08c8c95fdb108ffc65ef33d2ade539dac234db37ea111ff7734b77e2c4'}
def original_guard(image):
    expected=ORIGINALS.get(sha(image[0x1e000:]));checked(expected is None or sha(image)==expected,'Known unit is not at its verified original Lab snapshot. Restore u2c-stage2-backup-3fd36c08c8c95fdb.bin first; no new workspace backup will be accepted as the original.')
@contextlib.contextmanager
def cleanup_guard(report):
    old=signal.getsignal(signal.SIGINT)
    def defer(signum,frame):
        report['interrupted']=True;report['deferred_cleanup_interrupts']=report.get('deferred_cleanup_interrupts',0)+1;os.write(2,b'\nRestore is in progress; interrupt recorded. Wait for completion.\n')
    signal.signal(signal.SIGINT,defer)
    try:yield
    finally:signal.signal(signal.SIGINT,old)
def journal_progress(path,report,data):
    if data.get('dirty'):
        entry={'format':'u2c-pending-workspace-v1','backup_path':report['backup_path']}
        if path.exists():checked(json.loads(path.read_text())==entry,'Another pending workspace recovery exists; preserve its original backup')
        else:private_write(path,(json.dumps(entry,indent=2)+'\n').encode())
    elif data.get('dirty') is False and path.exists():
        entry=json.loads(path.read_text());checked(entry.get('backup_path')==report['backup_path'],'Pending recovery points to a different original backup');path.unlink()
