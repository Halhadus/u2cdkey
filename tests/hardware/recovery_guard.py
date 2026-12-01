# SPDX-License-Identifier: GPL-3.0-or-later
from paths import TARGET,HW_BUILD,BUILD,WORKSPACE
import contextlib,json,os,signal
from pathlib import Path
from baseline import checked,private_write,sha
from receiver_image import lab_identity
from errors import DiagnosticError
def original_guard(image,expected=None):
    identity=lab_identity(image)
    if expected is not None and image!=expected:
        sectors=[i for i in range(32) if image[i*4096:(i+1)*4096]!=expected[i*4096:(i+1)*4096]]
        raise DiagnosticError('lab_baseline_mismatch','Lab image differs from the registered reference; inspect ./u2cdkey lab restore before testing',{'observed':identity,'expected_sha256':sha(expected),'different_sectors':sectors,'lab_restore_can_repair':all(16<=i<30 for i in sectors)})
    return identity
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
