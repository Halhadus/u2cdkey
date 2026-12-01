# SPDX-License-Identifier: GPL-3.0-or-later
from paths import TARGET,HW_BUILD,BUILD,WORKSPACE
import hashlib,json,os,struct
from pathlib import Path
from baseline import Client,Program,checked,private_write,sha,u32,words,ROOT
BANK_SHA='cd33479dab17d9f137fbc2edf402cc3df417e33a34cac2d99867162edf250c0b'
START,END=0x14000,0x1e000
class Workspace:
    def __init__(self,c,before,status,progress=lambda **x:None,start=START):
        checked(start in (START,0x10000),'Invalid restore range');checked(len(before)==0x20000,'Full 128 KiB backup required');checked(sha(before[0x6000:0x10000])==BANK_SHA,'Only the canonical Lab ABI7 application is supported');self.c=c;self.before=before;self.status=status;self.progress=progress;self.dirty=False;self.start=start;self.writer='flashio' if start==START else 'lab_restore'
    def program(self,name):return Program(self.c,HW_BUILD/name).load()
    def call(self,name,arg=0,data=b''):
        r=self.program(name).call(arg,data);checked(r['return']==0,f'{name} failed with status {r["return"]}: {r["data"].hex()}');return r['data']
    def status_now(self):return words(self.call(self.writer))[0]
    def protect(self,bp):
        data=words(self.call(self.writer,4,u32(bp)));checked(data[1]&0x1c==bp and data[1]&~0x1c==data[0]&~0x1c,'Flash BP readback or non-BP bits changed');return data
    def sector(self,address,data):
        checked(self.start<=address<=END-4096 and address%4096==0 and len(data)==4096,'Workspace sector bounds');self.dirty=True;self.progress(dirty=True,last_sector=address)
        p=self.program(self.writer);r=p.call(1,u32(address));checked(r['return']==0,'Scratch erase failed')
        for offset in range(0,4096,128):
            chunk=data[offset:offset+128]
            if chunk==b'\xff'*len(chunk):continue
            r=p.call(2,u32(address+offset)+chunk);checked(r['return']==0,'Scratch program failed')
        checked(self.c.read_flash(address,4096)==data,f'Flash sector verify failed at {address:#x}')
    def image(self,image):
        checked(0<len(image)<=0x8000,'Runtime staging size');data=image+b'\xff'*((-len(image))%4096)
        for offset in range(0,len(data),4096):self.sector(START+offset,data[offset:offset+4096])
    def restore(self):
        self.protect(self.status&0x1c)
        for address in range(self.start,END,4096):
            data=self.before[address:address+4096]
            if self.c.read_flash(address,4096)!=data:self.sector(address,data)
        self.protect(self.status&0x1c);checked(self.status_now()==self.status,'Original Flash status not restored');after=self.c.read_flash(0,0x20000);checked(after==self.before,'Full Flash restore verification failed');self.dirty=False;self.progress(dirty=False,restored_sha256=sha(after));return {'all_131072_bytes_restored':True,'sha256':sha(after),'status':self.status}
def backup_metadata(backup,before,status,start=START):
    checked(start in (START,0x10000),'Invalid backup restore range');meta={'target':'dongle','size':len(before),'format':'u2c-workspace-backup-v1','sha256':sha(before),'root_sha256':sha(before[:0x6000]),'lab_sha256':sha(before[0x6000:0x10000]),'unit_sha256':sha(before[END:]),'status':status,'workspace_start':start,'workspace_end':END};path=Path(str(backup)+'.json');data=(json.dumps(meta,indent=2)+'\n').encode()
    if path.exists():checked(json.loads(path.read_text())==meta,'Backup metadata conflict')
    else:private_write(path,data)
    return meta
def load_restore(c,path,progress):
    before=path.read_bytes();meta=json.loads(Path(str(path)+'.json').read_text());checked(meta.get('format')=='u2c-workspace-backup-v1' and sha(before)==meta['sha256'],'Backup/hash mismatch');start=meta.get('workspace_start',START);checked(start in (START,0x10000) and meta.get('workspace_end',END)==END,'Unsupported backup restore bounds');current=c.read_flash(0,0x20000)
    for a,b,label in ((0,start,'OEM root/Lab'),(END,0x20000,'unit/calibration')):checked(current[a:b]==before[a:b],label+' differs from backup; refuse workspace recovery')
    return Workspace(c,before,meta['status'],progress,start)
