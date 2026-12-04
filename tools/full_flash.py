#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Owner-signed full 128-KiB Flash replacement, including bootloader and partition layout."""
import cbor2
import argparse,getpass,hashlib,json,os,struct,time,zipfile
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from sign import cose_sign,cose_verify
from update import Hid

def digest(data):return hashlib.sha256(data).digest()
def private_output(path):return os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'wb')
def valid_agent(agent):
    header=int.from_bytes(agent[12:16],'little');copied=(header&65535)*16
    return 32<=len(agent)<=0x7000 and agent[8:12]==b'KNLT' and int.from_bytes(agent[24:28],'little')==len(agent) and 0x880002<=header<=0x880700 and copied<=len(agent) and copied%256==0
def sector_hashes(image):return b''.join(digest(image[i:i+4096]) for i in range(0,0x20000,4096))
def load_package(path,public):
    with zipfile.ZipFile(path) as z:
        if sorted(z.namelist())!=['agent.bin','flash.bin','manifest.cose','sectors.sha256']:raise ValueError('Unexpected full-Flash archive members')
        if any(i.file_size>0x20000 for i in z.infolist()):raise ValueError('Oversized package member')
        image=z.read('flash.bin');agent=z.read('agent.bin');manifest=z.read('manifest.cose');table=z.read('sectors.sha256')
    m=cose_verify(manifest,public)
    if m.get(1) not in (2,3) or not 0<m.get(2,0)<=0xffffffff or m.get(3)!=0 or m.get(4)!=0x20000 or len(image)!=0x20000 or not valid_agent(agent) or m.get(7)!=len(agent) or m.get(5)!=digest(image) or m.get(6)!=digest(agent) or m.get(8)!=digest(table) or table!=sector_hashes(image):raise ValueError('Full-Flash signature/scope/hash mismatch')
    if m[1]==3 and (m.get(9)!=0x16000 or m.get(10)!=0x8000 or m.get(11)!=1 or image[0x16000:0x1e000]!=b'\xff'*0x8000):raise ValueError('Unsupported preserve-state scope/template')
    return manifest,agent,image,table,m

def attach(path,protocol,wait):
    deadline=time.monotonic()+wait;last=None
    while True:
        dev=None
        try:
            dev=Hid(path);info=dev.update(b'\0')
            if protocol==2 and len(info)==27 and info[0]==2 and info[1]:return dev
            if protocol==4 and len(info)==11 and info[0]==4:return dev
            if protocol==2 and len(info)==11:raise RuntimeError('FIDO app mode: enter root recovery first')
            raise RuntimeError('Different firmware/agent protocol')
        except (OSError,TimeoutError,RuntimeError) as error:
            if dev is not None:dev.close()
            last=error
            if time.monotonic()>=deadline:raise RuntimeError('Could not attach to requested recovery/agent') from last
            time.sleep(0.1)

def transfer(dev,manifest,image,table):
    dev.update(b'\x07'+manifest)
    for off in range(0,1024,256):dev.update(b'\x0a'+struct.pack('<I',off)+table[off:off+256])
    for index in (*range(8,32),*range(1,8),0):
        dev.update(b'\x0b'+struct.pack('<I',index));block=image[index*4096:(index+1)*4096]
        for off in range(0,4096,256):dev.update(b'\x0c'+struct.pack('<I',off)+block[off:off+256])
        dev.update(b'\x0d');print('Verified/written sector',index,flush=True)
    result=dev.update(b'\x0e')
    preserve=cbor2.loads(cbor2.loads(manifest)[2])[1]==3
    if len(result)!=(64 if preserve else 32) or result[:32]!=digest(image):raise RuntimeError('Device final authorized image digest mismatch; KEEP POWER CONNECTED')
    if preserve:print('Device preserved schema-1 state; SHA256',result[32:].hex())

def main():
    p=argparse.ArgumentParser(description=__doc__);s=p.add_subparsers(dest='command',required=True)
    pack=s.add_parser('pack');pack.add_argument('--image',type=Path,required=True);pack.add_argument('--agent',type=Path,required=True);pack.add_argument('--key',type=Path,required=True);pack.add_argument('--version',type=int,required=True);pack.add_argument('--output',type=Path,required=True);policy=pack.add_mutually_exclusive_group(required=True);policy.add_argument('--preserve-state',action='store_true');policy.add_argument('--replace-all',action='store_true')
    put=s.add_parser('write');put.add_argument('--package',type=Path,required=True);put.add_argument('--public',type=Path,required=True);put.add_argument('--device');put.add_argument('--wait-recovery',type=float,default=60);put.add_argument('--write',action='store_true');put.add_argument('--accept-root-rewrite-power-loss-risk',action='store_true');put.add_argument('--agent-already-running',action='store_true')
    compose=s.add_parser('compose');compose.add_argument('--base-dump',type=Path,required=True);compose.add_argument('--build',type=Path,required=True);compose.add_argument('--signature',type=Path,required=True);compose.add_argument('--public',type=Path,required=True);compose.add_argument('--output',type=Path,required=True)
    a=p.parse_args()
    if a.command=='compose':
        from sign import verify
        public=serialization.load_pem_public_key(a.public.read_bytes());bundle=(a.build/'bundle.bin').read_bytes();sig=a.signature.read_bytes();root=(a.build/'root/image.bin').read_bytes();meta=json.loads((a.build/'manifest.json').read_text());raw=public.public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)[1:]
        verify(sig,bundle,public,bytes.fromhex(meta['shared_build_id']))
        if len(root)>0x7000 or digest(root).hex()!=meta['images']['root']['sha256'] or meta['owner_public_key']!=raw.hex():raise ValueError('Root build/key mismatch')
        base=a.base_dump.read_bytes()
        if len(base)!=0x20000:raise ValueError('Same-unit full backup required')
        image=bytearray(b'\xff'*0x20000);image[:len(root)]=root;image[0x7000:0x7008]=b'SIG1'+struct.pack('<I',len(sig));image[0x7008:0x7008+len(sig)]=sig;image[0x9000:0x9000+len(bundle)]=bundle;image[0x1e000:]=base[0x1e000:]
        with private_output(a.output) as f:f.write(image)
        print('Composed bootloader, application and empty authenticator store; copied device calibration.');return
    if a.command=='pack':
        image=a.image.read_bytes();agent=a.agent.read_bytes()
        if len(image)!=0x20000 or not 32<=len(agent)<=0x7000 or not 0<a.version<=0xffffffff:raise ValueError('Wrong image/agent length or version')
        if not valid_agent(agent):raise ValueError('Expected the built SRAM maintenance agent')
        key=serialization.load_pem_private_key(a.key.read_bytes(),getpass.getpass('Current offline owner passphrase: ').encode());table=sector_hashes(image);payload={1:3 if a.preserve_state else 2,2:a.version,3:0,4:len(image),5:digest(image),6:digest(agent),7:len(agent),8:digest(table)}
        if a.preserve_state:
            if image[0x16000:0x1e000]!=b'\xff'*0x8000:raise ValueError('Preserve-state requires an FF template store; no secret state export is used')
            payload.update({9:0x16000,10:0x8000,11:1})
        manifest=cose_sign(key,payload)
        with private_output(a.output) as f,zipfile.ZipFile(f,'w',zipfile.ZIP_DEFLATED) as z:
            for name,data in [('agent.bin',agent),('flash.bin',image),('manifest.cose',manifest),('sectors.sha256',table)]:z.writestr(name,data)
        load_package(a.output,key.public_key());print('Signed full-Flash authorization; policy:', 'preserve live schema-1 store' if a.preserve_state else 'replace every byte including credential state');return
    public=serialization.load_pem_public_key(a.public.read_bytes());manifest,agent,image,table,m=load_package(a.package,public);print('Authorized full-Flash version',m[2],'SHA256',digest(image).hex());print('Policy:', 'preserve live schema-1 store in place; image digest uses FF template bytes' if m[1]==3 else 'replace ALL Flash bytes including credential state; factory reset/state replacement is explicit');print('Calibration follows the owner-signed target image.')
    if not a.write:print('PLAN ONLY; no device accessed.');return
    if not a.accept_root_rewrite_power_loss_risk:raise ValueError('--accept-root-rewrite-power-loss-risk required: power loss during root rewrite can remove USB recovery')
    if not a.agent_already_running:
        dev=attach(a.device,2,a.wait_recovery)
        try:
            dev.update(b'\x07'+manifest)
            for off in range(0,len(agent),256):dev.update(b'\x08'+struct.pack('<I',off)+agent[off:off+256])
            try:dev.update(b'\x09')
            except (OSError,TimeoutError):pass
        finally:dev.close()
    dev=attach(a.device,4,30)
    try:
        try:transfer(dev,manifest,image,table)
        except BaseException:print('KEEP POWER CONNECTED. Retry this same package with --agent-already-running; do not unplug during root programming.',flush=True);raise
        print('Complete signed full Flash verified; requesting reboot.')
        try:dev.update(b'\x04')
        except (OSError,TimeoutError):pass
    finally:dev.close()
if __name__=='__main__':main()
