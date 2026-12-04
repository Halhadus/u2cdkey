#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Reject unauthorized manifests and verify application-scope enforcement on the installed root."""
from build import release_version
import argparse,datetime,hashlib,struct,json
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from sign import cose_sign,cose_verify,verify
from config import BUILD
from update import wait_root
from workspace import write_json

def check_scope(device,before,signature,recovery,image,public,shared):
    bad=cose_verify(signature,public);good=verify(recovery,image,public,shared)
    if bad!={**cose_verify(recovery,public),2:good-1,3:0}:raise ValueError('Independent scope fixture or bounded recovery counter mismatch')
    answer=device.call(0x40,b'\1'+signature)
    if answer==b'\x27' and device.update(b'\0')==before:return {'passed':True,'valid_owner_signature':True,'rejection':answer.hex(),'root_status_unchanged':True}
    # A broken scope check may already have erased the application. Restore it
    # with the prevalidated higher-counter authorization before reporting failure.
    device.update(b'\1'+recovery)
    for offset in range(0,len(image),256):device.update(b'\2'+struct.pack('<I',offset)+image[offset:offset+256])
    device.update(b'\3');raise AssertionError('Owner-signed wrong scope accepted; application restored with bounded recovery authorization')

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--device');p.add_argument('--public',type=Path,required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--scope-signature',type=Path);p.add_argument('--recovery-signature',type=Path);a=p.parse_args();owner=serialization.load_pem_public_key(a.public.read_bytes());wrong=ec.generate_private_key(ec.SECP256R1());report={'version':release_version(),'timestamp_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'checks':{},'all_passed':False,'complete':False,'flash_readback_available':False,'scope':'real root rejection/status stability; physical extraction and immutable hardware trust are outside this interface'};d=None
    try:
        if owner.public_numbers()==wrong.public_key().public_numbers():raise AssertionError('Wrong-owner fixture collision')
        def observe(event):
            report['connection_attempts']=event['attempt'];trace=report.setdefault('connection_trace',[]);key={k:v for k,v in event.items() if k not in ('attempt','elapsed_seconds')}
            if not trace or key!={k:v for k,v in trace[-1].items() if k not in ('attempt','elapsed_seconds')}:
                if len(trace)<64:trace.append(event)
                else:trace[-1]=event;report['connection_trace_truncated']=True
            write_json(a.output,report)
        d,before=wait_root(a.device,observe=observe);report['root_info_before']=before.hex()
        if len(before)!=27 or before[:2]!=b'\2\1' or not struct.unpack_from('<I',before,23)[0] or struct.unpack_from('<I',before,11)[0]:raise AssertionError('Root with owner-enabled bootable app and no update in progress required')
        if struct.unpack_from('<II',before,3)!=(0x9000,0xd000):raise AssertionError('Application partition boundary mismatch')
        report['checks']['owner_verified_bootable']={'passed':True,'status':before.hex(),'application_bytes':0xd000};meta=json.loads((BUILD/'manifest.json').read_text());image=(BUILD/'bundle.bin').read_bytes();counter=cose_verify(a.scope_signature.read_bytes(),owner)[2] if a.scope_signature else 3;payload={1:1,2:counter,3:0x9000,4:0xd000,5:hashlib.sha256(image).digest(),7:1,8:512,9:bytes.fromhex(meta['shared_build_id'])}
        tests=[('unsigned',b'\1'+bytes(100)),('wrong_owner',b'\1'+cose_sign(wrong,payload)),('unsigned_full_flash',b'\7'+bytes(100))]
        for name,request in tests:
            answer=d.call(0x40,request)
            if answer!=b'\x27' or d.update(b'\0')!=before:raise AssertionError(name+' accepted or root status changed')
            report['checks'][name]={'passed':True,'rejection':answer.hex(),'root_status_unchanged':True}
        if bool(a.scope_signature)!=bool(a.recovery_signature):raise ValueError('Supply both scope and recovery signatures')
        if a.scope_signature:report['checks']['wrong_scope']=check_scope(d,before,a.scope_signature.read_bytes(),a.recovery_signature.read_bytes(),image,owner,bytes.fromhex(meta['shared_build_id']))
        else:report['not_run']=['owner_signed_wrong_scope']
        report['all_passed']=True
    except KeyboardInterrupt:report['interrupted']=True;report['fatal']={'type':'KeyboardInterrupt','error':'Root test interrupted; retain any recovery authorization'}
    except Exception as error:
        cause=error.__cause__;report['fatal']={'type':type(error).__name__,'error':str(error),'stage':getattr(error,'stage',None)};report['all_passed']=False
        if cause:report['fatal']['cause']={'type':type(cause).__name__,'error':str(cause)}
    finally:
        if d:d.close()
        report['complete']=not report.get('interrupted',False);write_json(a.output,report);print(a.output)
        if not report['all_passed']:
            import sys
            print(report['fatal']['type']+': '+report['fatal']['error'],file=sys.stderr)
    return 130 if report.get('interrupted') else 0 if report['all_passed'] else 1
if __name__=='__main__':raise SystemExit(main())
