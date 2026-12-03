#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Reject unauthorized manifests on the installed root; never supply a valid update authorization."""
from build import release_version
import argparse,datetime,hashlib,struct,json
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from sign import cose_sign
from config import BUILD
from update import wait_root
from workspace import write_json

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--device');p.add_argument('--public',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();owner=serialization.load_pem_public_key(a.public.read_bytes());wrong=ec.generate_private_key(ec.SECP256R1());report={'version':release_version(),'timestamp_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'checks':{},'all_passed':False,'complete':False,'flash_readback_available':False,'scope':'real root rejection/status stability; physical extraction and immutable hardware trust are outside this interface'};d=None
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
        report['checks']['owner_verified_bootable']={'passed':True,'status':before.hex(),'application_bytes':0xd000};meta=json.loads((BUILD/'manifest.json').read_text());image=(BUILD/'bundle.bin').read_bytes();payload={1:1,2:0xfffffffe,3:0x9000,4:0xd000,5:hashlib.sha256(image).digest(),7:3,8:512,9:bytes.fromhex(meta['shared_build_id'])}
        tests=[('unsigned',b'\1'+bytes(100)),('wrong_owner',b'\1'+cose_sign(wrong,payload)),('wrong_scope',b'\1'+cose_sign(wrong,{**payload,3:0})),('unsigned_full_flash',b'\7'+bytes(100))]
        for name,request in tests:
            answer=d.call(0x40,request)
            if answer!=b'\x27' or d.update(b'\0')!=before:raise AssertionError(name+' accepted or root status changed')
            report['checks'][name]={'passed':True,'rejection':answer.hex(),'root_status_unchanged':True}
        report['all_passed']=True
    except KeyboardInterrupt:report['interrupted']=True;report['fatal']={'type':'KeyboardInterrupt','error':'Root test interrupted; no valid Flash authorization was supplied'}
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
