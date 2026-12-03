#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Install from the existing, working Lab firmware without changing its checkout."""
import argparse, hashlib, importlib.util, json, os, struct, sys, zlib
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from config import BUILD
from sign import verify

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--lab-root',type=Path,required=True);p.add_argument('--backup',type=Path,required=True);p.add_argument('--application',type=Path,default=BUILD/'bundle.bin');p.add_argument('--signature',type=Path);p.add_argument('--public',type=Path);p.add_argument('--accept-first-install-risk',action='store_true');p.add_argument('--backup-json',type=Path);p.add_argument('--hardware-report',type=Path);p.add_argument('--write',action='store_true');p.add_argument('--port');a=p.parse_args()
    root=a.lab_root.expanduser().resolve()
    backup=a.backup.expanduser().read_bytes();backup_meta=json.loads((a.backup_json or Path(str(a.backup.expanduser())+'.json')).read_text())
    if len(backup)!=0x20000 or backup_meta.get('target')!='dongle' or backup_meta.get('sha256')!=hashlib.sha256(backup).hexdigest():raise ValueError('Full backup metadata mismatch')
    if not a.signature or not a.public:raise ValueError('--signature and --public required')
    from cryptography.hazmat.primitives import serialization
    bundle=a.application.read_bytes();signature=a.signature.read_bytes();public=serialization.load_pem_public_key(a.public.read_bytes())
    output_root=a.application.parent;meta=json.loads((output_root/'manifest.json').read_text());owner=public.public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)[1:]
    verify(signature,bundle,public,bytes.fromhex(meta['shared_build_id']))
    if meta['owner_public_key']!=owner.hex() or meta['bundle_sha256']!=hashlib.sha256(bundle).hexdigest():raise ValueError('Build/key mismatch')
    root_image=(output_root/'root/image.bin').read_bytes()
    if len(root_image)>0x7000 or hashlib.sha256(root_image).hexdigest()!=meta['images']['root']['sha256']:raise ValueError('Root image mismatch')
    image=bytearray(b'\xff'*0x1e000);image[:len(root_image)]=root_image;image[0x7000:0x7008]=b'SIG2'+struct.pack('<I',len(signature));image[0x7008:0x7008+len(signature)]=signature;image[0x9000:0x9000+len(bundle)]=bundle
    print('Replace OEM root 0x00000..0x07000. Preserve calibration/unit 0x1e000..0x20000. Erase previous credentials.')
    print('Initial installation power loss or an unverified handoff can make USB recovery unavailable.')
    print('Root SHA256',hashlib.sha256(root_image).hexdigest())
    if not a.write: print('PLAN ONLY; add --write to apply.');return
    if not a.hardware_report:raise ValueError('--hardware-report from complete 1.2.0-preinstall diagnostic is required before root replacement')
    probe=json.loads(a.hardware_report.read_text())
    from preinstall_gate import evaluate
    gate=evaluate(probe,meta['source_tree_sha256'],meta.get('code_tree_sha256'))
    if not gate['passed']:raise ValueError('Pre-install hardware gate failed: '+'; '.join(gate['errors']))
    print(gate['scope'])
    if not a.accept_first_install_risk:raise ValueError('First installation requires --accept-first-install-risk after hardware gates review')
    sys.path.insert(0,str(root/'standalone/host'))
    import client
    from runtime import Program
    spec=importlib.util.spec_from_file_location('lab_build',root/'standalone/build.py');build=importlib.util.module_from_spec(spec);spec.loader.exec_module(build)
    output=BUILD/'bootstrap'
    build.build(output,Path(__file__).with_name('bootstrap.c'),('flash','flash/flash_mid1160c8'),imports=False,quiet=True)
    # Client creation and op names come from the pinned Lab public host interface.
    with client.Client(a.port) as dev:
        identity=dev.info()
        if identity['abi']!=7 or identity['chip']!=0x5563fa00 or identity['jedec']!=0x1160c8 or identity['ram_size']!=32768: raise RuntimeError('Expected the verified B87 Lab interface 7 receiver')
        current=dev.read_flash(0,0x6000)+dev.read_flash(0x1e000,0x2000)
        if current!=backup[:0x6000]+backup[0x1e000:]: raise RuntimeError('Connected unit does not match backup')
        before=dev.read_flash(0,0x20000)
        if before!=dev.read_flash(0,0x20000): raise RuntimeError('Two complete Flash reads differ; nothing written')
        from provision import classify_flash
        if classify_flash(before,(Path(os.environ['U2C_LAB_BUILD'])/'standalone/application.bin').read_bytes())!='lab':raise RuntimeError('Unknown root/Lab application fingerprint; nothing written')
        if probe['flash_sha256']!=hashlib.sha256(before).hexdigest():raise RuntimeError('Hardware report does not match current unit Flash')
        import time
        folder=Path(os.environ.get('U2C_WORKSPACE',output.parent))/'backups/device';folder.mkdir(parents=True,exist_ok=True);saved=folder/f'before-key-install-{time.time_ns()}.bin'
        with saved.open('xb') as f: f.write(before)
        saved.chmod(0o600);saved.with_suffix('.bin.json').write_text(json.dumps({'target':'dongle','size':len(before),'sha256':hashlib.sha256(before).hexdigest()},indent=2)+'\n')
        print('Saved current receiver backup:',saved,flush=True)
        # A recovery wrapper changes only Lab's reserved marker/CRC, not its
        # resident instructions or import addresses. Bind only that exact variant.
        observed=before[0x6000:0x10000]
        if hashlib.sha256(observed).hexdigest()!=hashlib.sha256((Path(os.environ['U2C_LAB_BUILD'])/'standalone/application.bin').read_bytes()).hexdigest():
            canonical=(Path(os.environ['U2C_LAB_BUILD'])/'standalone/application.bin').read_bytes();expected=bytearray(canonical);expected[0x9f00:0x9f08]=b'U2CKEY1\0';struct.pack_into('<I',expected,0x9f40,(~zlib.crc32(expected[:0x9f40]))&0xffffffff)
            if observed!=expected: raise RuntimeError('Resident firmware differs from canonical Lab and the exact recovery wrapper')
        program=Program(dev,output).load()
        def run(op,address,data=b''):
            result=program.call(op,struct.pack('<I',address)+data)
            if result['return']: raise RuntimeError(f'Flash operation failed at {address:#x}: {result["return"]:#x}')
        # Program non-root partitions first; root replacement is the final phase.
        def program_range(start,end):
            for address in range(start,end,4096):run(1,address)
            first=start+32 if start==0 else start
            for address in range(first,end,128):
                chunk=image[address:min(address+128,end)];pos=0
                while pos<len(chunk):
                    count=min(len(chunk)-pos,256-((address+pos)&255));run(2,address+pos,chunk[pos:pos+count]);pos+=count
            if dev.read_flash(first,end-first)!=image[first:end]:raise RuntimeError('Flash verification failed; KEEP POWER CONNECTED')
        program_range(0x7000,0x1e000);program_range(0,0x7000);run(2,0,image[:32])
        if dev.read_flash(0,0x1e000)!=image:raise RuntimeError('Final readback failed; KEEP POWER CONNECTED')
        print('New root/application written and read back. Unplug/replug for first boot.')
if __name__=='__main__':main()
