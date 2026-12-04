#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse,hashlib,subprocess,os,json,re
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from config import BUILD
ROOT=Path(__file__).resolve().parents[1]
def build(sanitize=False,usb=False,root=False,maintenance=False,workspace_root=False):
    fw=ROOT/'firmware';out=BUILD/'host';out.mkdir(parents=True,exist_ok=True)
    (out/'owner_key.h').write_text('/* The test harness supplies its own public key. */\n')
    flags=['-std=c99','-DBR_LE_UNALIGNED=0','-DBR_BE_UNALIGNED=0','-g','-O1','-Wall','-Wextra','-Wno-deprecated-declarations','-Wno-misleading-indentation','-Wno-unused-function','-Wno-unused-variable','-DHOST_TEST','-DCOMPILER_RUNTIME_TEST','-DMBEDTLS_CONFIG_FILE="mbed_config.h"','-I'+str(fw),'-I'+str(out),'-I'+str(ROOT/'third_party/mbedtls/include'),'-I'+str(ROOT/'third_party/tinycrypt/include'),'-I'+str(ROOT/'third_party/monocypher'),'-I'+str(ROOT/'third_party/bearssl'),'-I'+str(ROOT/'third_party/bearssl/inc')]
    flags+=json.loads(os.environ.get('U2C_HOST_FLAGS','[]'))
    if sanitize: flags+=['-fsanitize=address,undefined','-fno-omit-frame-pointer']
    else: flags+=['-fPIC','-shared','-fsanitize=undefined']
    flags+=['-Wl,--wrap=hash256','-Wl,--wrap=crypto_ed25519_sign']
    sources=[fw/(x+'.c') for x in (('codec','crypto','storage','credentials','ccm_cipher','root_update','verified_boot','full_root','full_manifest') if root else ('codec','crypto','storage','credentials','ccm_cipher','ctap','u2f','app_update'))]
    if maintenance:sources=[fw/(x+'.c') for x in ('codec','crypto','storage','credentials','ccm_cipher','maintenance','full_manifest')]
    if maintenance:flags+=['-DROOT_TEST','-DMAINTENANCE_TEST','-DFULL_FLASH_AGENT']
    if root:flags+=['-DROOT_TEST']
    if workspace_root:flags+=['-DAPP_BASE=0x1d000u','-DAPP_SIZE=0x1000u','-DMANIFEST_A=0x1b000u','-DMANIFEST_B=0x1c000u']
    if usb: flags+=['-DHOST_USB_TEST','-I'+str(ROOT/'tests')];sources+=[fw/'usb.c',ROOT/'tests/usb_sim.c']
    sources+=[fw/'ed25519.c',fw/'sha256_bridge.c',ROOT/'third_party/monocypher/monocypher.c',ROOT/'third_party/monocypher/monocypher-ed25519.c',ROOT/'tests/host.c'];sources+=[ROOT/'third_party/mbedtls/library'/(x+'.c') for x in ('sha256','aes','ccm','constant_time')]
    sources+=[fw/'aes_alt.c',fw/'credential_ccm.c',fw/'compiler_runtime.c',fw/'hardware.c']+[ROOT/'third_party/bearssl'/(x+'.c') for x in ('aes_ct','aes_ct_enc','aes_ct_dec','aes_ct_cbcenc','aes_ct_cbcdec')];sources+=[ROOT/'third_party/tinycrypt/source'/(x+'.c') for x in ('hmac','hmac_prng','utils')]
    target=out/('fuzz' if sanitize else 'libmaintenance.so' if maintenance else 'libroot_workspace.so' if workspace_root else 'libroot.so' if root else 'libusbkey.so' if usb else 'libkey.so')
    if sanitize: sources+=[ROOT/'tests/fuzz.c']
    headers=sorted({p for folder in (fw,ROOT/'third_party') for p in folder.rglob('*') if p.is_file() and p.suffix in ('.h','.inc')});compiler=subprocess.check_output(['cc','--version']);inputs=hashlib.sha256(json.dumps(flags).encode()+compiler)
    for path in [*sources,*headers]:inputs.update(str(path).encode()+b'\0'+hashlib.sha256(path.read_bytes()).digest())
    stamp=target.with_suffix(target.suffix+'.json');identity=inputs.hexdigest()
    if target.exists() and stamp.exists():
        saved=json.loads(stamp.read_text())
        if saved.get('inputs')==identity and saved.get('sha256')==hashlib.sha256(target.read_bytes()).hexdigest():return target
    objects=[];cache=out/'cache';cache.mkdir(exist_ok=True)
    for source in list(sources):
        if source.parent.name!='monocypher':continue
        headers=b''.join(p.name.encode()+p.read_bytes() for p in sorted(source.parent.glob('*.h')));inputs=source.read_bytes()+headers;unused={'-D'+name for name in ('ROOT_TEST','HOST_USB_TEST','U2C_COMMON_ROOT','U2C_COMMON_APP','MAINTENANCE_TEST','FULL_FLASH_AGENT') if not re.search(rb'\b'+name.encode()+rb'\b',inputs)}
        opts=[x for x in flags if x not in ('-shared','-I'+str(ROOT/'tests')) and x not in unused];normalized=' '.join(opts).replace(str(out),'<generated>');compiler=subprocess.check_output(['cc','--version']);digest=hashlib.sha256(inputs+normalized.encode()+compiler).hexdigest()[:20];obj=cache/(source.stem+'-'+digest+'.o')
        if not obj.exists():subprocess.run(['cc',*opts,'-c',str(source),'-o',str(obj)],check=True)
        sources.remove(source);objects.append(obj)
    subprocess.run(['cc',*flags,*map(str,sources+objects),'-lcrypto','-o',str(target)],check=True)
    stamp.write_text(json.dumps({'inputs':identity,'sha256':hashlib.sha256(target.read_bytes()).hexdigest()})+'\n')
    return target
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--sanitize',action='store_true');a=p.parse_args();print(build(a.sanitize))
