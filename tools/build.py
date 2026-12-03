#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse,hashlib,json,re,shutil,subprocess,tempfile,os
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from config import BUILD,WORKSPACE
from config import ROOT,SDK,TC
SDK_COMMIT='19fbf0cd289e558a4c299734380746e91ebdcd3f'
def release_version(text=None):
    text=(ROOT/'firmware/release.h').read_text() if text is None else text
    pattern=r'/\* SPDX-License-Identifier: GPL-3.0-or-later \*/\n#pragma once\n#define VERSION "([0-9]+)\.([0-9]+)\.([0-9]+)(-experimental)?"\n#define FIRMWARE_VERSION 0x([0-9a-fA-F]{6})\n(?:#define CTAP_FIRMWARE_VERSION 0x([0-9a-fA-F]{8})u\n)?'
    m=re.fullmatch(pattern,text)
    if not m:raise ValueError('release.h must contain only the validated literal version metadata')
    values=tuple(map(int,m.group(1,2,3)))
    if any(v>255 for v in values) or int(m[5],16)!=(values[0]<<16|values[1]<<8|values[2]):raise ValueError('Release string/numeric version mismatch')
    if m[6] is not None and not int(m[6],16):raise ValueError('CTAP firmware version must be positive')
    return '.'.join(map(str,values))+(m[4] or '')
def ctap_firmware_version():
    text=(ROOT/'firmware/release.h').read_text();release_version(text);m=re.search(r'#define CTAP_FIRMWARE_VERSION 0x([0-9a-fA-F]{8})u',text);return int(m[1],16) if m else int(re.search(r'#define FIRMWARE_VERSION 0x([0-9a-fA-F]{6})',text)[1],16)
def source_digest(release_independent=False):
    files=[x for folder in ('firmware','third_party/mbedtls','third_party/tinycrypt','third_party/monocypher','third_party/bearssl') for x in (ROOT/folder).rglob('*') if x.is_file()]+[Path(__file__).resolve(),ROOT/'tools/sdk_pm.py',ROOT/'tools/config.py',ROOT/'tools/optimization.py']
    h=hashlib.sha256()
    release_version()
    for f in sorted(files):
        if release_independent and f==ROOT/'firmware/release.h':continue
        h.update(f.relative_to(ROOT).as_posix().encode()+b'\0'+hashlib.sha256(f.read_bytes()).digest())
    return h.hexdigest()
def source_flags():
    measured={'aes_ct_dec.c': ['-Os', '-fno-inline-functions-called-once', '-fno-inline-small-functions', '-fomit-frame-pointer'], 'codec.c': ['-Os', '-fno-inline-functions-called-once', '-fno-inline-small-functions', '-fomit-frame-pointer'], 'monocypher-ed25519.c': ['-Os', '-fno-inline-functions-called-once', '-fno-inline-small-functions', '-fomit-frame-pointer'], 'u2f.c': ['-Os', '-fno-inline-functions-called-once', '-fno-inline-small-functions', '-fomit-frame-pointer'], 'verified_boot.c': ['-Os', '-finline-functions-called-once', '-fno-inline-small-functions', '-fomit-frame-pointer']}
    return {**measured,**json.loads(os.environ.get('U2C_SOURCE_FLAGS','{}'))}
def main():
    p=argparse.ArgumentParser();p.add_argument('--output',type=Path,default=BUILD);p.add_argument('--owner-public-key',type=Path,required=True);a=p.parse_args()
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key=serialization.load_pem_public_key(a.owner_public_key.read_bytes())
    if not isinstance(key,ec.EllipticCurvePublicKey) or not isinstance(key.curve,ec.SECP256R1):raise ValueError('P-256 public key required')
    pub=key.public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)[1:]
    if subprocess.check_output(['git','-C',str(SDK),'rev-parse','HEAD'],text=True).strip()!=SDK_COMMIT:raise ValueError('SDK commit mismatch')
    subprocess.run(['git','-C',str(SDK),'diff','--exit-code','HEAD','--','chip/B87','common','demo/vendor/common/B87'],check=True)
    from sdk_pm import split_div
    fw=ROOT/'firmware';base=SDK/'chip/B87/drivers';cal=SDK/'demo/vendor/common/B87/calibration';a.output.mkdir(parents=True,exist_ok=True)
    modes={'root':(['startup.S','root_main.c','power.c','codec.c','crypto.c','hardware.c','shared_runtime.c','flash_io.c','storage.c','verified_boot.c','root_update.c','full_root.c','full_manifest.c','usb.c','handoff.c'],0x7000), 'maintenance':(['startup.S','maintenance.c','codec.c','crypto.c','hardware.c','flash_io.c','storage.c','full_manifest.c','usb.c'],0x7000),'application':(['startup.S','main.c','power.c','codec.c','storage.c','flash_io.c','crypto.c','hardware.c','credentials.c','ccm_cipher.c','ed25519.c','ctap.c','u2f.c','usb.c','app_update.c'],0xd000)}
    metadata={'version':release_version(),'ctap_firmware_version':ctap_firmware_version(),'sdk_commit':SDK_COMMIT,'owner_public_key':pub.hex(),'hardware_tested':False,'layout_version':8,'partitions':{'root':[0,0x7000],'manifests':[0x7000,0x9000],'application':[0x9000,0x16000],'store':[0x16000,0x1e000],'unit':[0x1e000,0x20000]},'storage_schema':7,'fixed_address_xip':True,'source_flags':source_flags(),'driver_profile':'specialized','common_runtime':True,'shared_helpers':True,'translation_units':{},'source_tree_sha256':source_digest(),'code_tree_sha256':source_digest(True),'images':{}}
    for mode,(names,limit) in modes.items():
        out=a.output/mode;out.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(prefix='u2c-') as tmp:
            w=Path(tmp);(w/'owner_key.h').write_text('uint8_t owner_public_key[64]={'+','.join(map(str,pub))+'};\n')
            flags=[*(['-DU2C_COMMON_ROOT'] if mode=='root' else ['-DU2C_COMMON_APP'] if mode=='application' else []),'-DU2C_TARGET_DRIVERS','-Os','-fno-jump-tables',*(['-fno-inline-functions-called-once','-fno-inline-small-functions'] if mode!='application' else []),'-std=gnu99','-DBR_LE_UNALIGNED=0','-DBR_BE_UNALIGNED=0','-Wall','-Werror=implicit-function-declaration','-fshort-enums','-fshort-wchar','-fms-extensions','-ffreestanding','-fno-builtin','-ffunction-sections','-fdata-sections','-fcommon',*(['-DROOT_FIRMWARE'] if mode in ('root','maintenance') else []),*(['-DFULL_FLASH_AGENT'] if mode=='maintenance' else []),'-DMCU_CORE_B87=1','-DMCU_STARTUP_SRAM=1','-DMBEDTLS_CONFIG_FILE="mbed_config.h"',*['-I'+str(x) for x in (w,fw/'compat',fw,base,SDK/'common',cal,ROOT/'third_party/mbedtls/include',ROOT/'third_party/tinycrypt/include',ROOT/'third_party/monocypher',ROOT/'third_party/bearssl',ROOT/'third_party/bearssl/inc')]]
            sources=[fw/x for x in names]+[base/(x+'.c') for x in ('analog','timer','clock','flash','gpio','watchdog','bsp','usbhw','flash/flash_mid1160c8')]+[SDK/'common/string.c',split_div(base,w),cal/'calibration.c']
            sources += [ROOT/'third_party/mbedtls/library'/(x+'.c') for x in ('sha256','aes','ccm','constant_time')]+[ROOT/'third_party/tinycrypt/source'/(x+'.c') for x in ('hmac','hmac_prng','utils')]
            sources += [fw/'sha256_bridge.c',fw/'compiler_runtime.c',fw/'aes_alt.c',fw/'credential_ccm.c']+[ROOT/'third_party/bearssl'/(x+'.c') for x in ('aes_ct','aes_ct_enc','aes_ct_dec','aes_ct_cbcenc','aes_ct_cbcdec')]
            sources += [ROOT/'third_party/monocypher'/x for x in ('monocypher.c','monocypher-ed25519.c')]
            from optimization import drivers
            sources=[drivers(base,w) if x==base/'flash.c' else x for x in sources if x.name not in ('gpio.c','watchdog.c')]+[fw/'target_drivers.c']
            if mode!='maintenance':
                from sdk_pm import split_pm
                sources.append(split_pm(base,TC,w))
            if mode!='application':sources=[p for p in sources if p!=fw/'storage.c']
            if mode=='application':sources=[p for p in sources if p.name not in ('sw_p256.c','sha256.c')]+[fw/'shared_imports.c']
            if mode=='application':sources=[x for x in sources if x not in (fw/'usb.c',fw/'power.c',fw/'flash_io.c') and not str(x).startswith(str(SDK)) and x.name not in ('flash.c','div_mod.S','pm_split.S','target_drivers.c')]
            if mode=='application':
                from optimization import shared_source
                sources=[shared_source(x,w,TC,a.output/'root/firmware.elf') for x in sources]
            metadata['translation_units'][mode]=[x.name for x in sources]
            from optimization import compile_cached
            objects=[]
            for source in sources:
                stem=('tc_' if source.parent.name=='source' else '')+source.stem;obj=w/(stem+'.o');compile_cached(TC,[*flags,*source_flags().get('*',[]),*source_flags().get(source.name,[]),*(['-D__muldi3=telink_legacy_mul32'] if source==SDK/'common/string.c' else []),*(['-fpack-struct'] if str(source).startswith(str(SDK)) else []),*(['-Dcrypto_eddsa_scalarbase=monocypher_software_scalarbase'] if source.name=='monocypher.c' else [])],source,obj,w,pub,metadata['source_tree_sha256'],WORKSPACE/'build/object-cache');objects.append(str(obj))
            from sdk_pm import split_pm_object
            if mode!='application':objects.append(str(split_pm_object(base,TC,w)))
            if mode=='application':
                from optimization import imports
                imports(TC,a.output/'root/firmware.elf',objects,out/'imports.ld')
            elf=out/'firmware.elf';subprocess.run([str(TC/'tc32-elf-ld'),'--gc-sections',*([x for n in ('memcmp','operation_commit','hardware_aes128','__umodsi3') for x in ('-u',n)] if mode=='root' else []),*(['--wrap='+n for n in ('pke_eccp_point_mul','pke_eccp_point_verify','ecdsa_sign','ecdsa_verify','ecdh_compute_key','pke_ed25519_point_mul','tc_hmac_set_key','tc_hmac_init','tc_hmac_update','tc_hmac_final')] if mode=='application' else []),*(['-N'] if mode!='root' else []),*(['-T',str(out/'imports.ld')] if mode=='application' else []), '--defsym','SHARED_ADDRESS=0x2c00',*(['--defsym','MIN_TEXT='+hex(0x2c50 if mode=='root' else 0)] if mode!='maintenance' else []),'--defsym','IMAGE_BASE='+hex(0 if mode=='root' else 0x9000),'--defsym','IMAGE_LIMIT='+hex(limit),'-Map',str(out/'link.map'),'-T',str(fw/('maintenance.ld' if mode=='maintenance' else 'common_root.ld' if mode=='root' else 'common_app.ld')),*objects,*([str(base/'lib/libdriver.a')] if mode!='application' else []),'-o',str(elf)],check=True)
            raw=out/'image.bin';subprocess.run([str(TC/'tc32-elf-objcopy'),'-O','binary','--gap-fill','0xff',str(elf),str(raw)],check=True)
            if mode=='root':
                from optimization import bind
                metadata['shared_build_id']=bind(elf,raw,TC)
            with (out/'firmware.lst').open('w') as fp:subprocess.run([str(TC/'tc32-elf-objdump'),'-x','-d',str(elf)],stdout=fp,check=True)
            blob=raw.read_bytes();metadata['images'][mode]={'size':len(blob),'limit':limit,'sha256':hashlib.sha256(blob).hexdigest()}
    bundle=(a.output/'application/image.bin').read_bytes();bundle=bundle+b'\xff'*(0xd000-len(bundle));(a.output/'bundle.bin').write_bytes(bundle);metadata['bundle_sha256']=hashlib.sha256(bundle).hexdigest();(a.output/'manifest.json').write_text(json.dumps(metadata,indent=2)+'\n');print(json.dumps(metadata,indent=2))
if __name__=='__main__':main()
