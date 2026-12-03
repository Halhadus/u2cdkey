#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import hashlib,json,os,subprocess,tempfile,zlib
from pathlib import Path
from sdk_pm import split_pm
import importlib.util
_spec=importlib.util.spec_from_file_location("target_sdk_pm",Path(__file__).resolve().parents[2]/"tools/sdk_pm.py");_pm=importlib.util.module_from_spec(_spec);_spec.loader.exec_module(_pm)
ROOT=Path(__file__).resolve().parent
from paths import TARGET,HW_BUILD,BUILD,WORKSPACE
from config import SDK,TC
def source_digest():
    h=hashlib.sha256();files=[ROOT/'build_shared.py',ROOT/'build_runtime.py',ROOT/'sdk_pm.py',TARGET/'tools/sdk_pm.py',TARGET/'tools/optimization.py']+[p for p in (ROOT/'firmware').rglob('*') if p.is_file()]+[p for folder in ('firmware','third_party') for p in (TARGET/folder).rglob('*') if p.is_file() and '__pycache__' not in p.parts]
    for p in sorted(files):
        name=('hardware/'+p.relative_to(ROOT).as_posix()) if p.is_relative_to(ROOT) else 'target/'+p.relative_to(TARGET).as_posix();h.update(name.encode()+b'\0'+hashlib.sha256(p.read_bytes()).digest())
    return h.hexdigest()
def build():
    checked_commit=subprocess.check_output(['git','-C',str(SDK),'rev-parse','HEAD'],text=True).strip()
    if checked_commit!='19fbf0cd289e558a4c299734380746e91ebdcd3f':raise ValueError('Pinned SDK commit required')
    subprocess.run(['git','-C',str(SDK),'diff','--exit-code','HEAD','--','chip/B87','common','demo/vendor/common/B87'],check=True)
    fw=TARGET/'firmware';third=TARGET/'third_party';base=SDK/'chip/B87/drivers';cal=SDK/'demo/vendor/common/B87/calibration';results={}
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import serialization
    pub=ec.derive_private_key(1,ec.SECP256R1()).public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)[1:]
    profiles=[(4,'resident-hid',True),(5,'root-probe',False),(6,'probe-app',False),(4,'minimal-runtime',False),(4,'fixed-xip-runtime',False)]+[(m,label,False) for m,label in enumerate(('p256-runtime','ed25519-runtime','symmetric-runtime','sha-runtime'))]+[(m,label+'-rpc',True) for m,label in enumerate(('p256','ed25519','symmetric','sha')) if m!=1]
    for mode,label,rpc in profiles:
        out=HW_BUILD/label;out.mkdir(parents=True,exist_ok=True)
        with tempfile.TemporaryDirectory(prefix='u2c-hw2-') as tmp:
            w=Path(tmp);(w/'owner_key.h').write_text('uint8_t owner_public_key[64]={'+','.join(map(str,pub))+'};\n')
            sources=[ROOT/'firmware/diagnostic.c',ROOT/'firmware/startup.S']+[fw/x for x in ('codec.c','crypto.c','hardware.c','flash_io.c','usb.c','compiler_runtime.c','sha256_bridge.c')]
            if rpc:sources=[ROOT/'firmware'/('resident.c' if label=='resident-hid' else 'rpc.c')]+[p for p in sources if p.name not in ('diagnostic.c','startup.S','usb.c')]
            if label=='resident-hid':sources+=[fw/'usb.c']
            if label=='root-probe':sources=[ROOT/'firmware/startup.S']+[fw/x for x in ('root_main.c','power.c','codec.c','crypto.c','hardware.c','flash_io.c','storage.c','verified_boot.c','root_update.c','full_root.c','full_manifest.c','usb.c','handoff.c','compiler_runtime.c','sha256_bridge.c')]
            if label=='probe-app':sources=[ROOT/'firmware/startup.S',ROOT/'firmware/probe_app.c']
            if not rpc or label=='resident-hid':sources+=[ROOT/'firmware/trace.c']
            if mode==0:sources+=[fw/'verified_boot.c']
            if mode==1:sources+=[fw/'ed25519.c']
            if mode==2:sources+=[fw/'ccm_cipher.c',fw/'credential_ccm.c']
            sources += [base/(x+'.c') for x in ('analog','timer','clock','flash','gpio','watchdog','bsp','usbhw','flash/flash_mid1160c8')]+[SDK/'common/string.c',_pm.split_div(base,w),cal/'calibration.c',split_pm(base,TC,w)]
            sources += [third/'mbedtls/library'/(x+'.c') for x in ('sha256','aes','ccm','constant_time')]+[third/'tinycrypt/source'/(x+'.c') for x in ('hmac','hmac_prng','utils')]+[third/'monocypher'/x for x in ('monocypher.c','monocypher-ed25519.c')]
            sources += [fw/'aes_alt.c']+[third/'bearssl'/(x+'.c') for x in ('aes_ct','aes_ct_enc','aes_ct_dec','aes_ct_cbcenc','aes_ct_cbcdec')]
            if label=='probe-app':sources=[p for p in sources if p.name in ('startup.S','probe_app.c','trace.c','bsp.c','watchdog.c','div_mod.S','string.c')]
            flags=['-Os','-fno-inline-functions-called-once','-fno-inline-small-functions',*(['-DDIAG_RESIDENT'] if label=='resident-hid' else []),*(['-DDIAG_FIXED_XIP'] if label=='fixed-xip-runtime' else []),'-DU2C_DIAGNOSTIC','-std=gnu99','-DBR_LE_UNALIGNED=0','-DBR_BE_UNALIGNED=0','-Wall','-Werror=implicit-function-declaration','-fshort-enums','-fshort-wchar','-fms-extensions','-ffreestanding','-fno-builtin','-ffunction-sections','-fdata-sections','-fcommon','-DROOT_FIRMWARE',*(['-DFULL_FLASH_AGENT'] if label not in ('root-probe','probe-app') else []),*(['-DDIAGNOSTIC_ROOT','-DAPP_BASE=0x1d000u','-DAPP_SIZE=0x1000u','-DMANIFEST_A=0x1b000u','-DMANIFEST_B=0x1c000u'] if label=='root-probe' else []),*(['-DTRACE_FLASH_BASE=0x1af00u'] if label in ('root-probe','probe-app') else []),*(['-DDIAGNOSTIC_TRACE'] if not rpc else []),*(['-DDIAGNOSTIC_USB'] if not rpc and label!='probe-app' or label=='resident-hid' else []),'-DDIAG_MODE='+str(mode),'-DMCU_CORE_B87=1','-DMCU_STARTUP_SRAM=1','-DMBEDTLS_CONFIG_FILE="mbed_config.h"',*['-I'+str(p) for p in (w,ROOT/'firmware',fw/'compat',fw,base,SDK/'common',cal,third/'mbedtls/include',third/'tinycrypt/include',third/'monocypher',third/'bearssl',third/'bearssl/inc')]]
            if label!='probe-app':
                from optimization import drivers
                sources=[drivers(base,w) if x==base/'flash.c' else x for x in sources if x.name not in ('gpio.c','watchdog.c')]+[fw/'target_drivers.c'];flags+=['-DU2C_TARGET_DRIVERS']
            objects=[]
            for i,source in enumerate(sources):
                obj=w/((('tc_' if source.parent.name=='source' else '')+source.stem)+'.o');subprocess.run([str(TC/'tc32-elf-gcc'),*flags,*(['-Dcrypto_eddsa_scalarbase=monocypher_software_scalarbase'] if source.name=='monocypher.c' else []),*(['-D__muldi3=telink_legacy_mul32'] if source==SDK/'common/string.c' else []),*(['-fpack-struct'] if str(source).startswith(str(SDK)) else []),'-c',str(source),'-o',str(obj)],check=True);objects.append(str(obj))
            if label!='probe-app':objects.append(str(_pm.split_pm_object(base,TC,w)))
            image_base=0x1d000 if label=='probe-app' else 0x14000;limit=0x6f00 if label=='root-probe' else 0x1000 if label=='probe-app' else 0x8000
            elf=out/'firmware.elf';subprocess.run([str(TC/'tc32-elf-ld'),*(['-N'] if not rpc else []),'--gc-sections','--defsym','MIN_TEXT=0','--defsym','IMAGE_LIMIT='+hex(limit),'--defsym','IMAGE_BASE='+hex(image_base),*(['--defsym','_end_bss_=_bss_end'] if label=='resident-hid' else []),'-Map',str(out/'link.map'),'-T',str(fw/'clean.ld' if label in ('fixed-xip-runtime','root-probe','probe-app','p256-runtime','ed25519-runtime') else ROOT/'firmware'/('resident.ld' if label=='resident-hid' else 'rpc.ld' if rpc else 'diagnostic.ld')),*objects,str(base/'lib/libdriver.a'),'-o',str(elf)],check=True)
            raw=out/'image.bin';subprocess.run([str(TC/'tc32-elf-objcopy'),'-O','binary','--gap-fill','0xff',str(elf),str(raw)],check=True)
            with (out/'firmware.lst').open('w') as f:subprocess.run([str(TC/'tc32-elf-objdump'),'-x','-d',str(elf)],stdout=f,check=True)
            symbols={line.split()[-1]:int(line.split()[0],16) for line in subprocess.check_output([str(TC/'tc32-elf-nm'),'-n',str(elf)],text=True).splitlines() if len(line.split())==3}
            size=len(raw.read_bytes());prefix=0 if rpc else symbols['_ramcode_size_align_256_'];assert prefix<=0x6800 and size<=limit
            data_start=symbols['_data_load'] if rpc else symbols['_rstored_'];data_bytes=(symbols['_data_end']-symbols['_data_start']) if rpc else symbols['_end_data_']-symbols['_retention_data_start_'];initial_data=raw.read_bytes()[data_start-image_base:data_start-image_base+data_bytes];assert len(initial_data)==data_bytes
            meta={'initialized_data_crc32':zlib.crc32(initial_data),'initialized_data_bytes':data_bytes,'source_tree_sha256':source_digest(),'mode':mode,'image_base':image_base,'limit':limit,'resident_usb_takeover':label=='resident-hid','clock_initialization':'retain known working Lab clocks' if label=='resident-hid' else 'production wakeup/calibration/24MHz init' if not rpc and label!='probe-app' else 'inherited initialized clocks','workspace_root_policy':label=='root-probe','mode':mode,'size':size,'prefix':prefix,'bss_end':symbols['_bss_end' if rpc else '_end_bss_'],'stack_budget':(0x847000 if rpc else 0x848000)-symbols['_bss_end' if rpc else '_end_bss_'],'fixed_address_rpc':rpc,'sha256':hashlib.sha256(raw.read_bytes()).hexdigest(),'unsigned_diagnostic':True,'public_test_key':'P-256 d=1; never owner authority','initialized_data_repair':'versioned Lab Flash-read API before global state use' if rpc else 'none; physical-LMA assembly startup, runtime repair disabled','startup_data_lma_bias':None if rpc else 0,'fixed_address_production_linker':label in ('fixed-xip-runtime','root-probe','probe-app','p256-runtime','ed25519-runtime'),'ic_remap_required':False};results[label]=meta;(out/'manifest.json').write_text(json.dumps(meta,indent=2)+'\n')
    (HW_BUILD/'runtimes.json').write_text(json.dumps(results,indent=2)+'\n');print(json.dumps(results,indent=2))
if __name__=='__main__':build()
