#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Build the production shared-service sources at a reversible Lab scratch address."""
import hashlib,json,subprocess,tempfile
from pathlib import Path
from paths import TARGET,HW_BUILD
from build_runtime import source_digest
from config import SDK,TC

def build():
    fw=TARGET/'firmware';third=TARGET/'third_party';base=SDK/'chip/B87/drivers';out=HW_BUILD/'shared-services';out.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='u2c-shared-') as folder:
        w=Path(folder);env=w/'environment.c';env.write_text('#include "key.h"\nvoid mbedtls_platform_zeroize(void *p,size_t n) { wipe(p,n); }\n')
        script=w/'shared.ld';script.write_text('ENTRY(root_shared_runtime)\nSECTIONS { . = 0x18000; .text : { *(.text .text.*) } .rodata : { *(.rodata .rodata.*) } .shared_state 0x846ff0 (NOLOAD) : { *(.data.step) *random.o(.retention_data) } .data 0x1cf00 : { *(.data .data.*) } .bss (NOLOAD) : { *(.bss .bss.*) *(COMMON) } .shared_api 0x1cf80 : { KEEP(*(.shared_api)) } /DISCARD/ : { *(.comment .eh_frame* .note*) } }\nASSERT(SIZEOF(.shared_state)<=16 && SIZEOF(.data)==0 && SIZEOF(.bss)==0,"Shared services must have no mutable static state")\nASSERT(ADDR(.rodata)+SIZEOF(.rodata)<=0x1cf80,"Service scratch overflow")\n')
        sources=[fw/x for x in ('shared_runtime.c','codec.c','compiler_runtime.c','sha256_bridge.c')]+[env,SDK/'common/string.c',third/'mbedtls/library/sha256.c',third/'tinycrypt/source/hmac.c',third/'tinycrypt/source/utils.c']
        flags=['-Os','-fshort-wchar','-fshort-enums','-fms-extensions','-std=gnu99','-ffreestanding','-fno-builtin','-ffunction-sections','-fdata-sections','-fcommon','-DMCU_CORE_B87=1','-DBR_LE_UNALIGNED=0','-DBR_BE_UNALIGNED=0','-DMBEDTLS_CONFIG_FILE="mbed_config.h"',*['-I'+str(p) for p in (fw/'compat',fw,base,SDK/'common',third/'mbedtls/include',third/'tinycrypt/include',third/'bearssl',third/'bearssl/inc')]];objects=[]
        for i,p in enumerate(sources):
            obj=w/(str(i)+'.o');subprocess.run([str(TC/'tc32-elf-gcc'),*flags,*(['-D__muldi3=telink_legacy_mul32'] if p.name=='string.c' else []),'-c',str(p),'-o',str(obj)],check=True);objects.append(str(obj))
        elf=out/'firmware.elf';subprocess.run([str(TC/'tc32-elf-ld'),'-N','--gc-sections','-T',str(script),'-Map',str(out/'link.map'),*objects,str(base/'lib/libdriver.a'),'-o',str(elf)],check=True);raw=out/'image.bin';subprocess.run([str(TC/'tc32-elf-objcopy'),'-O','binary','--gap-fill','0xff',str(elf),str(raw)],check=True)
        with (out/'firmware.lst').open('w') as f:subprocess.run([str(TC/'tc32-elf-objdump'),'-x','-d',str(elf)],stdout=f,check=True)
    image=raw.read_bytes();assert len(image)==0x4fd0
    (out/'manifest.json').write_text(json.dumps({'image_base':0x18000,'api_address':0x1cf80,'abi':1,'size':len(image),'sha256':hashlib.sha256(image).hexdigest(),'source_tree_sha256':source_digest(),'mutable_static_bytes':12,'shared_scratch_address':0x846ff0,'unsigned_diagnostic':True},indent=2)+'\n')
if __name__=='__main__':build()
