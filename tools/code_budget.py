#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Measure retained ELF function footprints; these are not speculative ABI savings."""
import json,re,struct
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from config import BUILD
ROOT=Path(__file__).resolve().parents[1]
def functions(path):
    raw=path.read_bytes();e=struct.unpack_from('<16sHHIIIIIHHHHHH',raw);secs=[struct.unpack_from('<10I',raw,e[6]+i*e[11]) for i in range(e[12])];out={};seen=set()
    for s in secs:
        if s[1]!=2:continue
        strings=secs[s[6]];names=raw[strings[4]:strings[4]+strings[5]]
        for at in range(s[4],s[4]+s[5],s[9]):
            n,address,size,kind,other,index=struct.unpack_from('<IIIBBH',raw,at);name=names[n:].split(b'\0',1)[0].decode()
            if kind&15==2 and index<len(secs) and index and size and (address&~1,size) not in seen:out[name]=size;seen.add((address&~1,size))
    return out
def measure():
    usb_functions=set(re.findall(r'(?m)^(?:static )?(?:RAM )?(?:void|int|unsigned|uint8_t|uint32_t) (\w+)\(', (ROOT/'firmware/usb.c').read_text()));groups={'pke':('pke_','ecdsa_','ecdh_','p256_','crypto_eddsa_scalarbase'),'flash':('flash_',),'usb':('usb_','usbhw_','ctrl_'),'sha256':('mbedtls_sha256',),'pm':('cpu_sleep_','pm_tim_','rf_update_internal_cap','rf_turn_off_internal_cap')};images={mode:functions(BUILD/mode/'firmware.elf') for mode in ('root','maintenance','application')};result={'definition':'Retained function symbol bytes for the listed prefix/source-function groups, aliases deduplicated. Excludes constants/padding and is not a complete per-feature link subtraction. NOT incremental savings: a shared ABI also changes relocation, policy, startup and recovery constraints.','images':{mode:{group:sum(size for name,size in symbols.items() if name.startswith(prefixes) or (group=='usb' and name in usb_functions)) for group,prefixes in groups.items()} for mode,symbols in images.items()},'root_app_common_function_names':sorted(set(images['root'])&set(images['application'])),'layout_version':json.loads((BUILD/'manifest.json').read_text())['layout_version'],'decision':'ABI 3 shares resident USB, SDK services and stateless helpers; protocol and authorization callbacks remain image-local. Compare root plus application bytes.'};return result
if __name__=='__main__':
    report=measure();(BUILD/'code-budget.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report['images'],indent=2))
