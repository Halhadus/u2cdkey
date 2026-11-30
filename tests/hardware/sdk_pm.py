# SPDX-License-Identifier: GPL-3.0-or-later
"""Split only the pinned SDK PM functions; retain instruction bytes and symbolic relocations."""
from paths import TARGET,HW_BUILD,BUILD,WORKSPACE
import struct,subprocess

def split_pm(base,tc,work):
    raw=subprocess.check_output([str(tc/'tc32-elf-ar'),'p',str(base/'lib/libdriver.a'),'pm_32k_rc.o']);e=struct.unpack_from('<16sHHIIIIIHHHHHH',raw);sections=[struct.unpack_from('<10I',raw,e[6]+i*e[11]) for i in range(e[12])];table=next(s for s in sections if s[1]==2);s=sections[table[6]];names=raw[s[4]:s[4]+s[5]];symbols=[]
    for off in range(table[4],table[4]+table[5],table[9]):
        name,address,size,info,other,index=struct.unpack_from('<IIIBBH',raw,off);symbols.append((names[name:].split(b'\0',1)[0].decode(),address,size,index))
    lines=['.code 16'];expected={'cpu_sleep_wakeup_32k_rc':1402,'pm_tim_recover_32k_rc':68}
    for name,expected_size in expected.items():
        _,start,size,index=next(s for s in symbols if s[0]==name);start&=~1;sec=sections[index];code=raw[sec[4]+start:sec[4]+start+size];relocs={}
        if size!=expected_size:raise ValueError('Pinned PM function size changed')
        for section in sections:
            if section[1]!=9 or section[7]!=index:continue
            for off in range(section[4],section[4]+section[5],section[9]):
                address,info=struct.unpack_from('<II',raw,off)
                if start<=address<start+size:relocs[address-start]=(info&255,symbols[info>>8][0])
        lines+=['.section .ram_code.'+name+',"ax"','.balign 4','.global '+name,'.thumb_func','.type '+name+',%function',name+':'];at=0
        for offset,(kind,target) in sorted(relocs.items()):
            if offset>at:lines+=['.byte '+','.join(map(str,code[at:offset]))]
            if kind==2:
                addend=int.from_bytes(code[offset:offset+4],'little');lines+=['.word '+target+('+'+str(addend) if addend else '')]
            elif kind==10 and code[offset:offset+4]==bytes.fromhex('ff97fe9f'):lines+=['tjl '+target]
            else:raise ValueError('Unexpected PM relocation')
            at=offset+4
        if at<size:lines+=['.byte '+','.join(map(str,code[at:]))]
        lines+=['.size '+name+',.-'+name]
    out=work/'pm_split.S';out.write_text('\n'.join(lines)+'\n');return out
