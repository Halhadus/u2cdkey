# SPDX-License-Identifier: GPL-3.0-or-later
"""Split only the pinned SDK PM functions; retain instruction bytes and symbolic relocations."""
import hashlib,re,struct,subprocess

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

def split_ram_object(raw):
    """Give each function in .ram_code its own ELF section without changing instructions."""
    e=list(struct.unpack_from('<16sHHIIIIIHHHHHH',raw))
    if raw[:6]!=b'\x7fELF\x01\x01' or e[1]!=1 or e[5]!=0 or e[11]!=40:raise ValueError('Expected ELF32 relocatable SDK object')
    secs=[list(struct.unpack_from('<10I',raw,e[6]+i*40)) for i in range(e[12])];data=[bytearray(raw[s[4]:s[4]+s[5]]) if s[1]!=8 else bytearray() for s in secs];names=data[e[13]]
    def name(i):return bytes(names[secs[i][0]:]).split(b'\0',1)[0].decode()
    ram=next(i for i in range(len(secs)) if name(i)=='.ram_code');symidx=next(i for i,s in enumerate(secs) if s[1]==2);st=data[secs[symidx][6]];syms=[list(struct.unpack_from('<IIIBBH',data[symidx],i)) for i in range(0,len(data[symidx]),16)];funcs=[]
    for idx,v in enumerate(syms):
        if v[5]==ram and v[3]&15==2 and v[2]:
            n=bytes(st[v[0]:]).split(b'\0',1)[0].decode();funcs.append((v[1]&~1,v[2],idx,n))
    funcs.sort();end=0
    for start,size,idx,n in funcs:
        if start<end or start+size>len(data[ram]) or not n:raise ValueError('Overlapping SDK functions')
        if data[ram][end:start] not in (b'',b'\xc0\x46'):raise ValueError('Unowned SDK code between functions')
        end=start+size
    if data[ram][end:] not in (b'',b'\xc0\x46'):raise ValueError('Unowned SDK trailing code')
    rels=[i for i,s in enumerate(secs) if s[1]==9 and s[7]==ram];original=len(secs)
    for start,size,idx,n in funcs:
        section=len(secs);offset=len(names);names.extend(('.ram_code.'+n+'\0').encode());h=list(secs[ram]);h[0]=offset;h[5]=size;h[8]=4;secs.append(h);data.append(bytearray(data[ram][start:start+size]));syms[idx][1]-=start;syms[idx][5]=section
        for rel in rels:
            entries=bytearray()
            for at in range(0,len(data[rel]),8):
                address,info=struct.unpack_from('<II',data[rel],at)
                if start<=address<start+size:entries.extend(struct.pack('<II',address-start,info))
            if entries:
                h=list(secs[rel]);h[0]=len(names);names.extend(('.rel.ram_code.'+n+'\0').encode());h[5]=len(entries);h[7]=section;secs.append(h);data.append(entries)
    for i,s in enumerate(secs[:original]):
        if s[1]==9:
            for at in range(0,len(data[i]),8):
                address,info=struct.unpack_from('<II',data[i],at);v=syms[info>>8]
                if v[5]==ram:raise ValueError('SDK relocation targets unsplit RAM data/section')
    for i in rels:data[i]=bytearray();secs[i][5]=0
    data[ram]=bytearray();secs[ram][5]=0;data[symidx]=bytearray().join(struct.pack('<IIIBBH',*v) for v in syms)
    out=bytearray(raw[:52])
    for i,s in enumerate(secs):
        if not i:continue
        align=max(1,s[8]);out.extend(bytes((-len(out))%align));s[4]=len(out)
        if s[1]!=8:s[5]=len(data[i]);out.extend(data[i])
    out.extend(bytes((-len(out))%4));e[6]=len(out);e[12]=len(secs)
    for s in secs:out.extend(struct.pack('<10I',*s))
    struct.pack_into('<16sHHIIIIIHHHHHH',out,0,*e);return bytes(out)

def split_pm_object(base,tc,work):
    raw=subprocess.check_output([str(tc/'tc32-elf-ar'),'p',str(base/'lib/libdriver.a'),'pm.o'])
    if hashlib.sha256(raw).hexdigest()!='bb10124e495ecd6165def2faf7d03d2cca3880817cf242a0b97371fe64556a42':raise ValueError('Pinned SDK pm.o changed')
    out=work/'pm_sections.o';out.write_bytes(split_ram_object(raw));return out

def split_div_source(source):
    if hashlib.sha256(source.encode()).hexdigest()!='63dae390a0037590c9200bedd3a3045b6a5173685c2d4aee7401b80310b83ce0':raise ValueError('Pinned SDK division assembly changed')
    names=re.findall(r'\.global\s+(\w+)',source)
    if names!=['__modsi3','__divsi3','__umodsi3','__udivsi3','div','mul32x32_64','mz_mul1','mz_mul2']:raise ValueError('Unexpected SDK division helpers')
    return re.sub(r'(\t.align\s+\d+\n)(\t.global\s+(\w+)\n)',lambda m:'.section .text.'+m[3]+',"ax"\n'+m[1]+m[2],source)

def split_div(base,work):
    out=work/'div_mod.S';out.write_text(split_div_source((base.parents[2]/'common/div_mod.S').read_text()));return out
