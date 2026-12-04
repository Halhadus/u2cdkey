# SPDX-License-Identifier: GPL-3.0-or-later
import re,subprocess
from pathlib import Path
def remove_function(text,name):
    match=re.search(r'(?m)^(?:__attribute__\(\(weak\)\)\s*)?[\w *]+\b'+re.escape(name)+r'\([^;]*?\)\s*\{',text);assert match,name
    start=match.start();at=match.end();depth=1
    while depth:
        if text[at]=='{':depth+=1
        elif text[at]=='}':depth-=1
        at+=1
    return text[:start]+text[at:]
def drivers(base,work):
    text=(base/'flash.c').read_text()
    for name in ('flash_read_mid','flash_get_vendor','flash_write_status','flash_page_program'):text=remove_function(text,name)
    target=work/'flash.c';target.write_text(text);return target
def imports(tc,elf,objects,path):
    own=set()
    for obj in objects:
        for line in subprocess.check_output([str(tc/'tc32-elf-nm'),'-g','--defined-only',str(obj)],text=True).splitlines():
            v=line.split()
            if len(v)==3:own.add(v[-1])
    symbols={}
    for line in subprocess.check_output([str(tc/'tc32-elf-nm'),'-g','--defined-only',str(elf)],text=True).splitlines():
        v=line.split()
        if len(v)!=3:continue
        address,kind,name=v
        if kind=='A' and name not in ('_common_ram_end_','_common_state_end_'):continue
        if name in own or name.startswith('_') and name not in ('_common_ram_end_','_common_state_end_','_set','__udivsi3','__divsi3','__modsi3','__umodsi3'):continue
        if name in ('main','__start','__reset','__irq'):continue
        if not re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*',name):continue
        symbols[name]=int(address,16)
    import struct
    api=struct.unpack_from('<20I',elf.with_name('image.bin').read_bytes(),0x2c00)
    wrapped=('pke_eccp_point_mul','pke_eccp_point_verify','ecdsa_sign','ecdsa_verify','ecdh_compute_key','pke_ed25519_point_mul','tc_hmac_set_key','tc_hmac_init','tc_hmac_update','tc_hmac_final')
    symbols.update({'__wrap_'+name:api[4+i] for i,name in enumerate(wrapped)})
    symbols['_root_copy_end_']=next(int(line.split()[0],16) for line in subprocess.check_output([str(tc/'tc32-elf-nm'),'-g','--defined-only',str(elf)],text=True).splitlines() if line.split()[-1]=='_ramcode_size_align_256_')
    path.write_text('\n'.join(name+' = '+hex(value)+';' for name,value in sorted(symbols.items()))+'\n');return symbols

def bind(elf,raw,tc):
    import hashlib,struct
    data=bytearray(elf.read_bytes());image=bytearray(raw.read_bytes());header=struct.unpack_from('<16sHHIIIIIHHHHHH',data);secs=[struct.unpack_from('<10I',data,header[6]+i*header[11]) for i in range(header[12])];names=secs[header[13]];strings=data[names[4]:names[4]+names[5]];section=next(s for s in secs if strings[s[0]:].split(b'\0',1)[0]==b'.shared_id')
    if section[5]!=32 or image[section[3]:section[3]+32]!=bytes(32):raise ValueError('Shared build identity placeholder mismatch')
    callbacks=next(line.split() for line in subprocess.check_output([str(tc/'tc32-elf-nm'),'-S',str(elf)],text=True).splitlines() if line.split()[-1]=='root_callbacks')
    if int(callbacks[1],16)!=32:raise ValueError('USB callback layout mismatch')
    normalized=bytearray(image);offset=int(callbacks[0],16)+28;normalized[offset:offset+4]=bytes(4)
    identity=hashlib.sha256(normalized).digest();data[section[4]:section[4]+32]=identity;image[section[3]:section[3]+32]=identity;elf.write_bytes(data);raw.write_bytes(image);return identity.hex()

def compile_cached(tc,flags,source,obj,work,public,tree,cache):
    import hashlib,json,os
    cache.mkdir(parents=True,exist_ok=True);normalized=[str(x).replace(str(work),'<generated>') for x in flags];key=hashlib.sha256(json.dumps([tree,public.hex(),source.name,normalized,hashlib.sha256(source.read_bytes()).hexdigest(),subprocess.check_output([str(tc/'tc32-elf-gcc'),'--version']).decode()],sort_keys=True).encode()).hexdigest();saved=cache/(key+'.o')
    if not saved.exists():
        subprocess.run([str(tc/'tc32-elf-gcc'),*flags,'-c',str(source),'-o',str(obj)],check=True);temporary=saved.with_name(saved.name+'.'+str(os.getpid()));temporary.write_bytes(obj.read_bytes());temporary.replace(saved)
    else:obj.write_bytes(saved.read_bytes())

def shared_source(source,work,tc,root):
    # These functions have identical contracts and use caller-owned contexts.
    groups={'codec.c':('wipe','equal','be32','le32','putle32','putbe32','crc32_update','cb_head','cb_int','cb_bytes','cb_text','cb_bool','cb_copy','cbor_read','cbor_skip','cbor_find'),'crypto.c':('mbedtls_platform_zeroize','hash256','hmac256','p256_valid','p256_point_canonical','p256_verify'),'utils.c':('_set',)}
    if source.name not in groups:return source
    exported={line.split()[-1] for line in subprocess.check_output([str(tc/'tc32-elf-nm'),'-g','--defined-only',str(root)],text=True).splitlines() if len(line.split())==3};text=source.read_text()
    for name in groups[source.name]:
        if name in exported:text=remove_function(text,name)
    output=work/source.name;output.write_text(text);return output
