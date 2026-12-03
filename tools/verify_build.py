#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse,hashlib,json,struct,re,subprocess
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from config import BUILD,TC

def inspect(folder,limit):
    image=(folder/'image.bin').read_bytes();raw=(folder/'firmware.elf').read_bytes();e=struct.unpack_from('<16sHHIIIIIHHHHHH',raw)
    if raw[:6]!=b'\x7fELF\x01\x01' or e[4]&~1:raise ValueError('TC32 ELF32 entry mismatch')
    sections=[struct.unpack_from('<10I',raw,e[6]+i*e[11]) for i in range(e[12])];ss=sections[e[13]];strings=raw[ss[4]:ss[4]+ss[5]];programs=[struct.unpack_from('<8I',raw,e[5]+i*e[9]) for i in range(e[10])];symbols={}
    for sec in sections:
        if sec[1]!=2:continue
        st=sections[sec[6]];names=raw[st[4]:st[4]+st[5]]
        for o in range(sec[4],sec[4]+sec[5],sec[9]):
            name,value,size,info,other,index=struct.unpack_from('<IIIBBH',raw,o);name=names[name:].split(b'\0',1)[0].decode();symbols[name]=(value,size,index)
    if any(name in symbols for name in ('trace_emit','diagnostic_startup_capture','diagnostic_root_data','diagnostic_erases','usb_diag')):raise ValueError('Diagnostic hooks in production executable')
    copied=(int.from_bytes(image[12:16],'little')&65535)*16
    common='_common_ram_end_' in symbols;private='_private_source_' in symbols
    if copied!=(512 if private else symbols['_ramcode_size_align_256_'][0]) or copied%256 or len(image)>limit:raise ValueError('Image/copy partition bounds')
    if folder.name=='root' and symbols['main'][0]&~1>=copied:raise ValueError('Root early initialization must execute from copied SRAM')
    if 'DATA_I' in symbols:
        table=symbols['DATA_I'][0];start=symbols['_retention_data_start_'][0];end=symbols['_end_data_'][0];sec=next(s for s in sections if s[1]!=8 and s[2]&2 and s[3]<=start and end<=s[3]+s[5]);prog=next(p for p in programs if p[0]==1 and p[2]<=sec[3] and sec[3]+sec[5]<=p[2]+p[4]);load=prog[3]+start-prog[2];ordinary=load+symbols['_start_data_'][0]-start
        if struct.unpack_from('<6I',image,table)!=(load,start,symbols['_retention_data_end_'][0],ordinary,symbols['_start_data_'][0],end):raise ValueError('Startup data literals differ from ELF physical load addresses')
    for name in ('flash_mspi_read_ram','flash_mspi_write_ram','flash_send_cmd','flash_send_addr','flash_wait_done','mspi_wait','sleep_us'):
        if name in symbols and symbols[name][0]&~1>=(symbols['_common_ram_end_'][0] if private else copied):raise ValueError('SPI transaction dependency outside resident SRAM: '+name)
    if private:
        src,start,end=(symbols[n][0] for n in ('_private_source_','_private_start_','_private_end_'))
        if start!=0x840000+symbols['_common_ram_end_'][0] or end<start or end>symbols['_common_state_end_'][0] or src!=0x9000+512:raise ValueError('Private/common RAM overlap or copy source')
        table=symbols['PRIVATE_COPY'][0]
        if struct.unpack_from('<3I',image,table)!=(src,start,end):raise ValueError('Private copy assembly literals differ from ELF')
    ranges=[];report=[]
    for index,sec in enumerate(sections):
        if not sec[2]&2 or not sec[5]:continue
        name=strings[sec[0]:].split(b'\0',1)[0].decode();report.append({'section':name,'vma':hex(sec[3]),'bytes':sec[5]})
        if sec[1]==8:
            if not 0x840000<=sec[3]<sec[3]+sec[5]<=0x847000:raise ValueError('BSS/stack overlap')
            continue
        prog=next((p for p in programs if p[0]==1 and p[2]<=sec[3] and sec[3]+sec[5]<=p[2]+p[4]),None)
        if prog is None:raise ValueError('No load segment '+name)
        lma=prog[3]+sec[3]-prog[2]-(0 if folder.name=='root' else 0x9000)
        if lma<0 or lma+sec[5]>len(image) or any(lma<b and a<lma+sec[5] for a,b in ranges):raise ValueError('Overlapping Flash load ranges '+name)
        ranges.append((lma,lma+sec[5]))
        if image[lma:lma+sec[5]]!=raw[sec[4]:sec[4]+sec[5]]:raise ValueError('ELF/image byte mismatch '+name)
        if name in ('.vectors','.ram_code','.root_ram') and not private and lma+sec[5]>copied:raise ValueError('Missing resident code')
        if name=='.data' and sec[3]<(symbols['_common_state_end_'][0] if private else 0x840000+copied+0x900):raise ValueError('Data/cache overlap')
        if name=='.handoff' and (sec[3]!=0x7c00 or sec[5]>512):raise ValueError('Handoff island bounds')
    if folder.name=='maintenance':
        if any(name not in ('.vectors','.ram_code','.data','.bss') for name in (strings[s[0]:].split(b'\0',1)[0].decode() for s in sections if s[2]&2 and s[5])):raise ValueError('Maintenance has a nonresident allocated section')
        for name,(address,size,index) in symbols.items():
            if size and index and index<len(sections) and sections[index][2]&4 and address&~1>=copied:raise ValueError('Maintenance function outside resident SRAM '+name)
    if folder.name in ('root',) and ('transfer' not in symbols or symbols['_handoff_end'][0]-symbols['_handoff_start'][0]<16):raise ValueError('Missing handoff island')
    if 'transfer' in symbols:

        listing=(folder/'firmware.lst').read_text();start=listing.index('<transfer>:');body=listing[start:].split('\n\n',1)[0]
        if '\ttjl\t' in body:raise ValueError('Handoff calls an external function')
    return {'image_bytes':len(image),'startup_copy_bytes':copied,'bss_end':hex(symbols['_end_bss_'][0]),'stack_bytes':0x848000-symbols['_end_bss_'][0],'sections':report,'hardware_verified':False}

def verify(folder):
    from build import source_digest
    meta=json.loads((folder/'manifest.json').read_text());result={}
    if meta.get('source_tree_sha256')!=source_digest() or meta.get('code_tree_sha256')!=source_digest(True):raise ValueError('Target artifacts were built from different source bytes')
    for name,limit in (('root',0x7000),('maintenance',0x7000),('application',0xd000)):
        data=(folder/name/'image.bin').read_bytes()
        if hashlib.sha256(data).hexdigest()!=meta['images'][name]['sha256']:raise ValueError('Manifest image hash '+name)
        result[name]=inspect(folder/name,limit)
    if result['application']['stack_bytes']<8192:raise ValueError('Application must reserve at least 8192 stack bytes for protocol and software ECC work')
    scratch=next((s for s in result['root']['sections'] if s['section']=='.shared_state'),None)
    if not scratch or scratch['vma']!='0x840200' or scratch['bytes']!=12:raise ValueError('Shared SDK scratch layout mismatch')
    def symbols(mode):
        return {line.split()[-1]:int(line.split()[0],16) for line in subprocess.check_output([str(TC/'tc32-elf-nm'),'--defined-only',str(folder/mode/'firmware.elf')],text=True).splitlines() if len(line.split())==3}
    roots=symbols('root');apps=symbols('application');imports={name:int(value,16) for name,value in re.findall(r'(?m)^(\w+) = (0x[0-9a-f]+);$',(folder/'application/imports.ld').read_text())}
    from optimization import imports as build_imports
    scratch=folder/'application/verify-imports.ld'
    try:
        expected=build_imports(TC,folder/'root/firmware.elf',[],scratch)
        for name,address in imports.items():
            if name in ('IMAGE_BASE','IMAGE_LIMIT','MIN_TEXT','SHARED_ADDRESS'):continue
            if expected.get(name)!=address or apps.get(name)!=address:raise ValueError('Shared import/root ELF mismatch: '+name)
    finally:
        if scratch.exists():scratch.unlink()
    if not 0x9000<=apps.get('hardware_health',0)<0x16000 or apps.get('shared_stack_floor')!=roots.get('shared_stack_floor'):raise ValueError('Application health/stack ownership mismatch')
    root=(folder/'root/image.bin').read_bytes();floor_offset=roots['_rstored_']+roots['shared_stack_floor']-roots['_retention_data_start_']
    if int.from_bytes(root[floor_offset:floor_offset+4],'little')!=roots['_end_bss_']:raise ValueError('Root stack floor initializer mismatch')
    root=(folder/'root/image.bin').read_bytes();api=struct.unpack_from('<20I',root,0x2c00)
    if api[:4]!=(0x31523255,3,80,0x2c00) or any(not a&1 or not 0x2c50<=a&~1<len(root) for a in api[4:]):raise ValueError('Shared runtime table/address bounds')
    if result['root']['startup_copy_bytes']>0x2c00 or result['application']['startup_copy_bytes']>0x2800:raise ValueError('Shared XIP/copy prefix overlap')
    result['shared_runtime']={'version':3,'table_address':hex(0x2c00),'caller_owned_contexts':True,'function_addresses':[hex(a) for a in api[4:]],'mutable_static_bytes':12,'shared_scratch_address':'0x840200'}
    identity=next(s for s in result['root']['sections'] if s['section']=='.shared_id');offset=int(identity['vma'],16);unsigned=bytearray(root);identifier=unsigned[offset:offset+32];unsigned[offset:offset+32]=bytes(32);version_offset=roots['root_callbacks']+28;unsigned[version_offset:version_offset+4]=bytes(4)
    if identifier.hex()!=meta.get('shared_build_id') or hashlib.sha256(unsigned).digest()!=identifier:raise ValueError('Shared build identity mismatch')
    bundle=(folder/'bundle.bin').read_bytes()
    if len(bundle)!=0xd000 or hashlib.sha256(bundle).hexdigest()!=meta['bundle_sha256']:raise ValueError('Bundle hash/length')
    app=(folder/'application/image.bin').read_bytes()
    if bundle[:len(app)]!=app:raise ValueError('Bundle content mismatch')
    (folder/'layout-report.json').write_text(json.dumps(result,indent=2)+'\n');return result
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('folder',nargs='?',type=Path,default=BUILD);a=p.parse_args();print(json.dumps(verify(a.folder),indent=2))
