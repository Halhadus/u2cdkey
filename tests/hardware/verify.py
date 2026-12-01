#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import hashlib,importlib.util,json,struct
from pathlib import Path
ROOT=Path(__file__).resolve().parent
from paths import TARGET,HW_BUILD,BUILD,WORKSPACE
NAMES=('flash_status','stack_probe','shared_probe','hardening','mapping','trng','p256','edwards','modular','sha512','flashio','lab_restore','capabilities','ic_exec','security','loader','watchdog','rpc_bridge','stages','entry_probe','trace_probe','root_loader')
def startup_layout(blob,symbols,sections,programs,base):
    start=symbols['_retention_data_start_'];end=symbols['_end_data_'];data=next(x for x in sections if x[1]!=8 and x[2]&2 and x[3]<=start and end<=x[3]+x[5]);prog=next(x for x in programs if x[0]==1 and x[2]<=data[3] and data[3]+data[5]<=x[2]+x[4]);lma=prog[3]+start-prog[2];ordinary=lma+symbols['_start_data_']-start;table=symbols['DATA_I'];actual=struct.unpack_from('<6I',blob,table)
    expected=(lma,start,symbols['_retention_data_end_'],ordinary,symbols['_start_data_'],end)
    if actual!=expected or symbols['_rstored_']!=lma or symbols['_dstored_']!=ordinary:raise ValueError('Startup literals differ from actual ELF data load addresses')
    if not base<=lma<=lma+end-start<=base+len(blob):raise ValueError('Initialized data outside actual image')
    return blob[lma-base:lma-base+end-start]
from source_binding import plugin_source_digest

def verify():
    spec=importlib.util.spec_from_file_location('lab_elf_reader',ROOT/'vendor/lab/standalone/build.py');lab=importlib.util.module_from_spec(spec);spec.loader.exec_module(lab);results={}
    for name in NAMES:
        folder=HW_BUILD/name;meta=json.loads((folder/'manifest.json').read_text());image=(folder/'plugin.bin').read_bytes();reconstructed,sections=lab.elf_image(folder/'plugin.elf',plugin=True)
        if meta.get('source_tree_sha256')!=plugin_source_digest(name):raise ValueError('Plugin source mismatch: '+name)
        if image!=reconstructed or len(image)!=meta['size'] or hashlib.sha256(image).hexdigest()!=meta['sha256'] or not 4<=len(image)<=4096 or 'firmware_sha256' in meta:raise ValueError('Self-contained image/hash/size mismatch: '+name)
        raw=(folder/'plugin.elf').read_bytes();e=struct.unpack_from('<16sHHIIIIIHHHHHH',raw);table=[struct.unpack_from('<10I',raw,e[6]+i*e[11]) for i in range(e[12])]
        closures={}
        for sec in table:
            if sec[1]!=2:continue
            strings=table[sec[6]];strings=raw[strings[4]:strings[4]+strings[5]]
            for off in range(sec[4],sec[4]+sec[5],sec[9]):
                symbol,address,size,info,other,index=struct.unpack_from('<IIIBBH',raw,off);label=strings[symbol:].split(b'\0',1)[0].decode()
                if label in ('island','copy_probe','literal_probe'):closures[label]=(address,size)
                if label and not index and (size or info&15):raise ValueError('Unresolved live symbol '+name+': '+label)
                if index and info&15==2 and not 0x6000<=address&~1<0x7000:raise ValueError('External function '+name+': '+label)
        for label,(address,size) in closures.items():
            bound={'island':2048,'copy_probe':1024,'literal_probe':128}[label]
            if not 0<size<=bound or (address&~1)%4 or (address&~1)+bound>0x7000:raise ValueError('Relocation closure bounds/alignment '+name+': '+label)
        results[name]={'size':len(image),'sha256':meta['sha256'],'all_functions_in_sram_arena':True,'absolute_resident_imports':False}
    for name in ('power_sleep','power_reset','power_status'):
        folder=HW_BUILD/name;meta=json.loads((folder/'manifest.json').read_text());image=(folder/'plugin.bin').read_bytes();reconstructed,_=lab.elf_image(folder/'plugin.elf',plugin=True)
        if image!=reconstructed or meta.get('source_tree_sha256')!=plugin_source_digest(name) or hashlib.sha256(image).hexdigest()!=meta['sha256'] or meta.get('firmware_sha256')!='cd33479dab17d9f137fbc2edf402cc3df417e33a34cac2d99867162edf250c0b':raise ValueError('Lab power probe binding mismatch: '+name)
        results[name]={'size':len(image),'absolute_resident_imports':True,'canonical_lab_bound':True}
    from build_runtime import source_digest
    folder=HW_BUILD/'shared-services';meta=json.loads((folder/'manifest.json').read_text());blob=(folder/'image.bin').read_bytes()
    if meta.get('source_tree_sha256')!=source_digest() or meta.get('mutable_static_bytes')!=12 or len(blob)!=0x4fd0 or hashlib.sha256(blob).hexdigest()!=meta['sha256']:raise ValueError('Shared service source/image mismatch')
    results['shared-services']=meta;results.update(verify_runtimes());return results
def verify_runtimes():
    from build_runtime import source_digest
    expected_source=source_digest();results={}
    for name in ('resident-hid','root-probe','probe-app','minimal-runtime','fixed-xip-runtime','p256-runtime','ed25519-runtime','symmetric-runtime','sha-runtime','p256-rpc','symmetric-rpc','sha-rpc'):
        folder=HW_BUILD/name;meta=json.loads((folder/'manifest.json').read_text());blob=(folder/'image.bin').read_bytes();raw=(folder/'firmware.elf').read_bytes();e=struct.unpack_from('<16sHHIIIIIHHHHHH',raw);sections=[struct.unpack_from('<10I',raw,e[6]+i*e[11]) for i in range(e[12])];programs=[struct.unpack_from('<8I',raw,e[5]+i*e[9]) for i in range(e[10])];names=sections[e[13]];names=raw[names[4]:names[4]+names[5]]
        symbols={};symbol_sizes={}
        for sec in sections:
            if sec[1]!=2:continue
            st=sections[sec[6]];st=raw[st[4]:st[4]+st[5]]
            for off in range(sec[4],sec[4]+sec[5],sec[9]):
                sym,address,size,info,other,index=struct.unpack_from('<IIIBBH',raw,off);label=st[sym:].split(b'\0',1)[0].decode();symbols[label]=address;symbol_sizes[label]=size
        rpc=meta.get('fixed_address_rpc',False);fixed=meta.get('fixed_address_production_linker',False);base=meta.get('image_base',0x14000)
        if meta.get('source_tree_sha256')!=expected_source or len(blob)!=meta['size'] or hashlib.sha256(blob).hexdigest()!=meta['sha256'] or len(blob)>meta.get('limit',0x8000) or e[4]&~1!=(base if rpc else 0):raise ValueError('Runtime source/image/entry mismatch: '+name)
        if rpc:
            if meta['stack_budget']<(1536 if name=='resident-hid' else 2560) or meta['bss_end']>(0x846a00 if name=='resident-hid' else 0x846600):raise ValueError('RPC private stack overflow')
            bridge=json.loads((HW_BUILD/'rpc_bridge/manifest.json').read_text())
            if bridge['size']>512:raise ValueError('Native bridge overlaps RPC data')
        elif not 256<=meta['prefix']<=0x6800 or meta['prefix']%256 or meta['stack_budget']<4096 or blob[8:12]!=b'KNLT':raise ValueError('SRAM header/prefix mismatch: '+name)
        if not rpc:
            import zlib
            initial=startup_layout(blob,symbols,sections,programs,base)
            if zlib.crc32(initial)!=meta['initialized_data_crc32'] or len(initial)!=meta['initialized_data_bytes']:raise ValueError('Initialized data CRC metadata mismatch')
        if not rpc:
            for label in ('flash_mspi_read_ram','flash_mspi_write_ram','flash_send_cmd','flash_send_addr','flash_wait_done','sleep_us','clock_sample','clock_trial','trace_program'):
                if label in symbols and symbols[label]&~1>=meta['prefix']:raise ValueError('Critical RAM dependency linked outside copied prefix: '+label)
        if name=='root-probe' and symbols['main']&~1>=meta['prefix']:raise ValueError('Root early initialization is not SRAM resident')
        if name=='resident-hid':
            listing=(folder/'firmware.lst').read_text();body=listing.split('<resident_program>:',1)[1].split('\n\n',1)[0]
            if not 0<symbol_sizes['resident_program']<=512 or (symbols['resident_program']&~1)%4 or '\ttjl\t' in body:raise ValueError('Resident SPI writer closure cannot be copied safely')
        for sec in sections:
            if not sec[2]&2 or not sec[5]:continue
            label=names[sec[0]:].split(b'\0',1)[0].decode();address=sec[3];end=address+sec[5]
            if label not in (('.text','.data','.bss') if rpc else ('.vectors','.ram_code','.text','.rodata','.handoff','.shared_state','.data','.bss') if fixed else ('.vectors','.ram_code','.data','.bss')):raise ValueError('Unexpected allocated section '+label)
            if sec[2]&4 and not (label=='.handoff' and address==0x7c00 and end<=0x7e00 or (base<=address<end<=base+meta.get('limit',0x8000) if rpc or fixed and label=='.text' else end<=meta['prefix'])):raise ValueError('Code outside expected execution space')
            if label in ('.data','.bss') and not (0x846200 if rpc else 0x840000+meta['prefix']+0x900)<=address<end<=meta['bss_end']<=(0x846a00 if name=='resident-hid' else 0x846600 if rpc else 0x847000):raise ValueError('Data/cache/stack overlap')
            if sec[1]!=8:
                prog=next(p for p in programs if p[0]==1 and p[2]<=address and end<=p[2]+p[4]);lma=prog[3]+address-prog[2]-base
                if lma<0 or lma+sec[5]>len(blob) or blob[lma:lma+sec[5]]!=raw[sec[4]:sec[4]+sec[5]]:raise ValueError('ELF/raw byte mismatch')
        results[name]={'size':len(blob),'sha256':meta['sha256'],'execution':'resident USB HID takeover using initialized Lab clocks and private stack' if name=='resident-hid' else 'fixed-address Flash plus canonical Lab CDC' if rpc else 'production linker / physical Flash XIP plus copied SRAM prefix' if fixed else 'all code in SRAM','stack_budget':meta['stack_budget'],'hardware_tested':False}
    # Relocatable handoff island must contain all its instructions/literal pools, with no external calls.
    listing=(HW_BUILD/'loader/plugin.lst').read_text();body=listing.split('<island>:',1)[1].split('\n\n',1)[0]
    if '\ttjl\t' in body or '<island+0x' not in body:raise ValueError('Loader island external call or missing literals')
    for label in ('root_loader','entry_probe'):
        text=(HW_BUILD/label/'plugin.lst').read_text()
        for symbol in (('island',) if label=='root_loader' else ('copy_probe','literal_probe')):
            function=text.split('<'+symbol+'>:',1)[1].split('\n\n',1)[0]
            if '\ttjl\t' in function:raise ValueError('Relocated closure external call '+symbol)
    # Static startup guards: no guessed IC-base write, no pre-repair initialized pointer call.
    if 'R16(0x63e)=' in (ROOT/'plugins/loader.c').read_text() or 'flash_read_page(' in (ROOT/'firmware/diagnostic.c').read_text():raise ValueError('Unverified remap or initialized repair pointer reintroduced')
    return results
if __name__=='__main__':print(json.dumps(verify(),indent=2))
