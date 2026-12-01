#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import struct,subprocess,sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from sdk_pm import split_ram_object,split_div_source
from config import SDK,TC

def fixture(gap=b'\xc0\x46'):
    names=b'\0.ram_code\0.rel.ram_code\0.symtab\0.strtab\0.shstrtab\0';strings=b'\0first\0second\0';payload=b'\x01\x02'+gap+b'\x03\x04\x05\x06';symbols=bytes(16)+struct.pack('<IIIBBH',1,1,2,18,0,1)+struct.pack('<IIIBBH',7,3+len(gap),4,18,0,1)
    data=[b'',payload,struct.pack('<II',2+len(gap),1<<8|2),symbols,strings,names];sections=[(0,0,0,0,0,0,0,0,0,0),(1,1,6,0,0,0,0,0,4,0),(11,9,0,0,0,0,3,1,4,8),(25,2,0,0,0,0,4,1,4,16),(33,3,0,0,0,0,0,0,1,0),(41,3,0,0,0,0,0,0,1,0)];out=bytearray(52);headers=[]
    for h,d in zip(sections,data):h=list(h);out.extend(bytes((-len(out))%max(1,h[8])));h[4]=len(out);h[5]=len(d);out.extend(d);headers.append(h)
    out.extend(bytes((-len(out))%4));offset=len(out)
    for h in headers:out.extend(struct.pack('<10I',*h))
    struct.pack_into('<16sHHIIIIIHHHHHH',out,0,b'\x7fELF\x01\x01'+bytes(10),1,0x9c,1,0,0,offset,0,52,0,0,40,6,5);return bytes(out)
def sections(raw):
    e=struct.unpack_from('<16sHHIIIIIHHHHHH',raw);secs=[struct.unpack_from('<10I',raw,e[6]+40*i) for i in range(e[12])];h=secs[e[13]];strings=raw[h[4]:h[4]+h[5]];return {strings[h[0]:].split(b'\0',1)[0].decode():(h,raw[h[4]:h[4]+h[5]]) for h in secs}
class PmSplit(unittest.TestCase):
    def test_function_bytes_relocations_and_thumb_tags_preserved(self):
        raw=split_ram_object(fixture());s=sections(raw);self.assertEqual(s['.ram_code'][1],b'');self.assertEqual(s['.ram_code.first'][1],b'\x01\x02');self.assertEqual(s['.ram_code.second'][1],b'\x03\x04\x05\x06');self.assertEqual(s['.rel.ram_code.second'][1],struct.pack('<II',0,258));symbols=s['.symtab'][1];self.assertEqual(struct.unpack_from('<IIIBBH',symbols,32)[1],1)
    def test_unowned_instruction_bytes_rejected(self):
        with self.assertRaises(ValueError):split_ram_object(fixture(b'\x11\x22'))
    @unittest.skipUnless((SDK/'common/div_mod.S').exists(),'Pinned SDK not installed')
    def test_division_sections_change_only_section_directives(self):
        original=(SDK/'common/div_mod.S').read_text();changed=split_div_source(original);self.assertEqual(changed.count('.section .text.'),8);self.assertEqual(''.join(line for line in changed.splitlines(keepends=True) if not line.startswith('.section .text.')),original)
    @unittest.skipUnless((SDK/'chip/B87/drivers/lib/libdriver.a').exists(),'Pinned SDK not installed')
    def test_pinned_pm_instruction_bytes_and_symbolic_relocations(self):
        original=subprocess.check_output([str(TC/'tc32-elf-ar'),'p',str(SDK/'chip/B87/drivers/lib/libdriver.a'),'pm.o'])
        def bodies(raw):
            e=struct.unpack_from('<16sHHIIIIIHHHHHH',raw);secs=[struct.unpack_from('<10I',raw,e[6]+40*i) for i in range(e[12])];table=next(x for x in secs if x[1]==2);st=secs[table[6]];strings=raw[st[4]:st[4]+st[5]];symbols=[]
            for at in range(table[4],table[4]+table[5],16):
                n,a,z,k,o,i=struct.unpack_from('<IIIBBH',raw,at);symbols.append((strings[n:].split(b'\0',1)[0].decode(),a,z,k,i))
            result={}
            for name,address,size,kind,index in symbols:
                if kind&15!=2 or not index or not size:continue
                start=address&~1;sec=secs[index];relocations=[]
                for rel in secs:
                    if rel[1]!=9 or rel[7]!=index:continue
                    for at in range(rel[4],rel[4]+rel[5],8):
                        offset,info=struct.unpack_from('<II',raw,at)
                        if start<=offset<start+size:relocations.append((offset-start,info&255,symbols[info>>8][0]))
                result[name]=(raw[sec[4]+start:sec[4]+start+size],relocations,address&1)
            return result
        before=bodies(original);self.assertEqual(len(before),29);self.assertEqual(before,bodies(split_ram_object(original)))
    def test_non_relocatable_input_rejected(self):
        raw=bytearray(fixture());struct.pack_into('<H',raw,16,2)
        with self.assertRaises(ValueError):split_ram_object(raw)
if __name__=='__main__':unittest.main(verbosity=2)
