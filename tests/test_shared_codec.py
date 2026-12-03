#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import ctypes,random,shutil,subprocess,sys,tempfile,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from config import ROOT,BUILD
from optimization import shared_source
class SharedCodecTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        out=BUILD/'host/shared-codec';out.mkdir(parents=True,exist_ok=True);cls.folder=tempfile.TemporaryDirectory(dir=out);w=Path(cls.folder.name);cls.addClassCleanup(cls.folder.cleanup);(w/'tc32-elf-nm').symlink_to(shutil.which('nm'));flags=['-std=c99','-O1','-shared','-fPIC','-fno-builtin','-Wl,-Bsymbolic','-DHOST_TEST','-I'+str(ROOT/'firmware'),'-I'+str(ROOT/'third_party/tinycrypt/include')]
        wrapper='#include "key.h"\n#include <tinycrypt/utils.h>\nint PREFIX_walk(const uint8_t *p,unsigned n,unsigned depth,unsigned out[4]) { Cbor c={p,p+n,0,0,0};int ok=cbor_skip(&c,depth);out[0]=c.p-p;out[1]=c.type;out[2]=c.size;out[3]=c.data?(unsigned)(c.data-p):0xffffffffu;return ok; }\nvoid PREFIX_head(uint8_t *out,unsigned cap,unsigned type,unsigned value,unsigned result[2]) { Writer w={out,out+cap,0};cb_head(&w,type,value);result[0]=w.p-out;result[1]=w.bad; }\nvoid PREFIX_fill(void *out,unsigned n,unsigned value) { _set(out,value,n); }\n'
        original=[ROOT/'firmware/codec.c',ROOT/'third_party/tinycrypt/source/utils.c'];root_wrap=w/'root_wrap.c';root_wrap.write_text(wrapper.replace('PREFIX','root'));root_so=w/'root.so';subprocess.run(['cc',*flags,*map(str,original),str(root_wrap),'-o',str(root_so)],check=True);cls.root=ctypes.CDLL(str(root_so),mode=ctypes.RTLD_GLOBAL)
        sources=[shared_source(p,w,w,root_so) for p in original];app_wrap=w/'app_wrap.c';app_wrap.write_text(wrapper.replace('PREFIX','app'));app_so=w/'app.so';subprocess.run(['cc',*flags,*map(str,sources),str(app_wrap),'-o',str(app_so)],check=True);cls.app=ctypes.CDLL(str(app_so));undefined=subprocess.check_output(['nm','-u',str(app_so)],text=True)
        for name in ('cb_head','cbor_skip','_set'):
            if not any(line.split()[-1]==name for line in undefined.splitlines()):raise AssertionError('App does not import '+name)
        for lib,prefix in ((cls.root,'root'),(cls.app,'app')):
            getattr(lib,prefix+'_walk').argtypes=[ctypes.c_void_p,ctypes.c_uint,ctypes.c_uint,ctypes.c_void_p];getattr(lib,prefix+'_head').argtypes=[ctypes.c_void_p,ctypes.c_uint,ctypes.c_uint,ctypes.c_uint,ctypes.c_void_p];getattr(lib,prefix+'_fill').argtypes=[ctypes.c_void_p,ctypes.c_uint,ctypes.c_uint]
    def test_encoder_headers_and_output_bounds(self):
        import cbor2
        for type in range(8):
            for value in (0,1,23,24,25,255,256,65535,65536,0xffffffff):
                for cap in range(7):
                    rows=[]
                    for lib,prefix in ((self.root,'root'),(self.app,'app')):
                        out=ctypes.create_string_buffer(b'\xa5'*16,16);result=(ctypes.c_uint*2)();getattr(lib,prefix+'_head')(out,cap,type,value,result);self.assertEqual(out.raw[cap:],b'\xa5'*(16-cap));rows.append((out.raw,list(result)))
                    self.assertEqual(rows[0],rows[1])
                    if type<2 and cap>=5:self.assertEqual(rows[0][0][:rows[0][1][0]],cbor2.dumps(value if type==0 else -1-value,canonical=True))
    def test_parser_boundaries_and_malformed_differential(self):
        rng=random.Random(0xc80);cases=[b'',b'\x9f',b'\xbf',b'\xff',b'\x18\x17',b'\x19\0\xff',b'\x1a\0\0\xff\xff',b'\x9a\xff\xff\xff\xff']
        for count in (0,1,512,513,576,577,1024,1025):cases.append(b'\x99'+count.to_bytes(2,'big')+bytes(count))
        for depth in range(12):cases.append(b'\x81'*depth+b'\0')
        cases.extend(rng.randbytes(rng.randrange(193)) for _ in range(10000))
        for data in cases:
            for depth in (0,8,9):
                rows=[]
                for lib,prefix in ((self.root,'root'),(self.app,'app')):
                    result=(ctypes.c_uint*4)();status=getattr(lib,prefix+'_walk')(data,len(data),depth,result);rows.append((status,list(result)))
                self.assertEqual(rows[0],rows[1],(data.hex(),depth))
    def test_memory_fill_zero_length_and_guard_bytes(self):
        for size in (0,1,3,4,31,32,63,64,255,256,257):
            for value in (0,1,127,255):
                for lib,prefix in ((self.root,'root'),(self.app,'app')):
                    out=ctypes.create_string_buffer(b'\xa5'*(size+16),size+16);getattr(lib,prefix+'_fill')(out,size,value);self.assertEqual(out.raw,bytes([value])*size+b'\xa5'*16)
if __name__=='__main__':unittest.main(verbosity=2)
