# SPDX-License-Identifier: GPL-3.0-or-later
from paths import TARGET,HW_BUILD,BUILD,WORKSPACE
import struct

def decode_mapping(data,flash,previous,restored):
    if len(data)!=136:raise ValueError('Expected 136-byte cache-aware mapping result')
    original,boundary,tags,returned=struct.unpack_from('<4I',data);bases=(0,0x8000,0x9000);expected=[bytes(flash[b+0x7100:b+0x7110]) for b in bases];passes={}
    for name,index in (('cached',0),('invalidated',3)):
        records=[]
        for k,b in enumerate(bases):
            at=16+(index+k)*20;register=int.from_bytes(data[at:at+4],'little');observed=data[at+4:at+20];records.append({'base':b,'written_register':b>>8,'readback_register':register,'observed':observed.hex(),'expected':expected[k].hex(),'matched':observed==expected[k] and register==b>>8})
        passes[name]={'records':records,'matched':all(r['matched'] for r in records)}
    distinguishable=len(set(expected))>1;restored_ok=previous==restored and original==returned and original==int.from_bytes(previous,'little');passed=passes['invalidated']['matched'] and distinguishable and restored_ok and boundary==0x7170 and tags==0x847000
    return {'passed':passed,'original':original,'boundary':boundary,'tag_base':tags,'restored':restored_ok,'distinguishable':distinguishable,'data_window_matched':passed,'instruction_fetch_proven':False,'passes':passes,'possible_stale_cache':passes['invalidated']['matched'] and not passes['cached']['matched']}
