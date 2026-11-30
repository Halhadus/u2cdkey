#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Read identity, then temporarily exercise IC mapping while all Lab code runs in SRAM. Never writes Flash."""
from mapping_result import decode_mapping
import argparse,hashlib,importlib.util,json,sys
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from config import BUILD

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--lab-root',required=True,type=Path);p.add_argument('--port');p.add_argument('--output',type=Path,default=Path('hardware-probe.json'));a=p.parse_args();root=a.lab_root.resolve();sys.path.insert(0,str(root/'standalone/host'))
    import client
    from runtime import Program
    spec=importlib.util.spec_from_file_location('lab_build',root/'standalone/build.py');builder=importlib.util.module_from_spec(spec);spec.loader.exec_module(builder);out=BUILD/'mapping-probe';builder.build(out,Path(__file__).with_name('probe_mapping.c'),(),quiet=True)
    with client.Client(a.port) as dev:
        info=dev.info()
        if info['abi']!=7 or info['chip']!=0x5563fa00 or info['ram_size']!=32768:raise ValueError('Expected pinned Lab ABI7 B87 receiver')
        previous=dev.read_memory(0x80063e,2);before=dev.read_flash(0,0x20000);control=dev.read_memory(0x80060c,2).hex();program=Program(dev,out).load();answer=program.call(0,b'')
        if answer['return']:raise RuntimeError('Mapping probe failed')
        after=dev.read_flash(0,0x20000);data=answer['data'];mapping=decode_mapping(data,before,previous,dev.read_memory(0x80063e,2));matches=mapping['passed']
        result={'identity':info,'mapping':mapping,'instruction_boundary_and_cache':control,'mapping_units_256_bytes_confirmed':matches,'probe_has_distinguishable_inputs':mapping['distinguishable'],'flash_unchanged':after==before,'flash_sha256':hashlib.sha256(before).hexdigest(),'hardware_boot_verified':False}
        a.output.write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result,indent=2))
        if not matches or not mapping['distinguishable'] or before!=after:raise RuntimeError('Mapping gate did not pass; do not replace the root')
if __name__=='__main__':main()
