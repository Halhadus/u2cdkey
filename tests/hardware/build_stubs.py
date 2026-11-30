#!/usr/bin/env python3
import json,os,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parent
from paths import TARGET,HW_BUILD,BUILD,WORKSPACE
TC=Path(os.environ['U2C_TC'])
def build():
    values=[]
    with tempfile.TemporaryDirectory() as d:
        d=Path(d)
        for address,marker in ((0x14000,0x41),(0x1c000,0x82),(0x1d000,0xc3)):
            src=d/'stub.S';obj=d/'stub.o';raw=d/'stub.bin';src.write_text('.section .text,"ax"\n.code 16\n.global probe\n.thumb_func\nprobe:\ntmov r0,#'+str(marker)+'\ntjex r14\n');subprocess.run([str(TC/'tc32-elf-gcc'),'-c',str(src),'-o',str(obj)],check=True);subprocess.run([str(TC/'tc32-elf-objcopy'),'-O','binary','-j','.text',str(obj),str(raw)],check=True);blob=raw.read_bytes();assert len(blob)==4;values.append({'address':address,'return':marker,'bytes':blob.hex()})
    (HW_BUILD/'stubs.json').write_text(json.dumps(values,indent=2)+'\n')
if __name__=='__main__':build()
