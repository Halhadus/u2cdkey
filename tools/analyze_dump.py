#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse,hashlib,json,struct
from pathlib import Path

def analyze(data,metadata):
    if len(data)!=0x20000 or metadata.get('target')!='dongle' or metadata.get('sha256')!=hashlib.sha256(data).hexdigest():raise ValueError('Full dump metadata mismatch')
    app=data[0x6000:0x10000]
    if data[8:12]!=b'KNLT' or app[8:12]!=b'KNLT':raise ValueError('Missing Telink boot headers')
    return {'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest(),'boot_sha256':hashlib.sha256(data[:0x6000]).hexdigest(),'application_version_byte':app[2],'application_header_length':struct.unpack_from('<I',app,24)[0],'application_startup_copy_bytes':(struct.unpack_from('<I',app,12)[0]&65535)*16,'boot_startup_copy_bytes':(struct.unpack_from('<I',data,12)[0]&65535)*16,'boot_header_length':struct.unpack_from('<I',data,24)[0],'calibration_and_unit_preserved':[0x1e000,0x20000],'crc_note':'The 1.03 wrapper CRC recipe does not validate a 1.00 image. This tool verifies full dump SHA256, not vendor boot acceptance.'}
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('dump',type=Path);p.add_argument('--metadata',type=Path,required=True);p.add_argument('--output',type=Path);a=p.parse_args();result=analyze(a.dump.read_bytes(),json.loads(a.metadata.read_text()));text=json.dumps(result,indent=2)+'\n'
    if a.output:a.output.write_text(text)
    print(text,end='')
