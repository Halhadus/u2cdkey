# SPDX-License-Identifier: GPL-3.0-or-later
"""Supported receiver images and canonical Lab reconstruction."""
import hashlib,json,struct,zlib
from pathlib import Path
OEM_ROOTS={'d61aecf1f65f73bb4829bcc24d7b157a53b199a1fae537ccfbd2d87da82daef8'}
OEM_BANKS={'311768ba6c29453bf7ecc8bfb9b9f3d6810d65cd9f0992ff1d201566b441a792':'1.00','15caaa7c705629c768dc7c22417abf047cb06b499376c5c8b8fe14c0f606028c':'1.03'}
LAB_BANK_SHA='cd33479dab17d9f137fbc2edf402cc3df417e33a34cac2d99867162edf250c0b'
def sha(data):return hashlib.sha256(data).hexdigest()
def classify_flash(data,lab_bank=None,roots=None,banks=None):
    if len(data)!=0x20000:raise ValueError('A complete 128 KiB read is required')
    if sha(data[:0x6000]) not in (OEM_ROOTS if roots is None else roots):return 'unknown'
    bank=data[0x6000:0x10000]
    if sha(bank) in (OEM_BANKS if banks is None else banks):return 'oem'
    if lab_bank is not None:
        wrapper=bytearray(lab_bank);wrapper[0x9f00:0x9f08]=b'U2CKEY1\0';struct.pack_into('<I',wrapper,0x9f40,(~zlib.crc32(wrapper[:0x9f40]))&0xffffffff)
        if bank==lab_bank or bank==wrapper:return 'lab'
    return 'unknown'
def canonical_lab(reference,bank):
    if len(bank)!=0xa000 or sha(bank)!=LAB_BANK_SHA:raise ValueError('Canonical Lab ABI7 bank required')
    if classify_flash(reference,bank) not in ('oem','lab'):raise ValueError('Reference must contain a supported OEM root and OEM/Lab application')
    return reference[:0x6000]+bank+reference[0x10000:]
def lab_identity(image):
    if len(image)!=0x20000 or sha(image[:0x6000]) not in OEM_ROOTS or sha(image[0x6000:0x10000])!=LAB_BANK_SHA:raise ValueError('Verified OEM root and canonical Lab ABI7 bank required')
    return {'sha256':sha(image),'root_sha256':sha(image[:0x6000]),'lab_sha256':sha(image[0x6000:0x10000]),'unit_sha256':sha(image[0x1e000:])}

def reference_lab(path,bank):
    path=Path(path);data=path.read_bytes();meta=Path(str(path)+'.json')
    if meta.exists():
        value=json.loads(meta.read_text())
        if value.get('sha256')!=sha(data) or value.get('size')!=len(data):raise ValueError('Reference backup metadata/hash mismatch')
    return canonical_lab(data,bank)
