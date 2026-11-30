#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only firmware classification and guarded OEM/Lab provisioning."""
import hashlib,json,os,struct,sys,time,zlib
from pathlib import Path
from config import ROOT,WORKSPACE,BUILD
import workspace as w
OEM_ROOTS={'d61aecf1f65f73bb4829bcc24d7b157a53b199a1fae537ccfbd2d87da82daef8'}
OEM_BANKS={'311768ba6c29453bf7ecc8bfb9b9f3d6810d65cd9f0992ff1d201566b441a792':'1.00','15caaa7c705629c768dc7c22417abf047cb06b499376c5c8b8fe14c0f606028c':'1.03'}
AAGUID=bytes.fromhex('7e604f8db12a52e19a0b624355324304')
def sha(data):return hashlib.sha256(data).hexdigest()
def classify_flash(data,lab_bank=None):
    if len(data)!=0x20000:raise ValueError('A complete 128 KiB read is required')
    root=sha(data[:0x6000]);bank=data[0x6000:0x10000];digest=sha(bank)
    if root not in OEM_ROOTS:return 'unknown'
    if digest in OEM_BANKS:return 'oem'
    if lab_bank is not None:
        wrapper=bytearray(lab_bank);wrapper[0x9f00:0x9f08]=b'U2CKEY1\0';struct.pack_into('<I',wrapper,0x9f40,(~zlib.crc32(wrapper[:0x9f40]))&0xffffffff)
        if bank==lab_bank or bank==wrapper:return 'lab'
    return 'unknown'
def lab_client(port=None):
    sys.path.insert(0,str(ROOT/'tests/hardware/vendor/lab/standalone/host'))
    from client import Client
    return Client(port,timeout=2)
def validate_lab_info(info):
    return all(info.get(k)==v for k,v in {'abi':7,'chip':0x5563fa00,'jedec':0x1160c8,'ram_size':32768}.items())
def inspect_device(port=None,device=None):
    ensure_imports()
    from update import Hid
    from fido2.ctap2 import Ctap2
    from device_test import Transport
    from client import ports
    from u2c_customfw.ops import devices
    found=devices.find();vendor=[x for x in found if x.mode in ('dongle','boot','dongle_paired')];cdc=ports()
    if vendor and cdc:raise RuntimeError('Multiple receiver modes detected; connect one receiver only')
    try:hid=Hid(device)
    except RuntimeError as error:
        if getattr(error,'matches',None)!=0:raise
        hid=None
    if hid is not None:
        try:
            if vendor or cdc:raise RuntimeError('Multiple receiver modes detected')
            status=hid.update(b'\0')
            if len(status)==27 and status[0]==2 and struct.unpack_from('<II',status,3)==(0x8000,0xf000):return {'mode':'key-root','owner_enabled':bool(status[1]),'bootable':bool(int.from_bytes(status[23:27],'little'))}
            if len(status)==11 and status[0]==2:
                transport=object.__new__(Transport);transport.hid=hid;info=Ctap2(transport).get_info()
                if info.aaguid==AAGUID and 'FIDO_2_1' in info.versions:return {'mode':'key-app','firmware_version':info.firmware_version,'pin_set':info.options.get('clientPin',False)}
            raise RuntimeError('Unknown HID firmware; no write operation is permitted')
        finally:hid.close()
    if cdc or port:
        if len(cdc)>1:raise RuntimeError('Multiple Lab CDC interfaces detected')
        with lab_client(port) as dev:
            info=dev.info()
            if not validate_lab_info(info):raise RuntimeError('Incompatible Lab interface; nothing written')
        return {'mode':'lab-candidate','abi':7}
    if len(vendor)!=1:raise RuntimeError('Expected one supported receiver; found '+str(len(vendor)))
    if vendor[0].mode=='dongle_paired':raise RuntimeError('Turn off/unpair the controller before provisioning')
    return {'mode':'oem-candidate','transport':vendor[0].mode}
def ensure_imports():
    sys.path.insert(0,str(ROOT/'third_party'));sys.path.insert(0,str(ROOT/'tests/hardware/vendor/lab/standalone/host'))
def read_oem():
    from flash import connected
    from u2c_customfw.protocol import boot
    from u2c_customfw.ops import dongle
    mode,ch=connected()
    try:
        read=(lambda:boot.read(ch,0,0x20000)) if mode=='boot' else (lambda:dongle._read(ch,0,0x20000))
        data=read()
        if data!=read():raise RuntimeError('Full Flash reads disagree; nothing written')
        if classify_flash(data)!='oem':raise RuntimeError('Unknown root/application fingerprint; nothing written')
        if dongle.staged(data[0x12000:0x12024]):raise RuntimeError(dongle.STAGED)
        return data
    finally:ch.close()
def save_backup(data,label,path=None):
    folder=WORKSPACE/'backups/device';folder.mkdir(parents=True,exist_ok=True);path=w.private_path(path) if path else folder/(label+'-'+str(time.time_ns())+'.bin')
    if path.exists() or Path(str(path)+'.json').exists():raise FileExistsError('Backup destination already exists')
    with path.open('xb') as f:os.chmod(path,0o600);f.write(data)
    w.write_json(Path(str(path)+'.json'),{'target':'dongle','size':len(data),'sha256':sha(data)})
    cfg=w.load_config()
    if not cfg.get('original_backup'):cfg['original_backup']=str(path);w.write_json(WORKSPACE/'state/config.json',cfg)
    return path
def verified_lab(port=None):
    canonical=(w.lab_assets()/'application.bin').read_bytes()
    with lab_client(port) as dev:
        if not validate_lab_info(dev.info()):raise RuntimeError('Incompatible Lab hardware')
        data=dev.read_flash(0,0x20000)
        if data!=dev.read_flash(0,0x20000) or classify_flash(data,canonical)!='lab':raise RuntimeError('Lab/root image fingerprint mismatch; nothing written')
    save_backup(data,'lab-before-install');return data
def prepare(write=False,port=None,device=None):
    ensure_imports();mode=inspect_device(port,device)['mode']
    if mode.startswith('key-'):print('U2CDKey is already installed; use a locally signed application update.');return
    if mode=='lab-candidate':verified_lab(port);print('Compatible Lab image and hardware verified.');return
    if mode!='oem-candidate':raise RuntimeError('Unsupported receiver mode')
    data=read_oem();print('Verified OEM '+OEM_BANKS[sha(data[0x6000:0x10000])]+' receiver')
    if not write:print('PLAN ONLY: save a full backup and replace only the OEM application with the pinned Lab bridge. Add --write.');return
    backup=save_backup(data,'oem-before-lab');canonical=(w.lab_assets()/'application.bin').read_bytes()
    from flash import validate_bank
    validate_bank(canonical)
    from u2c_customfw.ops import devices,dongle
    from u2c_customfw.transport import open_channel
    dongle.apply(devices.find,open_channel,data,canonical,lambda label,done,total:None)
    deadline=time.monotonic()+20
    while time.monotonic()<deadline:
        try:verified_lab(port);print('Lab bridge verified; original backup: '+str(backup));return
        except (OSError,TimeoutError,RuntimeError):time.sleep(0.2)
    raise RuntimeError('Lab did not return; retain the backup and stop before installing the root')
def install(signature,public,hardware_report=None,backup=None,port=None,device=None,write=False,accept=False):
    from sign import verify
    from cryptography.hazmat.primitives import serialization
    verify(Path(signature).read_bytes(),(BUILD/'bundle.bin').read_bytes(),serialization.load_pem_public_key(Path(public).read_bytes()))
    ensure_imports();mode=inspect_device(port,device)['mode']
    if mode.startswith('key-'):
        args=['--image',BUILD/'bundle.bin','--signature',signature,'--public',public]
        if device:args+=['--device',device]
        if write:
            if mode=='key-app':w.run(ROOT/'tools/update.py','--enter-recovery','--write',*(['--device',device] if device else []))
            args+=['--wait-recovery','--write']
        w.run(ROOT/'tools/update.py',*args);return
    if mode=='oem-candidate':
        read_oem();raise RuntimeError('OEM receiver verified. Run prepare --write, then test preinstall, before first installation.')
    if mode!='lab-candidate':raise RuntimeError('Unknown firmware; nothing written')
    verified_lab(port)
    args=['--lab-root',ROOT/'tests/hardware/vendor/lab','--backup',w.configured('original_backup',backup),'--signature',signature,'--public',public]
    if hardware_report:args+=['--hardware-report',hardware_report]
    if port:args+=['--port',port]
    if write:args+=['--write']
    if accept:args+=['--accept-first-install-risk']
    w.run(ROOT/'tools/install_lab.py',*args)
