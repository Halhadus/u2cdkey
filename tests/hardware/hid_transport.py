#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
from paths import TARGET,HW_BUILD,BUILD,WORKSPACE
import argparse, hashlib, json, os, select, struct, time, zlib
from pathlib import Path

class Hid:
    def __init__(self,path=None,init_timeout=2):
        if path is None:
            paths=[]
            for p in Path('/sys/class/hidraw').glob('hidraw*'):
                try:info=(p/'device/uevent').read_text()
                except FileNotFoundError:continue
                if 'HID_ID=0003:0000248A:00008003' in info.upper(): paths.append('/dev/'+p.name)
            if len(paths)!=1:
                error=RuntimeError(f'Expected one U2C Key hidraw interface, found {len(paths)}');error.stage='hidraw_discovery';raise error
            path=paths[0]
        self.fd=-1;self.stage="hidraw_open"
        try:self.fd=os.open(path,os.O_RDWR|os.O_NONBLOCK)
        except OSError as error:error.stage=self.stage;raise
        self.cid=0xffffffff;self.stage="ctaphid_init"
        try:
            nonce=os.urandom(8);reply=self.call(6,nonce,timeout=init_timeout)
            if len(reply)<17 or reply[:8]!=nonce or int.from_bytes(reply[8:12],'big') in (0,0xffffffff):raise RuntimeError('Invalid HID initialization')
            self.cid=int.from_bytes(reply[8:12],'big');self.stage='ready'
        except BaseException as error:
            error.stage=self.stage;self.close();raise
    def close(self):
        if self.fd>=0:os.close(self.fd);self.fd=-1
    def call(self,command,data=b'',timeout=5):
        if len(data)>1024: raise ValueError('HID message too large')
        cmd=command|128;packets=[struct.pack('>IBH',self.cid,cmd,len(data))+data[:57]];offset=57;seq=0
        while offset<len(data): packets.append(struct.pack('>IB',self.cid,seq)+data[offset:offset+59]);offset+=59;seq+=1
        end=time.monotonic()+timeout
        for packet in packets:
            while True:
                left=end-time.monotonic()
                if left<=0 or not select.select([], [self.fd], [], left)[1]:raise TimeoutError('HID write timeout')
                try:written=os.write(self.fd,b'\0'+packet.ljust(64,b'\0'))
                except BlockingIOError:continue
                if written!=65:raise RuntimeError('Short HID write')
                break
        out=bytearray();total=None;seq=0
        while time.monotonic()<end:
            if not select.select([self.fd],[],[],max(0,end-time.monotonic()))[0]: break
            try:packet=os.read(self.fd,64)
            except BlockingIOError:continue
            if len(packet)!=64 or int.from_bytes(packet[:4],'big')!=self.cid: continue
            if packet[4]==0xbb: continue
            if packet[4]==0xbf: raise RuntimeError(f'HID error {packet[7]:02x}')
            if total is None:
                if packet[4]!=cmd: continue
                total=int.from_bytes(packet[5:7],'big')
                if total>1104: raise RuntimeError('Oversized HID response')
                out+=packet[7:]
            else:
                if packet[4]!=seq: raise RuntimeError('HID continuation mismatch')
                seq+=1;out+=packet[5:]
            if len(out)>=total: return bytes(out[:total])
        raise TimeoutError('HID response timeout')
    def update(self,payload,timeout=30):
        reply=self.call(0x40,payload,timeout=timeout)
        if not reply or reply[0]: raise RuntimeError(f'Updater rejected request: {reply.hex()}')
        return reply[1:]


def main():
    p=argparse.ArgumentParser();p.add_argument('--device');p.add_argument('--wait-recovery',action='store_true');p.add_argument('--enter-recovery',action='store_true');p.add_argument('--image',type=Path);p.add_argument('--signature',type=Path);p.add_argument('--public',type=Path);p.add_argument('--write',action='store_true');a=p.parse_args()
    if a.enter_recovery:
        if not a.write:print('PLAN: reboot application to signed root recovery; add --write.');return
        dev=Hid(a.device)
        try:
            try:dev.update(b'\x06')
            except (TimeoutError,OSError):pass
        finally:dev.close()
        print('Reconnect to root recovery; interrupted updates restart from BEGIN.');return
    image=a.image.read_bytes() if a.image else None
    if image is not None:
        if not a.signature or not a.public:raise ValueError('Signed bundle and owner public key required')
        from sign import verify
        from cryptography.hazmat.primitives import serialization
        signature=a.signature.read_bytes();version=verify(signature,image,serialization.load_pem_public_key(a.public.read_bytes()));print('Signed version',version,'SHA256',hashlib.sha256(image).hexdigest())
        if not a.write:print('PLAN ONLY: bootloader + application replacement, credentials preserved. Add --write.');return
    if a.wait_recovery:
        deadline=time.monotonic()+60
        while True:
            try:
                candidate=Hid(a.device);probe=candidate.update(b'\0')
                if len(probe)==27:candidate.update(b'\x06');dev=candidate;break
                candidate.close()
            except (OSError,TimeoutError,RuntimeError) as e:print(str(e),flush=True)
            if time.monotonic()>=deadline:raise TimeoutError('Recovery did not appear in 60 seconds')
            time.sleep(0.1)
    else:dev=Hid(a.device)
    try:
        info=dev.update(b'\0')
        if not info or info[0]!=2:raise RuntimeError('Unexpected update protocol')
        if len(info)==11:raise RuntimeError('Application mode; use --enter-recovery --write first')
        if len(info)!=27 or not info[1]:raise RuntimeError('Owner-verified root recovery required')
        base,size,active,position,complete,bootable=struct.unpack_from('<6I',info,3);print('Root recovery','base',hex(base),'size',size,'active',active,'offset',position,'bootable',bootable)
        if image is None:return
        if base!=0x9000 or size!=len(image):raise ValueError('Device layout mismatch')
        dev.update(b'\x01'+signature)
        for offset in range(0,len(image),256):
            dev.update(b'\x02'+struct.pack('<I',offset)+image[offset:offset+256])
            if not offset%4096:print(f'Written {offset}/{len(image)}',flush=True)
        dev.update(b'\x03');print('Device verified complete signed bundle.')
        try:dev.update(b'\x04')
        except (OSError,TimeoutError):pass
    finally:dev.close()
if __name__=='__main__':main()
