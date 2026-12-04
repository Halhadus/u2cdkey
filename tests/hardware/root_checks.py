# SPDX-License-Identifier: GPL-3.0-or-later
from paths import TARGET,HW_BUILD,BUILD,WORKSPACE
import hashlib,json,struct
import cbor2
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec,utils
from baseline import ROOT,checked,u32,words
from runtime_checks import connect_hid,usb_snapshot,clock_health
from preflight import trace
APP_BASE,APP_SIZE=0x1d000,4096
OWNER=ec.derive_private_key(1,ec.SECP256R1())
def sha(b):return hashlib.sha256(b).digest()
def cose(key,body):
    protected=b'\xa1\x01\x26';payload=cbor2.dumps(body,canonical=True);r,s=utils.decode_dss_signature(key.sign(cbor2.dumps(['Signature1',protected,b'',payload],canonical=True),ec.ECDSA(hashes.SHA256())));return cbor2.dumps([protected,{},payload,r.to_bytes(32,'big')+s.to_bytes(32,'big')],canonical=True)
def certificate(key,generation):return cose(OWNER,{1:1,2:generation,3:key.public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)[1:],4:APP_BASE,5:APP_SIZE})
def manifest(image,version=1,key=OWNER,cert=None,base=APP_BASE):return cose(key,{1:1,2:version,3:base,4:APP_SIZE,5:sha(image),**({6:cert} if cert else {})})
def root_info(h):
    raw=h.update(b'\0');checked(len(raw)==27 and raw[:3]==b'\x02\x01\x01','Wrong workspace root protocol');base,size,active,offset,complete,bootable=words(raw[3:]);checked((base,size)==(APP_BASE,APP_SIZE),'Root diagnostic scope mismatch');return {'base':base,'size':size,'active':active,'offset':offset,'complete':complete,'bootable':bootable}
def counters(h):
    v=words(h.update(b'\x30'));checked(len(v)==7 and v[:2]==[0x39544f52,0x51ca7e29] and v[4]==0,'Root assembly startup/data/IC mismatch');return {'initialized_data':v[1],'erases':v[2],'programs':v[3],'ic_offset':v[4],'startup_data_crc32':v[5],'startup_bss_nonzero':v[6]}
def reject(h,packet):
    before=counters(h);reply=h.call(0x40,packet);after=counters(h);checked(reply==b'\x27' and before==after,'Unauthorized/rollback packet mutated workspace');return {'status':reply.hex(),'before':before,'after':after,'no_erase_or_program':True}
def upload(h,image,authorization):
    checked(h.call(0x40,b'\x01'+authorization)==b'\0','Valid signed BEGIN rejected')
    for off in range(0,APP_SIZE,256):checked(h.call(0x40,b'\x02'+u32(off)+image[off:off+256])==b'\0','Signed DATA failed')
    checked(h.call(0x40,b'\x03')==b'\0','Signed image hash/header validation failed');checked(root_info(h)['bootable']==1,'Completed signed image not bootable');return {'bytes':len(image),'bootable':True,'signature_hash_header_verified':True,'counters':counters(h)}
class Suite:
    def __init__(self,c,w,check,report,save,device=None):self.device=device;self.c=c;self.w=w;self.check=check;self.report=report;self.save=save;self.h=None;self.profile={};self.image=(HW_BUILD/'probe-app/image.bin').read_bytes().ljust(APP_SIZE,b'\xff');self.meta=json.loads((HW_BUILD/'root-probe/manifest.json').read_text())
    def stage(self,image=None,authorization=None,preserve=False):
        root=(HW_BUILD/'root-probe/image.bin').read_bytes();checked(len(root)<=0x6f00,'Root overlaps durable trace');self.w.image(root.ljust(0x7000,b'\xff'))
        if not preserve:
            image=self.image if image is None else image;authorization=manifest(image) if authorization is None else authorization;record=b'SIG1'+u32(len(authorization))+authorization if authorization else b'';self.w.sector(0x1b000,record.ljust(4096,b'\xff'));self.w.sector(0x1c000,b'\xff'*4096);self.w.sector(APP_BASE,image)
        self.w.protect(16)
    def launch(self,label,expected):
        self.profile=self.report['profiles'].setdefault('root-probe/'+label,{'manifest':self.meta,'scope':'reversible workspace, public test owner d=1, reduced app scope; not production installation','before_usb':usb_snapshot()});self.save()
        try:self.w.program('root_loader').call(data=u32(0x14000,self.meta['prefix'],__import__('zlib').crc32((HW_BUILD/'root-probe/image.bin').read_bytes()[:self.meta['prefix']])))
        except (OSError,TimeoutError,RuntimeError) as error:self.profile['disconnect']=str(error);self.save()
        self.h=connect_hid(path=self.device,observe=lambda v:self.profile.update(last_usb_snapshot=v));v=root_info(self.h);data=counters(self.h);checked(v['bootable']==expected,'Signed boot decision mismatch');checked(data['startup_data_crc32']==self.meta['initialized_data_crc32'] and data['startup_bss_nonzero']==0,'Root initialized data/BSS image mismatch');self.profile.update(info=v,counters=data);self.save();return {'info':v,'startup':data,'production_policy_source':True,'layout_and_owner_are_public_test_fixtures':True}
    def leave(self,handoff=False):
        if self.h:
            try:self.h.call(0x40,b'\x32' if handoff else b'\x33',timeout=1)
            except (OSError,RuntimeError,TimeoutError) as error:self.profile['exit_disconnect']=str(error)
            finally:self.h.close();self.h=None
        self.c.wait_ready(40);self.profile['durable_trace']=trace(self.c,0x1af00);self.save();return self.profile['durable_trace']
    def run(self):
        self.stage();started=self.check('workspace_root/valid_signed_boot',lambda:self.launch('valid',1))['passed']
        if not started:
            from preinstall_gate import REQUIRED
            for name in REQUIRED:
                if name.startswith('workspace_root/') and name not in self.report.setdefault('checks',{}):self.report['checks'][name]={'status':'not_tested','passed':None,'reason':'Staged root did not enumerate; dependent authorization/handoff test was not executed'}
            self.save();self.leave();return False
        try:
            self.check('workspace_root/timer_progress',lambda:clock_health(self.h,b'\x34'))
            wrong=ec.derive_private_key(4,ec.SECP256R1());self.check('workspace_root/wrong_owner_rejected',lambda:reject(self.h,b'\1'+manifest(self.image,2,wrong)));self.check('workspace_root/unsigned_rejected',lambda:reject(self.h,b'\1'+bytes(100)));self.check('workspace_root/wrong_scope_rejected',lambda:reject(self.h,b'\1'+manifest(self.image,2,base=0)))
            self.check('workspace_root/signed_update',lambda:upload(self.h,self.image,manifest(self.image,2)));self.check('workspace_root/rollback_rejected',lambda:reject(self.h,b'\1'+manifest(self.image,1)));changed=self.image[:-1]+b'\xfe';self.check('workspace_root/same_version_different_hash_rejected',lambda:reject(self.h,b'\1'+manifest(changed,2)))
            leaf1=ec.derive_private_key(2,ec.SECP256R1());cert1=certificate(leaf1,1);leaf2=ec.derive_private_key(3,ec.SECP256R1());cert2=certificate(leaf2,2)
            self.check('workspace_root/delegated_update',lambda:upload(self.h,self.image,manifest(self.image,3,leaf1,cert1)));self.check('workspace_root/key_rotation',lambda:upload(self.h,self.image,manifest(self.image,4,leaf2,cert2)));self.check('workspace_root/old_generation_rejected',lambda:reject(self.h,b'\1'+manifest(self.image,5,leaf1,cert1)));self.check('workspace_root/full_scope_isolated_from_lab',lambda:reject(self.h,b'\7'+bytes(100)))
        finally:self.leave()
        self.stage(preserve=True)
        if not self.check('workspace_root/persisted_floor_boot',lambda:self.launch('persisted-floor',1))['passed']:self.leave();return False
        try:self.check('workspace_root/persisted_generation_rejected',lambda:reject(self.h,b'\1'+manifest(self.image,5,leaf1,cert1)))
        finally:
            def handoff():
                t=self.leave(handoff=True);checked(0xd2 in t['phases'] and 0xd3 in t['phases'] and 0xe3 not in t['phases'],'Signed fixture did not complete production handoff/assembly data startup');return {'trace':t,'signed_fixture_entered':True,'actual_fido_application_tested':False}
            self.check('workspace_root/verified_handoff_and_fixture_startup',handoff)
        bad_header=bytearray(self.image);bad_header[8]^=1
        cases=(('wrong-owner',self.image,manifest(self.image,1,wrong)),('tampered-image',changed,manifest(self.image)),('bad-header',bytes(bad_header),manifest(bytes(bad_header))),('unsigned-image',self.image,b''))
        for name,image,authorization in cases:
            self.stage(image,authorization)
            try:
                started=self.check('workspace_root/negative_boot_'+name,lambda:self.launch(name,0))['passed']
                if started:self.check('workspace_root/no_handoff_'+name,lambda:reject(self.h,b'\x32'))
            finally:self.leave()
        return True
