#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import ctypes,hashlib,hmac,io,os,struct,unittest
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from config import BUILD
import cbor2
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes
from build_host import build,ROOT
import support as t
APP=None;BOOT=None

def init(lib):t.LIB=lib;lib.host_init()
def dec(x):return t.decoded(x)
def cp(d):return t.ctap(6,d)
def agree(protocol):
    q=dec(cp({1:protocol,2:2}))[1];d=ec.generate_private_key(ec.SECP256R1());raw=d.public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint);z=d.exchange(ec.ECDH(),t.cose_public(q))
    shared=hashlib.sha256(z).digest()*2 if protocol==1 else b''.join(HKDF(algorithm=hashes.SHA256(),length=32,salt=bytes(32),info=i).derive(z) for i in (b'CTAP2 HMAC key',b'CTAP2 AES key'))
    return {1:2,3:-25,-1:1,-2:raw[1:33],-3:raw[33:]},shared

def encrypt(p,key,data):
    iv=os.urandom(16) if p==2 else bytes(16);e=Cipher(algorithms.AES(key[32:]),modes.CBC(iv)).encryptor();v=e.update(data)+e.finalize();return iv+v if p==2 else v

def decrypt(p,key,data):
    iv,data=(data[:16],data[16:]) if p==2 else (bytes(16),data);e=Cipher(algorithms.AES(key[32:]),modes.CBC(iv)).decryptor();return e.update(data)+e.finalize()

def setpin(p=2,pin='123456'):
    q,k=agree(p);enc=encrypt(p,k,pin.encode().ljust(64,b'\0'));dec(cp({1:p,2:3,3:q,4:hmac.digest(k[:32],enc,'sha256')[:16 if p==1 else 32],5:enc}))

def token(p=2,permissions=3,rp='example.com',pin='123456'):
    q,k=agree(p);d={1:p,2:9,3:q,6:encrypt(p,k,hashlib.sha256(pin.encode()).digest()[:16]),9:permissions}
    if rp is not None:d[10]=rp
    return decrypt(p,k,dec(cp(d))[2])

def mac(tok,msg,p=2):return hmac.digest(tok,msg,'sha256')[:16 if p==1 else 32]
def registration(uid=b'u',rp='example.com',rk=False,extensions=None,tok=None,p=2):
    data={1:hashlib.sha256(b'mc').digest(),2:{'id':rp},3:{'id':uid,'name':'name','displayName':'User'},4:[{'alg':-7,'type':'public-key'}],7:{'rk':rk}}
    if extensions:data[6]=extensions
    if tok:data.update({8:mac(tok,data[1],p),9:p})
    result=dec(t.ctap(1,data));ad=result[2];return ad[55:55+int.from_bytes(ad[53:55],'big')],t.cose_public(cbor2.load(io.BytesIO(ad[55+int.from_bytes(ad[53:55],'big'):]))),result

def assertion(cid=None,tok=None,p=2,rp='example.com',extensions=None):
    h=hashlib.sha256(b'ga').digest();d={1:rp,2:h}
    if cid:d[3]=[{'type':'public-key','id':cid}]
    if tok:d.update({6:mac(tok,h,p),7:p})
    if extensions:d[4]=extensions
    return t.ctap(2,d),h

def management(tok,sub,params=None,p=2):
    d={1:sub}
    if params is not None:d[2]=params
    if sub not in (3,5):d.update({3:p,4:mac(tok,bytes([sub])+(cbor2.dumps(params,canonical=True) if params is not None else b''),p)})
    return t.ctap(10,d)

def config(tok,sub,params=None,p=2):
    d={1:sub}
    if params is not None:d[2]=params
    if tok:d.update({3:p,4:mac(tok,b'\xff'*32+b'\x0d'+bytes([sub])+(cbor2.dumps(params,canonical=True) if params is not None else b''),p)})
    return t.ctap(13,d)

def flash(lib,a,n):
    buf=ctypes.create_string_buffer(n);assert lib.flash_read_safe(a,buf,n);return buf.raw

class CtapTests(unittest.TestCase):
    def setUp(self):init(APP)
    def test_get_info(self):
        d=dec(t.ctap(4));self.assertEqual(d[1],['U2F_V2','FIDO_2_0','FIDO_2_1','FIDO_2_3']);self.assertEqual(d[6],[2,1]);self.assertFalse(d[4]['clientPin']);self.assertGreaterEqual(d[20],22);self.assertEqual(d[11],4096)
        self.assertEqual(d[26],['usb']);self.assertNotIn(24,d);self.assertEqual(registration()[2][2][37:53],d[3])
    def test_p256_canonical_coordinates(self):
        prime=0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
        for x,y,expected in ((1,1,1),(prime-1,prime-1,1),(prime,1,0),(1,prime,0),(prime+1,1,0),(0,0,0)):
            self.assertEqual(APP.p256_point_canonical(x.to_bytes(32,'big')+y.to_bytes(32,'big')),expected)
    def test_registration_and_signature(self):
        cid,q,r=registration();self.assertFalse(r[2][32]&4);a,h=assertion(cid);v=dec(a);q.verify(v[3],v[2]+h,ec.ECDSA(hashes.SHA256()));APP.host_reboot();dec(assertion(cid)[0]);self.assertEqual(assertion(cid,rp='wrong.example')[0][0],0x2e)
    def test_pin_protocol_1(self):
        setpin(1);tok=token(1);cid,q,r=registration(tok=tok,p=1);self.assertTrue(r[2][32]&4);tok=token(1);v=dec(assertion(cid,tok,p=1)[0]);self.assertTrue(v[2][32]&4)
    def test_pin_protocol_2(self):
        setpin();tok=token();cid,q,r=registration(tok=tok,rk=True);self.assertTrue(r[2][32]&4);tok=token();v=dec(assertion(cid,tok)[0]);self.assertTrue(v[2][32]&4)
    def test_token_rp_permission_and_expiration(self):
        setpin();tok=token(permissions=1);cid,_,_=registration(tok=tok);self.assertEqual(assertion(cid,tok)[0][0],0x33)
        tok=token();self.assertEqual(assertion(cid,tok,rp='evil.example')[0][0],0x33);APP.host_advance(30001);self.assertEqual(assertion(cid,tok)[0][0],0x33)
        tok=token(permissions=4,rp=None);dec(management(tok,1));APP.host_advance(30001);dec(management(tok,1));APP.host_advance(600000);self.assertEqual(management(tok,1)[0],0x33)
    def test_pin_block_persistence_and_usb_reset(self):
        setpin()
        for i in range(3):
            q,k=agree(2);self.assertEqual(cp({1:2,2:9,3:q,6:encrypt(2,k,bytes(16)),9:4})[0],0x34 if i==2 else 0x31)
        self.assertEqual(dec(cp({2:1}))[3],5);APP.session_reset();self.assertTrue(dec(cp({2:1}))[4]);APP.host_reboot();token(permissions=4,rp=None);self.assertEqual(dec(cp({2:1}))[3],8)
    def test_retry_exhaustion(self):
        setpin()
        for i in range(8):
            if i in (3,6):APP.host_reboot()
            q,k=agree(2);status=cp({1:2,2:9,3:q,6:encrypt(2,k,bytes(16)),9:4})[0]
        self.assertEqual(status,0x32);self.assertEqual(dec(cp({2:1}))[3],0)
    def test_resident_enumeration_and_delete(self):
        setpin();tok=token(permissions=7);a,_,_=registration(b'a',rk=True,tok=tok);tok=token(permissions=7);b,_,_=registration(b'b',rk=True,tok=tok);tok=token(permissions=7);self.assertEqual(dec(assertion(tok=tok)[0])[5],2);dec(t.ctap(8));self.assertEqual(t.ctap(8)[0],0x30)
        tok=token(permissions=4,rp=None);self.assertEqual(dec(management(tok,1))[1],2);rp=dec(management(tok,2));self.assertEqual(rp[5],1);self.assertEqual(rp[3]['id'],'example.com');one=dec(management(tok,4,{1:hashlib.sha256(b'example.com').digest()}));self.assertEqual(one[9],2);two=dec(management(tok,5));self.assertNotEqual(one[7]['id'],two[7]['id']);dec(management(tok,6,{2:{'id':a,'type':'public-key'}}));self.assertEqual(dec(management(tok,1))[1],1)
    def test_credprotect_and_always_uv(self):
        cid,_,_=registration(rk=True,extensions={'credProtect':3});self.assertEqual(assertion(cid)[0][0],0x2e);setpin();tok=token();dec(assertion(cid,tok)[0]);cfg=token(permissions=32,rp=None);dec(config(cfg,2));self.assertTrue(dec(t.ctap(4))[4]['alwaysUv']);self.assertEqual(assertion(cid)[0][0],0x36)
    def test_large_blob_and_credential_blob(self):
        cid,_,r=registration(rk=True,extensions={'credBlob':b'blob','largeBlobKey':True});self.assertEqual(len(r[5]),32);v=dec(assertion(cid,extensions={'credBlob':True,'largeBlobKey':True})[0]);self.assertEqual(v[7],r[5]);self.assertEqual(cbor2.loads(v[2][37:])['credBlob'],b'blob')
        content=cbor2.dumps([{'test':b'abc'}]);blob=content+hashlib.sha256(content).digest()[:16];dec(t.ctap(12,{2:blob[:4],3:0,4:len(blob)}));dec(t.ctap(12,{2:blob[4:],3:4}));self.assertEqual(dec(t.ctap(12,{1:960,3:0}))[1],blob);self.assertEqual(t.ctap(12,{2:blob[:-1]+b'x',3:0,4:len(blob)})[0],0x3d)
    def test_large_blob_permission(self):
        setpin();tok=token(permissions=16,rp=None);blob=b'\x80'+hashlib.sha256(b'\x80').digest()[:16];d={2:blob,3:0,4:len(blob),6:2};d[5]=mac(tok,b'\xff'*32+b'\x0c\0'+struct.pack('<I',0)+hashlib.sha256(blob).digest());dec(t.ctap(12,d));d[5]=bytes(32);self.assertEqual(t.ctap(12,d)[0],0x33)
    def test_hmac_secret_two_protocols_and_multiple_credentials(self):
        for uid in (b'a',b'b'):registration(uid,rk=True,extensions={'hmac-secret':True})
        for protocol in (1,2):
            q,k=agree(protocol);salt=hashlib.sha256(b'salt').digest();encrypted=encrypt(protocol,k,salt);extension={1:q,2:encrypted,3:hmac.digest(k[:32],encrypted,'sha256')[:16 if protocol==1 else 32],4:protocol};v=dec(assertion(extensions={'hmac-secret':extension})[0]);first=decrypt(protocol,k,cbor2.loads(v[2][37:])['hmac-secret']);v=dec(t.ctap(8));second=decrypt(protocol,k,cbor2.loads(v[2][37:])['hmac-secret']);self.assertEqual(len(first),32);self.assertNotEqual(first,second)
    def test_minimum_pin_policy(self):
        dec(config(None,3,{1:8}));self.assertEqual(dec(t.ctap(4))[13],8)
        with self.assertRaises(AssertionError):setpin(pin='123456')
        setpin(pin='12345678');tok=token(permissions=32,rp=None,pin='12345678');dec(config(tok,3,{1:9}));self.assertTrue(dec(t.ctap(4))[12]);self.assertEqual(config(tok,3,{1:4})[0],0x33)
    def test_authorization_consumed_after_presence(self):
        setpin();tok=token();cid,_,_=registration(tok=tok);self.assertEqual(assertion(cid,tok)[0][0],0x33);tok=token();dec(assertion(cid,tok)[0]);self.assertEqual(assertion(cid,tok)[0][0],0x33)
    def test_counter_lease_reduces_flash_writes_and_survives_reboot(self):
        cid,_,_=registration();first=dec(assertion(cid)[0]);before=flash(APP,0x16000,0x8000);second=dec(assertion(cid)[0]);self.assertEqual(flash(APP,0x16000,0x8000),before);a=int.from_bytes(first[2][33:37],'big');b=int.from_bytes(second[2][33:37],'big');self.assertGreater(b,a);APP.host_reboot();third=dec(assertion(cid)[0]);self.assertGreater(int.from_bytes(third[2][33:37],'big'),b)
    def test_reset_window(self):
        available=dec(t.ctap(4))[20];registration();APP.host_advance(10001);self.assertEqual(t.ctap(7)[0],0x30);APP.host_reboot();dec(t.ctap(7));self.assertEqual(dec(t.ctap(4))[20],available)
    def test_reset_window_cannot_reopen_when_uptime_wraps(self):
        registration();APP.host_advance(10001);APP.host_advance(0xffffffff-10001);APP.host_advance(2);self.assertEqual(t.ctap(7)[0],0x30);APP.host_reboot();dec(t.ctap(7))
    def test_expired_pin_tokens_cannot_revive_after_idle_uptime_wrap(self):
        for used,expiry in ((False,30001),(True,600001)):
            APP.host_init();setpin();tok=token(permissions=4,rp=None)
            if used:dec(management(tok,1))
            APP.host_advance(expiry);APP.host_advance(0xffffffff-expiry);APP.host_advance(2);self.assertEqual(management(tok,1)[0],0x33)
    def test_expired_assertion_enumeration_cannot_revive_after_wrap(self):
        registration(uid=b'a',rk=True);registration(uid=b'b',rk=True);self.assertEqual(dec(assertion()[0])[5],2);APP.host_advance(30001);APP.host_advance(0xffffffff-30001);APP.host_advance(2);self.assertEqual(t.ctap(8)[0],0x30)
    def test_pcmr_token_survives_while_expired_enumeration_stays_closed(self):
        registration(uid=b'a',rp='a.example',rk=True);registration(uid=b'b',rp='b.example',rk=True);setpin();tok=token(permissions=64,rp=None);self.assertEqual(dec(management(tok,2))[5],2);APP.host_advance(30001);APP.host_advance(0xffffffff-30001);APP.host_advance(2);self.assertEqual(management(tok,3)[0],0x30);self.assertEqual(dec(management(tok,1))[1],2)
    def test_torn_storage(self):
        for budget in (0,1,4095,4096,8191,8192,8300,10000,16000):
            APP.host_init();cid,_,_=registration();APP.host_budget(ctypes.c_long(budget));t.ctap(1,{1:bytes(32),2:{'id':'other.example'},3:{'id':b'z'},4:[{'alg':-7,'type':'public-key'}]});APP.host_reboot();dec(assertion(cid)[0])
    def test_u2f(self):
        self.assertEqual(t.raw_call('u2f_request',b'\0\x03\0\0'),b'U2F_V2\x90\0');challenge=os.urandom(32);rp=hashlib.sha256(b'example.com').digest();v=t.raw_call('u2f_request',b'\0\1\0\0\0\0\x40'+challenge+rp);self.assertEqual(v[-2:],b'\x90\0');self.assertGreater(len(v),200)
    def test_malformed_bounded(self):
        for n in range(1025):
            b=os.urandom(n);t.raw_call('ctap_request',b)

class BootTests(unittest.TestCase):
    def setUp(self):
        init(BOOT);self.key=ec.generate_private_key(ec.SECP256R1());raw=self.key.public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)[1:];BOOT.host_owner(raw);self.image=(BUILD/'bundle.bin').read_bytes()
    def begin(self,version=1,key=None,image=None):return t.update(b'\1'+t.signed_manifest(key or self.key,image or self.image,version))
    def send(self,image=None):
        image=image or self.image
        for offset in range(0,len(image),256):self.assertEqual(t.update(b'\2'+struct.pack('<I',offset)+image[offset:offset+256]),b'\0')
    def test_signed_update_boot_hash_and_tamper(self):
        self.assertEqual(self.begin(),b'\0');self.send();self.assertEqual(t.update(b'\3'),b'\0');self.assertEqual(BOOT.verified_boot(),1);BOOT.host_load(0x9000,b'\0',1);self.assertEqual(BOOT.verified_boot(),0)
    def test_sector_buffer_arbitrary_chunks_and_bounded_program_calls(self):
        self.assertEqual(self.begin(),b'\0');before=BOOT.host_program_count();offset=0;sizes=(1,253,256,57,255)
        while offset<len(self.image):
            size=min(sizes[offset%len(sizes)],len(self.image)-offset);self.assertEqual(t.update(b'\2'+struct.pack('<I',offset)+self.image[offset:offset+size]),b'\0');offset+=size
            if offset<4096:self.assertEqual(flash(BOOT,0x9000,4096),b'\xff'*4096)
        self.assertEqual(BOOT.host_program_count()-before,len(self.image)//4096);self.assertEqual(t.update(b'\3'),b'\0');self.assertEqual(flash(BOOT,0x9000,len(self.image)),self.image)
    def test_partial_sector_reboot_discards_ram_and_preserves_signed_floor(self):
        self.assertEqual(self.begin(3),b'\0');self.assertEqual(t.update(b'\2'+struct.pack('<I',0)+self.image[:256]),b'\0');BOOT.host_reboot();self.assertEqual(BOOT.verified_boot(),0);self.assertEqual(flash(BOOT,0x9000,4096),b'\xff'*4096);self.assertEqual(self.begin(2),b'\x27');self.assertEqual(self.begin(3),b'\0');self.send();self.assertEqual(t.update(b'\3'),b'\0')
    def test_incompatible_shared_runtime_rejected_before_erase(self):
        import sign
        original=cbor2.loads(t.signed_manifest(self.key,self.image,1));payload=cbor2.loads(original[2]);before=flash(BOOT,0x7000,0x17000)
        for key,value in ((7,2),(8,0x2900)):
            altered=dict(payload);altered[key]=value;self.assertEqual(t.update(b'\1'+sign.cose_sign(self.key,altered)),b'\x27');self.assertEqual(flash(BOOT,0x7000,0x17000),before)
    def test_unsigned_and_wrong_key_no_erase(self):
        before=flash(BOOT,0x6000,0x18000);self.assertNotEqual(t.update(b'\1garbage'),b'\0');self.assertNotEqual(self.begin(key=ec.generate_private_key(ec.SECP256R1())),b'\0');self.assertEqual(flash(BOOT,0x6000,0x18000),before)
    def test_floor_survives_power_loss(self):
        self.assertEqual(self.begin(3),b'\0');BOOT.host_reboot();self.assertEqual(self.begin(2),b'\x27');self.assertEqual(self.begin(3),b'\0');self.send();self.assertEqual(t.update(b'\3'),b'\0')
    def test_same_version_changed_hash_rejected(self):
        self.assertEqual(self.begin(),b'\0');image=bytearray(self.image);image[-1]^=1;self.assertEqual(self.begin(image=bytes(image)),b'\x27')
    def test_write_sequence_and_hash(self):
        self.begin();self.assertNotEqual(t.update(b'\2'+struct.pack('<I',1)+b'x'),b'\0');self.assertNotEqual(t.update(b'\3'),b'\0');bad=bytearray(self.image);bad[-1]^=1;self.send(bad);self.assertEqual(t.update(b'\3'),b'\x3d')
    def test_signed_bad_header_stays_recovery(self):
        image=bytearray(self.image);image[8]=0;self.assertEqual(self.begin(image=bytes(image)),b'\0');self.send(image);self.assertEqual(t.update(b'\3'),b'\x3d');self.assertEqual(BOOT.verified_boot(),0)
    def test_protected_ranges_preserved(self):
        BOOT.host_load(0,b'root',4);BOOT.host_load(0x16000,b'state',5);BOOT.host_load(0x1e000,b'calibration',11);self.begin();self.send();t.update(b'\3');self.assertEqual(flash(BOOT,0,4),b'root');self.assertEqual(flash(BOOT,0x16000,5),b'state');self.assertEqual(flash(BOOT,0x1e000,11),b'calibration')
    def test_manifest_power_cuts_preserve_floor(self):
        self.begin(2);self.send();t.update(b'\3')
        for budget in (0,1,4095,4096,4110,4200,4500,10000,40000):
            BOOT.host_budget(ctypes.c_long(budget));self.begin(3);BOOT.host_reboot();self.assertEqual(self.begin(1),b'\x27')

if __name__=='__main__':
    APP=ctypes.CDLL(str(build()));BOOT=ctypes.CDLL(str(build(root=True)));unittest.main(verbosity=2)
